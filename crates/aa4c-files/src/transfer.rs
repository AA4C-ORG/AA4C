//! 基于 QUIC 的文件、文件夹与内联文字传输实现（wire.md）。
//!
//! 关键语义：
//! - 控制流承载 `send.offer` / `send.answer` / `send.done` / `cancel`；
//! - 每个文件一条独立 QUIC 双向流：`file.begin` → 剩余裸字节 → `file.end(blake3)` → `file.ack`；
//! - 未完成文件以 `<rel_path>.aa4c-part` 落盘，重连按 4 MiB 边界续传并重新流式校验整文件 BLAKE3；
//! - 校验失败最多重传 2 次；
//! - 明确取消（`cancel`）清理 `.aa4c-part`，网络中断保留 `.aa4c-part` 以供续传；
//! - `send.done` 后必须半关闭写端并等对端确认，绝不写完就丢弃连接。

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aa4c_net::{PeerConnection, finish_gracefully, read_frame, write_frame};
use aa4c_state::GrantedRoot;
use aa4c_wire::{
    Cancel, EntryKind, FileAck, FileBegin, FileEnd, MAX_INLINE_TEXT_BYTES, MAX_SEND_ENTRIES,
    RESUME_BLOCK_BYTES, ResumeOffset, SendAnswer, SendDone, SendEntry, SendOffer, WireMessage,
    align_resume_offset, validate_relative_path,
};
use tokio::sync::watch;

use crate::error::FilesError;

/// 单文件哈希校验失败后的最大重传次数（wire.md）。
pub const MAX_FILE_RETRIES: u8 = 2;
/// 续传未完成文件后缀（wire.md）。
pub const PART_SUFFIX: &str = ".aa4c-part";
/// 流式读写块大小：64 KiB。
const IO_CHUNK_BYTES: usize = 64 * 1024;

/// 发送端单个文件数据源（支持本机路径或 `GrantedRoot` 预打开句柄）。
#[derive(Debug, Clone)]
pub enum FileSource {
    HostPath(PathBuf),
    Granted {
        root: Arc<GrantedRoot>,
        root_rel_path: String,
    },
}

impl FileSource {
    fn open_read(&self) -> Result<Box<dyn Read + Send>, FilesError> {
        match self {
            Self::HostPath(path) => {
                let meta = fs::symlink_metadata(path)?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(FilesError::InvalidPlan(
                        "send source must be a regular non-symlink file",
                    ));
                }
                Ok(Box::new(File::open(path)?))
            }
            Self::Granted {
                root,
                root_rel_path,
            } => Ok(Box::new(root.open_read(root_rel_path)?)),
        }
    }

    /// 流式计算当前源文件的精确字节数与 BLAKE3 十六进制摘要（用于重投与一次性取件版本锁定）。
    pub fn compute_fingerprint(&self) -> Result<(u64, String), FilesError> {
        let mut reader = self.open_read()?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; IO_CHUNK_BYTES];
        let mut total: u64 = 0;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Some(chunk) = buf.get(..n) {
                hasher.update(chunk);
                total = total.saturating_add(n as u64);
            }
        }
        Ok((total, hasher.finalize().to_hex().to_string()))
    }
}

/// 发送计划中的一个文件或目录条目。
#[derive(Debug, Clone)]
pub struct PlannedEntry {
    pub entry: SendEntry,
    pub source: Option<FileSource>,
    /// 可选的已确认版本 BLAKE3 十六进制摘要；发送流读完文件后若不匹配则中止并清理对端暂存文件（P0-02）。
    pub expected_blake3: Option<String>,
}

/// 一次 `Send` 的完整传输计划。
#[derive(Debug, Clone)]
pub struct SendPlan {
    pub transfer_id: String,
    pub entries: Vec<PlannedEntry>,
    pub text: Option<String>,
}

impl SendPlan {
    /// 构造纯内联文字传输计划。
    pub fn text(
        transfer_id: impl Into<String>,
        text: impl Into<String>,
    ) -> Result<Self, FilesError> {
        let text = text.into();
        if text.len() > MAX_INLINE_TEXT_BYTES {
            return Err(FilesError::InvalidPlan("inline text exceeds 64 KiB"));
        }
        Ok(Self {
            transfer_id: transfer_id.into(),
            entries: Vec::new(),
            text: Some(text),
        })
    }

    /// 从一个或多个本机路径（文件或文件夹）构建发送计划，自动跳过符号链接。
    pub fn from_host_paths(
        transfer_id: impl Into<String>,
        paths: &[PathBuf],
    ) -> Result<Self, FilesError> {
        let mut entries = Vec::new();
        for path in paths {
            let meta = fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() {
                return Err(FilesError::InvalidPlan("symlinks cannot be sent directly"));
            }
            let base_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or(FilesError::InvalidPlan("path has invalid UTF-8 file name"))?;
            validate_relative_path(base_name)?;

            if meta.is_file() {
                entries.push(PlannedEntry {
                    entry: SendEntry {
                        path: base_name.to_string(),
                        kind: EntryKind::File,
                        size: meta.len(),
                    },
                    source: Some(FileSource::HostPath(path.clone())),
                    expected_blake3: None,
                });
            } else if meta.is_dir() {
                collect_host_dir(path, base_name, &mut entries)?;
            } else {
                return Err(FilesError::InvalidPlan("unsupported file type"));
            }
            if entries.len() > MAX_SEND_ENTRIES {
                return Err(FilesError::InvalidPlan("entry count exceeds 10,000 limit"));
            }
        }
        if entries.is_empty() {
            return Err(FilesError::InvalidPlan("send plan has no entries"));
        }
        Ok(Self {
            transfer_id: transfer_id.into(),
            entries,
            text: None,
        })
    }

    /// 从 `GrantedRoot` 沙箱中的文件列表构建发送计划（MCP 专用）。
    pub fn from_granted_files(
        transfer_id: impl Into<String>,
        files: Vec<(Arc<GrantedRoot>, String)>,
    ) -> Result<Self, FilesError> {
        if files.is_empty() || files.len() > MAX_SEND_ENTRIES {
            return Err(FilesError::InvalidPlan("invalid granted file count"));
        }
        let mut entries = Vec::with_capacity(files.len());
        for (root, rel_path) in files {
            validate_relative_path(&rel_path)?;
            let size = root.file_len(&rel_path)?;
            entries.push(PlannedEntry {
                entry: SendEntry {
                    path: rel_path.clone(),
                    kind: EntryKind::File,
                    size,
                },
                source: Some(FileSource::Granted {
                    root,
                    root_rel_path: rel_path,
                }),
                expected_blake3: None,
            });
        }
        Ok(Self {
            transfer_id: transfer_id.into(),
            entries,
            text: None,
        })
    }

    /// 返回本发送计划涵盖的总字节数（文件大小与内联文字字节之和）。
    pub fn total_bytes(&self) -> u64 {
        let files_bytes = self
            .entries
            .iter()
            .map(|p| p.entry.size)
            .fold(0u64, u64::saturating_add);
        let text_bytes = self.text.as_ref().map_or(0u64, |t| t.len() as u64);
        files_bytes.saturating_add(text_bytes)
    }

    fn to_offer(&self) -> SendOffer {
        SendOffer {
            transfer_id: self.transfer_id.clone(),
            entries: self.entries.iter().map(|p| p.entry.clone()).collect(),
            text: self.text.clone(),
        }
    }
}

fn collect_host_dir(
    dir: &Path,
    prefix: &str,
    out: &mut Vec<PlannedEntry>,
) -> Result<(), FilesError> {
    out.push(PlannedEntry {
        entry: SendEntry {
            path: prefix.to_string(),
            kind: EntryKind::Directory,
            size: 0,
        },
        source: None,
        expected_blake3: None,
    });
    let mut children: Vec<PathBuf> = Vec::new();
    for item in fs::read_dir(dir)? {
        children.push(item?.path());
    }
    children.sort();
    for child in children {
        if out.len() >= MAX_SEND_ENTRIES {
            return Err(FilesError::InvalidPlan("entry count exceeds 10,000 limit"));
        }
        let meta = fs::symlink_metadata(&child)?;
        // 递归收集目录时跳过符号链接，防止跟随逃出目录。
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let rel = format!("{prefix}/{name}");
        validate_relative_path(&rel)?;
        if meta.is_file() {
            out.push(PlannedEntry {
                entry: SendEntry {
                    path: rel,
                    kind: EntryKind::File,
                    size: meta.len(),
                },
                source: Some(FileSource::HostPath(child)),
                expected_blake3: None,
            });
        } else if meta.is_dir() {
            collect_host_dir(&child, &rel, out)?;
        }
    }
    Ok(())
}

/// 传输进度快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferProgress {
    pub transfer_id: String,
    pub entry_index: u32,
    pub path: String,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

/// 发送结果摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendOutcome {
    pub transfer_id: String,
    pub files_sent: usize,
    pub bytes_transferred: u64,
    pub resumed_bytes: u64,
}

/// 接收端对 `send.offer` 的决策。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferDecision {
    Accept,
    Reject(Option<String>),
}

/// 接收结果摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveOutcome {
    pub transfer_id: String,
    pub files_received: Vec<String>,
    pub text: Option<String>,
    pub bytes_transferred: u64,
    pub resumed_bytes: u64,
}

/// 取消句柄对：调用 `CancelHandle::cancel` 向发送端发出显式取消信号。
#[derive(Debug, Clone)]
pub struct CancelHandle {
    tx: watch::Sender<bool>,
}

#[derive(Debug, Clone)]
pub struct CancelToken {
    rx: watch::Receiver<bool>,
}

pub fn cancel_channel() -> (CancelHandle, CancelToken) {
    let (tx, rx) = watch::channel(false);
    (CancelHandle { tx }, CancelToken { rx })
}

impl CancelHandle {
    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }
}

impl CancelToken {
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }
}

fn part_rel_path(rel_path: &str) -> String {
    format!("{rel_path}{PART_SUFFIX}")
}

/// 发送端执行一次完整的 `Send` 传输（控制流 + 每文件独立流 + 断点续传 + `send.done` 半关闭）。
pub async fn send_transfer<F>(
    conn: &PeerConnection,
    plan: &SendPlan,
    cancel: &CancelToken,
    mut on_progress: F,
) -> Result<SendOutcome, FilesError>
where
    F: FnMut(TransferProgress),
{
    if plan.entries.is_empty() && plan.text.is_none() {
        return Err(FilesError::InvalidPlan("empty send plan"));
    }

    let (mut ctrl_send, mut ctrl_recv) = conn.open_bi().await?;
    write_frame(&mut ctrl_send, &WireMessage::SendOffer(plan.to_offer())).await?;

    let answer = match read_frame(&mut ctrl_recv).await? {
        WireMessage::SendAnswer(ans) if ans.transfer_id == plan.transfer_id => ans,
        WireMessage::Cancel(c) => {
            finish_gracefully(&mut ctrl_send, &mut ctrl_recv).await;
            return Err(FilesError::Cancelled(c.reason));
        }
        _ => return Err(FilesError::Protocol("expected send.answer")),
    };

    if !answer.accepted {
        finish_gracefully(&mut ctrl_send, &mut ctrl_recv).await;
        return Err(FilesError::Rejected(answer.reason));
    }

    let mut resume_map: BTreeMap<u32, u64> = BTreeMap::new();
    for item in answer.resume_offsets {
        resume_map.insert(item.entry_index, item.offset);
    }

    let mut files_sent: usize = 0;
    let mut bytes_transferred: u64 = 0;
    let mut resumed_bytes: u64 = 0;

    for (idx, planned) in plan.entries.iter().enumerate() {
        if planned.entry.kind != EntryKind::File {
            continue;
        }
        if cancel.is_cancelled() {
            let _ = write_frame(
                &mut ctrl_send,
                &WireMessage::Cancel(Cancel {
                    transfer_id: plan.transfer_id.clone(),
                    reason: Some("cancelled by sender".to_string()),
                }),
            )
            .await;
            finish_gracefully(&mut ctrl_send, &mut ctrl_recv).await;
            return Err(FilesError::Cancelled(Some(
                "cancelled by sender".to_string(),
            )));
        }

        let entry_index =
            u32::try_from(idx).map_err(|_| FilesError::InvalidPlan("entry index overflow"))?;
        let source = planned
            .source
            .as_ref()
            .ok_or(FilesError::InvalidPlan("file entry missing source"))?;
        let mut offset = resume_map
            .get(&entry_index)
            .copied()
            .unwrap_or(0)
            .min(planned.entry.size);
        offset = align_resume_offset(offset);

        let mut attempt: u8 = 0;
        loop {
            let (sent_now, used_offset) = send_single_file(
                conn,
                &plan.transfer_id,
                entry_index,
                &planned.entry.path,
                planned.entry.size,
                offset,
                source,
                planned.expected_blake3.as_deref(),
                cancel,
                &mut on_progress,
            )
            .await?;

            match sent_now {
                SingleFileSend::Accepted(wire_bytes) => {
                    files_sent = files_sent.saturating_add(1);
                    bytes_transferred = bytes_transferred.saturating_add(wire_bytes);
                    resumed_bytes = resumed_bytes.saturating_add(used_offset);
                    break;
                }
                SingleFileSend::RetryRequested => {
                    attempt = attempt.saturating_add(1);
                    if attempt > MAX_FILE_RETRIES {
                        return Err(FilesError::ChecksumMismatch {
                            path: planned.entry.path.clone(),
                        });
                    }
                    // 校验失败重传时从偏移 0 全量重发，排除旧 .aa4c-part 损坏。
                    offset = 0;
                }
                SingleFileSend::SourceChanged => {
                    let _ = write_frame(
                        &mut ctrl_send,
                        &WireMessage::Cancel(Cancel {
                            transfer_id: plan.transfer_id.clone(),
                            reason: Some("source file changed during transfer".to_string()),
                        }),
                    )
                    .await;
                    finish_gracefully(&mut ctrl_send, &mut ctrl_recv).await;
                    return Err(FilesError::SourceChanged {
                        path: planned.entry.path.clone(),
                    });
                }
                SingleFileSend::Cancelled => {
                    let _ = write_frame(
                        &mut ctrl_send,
                        &WireMessage::Cancel(Cancel {
                            transfer_id: plan.transfer_id.clone(),
                            reason: Some("cancelled by sender".to_string()),
                        }),
                    )
                    .await;
                    finish_gracefully(&mut ctrl_send, &mut ctrl_recv).await;
                    return Err(FilesError::Cancelled(Some(
                        "cancelled by sender".to_string(),
                    )));
                }
            }
        }
    }

    write_frame(
        &mut ctrl_send,
        &WireMessage::SendDone(SendDone {
            transfer_id: plan.transfer_id.clone(),
        }),
    )
    .await?;
    // 关键：半关闭写端并等待对端确认关闭，防止末尾帧丢失（wire.md）。
    finish_gracefully(&mut ctrl_send, &mut ctrl_recv).await;

    Ok(SendOutcome {
        transfer_id: plan.transfer_id.clone(),
        files_sent,
        bytes_transferred,
        resumed_bytes,
    })
}

enum SingleFileSend {
    Accepted(u64),
    RetryRequested,
    SourceChanged,
    Cancelled,
}

#[allow(clippy::too_many_arguments)]
async fn send_single_file<F>(
    conn: &PeerConnection,
    transfer_id: &str,
    entry_index: u32,
    rel_path: &str,
    size: u64,
    offset: u64,
    source: &FileSource,
    expected_blake3: Option<&str>,
    cancel: &CancelToken,
    on_progress: &mut F,
) -> Result<(SingleFileSend, u64), FilesError>
where
    F: FnMut(TransferProgress),
{
    let mut reader = source.open_read()?;
    let (mut send, mut recv) = conn.open_bi().await?;

    write_frame(
        &mut send,
        &WireMessage::FileBegin(FileBegin {
            transfer_id: transfer_id.to_string(),
            entry_index,
            path: rel_path.to_string(),
            size,
            offset,
        }),
    )
    .await?;

    // 从文件头 0 开始流式计算整文件 BLAKE3；前 `offset` 字节只算哈希不重传，之后边算边发。
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; IO_CHUNK_BYTES];
    let mut read_total: u64 = 0;
    let mut wire_sent: u64 = 0;

    while read_total < size {
        if cancel.is_cancelled() {
            let _ = send.reset(0u32.into());
            return Ok((SingleFileSend::Cancelled, offset));
        }
        let remaining = size.saturating_sub(read_total);
        let want = usize::try_from(remaining.min(IO_CHUNK_BYTES as u64)).unwrap_or(IO_CHUNK_BYTES);
        let Some(slice) = buf.get_mut(..want) else {
            return Err(FilesError::Protocol("chunk slice out of range"));
        };
        let n = reader.read(slice)?;
        if n == 0 {
            let _ = send.reset(0u32.into());
            return Ok((SingleFileSend::SourceChanged, offset));
        }
        let Some(chunk) = slice.get(..n) else {
            return Err(FilesError::Protocol("read chunk out of range"));
        };
        hasher.update(chunk);

        let chunk_start = read_total;
        read_total = read_total.saturating_add(n as u64);

        if read_total > offset {
            let skip = usize::try_from(offset.saturating_sub(chunk_start)).unwrap_or(0);
            if let Some(to_send) = chunk.get(skip..)
                && !to_send.is_empty()
            {
                send.write_all(to_send)
                    .await
                    .map_err(|e| FilesError::Net(aa4c_net::NetError::Quic(e.to_string())))?;
                wire_sent = wire_sent.saturating_add(to_send.len() as u64);
                on_progress(TransferProgress {
                    transfer_id: transfer_id.to_string(),
                    entry_index,
                    path: rel_path.to_string(),
                    bytes_done: read_total,
                    bytes_total: size,
                });
            }
        }
    }

    // 确认文件在读取完毕后没有被追加变长，并核对已锁定的 BLAKE3 版本摘要（防传输窗口内 TOCTOU）。
    let mut extra = [0u8; 1];
    if reader.read(&mut extra)? > 0 {
        let _ = send.reset(0u32.into());
        return Ok((SingleFileSend::SourceChanged, offset));
    }

    let blake3_hex = hasher.finalize().to_hex().to_string();
    if let Some(expected) = expected_blake3
        && blake3_hex != expected
    {
        let _ = send.reset(0u32.into());
        return Ok((SingleFileSend::SourceChanged, offset));
    }

    write_frame(
        &mut send,
        &WireMessage::FileEnd(FileEnd {
            transfer_id: transfer_id.to_string(),
            entry_index,
            blake3: blake3_hex,
        }),
    )
    .await?;

    let ack = match read_frame(&mut recv).await? {
        WireMessage::FileAck(ack)
            if ack.transfer_id == transfer_id && ack.entry_index == entry_index =>
        {
            ack
        }
        _ => return Err(FilesError::Protocol("expected matching file.ack")),
    };
    finish_gracefully(&mut send, &mut recv).await;

    if ack.ok {
        Ok((SingleFileSend::Accepted(wire_sent), offset))
    } else if ack.retry {
        Ok((SingleFileSend::RetryRequested, 0))
    } else {
        Err(FilesError::ChecksumMismatch {
            path: rel_path.to_string(),
        })
    }
}

/// 接收端处理一次完整的 `Send` 传输（同步决策回调版本）。
pub async fn receive_transfer<D, F>(
    conn: &PeerConnection,
    save_root: &GrantedRoot,
    decide: D,
    on_progress: F,
) -> Result<ReceiveOutcome, FilesError>
where
    D: FnOnce(&SendOffer) -> OfferDecision,
    F: FnMut(TransferProgress),
{
    receive_transfer_async(
        conn,
        save_root,
        |offer| std::future::ready(decide(offer)),
        on_progress,
    )
    .await
}

/// 接收端处理一次完整的 `Send` 传输（异步决策版本，便于引擎挂起等待 `inbox.accept` / `inbox.reject`）。
pub async fn receive_transfer_async<D, Fut, F>(
    conn: &PeerConnection,
    save_root: &GrantedRoot,
    decide: D,
    on_progress: F,
) -> Result<ReceiveOutcome, FilesError>
where
    D: FnOnce(&SendOffer) -> Fut,
    Fut: std::future::Future<Output = OfferDecision>,
    F: FnMut(TransferProgress),
{
    let (ctrl_send, mut ctrl_recv) = conn.accept_bi().await?;
    let offer = match read_frame(&mut ctrl_recv).await? {
        WireMessage::SendOffer(offer) => offer,
        _ => return Err(FilesError::Protocol("expected send.offer")),
    };
    receive_transfer_on_stream(
        conn,
        ctrl_send,
        ctrl_recv,
        offer,
        save_root,
        decide,
        on_progress,
    )
    .await
}

/// 在已接受并读出 `send.offer` 的控制流上继续完成文件接收（供引擎在首帧分流 `send.offer` / `cmd.call` 后调用）。
pub async fn receive_transfer_on_stream<D, Fut, F>(
    conn: &PeerConnection,
    mut ctrl_send: aa4c_net::SendStream,
    mut ctrl_recv: aa4c_net::RecvStream,
    offer: SendOffer,
    save_root: &GrantedRoot,
    decide: D,
    mut on_progress: F,
) -> Result<ReceiveOutcome, FilesError>
where
    D: FnOnce(&SendOffer) -> Fut,
    Fut: std::future::Future<Output = OfferDecision>,
    F: FnMut(TransferProgress),
{
    match decide(&offer).await {
        OfferDecision::Reject(reason) => {
            write_frame(
                &mut ctrl_send,
                &WireMessage::SendAnswer(SendAnswer {
                    transfer_id: offer.transfer_id.clone(),
                    accepted: false,
                    reason: reason.clone(),
                    resume_offsets: Vec::new(),
                }),
            )
            .await?;
            finish_gracefully(&mut ctrl_send, &mut ctrl_recv).await;
            return Err(FilesError::Rejected(reason));
        }
        OfferDecision::Accept => {}
    }

    // 创建目录结构并扫描已有 `.aa4c-part` 续传偏移（按 4 MiB 对齐）。
    let mut expected_files: BTreeMap<u32, SendEntry> = BTreeMap::new();
    let mut resume_offsets: Vec<ResumeOffset> = Vec::new();
    let mut active_parts: BTreeSet<String> = BTreeSet::new();

    for (idx, entry) in offer.entries.iter().enumerate() {
        validate_relative_path(&entry.path)?;
        match entry.kind {
            EntryKind::Directory => {
                save_root.create_dir(&entry.path)?;
            }
            EntryKind::File => {
                if let Some((parent, _)) = entry.path.rsplit_once('/') {
                    save_root.create_dir(parent)?;
                }
                let entry_index =
                    u32::try_from(idx).map_err(|_| FilesError::Protocol("entry index overflow"))?;
                let part = part_rel_path(&entry.path);
                if let Ok(existing_len) = save_root.file_len(&part)
                    && existing_len >= RESUME_BLOCK_BYTES
                    && existing_len <= entry.size
                {
                    let aligned = align_resume_offset(existing_len);
                    if aligned > 0 {
                        resume_offsets.push(ResumeOffset {
                            entry_index,
                            offset: aligned,
                        });
                    }
                }
                active_parts.insert(part);
                expected_files.insert(entry_index, entry.clone());
            }
        }
    }

    write_frame(
        &mut ctrl_send,
        &WireMessage::SendAnswer(SendAnswer {
            transfer_id: offer.transfer_id.clone(),
            accepted: true,
            reason: None,
            resume_offsets,
        }),
    )
    .await?;

    let mut completed_indices: BTreeSet<u32> = BTreeSet::new();
    let mut retry_counts: BTreeMap<u32, u8> = BTreeMap::new();
    let mut received_files: Vec<String> = Vec::new();
    let mut bytes_transferred: u64 = 0;
    let mut resumed_bytes: u64 = 0;

    loop {
        tokio::select! {
            ctrl_msg = read_frame(&mut ctrl_recv) => {
                match ctrl_msg? {
                    WireMessage::SendDone(done) if done.transfer_id == offer.transfer_id => {
                        if completed_indices.len() != expected_files.len() {
                            return Err(FilesError::Protocol(
                                "received send.done before all files completed",
                            ));
                        }
                        finish_gracefully(&mut ctrl_send, &mut ctrl_recv).await;
                        return Ok(ReceiveOutcome {
                            transfer_id: offer.transfer_id,
                            files_received: received_files,
                            text: offer.text,
                            bytes_transferred,
                            resumed_bytes,
                        });
                    }
                    WireMessage::Cancel(c) if c.transfer_id == offer.transfer_id => {
                        // 明确取消：清理所有未完成 `.aa4c-part` 文件（wire.md）。
                        for part in &active_parts {
                            let _ = save_root.remove_file_if_exists(part);
                        }
                        finish_gracefully(&mut ctrl_send, &mut ctrl_recv).await;
                        return Err(FilesError::Cancelled(c.reason));
                    }
                    _ => return Err(FilesError::Protocol("unexpected message on control stream")),
                }
            }
            bi_res = conn.accept_bi() => {
                let (mut send, mut recv) = bi_res?;
                let begin = match read_frame(&mut recv).await? {
                    WireMessage::FileBegin(b) if b.transfer_id == offer.transfer_id => b,
                    _ => return Err(FilesError::Protocol("expected file.begin on file stream")),
                };
                let Some(expected) = expected_files.get(&begin.entry_index) else {
                    return Err(FilesError::Protocol("unknown entry_index in file.begin"));
                };
                if expected.path != begin.path || expected.size != begin.size {
                    return Err(FilesError::Protocol(
                        "file.begin metadata does not match send.offer",
                    ));
                }

                let part_path = part_rel_path(&begin.path);
                let res = receive_single_file(
                    save_root,
                    &mut recv,
                    &begin,
                    &part_path,
                    &mut on_progress,
                )
                .await?;

                match res {
                    SingleFileRecv::Verified { wire_bytes, resumed } => {
                        save_root.rename_file(&part_path, &begin.path)?;
                        active_parts.remove(&part_path);
                        completed_indices.insert(begin.entry_index);
                        received_files.push(begin.path.clone());
                        bytes_transferred = bytes_transferred.saturating_add(wire_bytes);
                        resumed_bytes = resumed_bytes.saturating_add(resumed);

                        write_frame(
                            &mut send,
                            &WireMessage::FileAck(FileAck {
                                transfer_id: offer.transfer_id.clone(),
                                entry_index: begin.entry_index,
                                ok: true,
                                retry: false,
                                reason: None,
                            }),
                        )
                        .await?;
                        finish_gracefully(&mut send, &mut recv).await;
                    }
                    SingleFileRecv::HashMismatch => {
                        let count = retry_counts.entry(begin.entry_index).or_insert(0);
                        *count = count.saturating_add(1);
                        let allow_retry = *count <= MAX_FILE_RETRIES;
                        let _ = save_root.remove_file_if_exists(&part_path);
                        write_frame(
                            &mut send,
                            &WireMessage::FileAck(FileAck {
                                transfer_id: offer.transfer_id.clone(),
                                entry_index: begin.entry_index,
                                ok: false,
                                retry: allow_retry,
                                reason: Some("BLAKE3 mismatch".to_string()),
                            }),
                        )
                        .await?;
                        finish_gracefully(&mut send, &mut recv).await;
                        if !allow_retry {
                            return Err(FilesError::ChecksumMismatch {
                                path: begin.path,
                            });
                        }
                    }
                }
            }
        }
    }
}

enum SingleFileRecv {
    Verified { wire_bytes: u64, resumed: u64 },
    HashMismatch,
}

async fn receive_single_file<F>(
    save_root: &GrantedRoot,
    recv: &mut aa4c_net::RecvStream,
    begin: &FileBegin,
    part_path: &str,
    on_progress: &mut F,
) -> Result<SingleFileRecv, FilesError>
where
    F: FnMut(TransferProgress),
{
    let mut part_file = save_root.open_read_write(part_path)?;
    let existing_len = part_file.metadata()?.len();
    if begin.offset > existing_len {
        return Err(FilesError::Protocol(
            "file.begin offset exceeds existing partial file length",
        ));
    }

    // 截断到已校验的 4 MiB 续传边界，丢弃上次中断可能残余的未完整尾部。
    part_file.set_len(begin.offset)?;
    part_file.seek(SeekFrom::Start(0))?;

    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; IO_CHUNK_BYTES];
    let mut hashed_prefix: u64 = 0;
    while hashed_prefix < begin.offset {
        let want = usize::try_from(
            begin
                .offset
                .saturating_sub(hashed_prefix)
                .min(IO_CHUNK_BYTES as u64),
        )
        .unwrap_or(IO_CHUNK_BYTES);
        let Some(slice) = buf.get_mut(..want) else {
            return Err(FilesError::Protocol("prefix buffer slice error"));
        };
        let n = part_file.read(slice)?;
        if n == 0 {
            return Err(FilesError::Protocol("unexpected EOF reading partial file"));
        }
        if let Some(data) = slice.get(..n) {
            hasher.update(data);
        }
        hashed_prefix = hashed_prefix.saturating_add(n as u64);
    }

    part_file.seek(SeekFrom::Start(begin.offset))?;

    let mut received_total = begin.offset;
    let mut wire_bytes: u64 = 0;
    while received_total < begin.size {
        let remaining = begin.size.saturating_sub(received_total);
        let want = usize::try_from(remaining.min(IO_CHUNK_BYTES as u64)).unwrap_or(IO_CHUNK_BYTES);
        let Some(slice) = buf.get_mut(..want) else {
            return Err(FilesError::Protocol("recv buffer slice error"));
        };
        let n = match recv.read(slice).await {
            Ok(Some(n)) if n > 0 => n,
            Ok(_) => {
                // 网络提前中断：刷新已落盘字节并保留 `.aa4c-part` 供续传。
                let _ = part_file.sync_all();
                return Err(FilesError::Net(aa4c_net::NetError::Quic(
                    "stream ended before declared file size".to_string(),
                )));
            }
            Err(err) => {
                let _ = part_file.sync_all();
                return Err(FilesError::Net(aa4c_net::NetError::Quic(err.to_string())));
            }
        };
        if let Some(chunk) = slice.get(..n) {
            part_file.write_all(chunk)?;
            hasher.update(chunk);
        }
        received_total = received_total.saturating_add(n as u64);
        wire_bytes = wire_bytes.saturating_add(n as u64);
        on_progress(TransferProgress {
            transfer_id: begin.transfer_id.clone(),
            entry_index: begin.entry_index,
            path: begin.path.clone(),
            bytes_done: received_total,
            bytes_total: begin.size,
        });
    }

    part_file.sync_all()?;

    let end = match read_frame(recv).await? {
        WireMessage::FileEnd(end)
            if end.transfer_id == begin.transfer_id && end.entry_index == begin.entry_index =>
        {
            end
        }
        _ => return Err(FilesError::Protocol("expected matching file.end")),
    };

    let actual_hex = hasher.finalize().to_hex().to_string();
    if actual_hex.eq_ignore_ascii_case(&end.blake3) {
        Ok(SingleFileRecv::Verified {
            wire_bytes,
            resumed: begin.offset,
        })
    } else {
        Ok(SingleFileRecv::HashMismatch)
    }
}
