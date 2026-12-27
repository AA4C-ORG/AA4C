//! 局域网扫码收发页（Web drop）：零新增依赖的极小 HTTP/1.1 纯 HTML 服务
//! （ADR 0001 / ADR 0016 / book/src/surfaces/web-drop.md）。
//!
//! 安全与产品边界：
//! - 严格纯 HTML + 内联 CSS，零 JavaScript，响应头强制 `Content-Security-Policy` 禁脚本；
//! - 256 位随机口令路径 `/w/<64-hex>`（常量时间校验，非匹配路径一律 404）；
//! - 最长存活 10 分钟（600 秒）自动关闭，可随时手动停止；
//! - 上传文件限额保护、严格文件名净化、先落沙箱暂存文件，须经用户在 App 确认接收才转为正式文件。

use std::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aa4c_net::hex_encode;
use aa4c_state::GrantedRoot;
use aa4c_wire::validate_relative_path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

use crate::error::FilesError;

/// 默认扫码收发会话有效期：10 分钟（web-drop.md）。
pub const DEFAULT_WEBDROP_TTL_SECS: u64 = 600;
/// 扫码收发会话最大允许有效期：10 分钟。
pub const MAX_WEBDROP_TTL_SECS: u64 = 600;
/// 默认单次上传大小上限：100 MiB。
pub const DEFAULT_MAX_UPLOAD_BYTES: u64 = 100 * 1024 * 1024;
/// 明文 HTTP 必显提示文案（web-drop.md / S11 定案 #16）。
pub const WEBDROP_SECURITY_WARNING_ZH: &str = "当前为本地明文网页传输，同一网络里的其他人有可能看到内容；私密文件请让对方安装 AA4C 加密直连。";

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MULTIPART_OVERHEAD_BYTES: usize = 64 * 1024;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(15);
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

const SECURITY_HEADERS: &str = concat!(
    "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'\r\n",
    "X-Content-Type-Options: nosniff\r\n",
    "Referrer-Policy: no-referrer\r\n",
    "Cache-Control: no-store\r\n",
    "Connection: close\r\n",
);

/// 扫码收发模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebDropMode {
    /// 我发给对方（浏览器下载）。
    Send,
    /// 让对方传给我（浏览器上传，经我确认后落盘）。
    Receive,
}

impl WebDropMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Send => "send",
            Self::Receive => "receive",
        }
    }
}

/// 发送模式下供浏览器下载的单个文件描述。
#[derive(Debug, Clone)]
pub struct WebDropSharedFile {
    pub display_name: String,
    pub host_path: PathBuf,
    pub size: u64,
}

/// 浏览器上传到沙箱暂存区后等待用户确认的记录。
#[derive(Debug, Clone)]
pub struct StagedWebUpload {
    pub session_id: String,
    pub staged_rel_path: String,
    pub suggested_filename: String,
    pub size: u64,
    pub remote_addr: String,
}

/// 启动扫码收发会话所需参数。
#[derive(Debug, Clone)]
pub struct WebDropConfig {
    pub session_id: String,
    pub device_name: String,
    pub mode: WebDropMode,
    pub bind_addr: SocketAddr,
    /// 展示在 URL 中的本地可达主机地址（默认取实际绑定地址）。
    pub advertise_ip: Option<IpAddr>,
    pub ttl_secs: u64,
    pub files: Vec<WebDropSharedFile>,
    pub max_upload_bytes: u64,
    pub auto_close_after_done: bool,
}

/// 运行中扫码收发会话的只读摘要（不含明文口令 URL）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDropSnapshot {
    pub session_id: String,
    pub mode: WebDropMode,
    pub listen_addr: SocketAddr,
    pub expires_at: u64,
    pub active: bool,
    pub files_count: usize,
    pub downloads_completed: u64,
    pub uploads_staged: u64,
    pub bytes_transferred: u64,
}

#[derive(Debug)]
struct WebDropMetrics {
    active: bool,
    downloads_completed: u64,
    uploads_staged: u64,
    bytes_transferred: u64,
}

struct WebDropSharedState {
    session_id: String,
    device_name: String,
    mode: WebDropMode,
    token: String,
    expires_at: u64,
    files: Vec<WebDropSharedFile>,
    save_root: Option<Arc<GrantedRoot>>,
    max_upload_bytes: u64,
    auto_close_after_done: bool,
    upload_tx: Option<mpsc::UnboundedSender<StagedWebUpload>>,
    upload_seq: AtomicU64,
    metrics: Mutex<WebDropMetrics>,
    shutdown_tx: watch::Sender<bool>,
}

/// 运行中的扫码收发 HTTP 服务句柄。
pub struct WebDropHandle {
    session_id: String,
    mode: WebDropMode,
    listen_addr: SocketAddr,
    url: String,
    expires_at: u64,
    state: Arc<WebDropSharedState>,
}

impl fmt::Debug for WebDropHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDropHandle")
            .field("session_id", &self.session_id)
            .field("mode", &self.mode)
            .field("listen_addr", &self.listen_addr)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl Drop for WebDropHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

impl WebDropHandle {
    /// 启动一个临时扫码收发 HTTP/1.1 服务（随机 256 位口令路径、最长 10 分钟自动关闭）。
    pub async fn start(
        config: WebDropConfig,
        save_root: Option<Arc<GrantedRoot>>,
        upload_tx: Option<mpsc::UnboundedSender<StagedWebUpload>>,
    ) -> Result<Self, FilesError> {
        if config.mode == WebDropMode::Send && config.files.is_empty() {
            return Err(FilesError::InvalidPlan(
                "webdrop send mode requires at least one file",
            ));
        }
        if config.mode == WebDropMode::Receive && save_root.is_none() {
            return Err(FilesError::InvalidPlan(
                "webdrop receive mode requires a granted save root",
            ));
        }

        let mut token_bytes = [0u8; 32];
        getrandom::fill(&mut token_bytes)
            .map_err(|_| FilesError::Protocol("rng failed for webdrop token"))?;
        let token = hex_encode(&token_bytes);

        let listener = TcpListener::bind(config.bind_addr).await?;
        let listen_addr = listener.local_addr()?;

        let ttl = config.ttl_secs.clamp(1, MAX_WEBDROP_TTL_SECS);
        let expires_at = now_secs().saturating_add(ttl);
        let advertise_ip = config.advertise_ip.unwrap_or_else(|| {
            if listen_addr.ip().is_unspecified() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                listen_addr.ip()
            }
        });
        let host_part = match advertise_ip {
            IpAddr::V4(v4) => format!("{v4}:{}", listen_addr.port()),
            IpAddr::V6(v6) => format!("[{v6}]:{}", listen_addr.port()),
        };
        let url = format!("http://{host_part}/w/{token}");

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state = Arc::new(WebDropSharedState {
            session_id: config.session_id.clone(),
            device_name: config.device_name,
            mode: config.mode,
            token,
            expires_at,
            files: config.files,
            save_root,
            max_upload_bytes: config.max_upload_bytes.max(1024),
            auto_close_after_done: config.auto_close_after_done,
            upload_tx,
            upload_seq: AtomicU64::new(1),
            metrics: Mutex::new(WebDropMetrics {
                active: true,
                downloads_completed: 0,
                uploads_staged: 0,
                bytes_transferred: 0,
            }),
            shutdown_tx,
        });

        let bg_state = Arc::clone(&state);
        tokio::spawn(run_accept_loop(listener, bg_state, shutdown_rx, ttl));

        Ok(Self {
            session_id: config.session_id,
            mode: config.mode,
            listen_addr,
            url,
            expires_at,
            state,
        })
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn stop(&self) {
        if let Ok(mut m) = self.state.metrics.lock() {
            m.active = false;
        }
        let _ = self.state.shutdown_tx.send(true);
    }

    pub fn snapshot(&self) -> WebDropSnapshot {
        let m = self
            .state
            .metrics
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let active = m.active && now_secs() < self.expires_at;
        WebDropSnapshot {
            session_id: self.session_id.clone(),
            mode: self.mode,
            listen_addr: self.listen_addr,
            expires_at: self.expires_at,
            active,
            files_count: self.state.files.len(),
            downloads_completed: m.downloads_completed,
            uploads_staged: m.uploads_staged,
            bytes_transferred: m.bytes_transferred,
        }
    }
}

/// 净化浏览器上传的原始文件名，拒绝路径穿越、Windows 设备名与控制字符。
pub fn sanitize_upload_filename(raw: &str, fallback_seq: u64) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let cleaned: String = base
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        })
        .collect();
    if !cleaned.is_empty() && !cleaned.starts_with('.') && validate_relative_path(&cleaned).is_ok()
    {
        cleaned
    } else {
        format!("upload-{fallback_seq}.bin")
    }
}

/// 用户在 App 确认接收后，将暂存上传文件原子重命名为最终文件（若重名则自动追加序号）。
pub fn commit_staged_upload(
    save_root: &GrantedRoot,
    staged_rel_path: &str,
    suggested_filename: &str,
) -> Result<String, FilesError> {
    let safe = sanitize_upload_filename(suggested_filename, 1);
    let final_name = pick_non_colliding_name(save_root, &safe);
    save_root.rename_file(staged_rel_path, &final_name)?;
    Ok(final_name)
}

/// 用户拒绝或会话停止时，彻底删除未确认的暂存上传文件。
pub fn discard_staged_upload(save_root: &GrantedRoot, staged_rel_path: &str) {
    let _ = save_root.remove_file_if_exists(staged_rel_path);
}

fn pick_non_colliding_name(save_root: &GrantedRoot, candidate: &str) -> String {
    if save_root.file_len(candidate).is_err() {
        return candidate.to_string();
    }
    let (stem, ext) = match candidate.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, Some(e)),
        _ => (candidate, None),
    };
    for idx in 1u32..=9999 {
        let next = match ext {
            Some(e) => format!("{stem}-{idx}.{e}"),
            None => format!("{stem}-{idx}"),
        };
        if save_root.file_len(&next).is_err() {
            return next;
        }
    }
    format!("{stem}-copy")
}

async fn run_accept_loop(
    listener: TcpListener,
    state: Arc<WebDropSharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
    ttl_secs: u64,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(ttl_secs);
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                if let Ok(mut m) = state.metrics.lock() {
                    m.active = false;
                }
                let _ = state.shutdown_tx.send(true);
                break;
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, remote)) = accepted else {
                    break;
                };
                let conn_state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(120),
                        handle_http_connection(stream, remote, conn_state),
                    )
                    .await;
                });
            }
        }
    }
}

async fn handle_http_connection(
    mut stream: TcpStream,
    remote: SocketAddr,
    state: Arc<WebDropSharedState>,
) {
    if now_secs() >= state.expires_at {
        let _ = write_plain_response(&mut stream, 404, "Not Found", "Not Found").await;
        return;
    }

    let Ok(parsed) = read_http_request_head(&mut stream).await else {
        let _ = write_plain_response(&mut stream, 400, "Bad Request", "Bad Request").await;
        return;
    };

    let path = parsed.target.split('?').next().unwrap_or(&parsed.target);

    // 严格校验 `/w/<token>` 路径前缀（常量时间比较）。
    let Some(rest) = path.strip_prefix("/w/") else {
        let _ = write_plain_response(&mut stream, 404, "Not Found", "Not Found").await;
        return;
    };
    let (req_token, sub_path) = match rest.split_once('/') {
        Some((t, sub)) => (t, sub),
        None => (rest, ""),
    };
    if !constant_time_eq(req_token.as_bytes(), state.token.as_bytes()) {
        let _ = write_plain_response(&mut stream, 404, "Not Found", "Not Found").await;
        return;
    }

    match (parsed.method.as_str(), state.mode, sub_path) {
        ("GET", WebDropMode::Send, "") => {
            let html = render_send_page(&state);
            let _ = write_html_response(&mut stream, 200, "OK", &html).await;
        }
        ("GET", WebDropMode::Send, sub) if sub.starts_with("d/") => {
            let idx_str = sub.trim_start_matches("d/");
            let Ok(idx) = idx_str.parse::<usize>() else {
                let _ = write_plain_response(&mut stream, 404, "Not Found", "Not Found").await;
                return;
            };
            let Some(file_spec) = state.files.get(idx) else {
                let _ = write_plain_response(&mut stream, 404, "Not Found", "Not Found").await;
                return;
            };
            stream_download_file(&mut stream, &state, file_spec).await;
        }
        ("GET", WebDropMode::Receive, "") => {
            let html = render_receive_page(&state);
            let _ = write_html_response(&mut stream, 200, "OK", &html).await;
        }
        ("POST", WebDropMode::Receive, "upload") => {
            handle_upload_post(&mut stream, remote, &state, &parsed).await;
        }
        _ => {
            let _ =
                write_plain_response(&mut stream, 405, "Method Not Allowed", "Method Not Allowed")
                    .await;
        }
    }
}

struct ParsedHttpHead {
    method: String,
    target: String,
    content_length: Option<u64>,
    content_type: Option<String>,
    buffered_body: Vec<u8>,
}

async fn read_http_request_head(stream: &mut TcpStream) -> Result<ParsedHttpHead, ()> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        let n = tokio::time::timeout(HTTP_IO_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        if let Some(slice) = tmp.get(..n) {
            buf.extend_from_slice(slice);
        }
        if let Some(pos) = find_bytes(&buf, b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            let _ = write_plain_response(
                stream,
                431,
                "Request Header Fields Too Large",
                "Header too large",
            )
            .await;
            return Err(());
        }
    }

    let head_bytes = buf.get(..header_end).ok_or(())?;
    let head_str = std::str::from_utf8(head_bytes).map_err(|_| ())?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or(())?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or(())?.to_string();
    let target = parts.next().ok_or(())?.to_string();
    let version = parts.next().ok_or(())?;
    if !version.starts_with("HTTP/1.") {
        return Err(());
    }

    let mut content_length = None;
    let mut content_type = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_length = val.parse::<u64>().ok();
            } else if key == "content-type" {
                content_type = Some(val.to_string());
            }
        }
    }

    let buffered_body = buf.get(header_end + 4..).unwrap_or(&[]).to_vec();
    Ok(ParsedHttpHead {
        method,
        target,
        content_length,
        content_type,
        buffered_body,
    })
}

async fn stream_download_file(
    stream: &mut TcpStream,
    state: &Arc<WebDropSharedState>,
    spec: &WebDropSharedFile,
) {
    let Ok(mut file) = File::open(&spec.host_path) else {
        let _ = write_plain_response(stream, 404, "Not Found", "File unavailable").await;
        return;
    };
    let actual_size = file.metadata().map(|m| m.len()).unwrap_or(spec.size);
    let ascii_name = ascii_fallback_filename(&spec.display_name);
    let encoded_utf8 = percent_encode_utf8(&spec.display_name);

    let header = format!(
        "HTTP/1.1 200 OK\r\n\
         {SECURITY_HEADERS}\
         Content-Type: application/octet-stream\r\n\
         Content-Length: {actual_size}\r\n\
         Content-Disposition: attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{encoded_utf8}\r\n\r\n"
    );
    if stream.write_all(header.as_bytes()).await.is_err() {
        return;
    }

    let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];
    let mut total_sent: u64 = 0;
    loop {
        let Ok(n) = file.read(&mut chunk) else {
            return;
        };
        if n == 0 {
            break;
        }
        let Some(slice) = chunk.get(..n) else {
            break;
        };
        if stream.write_all(slice).await.is_err() {
            return;
        }
        total_sent = total_sent.saturating_add(n as u64);
    }
    let _ = stream.flush().await;

    let should_close = {
        let mut m = state.metrics.lock().unwrap_or_else(PoisonError::into_inner);
        m.downloads_completed = m.downloads_completed.saturating_add(1);
        m.bytes_transferred = m.bytes_transferred.saturating_add(total_sent);
        state.auto_close_after_done && m.downloads_completed >= state.files.len() as u64
    };
    if should_close {
        if let Ok(mut m) = state.metrics.lock() {
            m.active = false;
        }
        let _ = state.shutdown_tx.send(true);
    }
}

async fn handle_upload_post(
    stream: &mut TcpStream,
    remote: SocketAddr,
    state: &Arc<WebDropSharedState>,
    head: &ParsedHttpHead,
) {
    let Some(content_len) = head.content_length else {
        let _ = write_plain_response(
            stream,
            411,
            "Length Required",
            "Content-Length header is required",
        )
        .await;
        return;
    };

    let hard_limit = state
        .max_upload_bytes
        .saturating_add(MULTIPART_OVERHEAD_BYTES as u64);
    if content_len > hard_limit {
        let html = render_status_page(
            "文件超出大小限制",
            &format!(
                "上传内容超过当前允许上限（{}），请减小文件或让对方调高限额。",
                format_bytes(state.max_upload_bytes)
            ),
            &state.token,
        );
        let _ = write_html_response(stream, 413, "Payload Too Large", &html).await;
        // RFC 9112 §9.6：先半关闭写端并短暂排空读端，避免内核因未读请求体发 TCP RST 冲掉 413 页面。
        let _ = stream.shutdown().await;
        let mut sink = [0u8; 4096];
        let _ = tokio::time::timeout(Duration::from_millis(50), async {
            while let Ok(n) = stream.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        })
        .await;
        return;
    }

    let Some(boundary) = head
        .content_type
        .as_deref()
        .and_then(extract_multipart_boundary)
    else {
        let _ = write_plain_response(
            stream,
            400,
            "Bad Request",
            "Expected multipart/form-data with boundary",
        )
        .await;
        return;
    };

    let target_len = content_len as usize;
    let mut body = Vec::with_capacity(target_len.min(1024 * 1024));
    let initial_take = head.buffered_body.len().min(target_len);
    if let Some(slice) = head.buffered_body.get(..initial_take) {
        body.extend_from_slice(slice);
    }

    let mut tmp = vec![0u8; STREAM_CHUNK_BYTES];
    while body.len() < target_len {
        let remaining = target_len - body.len();
        let to_read = remaining.min(tmp.len());
        let Some(buf_slice) = tmp.get_mut(..to_read) else {
            break;
        };
        let Ok(Ok(n)) = tokio::time::timeout(HTTP_IO_TIMEOUT, stream.read(buf_slice)).await else {
            let _ = write_plain_response(stream, 408, "Request Timeout", "Upload timed out").await;
            return;
        };
        if n == 0 {
            let _ = write_plain_response(stream, 400, "Bad Request", "Truncated upload body").await;
            return;
        }
        if let Some(read_bytes) = tmp.get(..n) {
            body.extend_from_slice(read_bytes);
        }
    }

    let Some((raw_filename, file_bytes)) = parse_first_multipart_file(&body, &boundary) else {
        let html = render_status_page(
            "未检测到上传文件",
            "请返回页面重新选择文件后再点击上传。",
            &state.token,
        );
        let _ = write_html_response(stream, 400, "Bad Request", &html).await;
        return;
    };

    if file_bytes.len() as u64 > state.max_upload_bytes {
        let html = render_status_page(
            "文件超出大小限制",
            &format!(
                "单文件大小超过上限（{}）。",
                format_bytes(state.max_upload_bytes)
            ),
            &state.token,
        );
        let _ = write_html_response(stream, 413, "Payload Too Large", &html).await;
        return;
    }

    let Some(save_root) = &state.save_root else {
        let _ =
            write_plain_response(stream, 500, "Internal Server Error", "Missing inbox root").await;
        return;
    };

    let seq = state.upload_seq.fetch_add(1, Ordering::Relaxed);
    let safe_name = sanitize_upload_filename(&raw_filename, seq);
    let staged_rel = format!(".aa4c-webdrop-{}-{seq}.part", state.session_id);

    let write_res = (|| -> Result<(), FilesError> {
        let mut f = save_root.open_read_write(&staged_rel)?;
        f.write_all(file_bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = save_root.remove_file_if_exists(&staged_rel);
        let _ =
            write_plain_response(stream, 500, "Internal Server Error", "Failed to save file").await;
        return;
    }

    {
        let mut m = state.metrics.lock().unwrap_or_else(PoisonError::into_inner);
        m.uploads_staged = m.uploads_staged.saturating_add(1);
        m.bytes_transferred = m.bytes_transferred.saturating_add(file_bytes.len() as u64);
    }

    if let Some(tx) = &state.upload_tx {
        let _ = tx.send(StagedWebUpload {
            session_id: state.session_id.clone(),
            staged_rel_path: staged_rel,
            suggested_filename: safe_name.clone(),
            size: file_bytes.len() as u64,
            remote_addr: remote.ip().to_string(),
        });
    }

    let html = render_status_page(
        "上传成功，等待对方确认",
        &format!(
            "文件「{}」（{}）已送到「{}」，请等对方在 AA4C 的「收到的」页面点确认接收。",
            safe_name,
            format_bytes(file_bytes.len() as u64),
            state.device_name
        ),
        &state.token,
    );
    let _ = write_html_response(stream, 200, "OK", &html).await;
}

fn render_send_page(state: &WebDropSharedState) -> String {
    let mut rows = String::new();
    for (idx, file) in state.files.iter().enumerate() {
        let name = escape_html(&file.display_name);
        let size = format_bytes(file.size);
        rows.push_str(&format!(
            "<li class=\"item\"><div><strong>{name}</strong><div class=\"meta\">{size}</div></div>\
             <a class=\"btn\" href=\"/w/{}/d/{idx}\">下载</a></li>",
            state.token
        ));
    }
    let dev = escape_html(&state.device_name);
    let warn = escape_html(WEBDROP_SECURITY_WARNING_ZH);
    format!(
        "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>AA4C 扫码收文件</title><style>{PAGE_CSS}</style></head><body>\
         <main class=\"card\"><h1>{dev} 给你发了文件</h1>\
         <p class=\"warn\">{warn}</p>\
         <ul class=\"list\">{rows}</ul>\
         <footer>下次可以装 AA4C，端到端加密直连（<a href=\"https://aa4c.com\">aa4c.com</a>）</footer>\
         </main></body></html>"
    )
}

fn render_receive_page(state: &WebDropSharedState) -> String {
    let dev = escape_html(&state.device_name);
    let warn = escape_html(WEBDROP_SECURITY_WARNING_ZH);
    let limit = format_bytes(state.max_upload_bytes);
    format!(
        "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>AA4C 扫码发文件</title><style>{PAGE_CSS}</style></head><body>\
         <main class=\"card\"><h1>给 {dev} 传文件</h1>\
         <p class=\"warn\">{warn}</p>\
         <form method=\"POST\" action=\"/w/{}/upload\" enctype=\"multipart/form-data\">\
         <p class=\"meta\">单文件上限：{limit}；上传后需对方在 AA4C 点「确认接收」才会保存。</p>\
         <input type=\"file\" name=\"file\" required>\
         <button class=\"btn\" type=\"submit\">上传文件</button>\
         </form>\
         <footer>下次可以装 AA4C，端到端加密直连（<a href=\"https://aa4c.com\">aa4c.com</a>）</footer>\
         </main></body></html>",
        state.token
    )
}

fn render_status_page(title: &str, message: &str, token: &str) -> String {
    let t = escape_html(title);
    let m = escape_html(message);
    format!(
        "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{t}</title><style>{PAGE_CSS}</style></head><body>\
         <main class=\"card\"><h1>{t}</h1><p>{m}</p>\
         <p><a class=\"btn\" href=\"/w/{token}\">返回扫码页</a></p>\
         <footer>下次可以装 AA4C，端到端加密直连（<a href=\"https://aa4c.com\">aa4c.com</a>）</footer>\
         </main></body></html>"
    )
}

const PAGE_CSS: &str = "\
body{font-family:-apple-system,BlinkMacSystemFont,'PingFang SC','Microsoft YaHei',sans-serif;\
background:#f5f7fa;color:#0f172a;margin:0;padding:24px 14px}\
.card{max-width:520px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:22px}\
h1{font-size:20px;margin:0 0 12px}\
.warn{background:#fef3c7;color:#92400e;border-radius:8px;padding:10px 12px;font-size:13px;line-height:1.5}\
.list{list-style:none;padding:0;margin:16px 0}\
.item{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:10px 0;border-bottom:1px solid #f1f5f9}\
.meta{color:#64748b;font-size:13px;margin-top:4px}\
.btn{display:inline-block;background:#2563eb;color:#fff;text-decoration:none;border:0;border-radius:8px;padding:8px 14px;font-size:14px;cursor:pointer}\
input[type=file]{display:block;margin:14px 0;width:100%}\
footer{margin-top:20px;padding-top:12px;border-top:1px solid #f1f5f9;font-size:12px;color:#64748b}\
footer a{color:#2563eb}";

async fn write_html_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    html: &str,
) -> std::io::Result<()> {
    let bytes = html.as_bytes();
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         {SECURITY_HEADERS}\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\r\n",
        bytes.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(bytes).await?;
    stream.flush().await
}

async fn write_plain_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    let bytes = body.as_bytes();
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         {SECURITY_HEADERS}\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\r\n",
        bytes.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(bytes).await?;
    stream.flush().await
}

fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    let lower = content_type.to_ascii_lowercase();
    if !lower.contains("multipart/form-data") {
        return None;
    }
    for param in content_type.split(';').skip(1) {
        let trimmed = param.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("boundary")
        {
            let b = v.trim().trim_matches('"');
            if !b.is_empty() && b.len() <= 128 {
                return Some(b.to_string());
            }
        }
    }
    None
}

fn parse_first_multipart_file<'a>(body: &'a [u8], boundary: &str) -> Option<(String, &'a [u8])> {
    let marker = format!("--{boundary}").into_bytes();
    let mut cursor = find_bytes(body, &marker)?;

    loop {
        let after_marker = cursor + marker.len();
        if body.get(after_marker..after_marker + 2) == Some(b"--") {
            return None;
        }
        let part_start = if body.get(after_marker..after_marker + 2) == Some(b"\r\n") {
            after_marker + 2
        } else {
            return None;
        };

        let next_rel = find_bytes(body.get(part_start..)?, &marker)?;
        let part_end = part_start + next_rel;
        let part = body.get(part_start..part_end)?;

        if let Some(hdr_end) = find_bytes(part, b"\r\n\r\n") {
            let hdr_str = std::str::from_utf8(part.get(..hdr_end)?).ok()?;
            let mut content = part.get(hdr_end + 4..)?;
            if content.ends_with(b"\r\n") {
                content = content.get(..content.len() - 2)?;
            }
            if let Some(filename) = extract_disposition_filename(hdr_str) {
                return Some((filename, content));
            }
        }
        cursor = part_end;
    }
}

fn extract_disposition_filename(headers: &str) -> Option<String> {
    for line in headers.split("\r\n") {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-disposition")
        {
            for param in v.split(';').skip(1) {
                let p = param.trim();
                if let Some((pk, pv)) = p.split_once('=')
                    && pk.trim().eq_ignore_ascii_case("filename")
                {
                    let name = pv.trim().trim_matches('"');
                    return Some(name.to_string());
                }
            }
        }
    }
    None
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn ascii_fallback_filename(name: &str) -> String {
    let filtered: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if filtered.is_empty() {
        "download.bin".to_string()
    } else {
        filtered
    }
}

fn percent_encode_utf8(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else if let (Some(&hi), Some(&lo)) =
            (HEX.get(usize::from(b >> 4)), HEX.get(usize::from(b & 0x0f)))
        {
            out.push('%');
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    out
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
