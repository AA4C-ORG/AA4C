//! 共享文件夹同步、AA4C 回收站（30 天）、并发冲突保留两份、只读保护、相册上传与按需拉取（S14）。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use aa4c_id::SpaceRole;
use aa4c_net::{
    PeerConnection, RecvStream, SendStream, finish_gracefully, read_frame, write_frame,
};
use aa4c_state::{FolderIndexEntry, FolderSyncMode};
use aa4c_wire::{SpaceFetch, SpaceFetchAck, WireMessage, validate_relative_path};

use crate::error::FilesError;

/// AA4C 回收站保留时长：30 天（S14 结项 #12）。
pub const TRASH_RETENTION_SECS: u64 = 30 * 24 * 3600;
/// 回收站目录名（位于各设备数据目录下，不参与同步扫描）。
pub const TRASH_DIR_NAME: &str = ".aa4c-trash";
/// 单次按需拉取最大文件体积上限：16 GiB 防御阈值。
const MAX_SPACE_FETCH_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// 扫描本地共享文件夹的结果。
#[derive(Debug, Clone, Default)]
pub struct ScanOutcome {
    /// 需要写入 `folder_index` 的新增/更新/删除墓碑条目。
    pub updated_entries: Vec<FolderIndexEntry>,
    /// 当本机为 `Viewer` 只读角色时，检测到的本地改动（绝不上传，仅用于界面提示）。
    pub read_only_local_changes: Vec<String>,
}

/// 合并远端索引后的同步动作计划。
#[derive(Debug, Clone, Default)]
pub struct ReconcilePlan {
    /// 需要写入本地 `folder_index` 的合并后条目。
    pub updated_entries: Vec<FolderIndexEntry>,
    /// 需要从对端拉取的正常文件（`(rel_path, target_entry)`）。
    pub to_fetch: Vec<FolderIndexEntry>,
    /// 并发冲突需要拉取为「文件名（<作者名>的版本）」的副本（`(remote_rel_path, conflict_local_rel_path, entry)`）。
    pub conflict_fetches: Vec<ConflictFetch>,
    /// 因远端删除同步而移入本机「AA4C 回收站」的文件路径。
    pub trashed_paths: Vec<String>,
}

/// 冲突副本拉取描述。
#[derive(Debug, Clone)]
pub struct ConflictFetch {
    pub remote_rel_path: String,
    pub conflict_rel_path: String,
    pub expected_blake3: String,
    pub holders: Vec<String>,
    pub remote_entry: FolderIndexEntry,
}

/// 回收站条目元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashEntry {
    pub space_id: String,
    pub folder_id: String,
    pub original_rel_path: String,
    pub trash_path: PathBuf,
    pub deleted_at: u64,
    pub expires_at: u64,
    pub size: u64,
}

/// 相册单文件导入失败明细（保留原件并暴露权限/格式/路径错误，绝不静默跳过，P1-03）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraUploadFailure {
    pub path: String,
    pub code: String,
    pub message: String,
}

/// 相册自动上传扫描结果（区分导入、跳过与失败，原件一律保留，P1-03）。
#[derive(Debug, Clone, Default)]
pub struct CameraUploadResult {
    pub copied_rel_paths: Vec<String>,
    pub skipped_existing: usize,
    pub failed_files: Vec<CameraUploadFailure>,
    pub source_dir_missing: bool,
    pub source_dir_error: Option<String>,
}

/// 流式计算本地文件的体积与 BLAKE3 十六进制摘要。
pub fn hash_file_blake3(path: &Path) -> Result<(u64, String), FilesError> {
    let mut file = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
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

/// 生成冲突副本路径：`a/b/plan.txt` + `"爸爸"` → `a/b/plan（爸爸的版本）.txt`。
pub fn conflict_copy_rel_path(rel_path: &str, author_name: &str) -> String {
    let safe_author: String = author_name
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        .take(24)
        .collect();
    let author = if safe_author.trim().is_empty() {
        "他人"
    } else {
        safe_author.trim()
    };

    let (dir, filename) = match rel_path.rsplit_once('/') {
        Some((d, f)) => (Some(d), f),
        None => (None, rel_path),
    };
    let conflict_name = match filename.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => {
            format!("{stem}（{author}的版本）.{ext}")
        }
        _ => format!("{filename}（{author}的版本）"),
    };
    match dir {
        Some(d) => format!("{d}/{conflict_name}"),
        None => conflict_name,
    }
}

/// 扫描本地共享文件夹并与已有索引比对。
///
/// - `Viewer` 只读角色绝不把本地新增/修改/删除写入索引，仅在 `read_only_local_changes` 中报告；
/// - `Owner` / `Editor` 将新增/修改推进版本号并更新 BLAKE3，对本地消失的既有文件生成删除墓碑。
#[allow(clippy::too_many_arguments)]
pub fn scan_local_folder(
    space_id: &str,
    folder_id: &str,
    local_dir: &Path,
    sync_mode: FolderSyncMode,
    existing_index: &[FolderIndexEntry],
    local_role: SpaceRole,
    local_person_hex: &str,
    local_author_name: &str,
    local_device_hex: &str,
    now_secs: u64,
) -> Result<ScanOutcome, FilesError> {
    let mut outcome = ScanOutcome::default();
    if !local_dir.exists() {
        return Ok(outcome);
    }

    let existing_map: BTreeMap<&str, &FolderIndexEntry> = existing_index
        .iter()
        .map(|e| (e.rel_path.as_str(), e))
        .collect();
    let mut seen_on_disk = BTreeSet::new();

    let mut disk_files = Vec::new();
    collect_files_recursive(local_dir, local_dir, &mut disk_files)?;

    for (rel_path, abs_path) in disk_files {
        if validate_relative_path(&rel_path).is_err() {
            continue;
        }
        seen_on_disk.insert(rel_path.clone());
        let (size, blake3_hex) = hash_file_blake3(&abs_path)?;
        let modified_at = fs::metadata(&abs_path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(now_secs, |d| d.as_secs());

        match existing_map.get(rel_path.as_str()) {
            None => {
                if !local_role.can_write() {
                    outcome.read_only_local_changes.push(rel_path);
                    continue;
                }
                outcome.updated_entries.push(FolderIndexEntry {
                    space_id: space_id.to_string(),
                    folder_id: folder_id.to_string(),
                    rel_path,
                    size,
                    modified_at,
                    blake3_hex,
                    version: 1,
                    author_person_hex: local_person_hex.to_string(),
                    author_name: local_author_name.to_string(),
                    deleted: false,
                    holders: vec![local_device_hex.to_string()],
                });
            }
            Some(prev) => {
                if prev.deleted || prev.blake3_hex != blake3_hex {
                    if !local_role.can_write() {
                        outcome.read_only_local_changes.push(rel_path);
                        continue;
                    }
                    outcome.updated_entries.push(FolderIndexEntry {
                        space_id: space_id.to_string(),
                        folder_id: folder_id.to_string(),
                        rel_path,
                        size,
                        modified_at,
                        blake3_hex,
                        version: prev.version.saturating_add(1),
                        author_person_hex: local_person_hex.to_string(),
                        author_name: local_author_name.to_string(),
                        deleted: false,
                        holders: vec![local_device_hex.to_string()],
                    });
                } else if !prev.holders.iter().any(|h| h == local_device_hex) {
                    // 内容完全一致，补充本机为有效持有者（不提升版本号）。
                    let mut entry = (*prev).clone();
                    entry.holders.push(local_device_hex.to_string());
                    entry.holders.sort();
                    entry.holders.dedup();
                    outcome.updated_entries.push(entry);
                }
            }
        }
    }

    // 仅对 `Full` 副本且本机曾持有该文件的条目检测本地删除，避免 `OnDemand` 误把未下载文件标成删除！
    if sync_mode == FolderSyncMode::Full {
        for prev in existing_index {
            if prev.deleted || seen_on_disk.contains(&prev.rel_path) {
                continue;
            }
            let held_locally = prev.holders.iter().any(|h| h == local_device_hex);
            if !held_locally {
                continue;
            }
            if !local_role.can_write() {
                outcome.read_only_local_changes.push(prev.rel_path.clone());
                continue;
            }
            outcome.updated_entries.push(FolderIndexEntry {
                space_id: space_id.to_string(),
                folder_id: folder_id.to_string(),
                rel_path: prev.rel_path.clone(),
                size: 0,
                modified_at: now_secs,
                blake3_hex: String::new(),
                version: prev.version.saturating_add(1),
                author_person_hex: local_person_hex.to_string(),
                author_name: local_author_name.to_string(),
                deleted: true,
                holders: Vec::new(),
            });
        }
    }

    Ok(outcome)
}

/// 将远端发来的共享文件夹索引与本机索引合并，产出拉取计划、冲突副本计划与回收站动作。
///
/// 关键约束：
/// - `remote_can_write == false` 时（远端是 `Viewer` 只读成员），忽略其提出的内容/版本变更，只允许合并其 `holders` 信息；
/// - 并发冲突时绝不静默覆盖本机文件，保留本机原文件并拉取远端版本为 `文件名（<作者名>的版本）`；
/// - 远端删除同步时将本机磁盘副本移入「AA4C 回收站」保留 30 天。
#[allow(clippy::too_many_arguments)]
pub fn reconcile_remote_entries(
    local_entries: &[FolderIndexEntry],
    remote_entries: &[FolderIndexEntry],
    remote_can_write: bool,
    local_dir: Option<&Path>,
    local_sync_mode: FolderSyncMode,
    local_device_hex: &str,
    trash_root: &Path,
    now_secs: u64,
) -> Result<ReconcilePlan, FilesError> {
    let mut plan = ReconcilePlan::default();
    let local_map: BTreeMap<&str, &FolderIndexEntry> = local_entries
        .iter()
        .map(|e| (e.rel_path.as_str(), e))
        .collect();

    for remote in remote_entries {
        if validate_relative_path(&remote.rel_path).is_err() {
            continue;
        }
        if !remote_can_write {
            // 只读成员只允许补充 holders（表示它已缓存了既有版本），绝不能发起新版本或删除。
            if let Some(local) = local_map.get(remote.rel_path.as_str())
                && !local.deleted
                && !remote.deleted
                && local.blake3_hex == remote.blake3_hex
            {
                let mut merged = (*local).clone();
                merge_holders(&mut merged.holders, &remote.holders);
                if merged.holders != local.holders {
                    plan.updated_entries.push(merged);
                }
            }
            continue;
        }

        match local_map.get(remote.rel_path.as_str()) {
            None => {
                plan.updated_entries.push(remote.clone());
                if !remote.deleted && local_sync_mode == FolderSyncMode::Full {
                    plan.to_fetch.push(remote.clone());
                }
            }
            Some(local) => {
                // 1. 内容与删除标记一致：合并持有者并取较大版本。
                if local.deleted == remote.deleted && local.blake3_hex == remote.blake3_hex {
                    let mut merged = (*local).clone();
                    if remote.version > merged.version {
                        merged.version = remote.version;
                        merged.modified_at = remote.modified_at;
                    }
                    merge_holders(&mut merged.holders, &remote.holders);
                    if merged != **local {
                        plan.updated_entries.push(merged);
                    }
                    continue;
                }

                // 2. 远端更新版本为删除墓碑：移入本机「AA4C 回收站」保留 30 天。
                if remote.deleted && remote.version > local.version {
                    if let Some(dir) = local_dir {
                        let abs = dir.join(&remote.rel_path);
                        if abs.is_file() {
                            move_to_trash(
                                dir,
                                &remote.rel_path,
                                trash_root,
                                &remote.space_id,
                                &remote.folder_id,
                                now_secs,
                            )?;
                            plan.trashed_paths.push(remote.rel_path.clone());
                        }
                    }
                    plan.updated_entries.push(remote.clone());
                    continue;
                }

                // 3. 并发修改冲突检测：双方均非删除且内容不同，同版本号分叉（两人离线改同一文件）。
                let is_concurrent_conflict = !local.deleted
                    && !remote.deleted
                    && local.blake3_hex != remote.blake3_hex
                    && remote.version == local.version;

                if is_concurrent_conflict {
                    let conflict_path =
                        conflict_copy_rel_path(&remote.rel_path, &remote.author_name);
                    let mut conflict_entry = remote.clone();
                    conflict_entry.rel_path = conflict_path.clone();
                    conflict_entry.version = 1;
                    // 记录冲突副本元数据，同时保持本机原文件原封不动。
                    plan.updated_entries.push(conflict_entry.clone());
                    if local_sync_mode == FolderSyncMode::Full {
                        plan.conflict_fetches.push(ConflictFetch {
                            remote_rel_path: remote.rel_path.clone(),
                            conflict_rel_path: conflict_path,
                            expected_blake3: remote.blake3_hex.clone(),
                            holders: remote.holders.clone(),
                            remote_entry: conflict_entry,
                        });
                    }
                    continue;
                }

                // 4. 远端版本严格更新（无冲突）：更新元数据并在 Full 模式下安排拉取。
                if remote.version > local.version && !remote.deleted {
                    let mut merged = remote.clone();
                    merged.holders.retain(|h| h != local_device_hex);
                    plan.updated_entries.push(merged.clone());
                    if local_sync_mode == FolderSyncMode::Full {
                        plan.to_fetch.push(merged);
                    }
                }
            }
        }
    }

    Ok(plan)
}

/// 将共享文件夹内被删除同步的文件移入「AA4C 回收站」（保留 30 天）。
pub fn move_to_trash(
    local_dir: &Path,
    rel_path: &str,
    trash_root: &Path,
    space_id: &str,
    folder_id: &str,
    now_secs: u64,
) -> Result<TrashEntry, FilesError> {
    validate_relative_path(rel_path)?;
    let src = local_dir.join(rel_path);
    let size = fs::metadata(&src)?.len();
    let bucket = trash_root
        .join(TRASH_DIR_NAME)
        .join(space_id)
        .join(folder_id)
        .join(now_secs.to_string());
    let dest = bucket.join(rel_path);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::rename(&src, &dest).is_err() {
        fs::copy(&src, &dest)?;
        fs::remove_file(&src)?;
    }
    Ok(TrashEntry {
        space_id: space_id.to_string(),
        folder_id: folder_id.to_string(),
        original_rel_path: rel_path.to_string(),
        trash_path: dest,
        deleted_at: now_secs,
        expires_at: now_secs.saturating_add(TRASH_RETENTION_SECS),
        size,
    })
}

/// 列出指定空间与共享文件夹在回收站中尚未过期的文件。
pub fn list_trash(
    trash_root: &Path,
    space_id: &str,
    folder_id: &str,
) -> Result<Vec<TrashEntry>, FilesError> {
    let base = trash_root
        .join(TRASH_DIR_NAME)
        .join(space_id)
        .join(folder_id);
    if !base.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for bucket_entry in fs::read_dir(&base)? {
        let bucket_entry = bucket_entry?;
        if !bucket_entry.file_type()?.is_dir() {
            continue;
        }
        let Ok(deleted_at) = bucket_entry.file_name().to_string_lossy().parse::<u64>() else {
            continue;
        };
        let bucket_path = bucket_entry.path();
        let mut files = Vec::new();
        collect_files_recursive(&bucket_path, &bucket_path, &mut files)?;
        for (rel, abs) in files {
            let size = fs::metadata(&abs).map(|m| m.len()).unwrap_or(0);
            out.push(TrashEntry {
                space_id: space_id.to_string(),
                folder_id: folder_id.to_string(),
                original_rel_path: rel,
                trash_path: abs,
                deleted_at,
                expires_at: deleted_at.saturating_add(TRASH_RETENTION_SECS),
                size,
            });
        }
    }
    out.sort_by_key(|a| a.deleted_at);
    Ok(out)
}

/// 清理超过 30 天保留期的「AA4C 回收站」文件，返回删除的桶数量。
pub fn purge_expired_trash(trash_root: &Path, now_secs: u64) -> Result<usize, FilesError> {
    let base = trash_root.join(TRASH_DIR_NAME);
    if !base.exists() {
        return Ok(0);
    }
    let mut purged = 0usize;
    for sp in fs::read_dir(&base)? {
        let sp = sp?;
        if !sp.file_type()?.is_dir() {
            continue;
        }
        for fld in fs::read_dir(sp.path())? {
            let fld = fld?;
            if !fld.file_type()?.is_dir() {
                continue;
            }
            for bucket in fs::read_dir(fld.path())? {
                let bucket = bucket?;
                if !bucket.file_type()?.is_dir() {
                    continue;
                }
                let Ok(deleted_at) = bucket.file_name().to_string_lossy().parse::<u64>() else {
                    continue;
                };
                if deleted_at.saturating_add(TRASH_RETENTION_SECS) <= now_secs {
                    fs::remove_dir_all(bucket.path())?;
                    purged += 1;
                }
            }
        }
    }
    Ok(purged)
}

/// 扫描相册目录，把新照片单向增量复制到共享文件夹下的 `camera/<device_subdir>/` 目录。
///
/// P1-03：原件一律保留；对缺失目录、权限不足、无效路径/不支持文件类型分别记录可诊断明细，
/// 单个坏文件不阻断其余正常照片导入，且中断后重跑按 BLAKE3 自动去重零重复导入。
pub fn ingest_camera_uploads(
    camera_dir: &Path,
    folder_dir: &Path,
    device_subdir: &str,
) -> Result<CameraUploadResult, FilesError> {
    let mut result = CameraUploadResult::default();
    if !camera_dir.exists() {
        result.source_dir_missing = true;
        result.source_dir_error = Some(format!(
            "camera source directory does not exist: {}",
            camera_dir.display()
        ));
        return Ok(result);
    }
    if !camera_dir.is_dir() {
        result.source_dir_error = Some(format!(
            "camera source path is not a directory: {}",
            camera_dir.display()
        ));
        return Ok(result);
    }
    let safe_sub: String = device_subdir
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        .take(32)
        .collect();
    let sub = if safe_sub.trim().is_empty() {
        "device"
    } else {
        safe_sub.trim()
    };

    let mut source_files = Vec::new();
    collect_camera_sources(camera_dir, camera_dir, &mut source_files, &mut result);
    for (rel, src_abs) in source_files {
        let target_rel = format!("camera/{sub}/{rel}");
        if let Err(err) = validate_relative_path(&target_rel) {
            result.failed_files.push(CameraUploadFailure {
                path: rel,
                code: "invalid_filename".to_string(),
                message: format!("invalid filename for shared folder: {err}"),
            });
            continue;
        }
        let meta = match fs::symlink_metadata(&src_abs) {
            Ok(m) => m,
            Err(err) => {
                result.failed_files.push(CameraUploadFailure {
                    path: rel,
                    code: classify_io_err_code(&err).to_string(),
                    message: err.to_string(),
                });
                continue;
            }
        };
        if meta.len() == 0 {
            result.failed_files.push(CameraUploadFailure {
                path: rel,
                code: "empty_or_corrupt_media".to_string(),
                message: "empty 0-byte media file skipped; original file kept intact".to_string(),
            });
            continue;
        }
        let src_hash = match hash_file_blake3(&src_abs) {
            Ok((_, h)) => h,
            Err(err) => {
                result.failed_files.push(CameraUploadFailure {
                    path: rel,
                    code: classify_files_err_code(&err).to_string(),
                    message: err.to_string(),
                });
                continue;
            }
        };
        let dst_abs = folder_dir.join(&target_rel);
        if dst_abs.exists()
            && let Ok((_, dst_h)) = hash_file_blake3(&dst_abs)
            && src_hash == dst_h
        {
            result.skipped_existing += 1;
            continue;
        }
        if let Some(parent) = dst_abs.parent()
            && let Err(err) = fs::create_dir_all(parent)
        {
            result.failed_files.push(CameraUploadFailure {
                path: rel,
                code: classify_io_err_code(&err).to_string(),
                message: err.to_string(),
            });
            continue;
        }
        if let Err(err) = fs::copy(&src_abs, &dst_abs) {
            result.failed_files.push(CameraUploadFailure {
                path: rel,
                code: classify_io_err_code(&err).to_string(),
                message: err.to_string(),
            });
            continue;
        }
        result.copied_rel_paths.push(target_rel);
    }
    Ok(result)
}

fn collect_camera_sources(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
    result: &mut CameraUploadResult,
) {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(err) => {
            if dir == root {
                result.source_dir_error = Some(err.to_string());
            } else {
                let rel = dir
                    .strip_prefix(root)
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_else(|_| dir.display().to_string());
                result.failed_files.push(CameraUploadFailure {
                    path: rel,
                    code: classify_io_err_code(&err).to_string(),
                    message: err.to_string(),
                });
            }
            return;
        }
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| path.display().to_string());
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            result.failed_files.push(CameraUploadFailure {
                path: rel,
                code: "unsupported_symlink".to_string(),
                message: "symbolic links are not uploaded from camera directory".to_string(),
            });
            continue;
        }
        if ft.is_dir() {
            collect_camera_sources(root, &path, out, result);
        } else if ft.is_file() {
            out.push((rel, path));
        }
    }
}

fn classify_io_err_code(err: &std::io::Error) -> &'static str {
    match err.kind() {
        std::io::ErrorKind::PermissionDenied => "permission_denied",
        std::io::ErrorKind::NotFound => "not_found",
        _ => "io_error",
    }
}

fn classify_files_err_code(err: &FilesError) -> &'static str {
    match err {
        FilesError::Io(io_err) => classify_io_err_code(io_err),
        _ => "io_error",
    }
}

/// 响应端在 QUIC 双向流上处理 `space.fetch` 请求：流式发送本地文件裸字节。
pub async fn serve_space_fetch_on_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    req: SpaceFetch,
    folder_dir: &Path,
) -> Result<(), FilesError> {
    if validate_relative_path(&req.rel_path).is_err() {
        let _ = write_frame(
            &mut send,
            &WireMessage::SpaceFetchAck(SpaceFetchAck {
                ok: false,
                size: 0,
                blake3: None,
                reason: Some("invalid relative path".to_string()),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return Ok(());
    }

    let path = folder_dir.join(&req.rel_path);
    if !path.is_file() {
        let _ = write_frame(
            &mut send,
            &WireMessage::SpaceFetchAck(SpaceFetchAck {
                ok: false,
                size: 0,
                blake3: None,
                reason: Some("file not present on this device".to_string()),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return Ok(());
    }

    let (size, blake3_hex) = hash_file_blake3(&path)?;
    if let Some(expected) = &req.expected_blake3
        && expected != &blake3_hex
    {
        let _ = write_frame(
            &mut send,
            &WireMessage::SpaceFetchAck(SpaceFetchAck {
                ok: false,
                size: 0,
                blake3: Some(blake3_hex),
                reason: Some("file version mismatch on holder".to_string()),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return Ok(());
    }

    write_frame(
        &mut send,
        &WireMessage::SpaceFetchAck(SpaceFetchAck {
            ok: true,
            size,
            blake3: Some(blake3_hex),
            reason: None,
        }),
    )
    .await?;

    let mut file = fs::File::open(&path)?;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut sent = 0u64;
    while sent < size {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(slice) = buf.get(..n) {
            send.write_all(slice)
                .await
                .map_err(|_| FilesError::Protocol("space.fetch write failed"))?;
            sent = sent.saturating_add(n as u64);
        }
    }
    finish_gracefully(&mut send, &mut recv).await;
    Ok(())
}

/// 发起端经既有 `PeerConnection` 按需拉取单个共享文件夹文件并原子校验落盘。
pub async fn fetch_space_file_over_connection(
    peer: &PeerConnection,
    req: SpaceFetch,
    dest_path: &Path,
) -> Result<(u64, String), FilesError> {
    let (mut send, mut recv) = peer.open_bi().await?;
    write_frame(&mut send, &WireMessage::SpaceFetch(req.clone())).await?;
    let ack = match read_frame(&mut recv).await? {
        WireMessage::SpaceFetchAck(a) => a,
        WireMessage::Error(e) => return Err(FilesError::Rejected(Some(e.message))),
        _ => return Err(FilesError::Protocol("expected space.fetch.ack")),
    };
    if !ack.ok {
        return Err(FilesError::Rejected(
            ack.reason
                .or_else(|| Some("remote rejected space.fetch".to_string())),
        ));
    }
    if ack.size > MAX_SPACE_FETCH_BYTES {
        return Err(FilesError::Protocol(
            "space.fetch file size exceeds maximum allowed",
        ));
    }
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = dest_path.with_extension("aa4c-space-part");
    let mut out = fs::File::create(&tmp_path)?;
    let mut hasher = blake3::Hasher::new();
    let mut remaining = ack.size;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    while remaining > 0 {
        let want =
            usize::try_from(remaining.min(STREAM_CHUNK_BYTES as u64)).unwrap_or(STREAM_CHUNK_BYTES);
        let Some(slice) = buf.get_mut(..want) else {
            break;
        };
        let n = recv
            .read(slice)
            .await
            .map_err(|_| FilesError::Protocol("space.fetch read error"))?;
        let Some(n) = n else {
            let _ = fs::remove_file(&tmp_path);
            return Err(FilesError::Protocol("unexpected EOF during space.fetch"));
        };
        if let Some(chunk) = buf.get(..n) {
            out.write_all(chunk)?;
            hasher.update(chunk);
            remaining = remaining.saturating_sub(n as u64);
        }
    }
    out.flush()?;
    drop(out);

    let actual_b3 = hasher.finalize().to_hex().to_string();
    if let Some(expected) = ack.blake3.as_deref().or(req.expected_blake3.as_deref())
        && expected != actual_b3
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(FilesError::Protocol("space.fetch blake3 digest mismatch"));
    }
    fs::rename(&tmp_path, dest_path)?;
    finish_gracefully(&mut send, &mut recv).await;
    Ok((ack.size, actual_b3))
}

fn merge_holders(dst: &mut Vec<String>, src: &[String]) {
    for h in src {
        if !dst.iter().any(|x| x == h) {
            dst.push(h.clone());
        }
    }
    dst.sort();
    dst.dedup();
}

fn collect_files_recursive(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), FilesError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();
        // 跳过回收站和未完成的临时传输文件。
        if name_str == TRASH_DIR_NAME
            || name_str.ends_with(".aa4c-part")
            || name_str.ends_with(".aa4c-space-part")
        {
            continue;
        }
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            collect_files_recursive(root, &path, out)?;
        } else if ft.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel_str, path));
        }
    }
    Ok(())
}
