//! 本地持久化状态、配置、安全密钥存储与 `cap-std` 文件根沙箱（L1 本地磁盘层）。
//!
//! 落地 [ADR 0006](../../docs/adr/0006-redb-not-sqlite.md) 与
//! [ADR 0020](../../docs/adr/0020-cap-std-for-granted-roots.md)。

mod config;
mod error;
mod granted_root;
mod secret;
mod store;

pub use config::{AgentsConfig, AppConfig, MeConfig, NetworkConfig, ReceiveConfig, RelayConfig};
pub use error::StateError;
pub use granted_root::{GrantedRoot, RootEntry};
pub use secret::{DiscoverySecret, FileSecretStore, SecretBytes, SecretStore};
pub use store::{
    AddressCacheEntry, CURRENT_SCHEMA_VERSION, ContactRecord, DEFAULT_ADDRESS_TTL_SECS,
    FileFingerprint, FolderIndexEntry, FolderSyncMode, InstalledPluginRecord, InviteRecord,
    KnownRelayRecord, LocalIdentityRecord, MAX_ADDRESS_FAILURES, PersistedMyDevice,
    PersistedQueuedSend, PublishedService, ReceiveMode, ReceivePolicy, RelaySettings, ShareRecord,
    ShareRedemptionState, SharedFolderRecord, SpaceRecord, SpaceSyncCheckpoint,
    SpaceSyncStatusRecord, StateStore,
};

/// 解析当前平台的 AA4C 默认持久化数据目录（避免使用重启即清理的系统临时目录）。
///
/// 优先级：
/// 1. 环境变量 `AA4C_HOME`；
/// 2. macOS：`~/Library/Application Support/AA4C`；
///    Windows：`%APPDATA%\AA4C`（回退 `%LOCALAPPDATA%\AA4C`）；
///    Linux / Unix：`$XDG_DATA_HOME/aa4c`（回退 `~/.local/share/aa4c`）；
/// 3. 无用户环境（如精简容器）：当前工作目录下的 `.aa4c-data`。
pub fn default_data_dir() -> std::path::PathBuf {
    if let Ok(home) = std::env::var("AA4C_HOME")
        && !home.trim().is_empty()
    {
        return std::path::PathBuf::from(home);
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return std::path::PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("AA4C");
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA")
            && !appdata.trim().is_empty()
        {
            return std::path::PathBuf::from(appdata).join("AA4C");
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.trim().is_empty()
        {
            return std::path::PathBuf::from(local).join("AA4C");
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return std::path::PathBuf::from(xdg).join("aa4c");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return std::path::PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("aa4c");
        }
    }

    std::env::current_dir()
        .map(|d| d.join(".aa4c-data"))
        .unwrap_or_else(|_| std::env::temp_dir().join("aa4c-data"))
}

/// 早期预览版（v0.0.3 及以前）可能落盘在系统临时目录中的旧数据目录路径（兼容保留）。
pub fn legacy_temp_data_dir() -> std::path::PathBuf {
    std::env::temp_dir().join("aa4c-data")
}

/// 早期预览版（v0.0.3 及以前）全部历史默认数据目录候选列表：
/// - `aa4c-home`（旧版无界面 CLI 默认目录）
/// - `aa4c-desktop-home`（旧版桌面外壳默认目录）
/// - `aa4c-data`（早期临时默认目录）
pub fn legacy_temp_data_dirs() -> Vec<std::path::PathBuf> {
    let base = std::env::temp_dir();
    vec![
        base.join("aa4c-home"),
        base.join("aa4c-desktop-home"),
        base.join("aa4c-data"),
    ]
}

/// 旧数据目录升级状态（P1-01 / 3.1：绝不静默覆盖任何一份已有身份，冲突或多候选时交给用户决定）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyDataMigrationStatus {
    /// 不存在旧目录，或当前目录本身就是旧目录。
    None,
    /// 仅发现唯一旧目录存在有效状态库，当前目录尚无历史数据（可安全暂存迁移或通过 `--home` 继续使用）。
    LegacyOnly,
    /// 发现多个历史旧目录均存在有效状态库且当前目录尚未初始化（严禁自动猜测合并，须由用户选定一份）。
    MultipleLegacyCandidates,
    /// 新旧目录同时存在独立状态库（冲突：严禁自动覆盖，由用户决定保留哪一份）。
    ConflictBothExist,
}

/// 单个历史旧数据目录的只读探测摘要。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LegacyCandidateInfo {
    pub path: std::path::PathBuf,
    pub has_state_db: bool,
    pub has_secrets: bool,
    pub has_inbox: bool,
    pub inbox_entries: usize,
    pub active_ipc: bool,
}

/// 全量历史默认目录只读探测报告（绝不创建目录或建库）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LegacyMigrationReport {
    pub status: LegacyDataMigrationStatus,
    pub current_dir: std::path::PathBuf,
    pub current_has_db: bool,
    pub candidates: Vec<LegacyCandidateInfo>,
}

/// 暂存迁移完成后的结构化结果。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LegacyMigrationOutcome {
    pub from: std::path::PathBuf,
    pub to: std::path::PathBuf,
    pub person_fingerprint: Option<String>,
    pub device_fingerprint: Option<String>,
    pub copied_inbox_files: usize,
}

/// 只读探测指定数据目录是否存在活跃的 AA4C 本地 IPC 服务（绝不修改或删除任何文件）。
pub fn is_data_dir_ipc_active(dir: &std::path::Path) -> bool {
    let desc_path = dir.join("engine.ipc.json");
    let Ok(raw) = std::fs::read_to_string(&desc_path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    let transport = val.get("transport").and_then(|v| v.as_str()).unwrap_or("");
    let endpoint = val.get("endpoint").and_then(|v| v.as_str()).unwrap_or("");
    match transport {
        "tcp" => {
            let Ok(addr) = endpoint.parse::<std::net::SocketAddr>() else {
                return false;
            };
            std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(80))
                .is_ok()
        }
        #[cfg(unix)]
        "unix" => std::os::unix::net::UnixStream::connect(endpoint).is_ok(),
        _ => false,
    }
}

fn count_regular_files_limited(dir: &std::path::Path, limit: usize) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0usize;
    let mut stack = vec![rd];
    while let Some(mut iter) = stack.pop() {
        while let Some(Ok(entry)) = iter.next() {
            if count >= limit {
                return count;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_file() {
                count += 1;
            } else if ft.is_dir()
                && let Ok(sub) = std::fs::read_dir(entry.path())
            {
                stack.push(sub);
            }
        }
    }
    count
}

fn paths_refer_to_same_location(a: &std::path::Path, b: &std::path::Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// 对全部候选历史目录执行纯只读探测（绝不建目录、绝不打开或修改任何数据库）。
pub fn inspect_legacy_data_migration_report(
    current_dir: &std::path::Path,
    candidate_dirs: &[std::path::PathBuf],
) -> LegacyMigrationReport {
    let current_has_db = current_dir.join("state.redb").is_file();
    let mut candidates = Vec::new();
    let mut seen: Vec<std::path::PathBuf> = Vec::new();

    for cand in candidate_dirs {
        if paths_refer_to_same_location(current_dir, cand) {
            continue;
        }
        if seen
            .iter()
            .any(|prev| paths_refer_to_same_location(prev, cand))
        {
            continue;
        }
        if !cand.join("state.redb").is_file() {
            continue;
        }
        seen.push(cand.clone());
        let inbox_dir = cand.join("inbox");
        let has_inbox = inbox_dir.is_dir();
        candidates.push(LegacyCandidateInfo {
            path: cand.clone(),
            has_state_db: true,
            has_secrets: cand.join("secrets").is_dir(),
            has_inbox,
            inbox_entries: if has_inbox {
                count_regular_files_limited(&inbox_dir, 10_000)
            } else {
                0
            },
            active_ipc: is_data_dir_ipc_active(cand),
        });
    }

    let status = if candidates.is_empty() {
        LegacyDataMigrationStatus::None
    } else if current_has_db {
        LegacyDataMigrationStatus::ConflictBothExist
    } else if candidates.len() == 1 {
        LegacyDataMigrationStatus::LegacyOnly
    } else {
        LegacyDataMigrationStatus::MultipleLegacyCandidates
    };

    LegacyMigrationReport {
        status,
        current_dir: current_dir.to_path_buf(),
        current_has_db,
        candidates,
    }
}

/// 只读检查当前数据目录与单个旧目录的升级冲突状态（兼容旧 API，绝不修改任何文件）。
pub fn inspect_legacy_data_migration(
    current_dir: &std::path::Path,
    legacy_dir: &std::path::Path,
) -> LegacyDataMigrationStatus {
    inspect_legacy_data_migration_report(current_dir, &[legacy_dir.to_path_buf()]).status
}

/// 检查当前数据目录与全部历史默认目录的升级冲突状态（绝不修改任何文件）。
pub fn inspect_default_legacy_data_migration(
    current_dir: &std::path::Path,
) -> LegacyMigrationReport {
    inspect_legacy_data_migration_report(current_dir, &legacy_temp_data_dirs())
}

fn copy_dir_files_no_symlinks(
    src_dir: &std::path::Path,
    dst_dir: &std::path::Path,
    strict_secret_mode: bool,
) -> Result<usize, StateError> {
    std::fs::create_dir_all(dst_dir)?;
    let mut copied = 0usize;
    for entry in std::fs::read_dir(src_dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst_dir.join(entry.file_name());
        if ft.is_file() {
            std::fs::copy(&src_path, &dst_path)?;
            #[cfg(unix)]
            if strict_secret_mode {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dst_path, std::fs::Permissions::from_mode(0o600));
            }
            copied += 1;
        } else if ft.is_dir() && !strict_secret_mode {
            copied += copy_dir_files_no_symlinks(&src_path, &dst_path, false)?;
        }
    }
    Ok(copied)
}

/// 通过同父目录临时暂存目录安全迁移旧数据目录（3.1 P0）：
/// 1. 检查源目录存在有效 `state.redb`、非正在运行、且目标目录无已有 `state.redb` 或 `secrets`；
/// 2. 拷贝到临时暂存目录，打开暂存库校验完整性及身份指纹与源库一致；
/// 3. 校验通过后再切换入目标目录，源目录原件完整保留以便回滚；任何失败立即清理暂存目录。
pub fn migrate_legacy_data_staged(
    legacy_dir: &std::path::Path,
    target_dir: &std::path::Path,
    copy_inbox: bool,
) -> Result<LegacyMigrationOutcome, StateError> {
    if paths_refer_to_same_location(legacy_dir, target_dir) {
        return Err(StateError::InvalidData(
            "legacy directory and target directory refer to the same path".to_string(),
        ));
    }
    if !legacy_dir.join("state.redb").is_file() {
        return Err(StateError::NotFound(
            "legacy AA4C directory does not contain state.redb",
        ));
    }
    if target_dir.join("state.redb").is_file() {
        return Err(StateError::AlreadyExists(
            "both legacy and new AA4C data directories contain state.redb; refusing to overwrite either identity",
        ));
    }
    if target_dir.join("secrets").exists() {
        return Err(StateError::AlreadyExists(
            "target AA4C data directory already contains secrets; refusing to overwrite",
        ));
    }
    if is_data_dir_ipc_active(legacy_dir) {
        return Err(StateError::InvalidData(
            "legacy AA4C instance appears to be running; stop it before migrating to avoid database corruption"
                .to_string(),
        ));
    }

    // 尝试只读校验源库（若存在身份则记录期望指纹）。
    let expected_identity = {
        let src_store = StateStore::open(legacy_dir)?;
        src_store.load_local_identity()?
    };

    let parent = target_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent)?;

    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|_| StateError::RngFailed)?;
    let mut suffix = String::with_capacity(16);
    for b in rand_bytes {
        use std::fmt::Write;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let staging_dir = parent.join(format!(".aa4c-migrate-staging-{suffix}"));

    let stage_result = (|| -> Result<LegacyMigrationOutcome, StateError> {
        std::fs::create_dir_all(&staging_dir)?;

        for name in ["state.redb", "config.toml"] {
            let src = legacy_dir.join(name);
            if src.is_file() {
                std::fs::copy(&src, staging_dir.join(name))?;
            }
        }
        let src_secrets = legacy_dir.join("secrets");
        if src_secrets.is_dir() {
            copy_dir_files_no_symlinks(&src_secrets, &staging_dir.join("secrets"), true)?;
        }
        let copied_inbox_files = if copy_inbox {
            let src_inbox = legacy_dir.join("inbox");
            if src_inbox.is_dir() {
                copy_dir_files_no_symlinks(&src_inbox, &staging_dir.join("inbox"), false)?
            } else {
                0
            }
        } else {
            0
        };

        // 暂存库完整性与身份指纹核验。
        let staged_identity = {
            let staged_store = StateStore::open(&staging_dir)?;
            staged_store.load_local_identity()?
        };
        if let Some(ref exp) = expected_identity {
            let Some(ref got) = staged_identity else {
                return Err(StateError::InvalidData(
                    "staged migration database lost local identity record".to_string(),
                ));
            };
            if got.person != exp.person || got.device != exp.device {
                return Err(StateError::InvalidData(
                    "staged migration identity fingerprint mismatch".to_string(),
                ));
            }
        }

        // 切换进目标目录：优先整目录原子 rename；若目标目录已存在但非空，则逐项移入核心内容。
        if !target_dir.exists() || std::fs::remove_dir(target_dir).is_ok() {
            std::fs::rename(&staging_dir, target_dir)?;
        } else {
            for name in ["state.redb", "config.toml", "secrets", "inbox"] {
                let src = staging_dir.join(name);
                if src.exists() {
                    let dst = target_dir.join(name);
                    if dst.exists() {
                        return Err(StateError::AlreadyExists(
                            "target AA4C directory already contains conflicting entry",
                        ));
                    }
                    std::fs::rename(&src, &dst)?;
                }
            }
            let _ = std::fs::remove_dir_all(&staging_dir);
        }

        let (person_fp, device_fp) = match staged_identity {
            Some(id) => (
                Some(id.person.fingerprint().short_hex()),
                Some(id.device.fingerprint().short_hex()),
            ),
            None => (None, None),
        };
        Ok(LegacyMigrationOutcome {
            from: legacy_dir.to_path_buf(),
            to: target_dir.to_path_buf(),
            person_fingerprint: person_fp,
            device_fingerprint: device_fp,
            copied_inbox_files,
        })
    })();

    if stage_result.is_err() {
        let _ = std::fs::remove_dir_all(&staging_dir);
    }
    stage_result
}

/// 当且仅当旧目录存在完整数据且目标目录尚无 `state.redb` 与 `secrets` 时，安全暂存迁移旧目录核心文件
/// （保留旧目录原件以便中断回滚；若两端均已有数据则返回错误，绝不覆盖两份身份）。
pub fn copy_legacy_data_if_target_empty(
    legacy_dir: &std::path::Path,
    target_dir: &std::path::Path,
) -> Result<bool, StateError> {
    match inspect_legacy_data_migration(target_dir, legacy_dir) {
        LegacyDataMigrationStatus::None => Ok(false),
        LegacyDataMigrationStatus::ConflictBothExist => Err(StateError::AlreadyExists(
            "both legacy and new AA4C data directories contain state.redb; refusing to overwrite either identity",
        )),
        LegacyDataMigrationStatus::LegacyOnly
        | LegacyDataMigrationStatus::MultipleLegacyCandidates => {
            migrate_legacy_data_staged(legacy_dir, target_dir, false)?;
            Ok(true)
        }
    }
}
