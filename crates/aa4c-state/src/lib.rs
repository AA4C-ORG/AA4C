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

/// 早期预览版（v0.0.3 及以前）可能落盘在系统临时目录中的旧数据目录路径。
pub fn legacy_temp_data_dir() -> std::path::PathBuf {
    std::env::temp_dir().join("aa4c-data")
}

/// 旧数据目录升级状态（P1-01：绝不静默覆盖任何一份已有身份，冲突时交给用户决定）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyDataMigrationStatus {
    /// 不存在旧目录，或当前目录本身就是旧目录。
    None,
    /// 仅旧目录存在有效状态库，当前持久化目录尚无历史数据（可安全迁移或通过 `AA4C_HOME` 继续使用）。
    LegacyOnly,
    /// 新旧目录同时存在独立状态库（冲突：严禁自动覆盖，由用户决定保留哪一份）。
    ConflictBothExist,
}

/// 只读检查当前数据目录与旧目录的升级冲突状态（绝不修改任何文件）。
pub fn inspect_legacy_data_migration(
    current_dir: &std::path::Path,
    legacy_dir: &std::path::Path,
) -> LegacyDataMigrationStatus {
    if current_dir == legacy_dir {
        return LegacyDataMigrationStatus::None;
    }
    let legacy_has_db = legacy_dir.join("state.redb").is_file();
    if !legacy_has_db {
        return LegacyDataMigrationStatus::None;
    }
    let current_has_db = current_dir.join("state.redb").is_file();
    if current_has_db {
        LegacyDataMigrationStatus::ConflictBothExist
    } else {
        LegacyDataMigrationStatus::LegacyOnly
    }
}

/// 当且仅当旧目录存在完整数据且目标目录尚无 `state.redb` 与 `secrets` 时，将旧目录核心文件复制到新目录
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
        LegacyDataMigrationStatus::LegacyOnly => {
            if target_dir.join("secrets").exists() {
                return Err(StateError::AlreadyExists(
                    "target AA4C data directory already contains secrets; refusing to overwrite",
                ));
            }
            std::fs::create_dir_all(target_dir)?;
            for name in ["state.redb", "config.toml"] {
                let src = legacy_dir.join(name);
                if src.is_file() {
                    std::fs::copy(&src, target_dir.join(name))?;
                }
            }
            let src_secrets = legacy_dir.join("secrets");
            if src_secrets.is_dir() {
                let dst_secrets = target_dir.join("secrets");
                std::fs::create_dir_all(&dst_secrets)?;
                for entry in std::fs::read_dir(&src_secrets)? {
                    let entry = entry?;
                    if entry.file_type()?.is_file() {
                        std::fs::copy(entry.path(), dst_secrets.join(entry.file_name()))?;
                    }
                }
            }
            Ok(true)
        }
    }
}
