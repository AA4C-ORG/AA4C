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
    ShareRedemptionState, SharedFolderRecord, SpaceRecord, StateStore,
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
