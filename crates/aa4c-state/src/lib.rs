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
    FolderIndexEntry, FolderSyncMode, InstalledPluginRecord, InviteRecord, KnownRelayRecord,
    LocalIdentityRecord, MAX_ADDRESS_FAILURES, PublishedService, ReceiveMode, ReceivePolicy,
    RelaySettings, ShareRecord, SharedFolderRecord, SpaceRecord, StateStore,
};
