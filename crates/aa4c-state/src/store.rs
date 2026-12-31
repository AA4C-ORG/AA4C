//! `redb` 业务状态库（ADR 0006 / book/src/architecture/storage.md）。
//!
//! 原则：
//! - 按业务操作暴露接口，不暴露通用 `put(table, key, bytes)`；
//! - 键值带显式 `schema_version`，不依赖 Rust 结构体内存布局；
//! - 身份、联系人、吊销、信任策略、服务表使用强持久化（`Durability::Immediate`）；
//! - 地址缓存等可重建数据使用弱持久化（`Durability::Eventual`）；
//! - 升级前自动备份 `state.redb`，并在事务中完成版本迁移。

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use aa4c_id::{DeviceCert, DeviceRole, PrimaryEpoch, PublicKey, Revocation, SpaceMemberEpoch};
use redb::{Database, Durability, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::StateError;
use crate::secret::DiscoverySecret;

/// 当前状态库 schema 版本（v2 起包含 `spaces` 与 `folder_index` 表）。
pub const CURRENT_SCHEMA_VERSION: u32 = 2;

const TABLE_META: TableDefinition<&str, &str> = TableDefinition::new("meta");
const TABLE_ME: TableDefinition<&str, &[u8]> = TableDefinition::new("me");
const TABLE_CONTACTS: TableDefinition<&str, &[u8]> = TableDefinition::new("contacts");
const TABLE_DISCOVERY_SECRETS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("discovery_secrets");
const TABLE_REVOCATIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("revocations");
const TABLE_POLICY: TableDefinition<&str, &[u8]> = TableDefinition::new("policy");
const TABLE_ADDRESSES: TableDefinition<&str, &[u8]> = TableDefinition::new("addresses");
const TABLE_SERVICES: TableDefinition<&str, &[u8]> = TableDefinition::new("services");
const TABLE_SPACES: TableDefinition<&str, &[u8]> = TableDefinition::new("spaces");
const TABLE_FOLDER_INDEX: TableDefinition<&str, &[u8]> = TableDefinition::new("folder_index");

const META_KEY_SCHEMA_VERSION: &str = "schema_version";
const ME_KEY_LOCAL_IDENTITY: &str = "local_identity";
const POLICY_KEY_RECEIVE_MODE: &str = "receive_mode";
const POLICY_KEY_RELAY_SETTINGS: &str = "relay_settings";
const POLICY_KEY_KNOWN_RELAYS: &str = "known_relays";
const POLICY_KEY_INVITES: &str = "invites";
const POLICY_KEY_SHARES: &str = "shares";
const POLICY_KEY_PLUGINS: &str = "plugins";
const POLICY_KEY_FILE_TAGS: &str = "file_tags";
const POLICY_KEY_MY_DEVICES: &str = "my_devices";
const POLICY_KEY_SEND_QUEUE: &str = "send_queue";
const POLICY_KEY_SPACE_SYNC_STATUS: &str = "space_sync_status";
const POLICY_KEY_SPACE_SYNC_CHECKPOINTS: &str = "space_sync_checkpoints";

/// 地址缓存默认保留时间：7 天（S8 定案）。
pub const DEFAULT_ADDRESS_TTL_SECS: u64 = 7 * 24 * 3600;
/// 同一地址连续直连失败达到该次数即标为失效（S8 定案）。
pub const MAX_ADDRESS_FAILURES: u32 = 3;

/// 版本化记录外壳：确保每条落盘记录带显式版本号。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Versioned<T> {
    v: u32,
    data: T,
}

/// 本机已保存的身份公开状态（私钥不进 redb，见 storage.md）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalIdentityRecord {
    pub person: PublicKey,
    pub device: PublicKey,
    pub epoch_chain: Vec<PrimaryEpoch>,
    pub device_cert: DeviceCert,
    /// 身份根私钥是否已导出并离线托管。
    pub root_offline: bool,
}

/// 联系人记录（不含发现密钥字节，发现密钥单独管理并在删除时擦除）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRecord {
    pub person: PublicKey,
    pub remark: String,
    pub auto_accept: bool,
    pub allow_social_relay: bool,
    pub added_at: u64,
}

/// 信任级接收模式（ADR 0003，只能经 `trust` 命令写入状态库）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiveMode {
    ContactsOnly,
    Everyone,
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceivePolicy {
    pub mode: ReceiveMode,
    /// `Everyone` 模式的到期 Unix 秒戳（最长 10 分钟）。
    pub everyone_until: Option<u64>,
}

impl Default for ReceivePolicy {
    fn default() -> Self {
        Self {
            mode: ReceiveMode::ContactsOnly,
            everyone_until: None,
        }
    }
}

/// 开放给「我的其他设备」的本机服务（ADR 0017，默认空表）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedService {
    pub name: String,
    pub target_addr: String,
    pub max_connections: u32,
    pub max_bandwidth_mbps: u32,
}

/// 已持久化的「我的其他设备」稳定身份记录（与短期在线地址分离，重启不丢失）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedMyDevice {
    pub device_hex: String,
    pub device_fingerprint: String,
    pub name: String,
    pub platform: String,
    pub role: DeviceRole,
    pub revoked: bool,
}

/// 已确认源文件的版本指纹（相对路径、精确字节数与 BLAKE3 摘要），防重投/取件静默交付改写内容（P0-02）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFingerprint {
    pub path: String,
    pub size: u64,
    pub blake3_hex: String,
}

/// 一次性发送链接的持久化核销状态机（P0-05）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ShareRedemptionState {
    #[default]
    Available,
    Reserved,
    DeliveredPendingFinalize,
    Redeemed,
    Revoked,
}

/// 已持久化的离线待发送队列条目（仅非受限主机路径/文字可跨重启恢复，重投前需重新校验文件版本指纹与目标关系）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedQueuedSend {
    pub id: String,
    pub to: String,
    pub peer_key_hex: String,
    pub peer_device: String,
    pub relation: String,
    pub status: String,
    pub files: Vec<String>,
    #[serde(default)]
    pub host_paths: Vec<String>,
    #[serde(default)]
    pub file_fingerprints: Vec<FileFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<u64>,
}

/// 地址缓存（可重建，允许弱持久化；保留 7 天，连续失败 3 次标为失效）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressCacheEntry {
    pub device_hex: String,
    pub addr: String,
    pub kind: String,
    pub observed_at: u64,
    #[serde(default)]
    pub failed_attempts: u32,
    #[serde(default = "default_address_ttl_secs")]
    pub ttl_secs: u64,
}

fn default_address_ttl_secs() -> u64 {
    DEFAULT_ADDRESS_TTL_SECS
}

impl AddressCacheEntry {
    /// 判断地址在给定时刻是否仍有效（未超过 TTL 且未达到最大连续失败次数）。
    pub fn is_valid_at(&self, now_secs: u64) -> bool {
        let ttl = if self.ttl_secs == 0 {
            DEFAULT_ADDRESS_TTL_SECS
        } else {
            self.ttl_secs
        };
        self.failed_attempts < MAX_ADDRESS_FAILURES
            && now_secs.saturating_sub(self.observed_at) <= ttl
    }
}

/// 本机中转站信任策略（强持久化，属于 `trust` 级设置，见 relay.md / S8 定案）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RelaySettings {
    pub enabled: bool,
    pub public_addr: Option<String>,
    pub max_bandwidth_mbps: u32,
    pub max_circuits_total: u32,
    pub social_max_circuits: u32,
    pub social_max_bandwidth_mbps: u32,
    /// 显式允许使用社交中转的联系人个人公钥列表（默认空）。
    pub social_allowed_persons: Vec<PublicKey>,
    /// 显式允许使用社交中转的空间 ID 列表（默认空，S14）。
    #[serde(default)]
    pub social_allowed_spaces: Vec<String>,
}

impl Default for RelaySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            public_addr: None,
            max_bandwidth_mbps: 20,
            max_circuits_total: 32,
            social_max_circuits: 4,
            social_max_bandwidth_mbps: 20,
            social_allowed_persons: Vec::new(),
            social_allowed_spaces: Vec::new(),
        }
    }
}

/// 本机对共享文件夹的副本模式（S14 结项 #12）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FolderSyncMode {
    /// 完整副本：自动同步并保留全部文件内容（适合常开 NAS / 桌面电脑）。
    Full,
    /// 按需取回：仅同步元数据索引，用户浏览并按需拉取所需文件（适合手机 / 轻薄本）。
    OnDemand,
}

impl FolderSyncMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::OnDemand => "on_demand",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "full" => Some(Self::Full),
            "on_demand" => Some(Self::OnDemand),
            _ => None,
        }
    }
}

/// 属于某个空间的共享文件夹定义与本机同步配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedFolderRecord {
    pub folder_id: String,
    pub space_id: String,
    pub name: String,
    /// 本机同步目录路径（`OnDemand` 或未自定义时可落默认路径）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
    pub sync_mode: FolderSyncMode,
    /// 相册自动上传源目录（仅由本机单向增量上传至该共享文件夹）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub camera_upload_dir: Option<String>,
    pub created_at: u64,
}

/// 空间持久化记录（强持久化）：保存完整成员签名链与所属共享文件夹列表。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceRecord {
    pub space_id: String,
    pub chain: Vec<SpaceMemberEpoch>,
    #[serde(default)]
    pub folders: Vec<SharedFolderRecord>,
    /// 本机所属 Person 是否已主动退出该空间。
    #[serde(default)]
    pub left: bool,
    pub updated_at: u64,
}

/// 已安装 Wasm 插件持久化记录（强持久化，安装时由人确认能力，ADR 0008 / ADR 0011）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPluginRecord {
    pub id: String,
    pub name: String,
    pub version: String,
    pub wasm_filename: String,
    pub wasm_blake3: String,
    /// 嵌入 manifest 的 JSON 字符串（宿主仅信 `.wasm` 导出）。
    pub manifest_json: String,
    /// 安装时由人确认授予的语义目录槽位 -> 本机绝对目录映射。
    #[serde(default)]
    pub granted_dirs: std::collections::BTreeMap<String, String>,
    /// 安装时是否批准读取收到文件的前 64 KiB。
    #[serde(default)]
    pub grant_inspect_prefix: bool,
    pub installed_at: u64,
}

/// 共享文件夹元数据索引条目（`folder_index` 表，支持百万级规模与可重建）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderIndexEntry {
    pub space_id: String,
    pub folder_id: String,
    pub rel_path: String,
    pub size: u64,
    pub modified_at: u64,
    pub blake3_hex: String,
    pub version: u64,
    pub author_person_hex: String,
    pub author_name: String,
    /// 删除同步墓碑：对端收到后将本机文件移入「AA4C 回收站」保留 30 天。
    #[serde(default)]
    pub deleted: bool,
    /// 持有该版本完整内容的设备公钥 hex 列表（按需拉取时定位常开设备）。
    #[serde(default)]
    pub holders: Vec<String>,
}

/// 共享空间最近一次同步的分层结果记录（P1-03：区分本机调用完成与远端内容确认到达）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceSyncStatusRecord {
    pub space_id: String,
    /// `"idle"` | `"waiting_peer"` | `"partial"` | `"rejected"` | `"confirmed"`
    pub delivery_status: String,
    pub last_sync_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_confirmed_at: Option<u64>,
    #[serde(default)]
    pub unconfirmed_count: usize,
    #[serde(default)]
    pub camera_imported_count: usize,
    #[serde(default)]
    pub camera_failed_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// 共享空间按字节分页同步的持久化断点记录（P1-04：中断后从已落盘游标之后续传）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceSyncCheckpoint {
    pub space_id: String,
    pub peer_device_hex: String,
    pub snapshot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_folder_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rel_path: Option<String>,
    #[serde(default)]
    pub pages_applied: u32,
    #[serde(default)]
    pub entries_applied: u64,
    #[serde(default)]
    pub completed: bool,
    pub updated_at: u64,
}

/// 本机已知可用的自建或社交中转站记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownRelayRecord {
    pub device: PublicKey,
    pub person: PublicKey,
    pub control_addr: String,
    pub data_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_fallback_addr: Option<String>,
    pub is_social: bool,
    pub updated_at: u64,
}

/// 一次性联系人邀请链接记录（只保存口令哈希，不存明文口令）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteRecord {
    pub id: String,
    pub token_hash_hex: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub used: bool,
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_control_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_device_hex: Option<String>,
}

/// 一次性发送链接记录（只保存口令哈希，不存明文口令）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareRecord {
    pub id: String,
    pub token_hash_hex: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub used: bool,
    pub revoked: bool,
    #[serde(default)]
    pub state: ShareRedemptionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_delivery_id: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub file_fingerprints: Vec<FileFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_control_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_device_hex: Option<String>,
}

/// AA4C 本地状态库句柄（单写者 ACID）。
pub struct StateStore {
    db: Database,
    db_path: PathBuf,
}

impl fmt::Debug for StateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateStore")
            .field("db_path", &self.db_path)
            .finish()
    }
}

impl StateStore {
    /// 打开或初始化数据目录下的 `state.redb`，自动检查并执行 schema 升级（升级前自动备份）。
    pub fn open(data_dir: &Path) -> Result<Self, StateError> {
        fs::create_dir_all(data_dir)?;
        let db_path = data_dir.join("state.redb");

        if db_path.exists()
            && let Some(found) = probe_existing_schema_version(&db_path)?
        {
            if found > CURRENT_SCHEMA_VERSION {
                return Err(StateError::UnsupportedSchemaVersion {
                    found,
                    max_supported: CURRENT_SCHEMA_VERSION,
                });
            }
            if found < CURRENT_SCHEMA_VERSION {
                // 此时探测句柄已关闭，Windows 强制文件锁已释放，备份升级前原样旧库。
                let backup_path = db_path.with_extension(format!("redb.bak-v{found}"));
                copy_file_with_parent(&db_path, &backup_path)?;
            }
        }

        let db = Database::create(&db_path).map_err(|e| StateError::Database(e.to_string()))?;
        let mut store = Self { db, db_path };
        store.ensure_tables_and_stamp_version()?;
        Ok(store)
    }

    pub fn schema_version(&self) -> Result<u32, StateError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| StateError::Database(e.to_string()))?;
        let table = rtx
            .open_table(TABLE_META)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let Some(raw) = table
            .get(META_KEY_SCHEMA_VERSION)
            .map_err(|e| StateError::Database(e.to_string()))?
        else {
            return Ok(0);
        };
        raw.value()
            .parse::<u32>()
            .map_err(|e| StateError::InvalidData(format!("bad schema_version: {e}")))
    }

    /// 在未持有打开的 `StateStore` 时备份 `state.redb` 到指定路径（跨平台兼容 Windows 强制文件锁）。
    pub fn backup_file(data_dir: &Path, dest: &Path) -> Result<(), StateError> {
        let db_path = data_dir.join("state.redb");
        copy_file_with_parent(&db_path, dest)
    }

    /// 压缩空闲页，回收大量删除后的空间（ADR 0006）。
    pub fn compact(&mut self) -> Result<bool, StateError> {
        self.db
            .compact()
            .map_err(|e| StateError::Database(e.to_string()))
    }

    /// 返回当前 `state.redb` 文件磁盘体积（字节），用于观测存储膨胀与 `compact()` 效果。
    pub fn db_file_size(&self) -> Result<u64, StateError> {
        Ok(fs::metadata(&self.db_path)?.len())
    }

    /// 保存本机公开身份信息（强持久化）。
    pub fn save_local_identity(&self, record: &LocalIdentityRecord) -> Result<(), StateError> {
        let encoded = encode_versioned(record)?;
        let wtx = self.begin_immediate_write()?;
        {
            let mut table = wtx
                .open_table(TABLE_ME)
                .map_err(|e| StateError::Database(e.to_string()))?;
            table
                .insert(ME_KEY_LOCAL_IDENTITY, encoded.as_slice())
                .map_err(|e| StateError::Database(e.to_string()))?;
        }
        commit_tx(wtx)
    }

    /// 单笔强持久化事务原子提交身份切换（3.1 P0）：
    /// 同时写入新本地身份、同步的吊销列表、联系人及其发现密钥、以及「我的设备」列表；
    /// 任一子项失败整笔事务自动回滚，杜绝半切换造成内存与磁盘分裂。
    pub fn commit_identity_transition(
        &self,
        record: &LocalIdentityRecord,
        revocations: &[Revocation],
        contacts: &[(ContactRecord, DiscoverySecret)],
        my_devices: &[PersistedMyDevice],
    ) -> Result<(), StateError> {
        let encoded_id = encode_versioned(record)?;
        let encoded_devices = encode_versioned(&my_devices)?;
        let mut encoded_revs = Vec::with_capacity(revocations.len());
        for rev in revocations {
            let key = format!("{}:{}", rev.person.to_hex(), rev.target_device.to_hex());
            encoded_revs.push((key, encode_versioned(rev)?));
        }
        let mut encoded_contacts = Vec::with_capacity(contacts.len());
        for (contact, secret) in contacts {
            let key = contact.person.to_hex();
            encoded_contacts.push((key, encode_versioned(contact)?, secret.expose_bytes()));
        }

        let wtx = self.begin_immediate_write()?;
        {
            let mut me_table = wtx
                .open_table(TABLE_ME)
                .map_err(|e| StateError::Database(e.to_string()))?;
            me_table
                .insert(ME_KEY_LOCAL_IDENTITY, encoded_id.as_slice())
                .map_err(|e| StateError::Database(e.to_string()))?;

            let mut rev_table = wtx
                .open_table(TABLE_REVOCATIONS)
                .map_err(|e| StateError::Database(e.to_string()))?;
            for (key, bytes) in &encoded_revs {
                rev_table
                    .insert(key.as_str(), bytes.as_slice())
                    .map_err(|e| StateError::Database(e.to_string()))?;
            }

            let mut contacts_table = wtx
                .open_table(TABLE_CONTACTS)
                .map_err(|e| StateError::Database(e.to_string()))?;
            let mut secrets_table = wtx
                .open_table(TABLE_DISCOVERY_SECRETS)
                .map_err(|e| StateError::Database(e.to_string()))?;
            for (key, bytes, sec_bytes) in &encoded_contacts {
                contacts_table
                    .insert(key.as_str(), bytes.as_slice())
                    .map_err(|e| StateError::Database(e.to_string()))?;
                secrets_table
                    .insert(key.as_str(), sec_bytes.as_slice())
                    .map_err(|e| StateError::Database(e.to_string()))?;
            }

            let mut policy_table = wtx
                .open_table(TABLE_POLICY)
                .map_err(|e| StateError::Database(e.to_string()))?;
            policy_table
                .insert(POLICY_KEY_MY_DEVICES, encoded_devices.as_slice())
                .map_err(|e| StateError::Database(e.to_string()))?;
        }
        commit_tx(wtx)
    }

    pub fn load_local_identity(&self) -> Result<Option<LocalIdentityRecord>, StateError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| StateError::Database(e.to_string()))?;
        let table = rtx
            .open_table(TABLE_ME)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let Some(val) = table
            .get(ME_KEY_LOCAL_IDENTITY)
            .map_err(|e| StateError::Database(e.to_string()))?
        else {
            return Ok(None);
        };
        decode_versioned(val.value()).map(Some)
    }

    /// 添加或更新联系人及其发现密钥（强持久化，单事务原子写入）。
    pub fn accept_contact(
        &self,
        contact: &ContactRecord,
        discovery_secret: &DiscoverySecret,
    ) -> Result<(), StateError> {
        let key = contact.person.to_hex();
        let encoded = encode_versioned(contact)?;
        let wtx = self.begin_immediate_write()?;
        {
            let mut contacts = wtx
                .open_table(TABLE_CONTACTS)
                .map_err(|e| StateError::Database(e.to_string()))?;
            contacts
                .insert(key.as_str(), encoded.as_slice())
                .map_err(|e| StateError::Database(e.to_string()))?;

            let mut secrets = wtx
                .open_table(TABLE_DISCOVERY_SECRETS)
                .map_err(|e| StateError::Database(e.to_string()))?;
            secrets
                .insert(key.as_str(), discovery_secret.expose_bytes().as_slice())
                .map_err(|e| StateError::Database(e.to_string()))?;
        }
        commit_tx(wtx)
    }

    pub fn list_contacts(&self) -> Result<Vec<ContactRecord>, StateError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| StateError::Database(e.to_string()))?;
        let table = rtx
            .open_table(TABLE_CONTACTS)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for item in table
            .iter()
            .map_err(|e| StateError::Database(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| StateError::Database(e.to_string()))?;
            out.push(decode_versioned(val.value())?);
        }
        Ok(out)
    }

    /// 取出当前全部有效联系人的发现密钥（供信标解密使用；返回值离开作用域自动 zeroize）。
    pub fn list_contact_discovery_secrets(
        &self,
    ) -> Result<Vec<(PublicKey, DiscoverySecret)>, StateError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| StateError::Database(e.to_string()))?;
        let table = rtx
            .open_table(TABLE_DISCOVERY_SECRETS)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for item in table
            .iter()
            .map_err(|e| StateError::Database(e.to_string()))?
        {
            let (k, v) = item.map_err(|e| StateError::Database(e.to_string()))?;
            let person = PublicKey::from_hex(k.value())
                .map_err(|e| StateError::InvalidData(format!("contact pubkey: {e}")))?;
            let bytes: [u8; 32] = v.value().try_into().map_err(|_| {
                StateError::InvalidData("invalid discovery secret length".to_string())
            })?;
            out.push((person, DiscoverySecret::from_bytes(bytes)));
        }
        Ok(out)
    }

    /// 删除联系人并彻底移除其发现密钥（强持久化，先覆写全零再删除条目，落实 #7）。
    pub fn remove_contact(&self, person: &PublicKey) -> Result<bool, StateError> {
        let key = person.to_hex();
        let mut existed = false;
        let wtx = self.begin_immediate_write()?;
        {
            let mut contacts = wtx
                .open_table(TABLE_CONTACTS)
                .map_err(|e| StateError::Database(e.to_string()))?;
            if contacts
                .remove(key.as_str())
                .map_err(|e| StateError::Database(e.to_string()))?
                .is_some()
            {
                existed = true;
            }

            let mut secrets = wtx
                .open_table(TABLE_DISCOVERY_SECRETS)
                .map_err(|e| StateError::Database(e.to_string()))?;
            if let Some(old) = secrets
                .remove(key.as_str())
                .map_err(|e| StateError::Database(e.to_string()))?
            {
                let mut copy = old.value().to_vec();
                copy.zeroize();
            }
        }
        commit_tx(wtx)?;
        Ok(existed)
    }

    /// 记录一条已验签的设备吊销（强持久化，不可撤回）。
    pub fn record_revocation(&self, revocation: &Revocation) -> Result<(), StateError> {
        let key = format!(
            "{}:{}",
            revocation.person.to_hex(),
            revocation.target_device.to_hex()
        );
        let encoded = encode_versioned(revocation)?;
        let wtx = self.begin_immediate_write()?;
        {
            let mut table = wtx
                .open_table(TABLE_REVOCATIONS)
                .map_err(|e| StateError::Database(e.to_string()))?;
            table
                .insert(key.as_str(), encoded.as_slice())
                .map_err(|e| StateError::Database(e.to_string()))?;
        }
        commit_tx(wtx)
    }

    pub fn list_revocations_for(&self, person: &PublicKey) -> Result<Vec<Revocation>, StateError> {
        let prefix = format!("{}:", person.to_hex());
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| StateError::Database(e.to_string()))?;
        let table = rtx
            .open_table(TABLE_REVOCATIONS)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for item in table
            .iter()
            .map_err(|e| StateError::Database(e.to_string()))?
        {
            let (k, v) = item.map_err(|e| StateError::Database(e.to_string()))?;
            if k.value().starts_with(&prefix) {
                out.push(decode_versioned(v.value())?);
            }
        }
        Ok(out)
    }

    /// 设置信任级接收模式（强持久化）。
    pub fn set_receive_policy(&self, policy: &ReceivePolicy) -> Result<(), StateError> {
        let encoded = encode_versioned(policy)?;
        let wtx = self.begin_immediate_write()?;
        {
            let mut table = wtx
                .open_table(TABLE_POLICY)
                .map_err(|e| StateError::Database(e.to_string()))?;
            table
                .insert(POLICY_KEY_RECEIVE_MODE, encoded.as_slice())
                .map_err(|e| StateError::Database(e.to_string()))?;
        }
        commit_tx(wtx)
    }

    pub fn receive_policy(&self) -> Result<ReceivePolicy, StateError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| StateError::Database(e.to_string()))?;
        let table = rtx
            .open_table(TABLE_POLICY)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let Some(val) = table
            .get(POLICY_KEY_RECEIVE_MODE)
            .map_err(|e| StateError::Database(e.to_string()))?
        else {
            return Ok(ReceivePolicy::default());
        };
        decode_versioned(val.value())
    }

    /// 开放本机服务（强持久化）。
    pub fn publish_service(&self, service: &PublishedService) -> Result<(), StateError> {
        let encoded = encode_versioned(service)?;
        let wtx = self.begin_immediate_write()?;
        {
            let mut table = wtx
                .open_table(TABLE_SERVICES)
                .map_err(|e| StateError::Database(e.to_string()))?;
            table
                .insert(service.name.as_str(), encoded.as_slice())
                .map_err(|e| StateError::Database(e.to_string()))?;
        }
        commit_tx(wtx)
    }

    pub fn unpublish_service(&self, name: &str) -> Result<bool, StateError> {
        let wtx = self.begin_immediate_write()?;
        let removed = {
            let mut table = wtx
                .open_table(TABLE_SERVICES)
                .map_err(|e| StateError::Database(e.to_string()))?;
            table
                .remove(name)
                .map_err(|e| StateError::Database(e.to_string()))?
                .is_some()
        };
        commit_tx(wtx)?;
        Ok(removed)
    }

    pub fn list_services(&self) -> Result<Vec<PublishedService>, StateError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| StateError::Database(e.to_string()))?;
        let table = rtx
            .open_table(TABLE_SERVICES)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for item in table
            .iter()
            .map_err(|e| StateError::Database(e.to_string()))?
        {
            let (_, v) = item.map_err(|e| StateError::Database(e.to_string()))?;
            out.push(decode_versioned(v.value())?);
        }
        Ok(out)
    }

    /// 写入设备地址缓存（可重建数据，允许 `Durability::Eventual`）。
    pub fn put_address_cache(&self, entry: &AddressCacheEntry) -> Result<(), StateError> {
        let key = format!("{}|{}", entry.device_hex, entry.addr);
        let encoded = encode_versioned(entry)?;
        let mut wtx = self
            .db
            .begin_write()
            .map_err(|e| StateError::Database(e.to_string()))?;
        wtx.set_durability(Durability::Eventual);
        {
            let mut table = wtx
                .open_table(TABLE_ADDRESSES)
                .map_err(|e| StateError::Database(e.to_string()))?;
            table
                .insert(key.as_str(), encoded.as_slice())
                .map_err(|e| StateError::Database(e.to_string()))?;
        }
        commit_tx(wtx)
    }

    pub fn list_address_cache(&self) -> Result<Vec<AddressCacheEntry>, StateError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| StateError::Database(e.to_string()))?;
        let table = rtx
            .open_table(TABLE_ADDRESSES)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for item in table
            .iter()
            .map_err(|e| StateError::Database(e.to_string()))?
        {
            let (_, v) = item.map_err(|e| StateError::Database(e.to_string()))?;
            out.push(decode_versioned(v.value())?);
        }
        Ok(out)
    }

    /// 按设备查询当前仍未过期且未达失败上限的地址缓存（按观测时间倒序）。
    pub fn list_valid_addresses_for(
        &self,
        device_hex: &str,
        now_secs: u64,
    ) -> Result<Vec<AddressCacheEntry>, StateError> {
        let mut out: Vec<AddressCacheEntry> = self
            .list_address_cache()?
            .into_iter()
            .filter(|e| e.device_hex == device_hex && e.is_valid_at(now_secs))
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.observed_at));
        Ok(out)
    }

    /// 记录指定设备地址直连失败一次（连续 3 次自动标为失效）。
    pub fn record_address_failure(&self, device_hex: &str, addr: &str) -> Result<u32, StateError> {
        let key = format!("{device_hex}|{addr}");
        let mut wtx = self
            .db
            .begin_write()
            .map_err(|e| StateError::Database(e.to_string()))?;
        wtx.set_durability(Durability::Eventual);
        let next_failures = {
            let mut table = wtx
                .open_table(TABLE_ADDRESSES)
                .map_err(|e| StateError::Database(e.to_string()))?;
            let existing = table
                .get(key.as_str())
                .map_err(|e| StateError::Database(e.to_string()))?
                .map(|v| decode_versioned::<AddressCacheEntry>(v.value()))
                .transpose()?;
            if let Some(mut entry) = existing {
                entry.failed_attempts = entry.failed_attempts.saturating_add(1);
                let encoded = encode_versioned(&entry)?;
                table
                    .insert(key.as_str(), encoded.as_slice())
                    .map_err(|e| StateError::Database(e.to_string()))?;
                entry.failed_attempts
            } else {
                0
            }
        };
        commit_tx(wtx)?;
        Ok(next_failures)
    }

    /// 记录指定设备地址连接成功，重置失败计数并刷新观测时间。
    pub fn record_address_success(
        &self,
        device_hex: &str,
        addr: &str,
        kind: &str,
        observed_at: u64,
    ) -> Result<(), StateError> {
        self.put_address_cache(&AddressCacheEntry {
            device_hex: device_hex.to_string(),
            addr: addr.to_string(),
            kind: kind.to_string(),
            observed_at,
            failed_attempts: 0,
            ttl_secs: DEFAULT_ADDRESS_TTL_SECS,
        })
    }

    /// 读取本机中转站信任策略。
    pub fn relay_settings(&self) -> Result<RelaySettings, StateError> {
        self.load_policy_json(POLICY_KEY_RELAY_SETTINGS)
            .map(|opt| opt.unwrap_or_default())
    }

    /// 保存本机中转站信任策略（强持久化）。
    pub fn set_relay_settings(&self, settings: &RelaySettings) -> Result<(), StateError> {
        self.save_policy_json(POLICY_KEY_RELAY_SETTINGS, settings)
    }

    /// 读取已知中转站列表。
    pub fn list_known_relays(&self) -> Result<Vec<KnownRelayRecord>, StateError> {
        self.load_policy_json(POLICY_KEY_KNOWN_RELAYS)
            .map(|opt| opt.unwrap_or_default())
    }

    /// 写入或更新一台已知中转站（按设备公钥去重）。
    pub fn upsert_known_relay(&self, relay: &KnownRelayRecord) -> Result<(), StateError> {
        let mut all = self.list_known_relays()?;
        all.retain(|r| r.device != relay.device);
        all.push(relay.clone());
        self.save_policy_json(POLICY_KEY_KNOWN_RELAYS, &all)
    }

    /// 读取全部邀请记录。
    pub fn list_invites(&self) -> Result<Vec<InviteRecord>, StateError> {
        self.load_policy_json(POLICY_KEY_INVITES)
            .map(|opt| opt.unwrap_or_default())
    }

    /// 保存全部邀请记录（强持久化）。
    pub fn save_invites(&self, invites: &[InviteRecord]) -> Result<(), StateError> {
        self.save_policy_json(POLICY_KEY_INVITES, &invites)
    }

    /// 读取全部一次性发送链接记录。
    pub fn list_shares(&self) -> Result<Vec<ShareRecord>, StateError> {
        self.load_policy_json(POLICY_KEY_SHARES)
            .map(|opt| opt.unwrap_or_default())
    }

    /// 保存全部一次性发送链接记录（强持久化）。
    pub fn save_shares(&self, shares: &[ShareRecord]) -> Result<(), StateError> {
        self.save_policy_json(POLICY_KEY_SHARES, &shares)
    }

    /// 存储层单事务条件预留一次性发送链接（3.2 P0）：
    /// 仅当记录严格处于 `Available`、未 `used`、未 `revoked` 且未过期时原子转为 `Reserved` 并记录本次 `delivery_id`。
    pub fn try_reserve_share(
        &self,
        token_hash_hex: &str,
        delivery_id: &str,
        now: u64,
    ) -> Result<Option<ShareRecord>, StateError> {
        let wtx = self.begin_immediate_write()?;
        let mut table = wtx
            .open_table(TABLE_POLICY)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let mut list: Vec<ShareRecord> = match table
            .get(POLICY_KEY_SHARES)
            .map_err(|e| StateError::Database(e.to_string()))?
        {
            Some(val) => decode_versioned(val.value())?,
            None => Vec::new(),
        };

        let mut reserved: Option<ShareRecord> = None;
        for rec in &mut list {
            if rec.token_hash_hex == token_hash_hex
                && !rec.used
                && !rec.revoked
                && rec.state == ShareRedemptionState::Available
                && rec.expires_at > now
            {
                rec.state = ShareRedemptionState::Reserved;
                rec.last_delivery_id = Some(delivery_id.to_string());
                reserved = Some(rec.clone());
                break;
            }
        }
        if reserved.is_some() {
            let encoded = encode_versioned(&list)?;
            table
                .insert(POLICY_KEY_SHARES, encoded.as_slice())
                .map_err(|e| StateError::Database(e.to_string()))?;
            drop(table);
            commit_tx(wtx)?;
        }
        Ok(reserved)
    }

    /// 单事务将一次性链接正式核销为 `Redeemed`。
    pub fn finalize_share_redeemed(
        &self,
        share_id: &str,
        delivery_id: &str,
    ) -> Result<bool, StateError> {
        let wtx = self.begin_immediate_write()?;
        let mut table = wtx
            .open_table(TABLE_POLICY)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let mut list: Vec<ShareRecord> = match table
            .get(POLICY_KEY_SHARES)
            .map_err(|e| StateError::Database(e.to_string()))?
        {
            Some(val) => decode_versioned(val.value())?,
            None => return Ok(false),
        };
        let mut updated = false;
        for rec in &mut list {
            if rec.id == share_id {
                rec.used = true;
                rec.state = ShareRedemptionState::Redeemed;
                rec.last_delivery_id = Some(delivery_id.to_string());
                updated = true;
                break;
            }
        }
        if updated {
            let encoded = encode_versioned(&list)?;
            table
                .insert(POLICY_KEY_SHARES, encoded.as_slice())
                .map_err(|e| StateError::Database(e.to_string()))?;
            drop(table);
            commit_tx(wtx)?;
        }
        Ok(updated)
    }

    /// 单事务将已预留但确定未完成交付的一次性链接安全回退为 `Available`（仅匹配同一次 `delivery_id` 且未核销/未撤销）。
    pub fn rollback_share_reservation(
        &self,
        share_id: &str,
        delivery_id: &str,
    ) -> Result<bool, StateError> {
        let wtx = self.begin_immediate_write()?;
        let mut table = wtx
            .open_table(TABLE_POLICY)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let mut list: Vec<ShareRecord> = match table
            .get(POLICY_KEY_SHARES)
            .map_err(|e| StateError::Database(e.to_string()))?
        {
            Some(val) => decode_versioned(val.value())?,
            None => return Ok(false),
        };
        let mut rolled_back = false;
        for rec in &mut list {
            if rec.id == share_id
                && !rec.used
                && !rec.revoked
                && rec.state == ShareRedemptionState::Reserved
                && rec.last_delivery_id.as_deref() == Some(delivery_id)
            {
                rec.state = ShareRedemptionState::Available;
                rec.last_delivery_id = None;
                rolled_back = true;
                break;
            }
        }
        if rolled_back {
            let encoded = encode_versioned(&list)?;
            table
                .insert(POLICY_KEY_SHARES, encoded.as_slice())
                .map_err(|e| StateError::Database(e.to_string()))?;
            drop(table);
            commit_tx(wtx)?;
        }
        Ok(rolled_back)
    }

    /// 启动恢复扫描（3.2 P0）：将上次进程崩溃或核销写盘失败遗留在磁盘上的 `Reserved` 记录隔离为
    /// `DeliveredPendingFinalize`（「结果未知，需核对」），绝不允许重启后再次自动交付。
    pub fn reconcile_shares_on_startup(&self) -> Result<Vec<String>, StateError> {
        let wtx = self.begin_immediate_write()?;
        let mut table = wtx
            .open_table(TABLE_POLICY)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let mut list: Vec<ShareRecord> = match table
            .get(POLICY_KEY_SHARES)
            .map_err(|e| StateError::Database(e.to_string()))?
        {
            Some(val) => decode_versioned(val.value())?,
            None => return Ok(Vec::new()),
        };
        let mut quarantined = Vec::new();
        for rec in &mut list {
            if rec.state == ShareRedemptionState::Reserved {
                rec.used = true;
                rec.state = ShareRedemptionState::DeliveredPendingFinalize;
                quarantined.push(rec.id.clone());
            }
        }
        if !quarantined.is_empty() {
            let encoded = encode_versioned(&list)?;
            table
                .insert(POLICY_KEY_SHARES, encoded.as_slice())
                .map_err(|e| StateError::Database(e.to_string()))?;
            drop(table);
            commit_tx(wtx)?;
        }
        Ok(quarantined)
    }

    /// 读取全部已安装插件记录。
    pub fn list_plugins(&self) -> Result<Vec<InstalledPluginRecord>, StateError> {
        self.load_policy_json(POLICY_KEY_PLUGINS)
            .map(|opt| opt.unwrap_or_default())
    }

    /// 保存全部已安装插件记录（强持久化）。
    pub fn save_plugins(&self, plugins: &[InstalledPluginRecord]) -> Result<(), StateError> {
        self.save_policy_json(POLICY_KEY_PLUGINS, &plugins)
    }

    /// 读取已持久化的「我的其他设备」名单。
    pub fn list_my_devices(&self) -> Result<Vec<PersistedMyDevice>, StateError> {
        self.load_policy_json(POLICY_KEY_MY_DEVICES)
            .map(|opt| opt.unwrap_or_default())
    }

    /// 保存「我的其他设备」名单（强持久化）。
    pub fn save_my_devices(&self, devices: &[PersistedMyDevice]) -> Result<(), StateError> {
        self.save_policy_json(POLICY_KEY_MY_DEVICES, &devices)
    }

    /// 读取已持久化的待发送队列。
    pub fn list_send_queue(&self) -> Result<Vec<PersistedQueuedSend>, StateError> {
        self.load_policy_json(POLICY_KEY_SEND_QUEUE)
            .map(|opt| opt.unwrap_or_default())
    }

    /// 保存待发送队列（强持久化）。
    pub fn save_send_queue(&self, items: &[PersistedQueuedSend]) -> Result<(), StateError> {
        self.save_policy_json(POLICY_KEY_SEND_QUEUE, &items)
    }

    /// 读取插件打标的文件标签表（`file_path -> tags`）。
    pub fn list_file_tags(
        &self,
    ) -> Result<std::collections::BTreeMap<String, Vec<String>>, StateError> {
        self.load_policy_json(POLICY_KEY_FILE_TAGS)
            .map(|opt| opt.unwrap_or_default())
    }

    /// 保存文件标签表（强持久化）。
    pub fn save_file_tags(
        &self,
        tags: &std::collections::BTreeMap<String, Vec<String>>,
    ) -> Result<(), StateError> {
        self.save_policy_json(POLICY_KEY_FILE_TAGS, &tags)
    }

    /// 保存或更新一个空间记录（强持久化 `Durability::Immediate`，ADR 0006）。
    pub fn save_space(&self, space: &SpaceRecord) -> Result<(), StateError> {
        let encoded = encode_versioned(space)?;
        let wtx = self.begin_immediate_write()?;
        {
            let mut table = wtx
                .open_table(TABLE_SPACES)
                .map_err(|e| StateError::Database(e.to_string()))?;
            table
                .insert(space.space_id.as_str(), encoded.as_slice())
                .map_err(|e| StateError::Database(e.to_string()))?;
        }
        commit_tx(wtx)
    }

    /// 读取指定空间。
    pub fn get_space(&self, space_id: &str) -> Result<Option<SpaceRecord>, StateError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| StateError::Database(e.to_string()))?;
        let table = rtx
            .open_table(TABLE_SPACES)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let Some(val) = table
            .get(space_id)
            .map_err(|e| StateError::Database(e.to_string()))?
        else {
            return Ok(None);
        };
        decode_versioned(val.value()).map(Some)
    }

    /// 列出全部空间记录（按 `space_id` 排序）。
    pub fn list_spaces(&self) -> Result<Vec<SpaceRecord>, StateError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| StateError::Database(e.to_string()))?;
        let table = rtx
            .open_table(TABLE_SPACES)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for item in table
            .iter()
            .map_err(|e| StateError::Database(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| StateError::Database(e.to_string()))?;
            out.push(decode_versioned(val.value())?);
        }
        Ok(out)
    }

    /// 删除指定空间及其全部 `folder_index` 条目（强持久化）。
    pub fn delete_space(&self, space_id: &str) -> Result<bool, StateError> {
        let prefix = format!("{space_id}\0");
        let end = format!("{space_id}\x01");
        let wtx = self.begin_immediate_write()?;
        let existed = {
            let mut spaces = wtx
                .open_table(TABLE_SPACES)
                .map_err(|e| StateError::Database(e.to_string()))?;
            let removed = spaces
                .remove(space_id)
                .map_err(|e| StateError::Database(e.to_string()))?
                .is_some();

            let mut idx = wtx
                .open_table(TABLE_FOLDER_INDEX)
                .map_err(|e| StateError::Database(e.to_string()))?;
            let keys: Vec<String> = {
                let range = idx
                    .range(prefix.as_str()..end.as_str())
                    .map_err(|e| StateError::Database(e.to_string()))?;
                let mut collected = Vec::new();
                for item in range {
                    let (k, _) = item.map_err(|e| StateError::Database(e.to_string()))?;
                    collected.push(k.value().to_string());
                }
                collected
            };
            for k in keys {
                idx.remove(k.as_str())
                    .map_err(|e| StateError::Database(e.to_string()))?;
            }
            removed
        };
        commit_tx(wtx)?;
        Ok(existed)
    }

    /// 写入或更新单条共享文件夹索引条目（可重建索引，使用弱持久化以降低磁盘放大）。
    pub fn upsert_folder_index_entry(&self, entry: &FolderIndexEntry) -> Result<(), StateError> {
        self.upsert_folder_index_batch(std::slice::from_ref(entry))
    }

    /// 批量写入或更新共享文件夹索引条目（单事务提交，满足百万级 `folder_index` 吞吐要求）。
    pub fn upsert_folder_index_batch(
        &self,
        entries: &[FolderIndexEntry],
    ) -> Result<(), StateError> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut wtx = self
            .db
            .begin_write()
            .map_err(|e| StateError::Database(e.to_string()))?;
        wtx.set_durability(Durability::Eventual);
        {
            let mut table = wtx
                .open_table(TABLE_FOLDER_INDEX)
                .map_err(|e| StateError::Database(e.to_string()))?;
            for entry in entries {
                let key = folder_index_key(&entry.space_id, &entry.folder_id, &entry.rel_path);
                let encoded = encode_versioned(entry)?;
                table
                    .insert(key.as_str(), encoded.as_slice())
                    .map_err(|e| StateError::Database(e.to_string()))?;
            }
        }
        commit_tx(wtx)
    }

    /// 读取单条共享文件夹索引条目。
    pub fn get_folder_index_entry(
        &self,
        space_id: &str,
        folder_id: &str,
        rel_path: &str,
    ) -> Result<Option<FolderIndexEntry>, StateError> {
        let key = folder_index_key(space_id, folder_id, rel_path);
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| StateError::Database(e.to_string()))?;
        let table = rtx
            .open_table(TABLE_FOLDER_INDEX)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let Some(val) = table
            .get(key.as_str())
            .map_err(|e| StateError::Database(e.to_string()))?
        else {
            return Ok(None);
        };
        decode_versioned(val.value()).map(Some)
    }

    /// 按空间和文件夹范围扫描条目（可选路径前缀与数量上限，O(log N + K)）。
    pub fn list_folder_index(
        &self,
        space_id: &str,
        folder_id: &str,
        rel_prefix: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<FolderIndexEntry>, StateError> {
        let start = match rel_prefix {
            Some(p) if !p.is_empty() => format!("{space_id}\0{folder_id}\0{p}"),
            _ => format!("{space_id}\0{folder_id}\0"),
        };
        let end = match rel_prefix {
            Some(p) if !p.is_empty() => format!("{space_id}\0{folder_id}\0{p}\u{10FFFF}"),
            _ => format!("{space_id}\0{folder_id}\x01"),
        };
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| StateError::Database(e.to_string()))?;
        let table = rtx
            .open_table(TABLE_FOLDER_INDEX)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for item in table
            .range(start.as_str()..end.as_str())
            .map_err(|e| StateError::Database(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| StateError::Database(e.to_string()))?;
            out.push(decode_versioned(val.value())?);
            if let Some(max) = limit
                && out.len() >= max
            {
                break;
            }
        }
        Ok(out)
    }

    /// 批量物理删除指定索引键（用于回收站超期清理与百万级压测验证）。
    pub fn delete_folder_index_batch(
        &self,
        keys: &[(&str, &str, &str)],
    ) -> Result<usize, StateError> {
        if keys.is_empty() {
            return Ok(0);
        }
        let mut wtx = self
            .db
            .begin_write()
            .map_err(|e| StateError::Database(e.to_string()))?;
        wtx.set_durability(Durability::Eventual);
        let mut removed = 0usize;
        {
            let mut table = wtx
                .open_table(TABLE_FOLDER_INDEX)
                .map_err(|e| StateError::Database(e.to_string()))?;
            for (space_id, folder_id, rel_path) in keys {
                let key = folder_index_key(space_id, folder_id, rel_path);
                if table
                    .remove(key.as_str())
                    .map_err(|e| StateError::Database(e.to_string()))?
                    .is_some()
                {
                    removed += 1;
                }
            }
        }
        commit_tx(wtx)?;
        Ok(removed)
    }

    /// 返回当前 `folder_index` 表总条目数。
    pub fn count_folder_index(&self) -> Result<u64, StateError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| StateError::Database(e.to_string()))?;
        let table = rtx
            .open_table(TABLE_FOLDER_INDEX)
            .map_err(|e| StateError::Database(e.to_string()))?;
        table.len().map_err(|e| StateError::Database(e.to_string()))
    }

    fn load_policy_json<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
    ) -> Result<Option<T>, StateError> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| StateError::Database(e.to_string()))?;
        let table = rtx
            .open_table(TABLE_POLICY)
            .map_err(|e| StateError::Database(e.to_string()))?;
        let Some(val) = table
            .get(key)
            .map_err(|e| StateError::Database(e.to_string()))?
        else {
            return Ok(None);
        };
        decode_versioned(val.value()).map(Some)
    }

    fn save_policy_json<T: Serialize>(&self, key: &str, value: &T) -> Result<(), StateError> {
        let encoded = encode_versioned(value)?;
        let wtx = self.begin_immediate_write()?;
        {
            let mut table = wtx
                .open_table(TABLE_POLICY)
                .map_err(|e| StateError::Database(e.to_string()))?;
            table
                .insert(key, encoded.as_slice())
                .map_err(|e| StateError::Database(e.to_string()))?;
        }
        commit_tx(wtx)
    }

    /// 读取各共享空间最近一次分层同步状态（P1-03）。
    pub fn list_space_sync_statuses(
        &self,
    ) -> Result<std::collections::BTreeMap<String, SpaceSyncStatusRecord>, StateError> {
        Ok(self
            .load_policy_json(POLICY_KEY_SPACE_SYNC_STATUS)?
            .unwrap_or_default())
    }

    /// 持久化指定共享空间的最近分层同步状态（P1-03）。
    pub fn upsert_space_sync_status(
        &self,
        record: &SpaceSyncStatusRecord,
    ) -> Result<(), StateError> {
        let mut map = self.list_space_sync_statuses()?;
        map.insert(record.space_id.clone(), record.clone());
        self.save_policy_json(POLICY_KEY_SPACE_SYNC_STATUS, &map)
    }

    /// 读取 `(space_id, peer_device_hex)` 对应的分页同步断点（P1-04）。
    pub fn get_space_sync_checkpoint(
        &self,
        space_id: &str,
        peer_device_hex: &str,
    ) -> Result<Option<SpaceSyncCheckpoint>, StateError> {
        let map: std::collections::BTreeMap<String, SpaceSyncCheckpoint> = self
            .load_policy_json(POLICY_KEY_SPACE_SYNC_CHECKPOINTS)?
            .unwrap_or_default();
        Ok(map.get(&format!("{space_id}:{peer_device_hex}")).cloned())
    }

    /// 持久化 `(space_id, peer_device_hex)` 对应的分页同步断点（P1-04）。
    pub fn save_space_sync_checkpoint(
        &self,
        checkpoint: &SpaceSyncCheckpoint,
    ) -> Result<(), StateError> {
        let mut map: std::collections::BTreeMap<String, SpaceSyncCheckpoint> = self
            .load_policy_json(POLICY_KEY_SPACE_SYNC_CHECKPOINTS)?
            .unwrap_or_default();
        map.insert(
            format!("{}:{}", checkpoint.space_id, checkpoint.peer_device_hex),
            checkpoint.clone(),
        );
        self.save_policy_json(POLICY_KEY_SPACE_SYNC_CHECKPOINTS, &map)
    }

    /// 清除指定空间与对端的分页同步断点（例如完成同步或被移出空间后）。
    pub fn clear_space_sync_checkpoint(
        &self,
        space_id: &str,
        peer_device_hex: &str,
    ) -> Result<(), StateError> {
        let mut map: std::collections::BTreeMap<String, SpaceSyncCheckpoint> = self
            .load_policy_json(POLICY_KEY_SPACE_SYNC_CHECKPOINTS)?
            .unwrap_or_default();
        if map
            .remove(&format!("{space_id}:{peer_device_hex}"))
            .is_some()
        {
            self.save_policy_json(POLICY_KEY_SPACE_SYNC_CHECKPOINTS, &map)?;
        }
        Ok(())
    }

    /// 用于验证升级路径：写入一个旧 schema 版本号（测试及未来迁移用）。
    pub fn set_schema_version_for_migration_test(&self, version: u32) -> Result<(), StateError> {
        let wtx = self.begin_immediate_write()?;
        {
            let mut meta = wtx
                .open_table(TABLE_META)
                .map_err(|e| StateError::Database(e.to_string()))?;
            let text = version.to_string();
            meta.insert(META_KEY_SCHEMA_VERSION, text.as_str())
                .map_err(|e| StateError::Database(e.to_string()))?;
        }
        commit_tx(wtx)
    }

    fn begin_immediate_write(&self) -> Result<redb::WriteTransaction, StateError> {
        let mut wtx = self
            .db
            .begin_write()
            .map_err(|e| StateError::Database(e.to_string()))?;
        wtx.set_durability(Durability::Immediate);
        Ok(wtx)
    }

    fn ensure_tables_and_stamp_version(&mut self) -> Result<(), StateError> {
        let init_tx = self.begin_immediate_write()?;
        {
            let mut meta = init_tx
                .open_table(TABLE_META)
                .map_err(|e| StateError::Database(e.to_string()))?;
            let needs_stamp = match meta
                .get(META_KEY_SCHEMA_VERSION)
                .map_err(|e| StateError::Database(e.to_string()))?
            {
                None => true,
                Some(raw) => {
                    let found = raw
                        .value()
                        .parse::<u32>()
                        .map_err(|e| StateError::InvalidData(format!("bad schema_version: {e}")))?;
                    if found > CURRENT_SCHEMA_VERSION {
                        return Err(StateError::UnsupportedSchemaVersion {
                            found,
                            max_supported: CURRENT_SCHEMA_VERSION,
                        });
                    }
                    found < CURRENT_SCHEMA_VERSION
                }
            };
            if needs_stamp {
                let v = CURRENT_SCHEMA_VERSION.to_string();
                meta.insert(META_KEY_SCHEMA_VERSION, v.as_str())
                    .map_err(|e| StateError::Database(e.to_string()))?;
            }
            let _ = init_tx
                .open_table(TABLE_ME)
                .map_err(|e| StateError::Database(e.to_string()))?;
            let _ = init_tx
                .open_table(TABLE_CONTACTS)
                .map_err(|e| StateError::Database(e.to_string()))?;
            let _ = init_tx
                .open_table(TABLE_DISCOVERY_SECRETS)
                .map_err(|e| StateError::Database(e.to_string()))?;
            let _ = init_tx
                .open_table(TABLE_REVOCATIONS)
                .map_err(|e| StateError::Database(e.to_string()))?;
            let _ = init_tx
                .open_table(TABLE_POLICY)
                .map_err(|e| StateError::Database(e.to_string()))?;
            let _ = init_tx
                .open_table(TABLE_ADDRESSES)
                .map_err(|e| StateError::Database(e.to_string()))?;
            let _ = init_tx
                .open_table(TABLE_SERVICES)
                .map_err(|e| StateError::Database(e.to_string()))?;
            let _ = init_tx
                .open_table(TABLE_SPACES)
                .map_err(|e| StateError::Database(e.to_string()))?;
            let _ = init_tx
                .open_table(TABLE_FOLDER_INDEX)
                .map_err(|e| StateError::Database(e.to_string()))?;
        }
        commit_tx(init_tx)
    }
}

fn folder_index_key(space_id: &str, folder_id: &str, rel_path: &str) -> String {
    format!("{space_id}\0{folder_id}\0{rel_path}")
}

/// 只读探测已有数据库文件的 schema 版本，函数返回时关闭句柄释放文件锁。
fn probe_existing_schema_version(db_path: &Path) -> Result<Option<u32>, StateError> {
    let db = Database::open(db_path).map_err(|e| StateError::Database(e.to_string()))?;
    let rtx = db
        .begin_read()
        .map_err(|e| StateError::Database(e.to_string()))?;
    let table = match rtx.open_table(TABLE_META) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(StateError::Database(e.to_string())),
    };
    let Some(raw) = table
        .get(META_KEY_SCHEMA_VERSION)
        .map_err(|e| StateError::Database(e.to_string()))?
    else {
        return Ok(None);
    };
    let version = raw
        .value()
        .parse::<u32>()
        .map_err(|e| StateError::InvalidData(format!("bad schema_version: {e}")))?;
    Ok(Some(version))
}

fn copy_file_with_parent(src: &Path, dest: &Path) -> Result<(), StateError> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(src, dest)?;
    Ok(())
}

fn commit_tx(wtx: redb::WriteTransaction) -> Result<(), StateError> {
    wtx.commit()
        .map_err(|e| StateError::Database(e.to_string()))
}

fn encode_versioned<T: Serialize>(value: &T) -> Result<Vec<u8>, StateError> {
    let wrapped = Versioned {
        v: CURRENT_SCHEMA_VERSION,
        data: value,
    };
    serde_json::to_vec(&wrapped).map_err(|e| StateError::InvalidData(format!("encode record: {e}")))
}

fn decode_versioned<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, StateError> {
    let wrapped: Versioned<T> = serde_json::from_slice(bytes)
        .map_err(|e| StateError::InvalidData(format!("decode record: {e}")))?;
    if wrapped.v > CURRENT_SCHEMA_VERSION {
        return Err(StateError::UnsupportedSchemaVersion {
            found: wrapped.v,
            max_supported: CURRENT_SCHEMA_VERSION,
        });
    }
    Ok(wrapped.data)
}
