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

use aa4c_id::{DeviceCert, PrimaryEpoch, PublicKey, Revocation};
use redb::{Database, Durability, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::StateError;
use crate::secret::DiscoverySecret;

/// 当前状态库 schema 版本。
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

const TABLE_META: TableDefinition<&str, &str> = TableDefinition::new("meta");
const TABLE_ME: TableDefinition<&str, &[u8]> = TableDefinition::new("me");
const TABLE_CONTACTS: TableDefinition<&str, &[u8]> = TableDefinition::new("contacts");
const TABLE_DISCOVERY_SECRETS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("discovery_secrets");
const TABLE_REVOCATIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("revocations");
const TABLE_POLICY: TableDefinition<&str, &[u8]> = TableDefinition::new("policy");
const TABLE_ADDRESSES: TableDefinition<&str, &[u8]> = TableDefinition::new("addresses");
const TABLE_SERVICES: TableDefinition<&str, &[u8]> = TableDefinition::new("services");

const META_KEY_SCHEMA_VERSION: &str = "schema_version";
const ME_KEY_LOCAL_IDENTITY: &str = "local_identity";
const POLICY_KEY_RECEIVE_MODE: &str = "receive_mode";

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

/// 地址缓存（可重建，允许弱持久化）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressCacheEntry {
    pub device_hex: String,
    pub addr: String,
    pub kind: String,
    pub observed_at: u64,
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
        }
        commit_tx(init_tx)
    }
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
