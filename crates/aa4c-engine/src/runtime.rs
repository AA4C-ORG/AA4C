//! 引擎持久化运行时：管理 `tokio` 执行器、身份与状态库、QUIC 监听、附近设备表、收件箱、传输与跨设备调用。

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aa4c_files::{
    CancelHandle, GateDecision, InboxGate, OfferDecision, SendPlan, cancel_channel,
    receive_transfer_on_stream, send_transfer,
};
use aa4c_id::{
    DeviceCert, DeviceKey, DeviceRole, IdentityRootKey, IssuerType, PrimaryEpoch, PublicKey,
    Revocation, decode_recovery_code, encode_recovery_code,
};
use aa4c_net::{
    ExpectPeer, LocalHandshakeContext, PeerConnection, PeerRelation, QuicEndpoint,
    finish_gracefully, handshake_inbound, handshake_outbound, read_frame, write_frame,
};
use aa4c_state::{
    AppConfig, ContactRecord, DiscoverySecret, FileSecretStore, GrantedRoot, LocalIdentityRecord,
    ReceiveMode, ReceivePolicy, SecretStore, StateStore,
};
use aa4c_types::{CommandError, ErrorCode};
use aa4c_wire::{CmdCall, CmdResult, SendOffer, WireErrorMessage, WireMessage};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{oneshot, watch};
use zeroize::Zeroize;

use crate::context::CallerContext;
use crate::engine::CommandDispatcher;
use crate::events::EventBus;

const SECRET_SLOT_DEVICE_KEY: &str = "device_key";
const SECRET_SLOT_IDENTITY_ROOT: &str = "identity_root";

/// 启动运行中引擎所需的配置项。
#[derive(Debug, Clone)]
pub struct EngineOptions {
    pub data_dir: PathBuf,
    pub device_name: Option<String>,
    pub bind_addr: SocketAddr,
    pub save_dir: Option<PathBuf>,
}

impl EngineOptions {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            device_name: None,
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            save_dir: None,
        }
    }

    pub fn with_device_name(mut self, name: impl Into<String>) -> Self {
        self.device_name = Some(name.into());
        self
    }

    pub fn with_bind_addr(mut self, addr: SocketAddr) -> Self {
        self.bind_addr = addr;
        self
    }

    pub fn with_save_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.save_dir = Some(dir.into());
        self
    }
}

/// 附近发现的设备条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NearbyPeer {
    pub device_hex: String,
    pub device_fingerprint: String,
    pub addr: SocketAddr,
    pub display_name: String,
    pub relation: String,
    pub last_seen: u64,
}

/// 我的设备摘要（供 `devices.list` 与跨设备调用解析）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyDeviceSummary {
    pub device_hex: String,
    pub device_fingerprint: String,
    pub name: String,
    pub platform: String,
    pub role: DeviceRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<SocketAddr>,
    pub is_self: bool,
    pub revoked: bool,
}

/// 传输状态快照（`transfers.list` / `transfers.show` 返回）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRecord {
    pub id: String,
    pub direction: String,
    pub peer_device: String,
    pub status: String,
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    pub bytes_done: u64,
    pub bytes_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// 已收到的收件箱条目摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxItem {
    pub transfer_id: String,
    pub from_device: String,
    pub relation: String,
    pub status: String,
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    pub received_at: u64,
}

/// 等待确认的收件箱条目摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingInboxSummary {
    pub transfer_id: String,
    pub from_device: String,
    pub relation: String,
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

struct PendingInboxEntry {
    summary: PendingInboxSummary,
    peer_device: PublicKey,
    decision_tx: Option<oneshot::Sender<OfferDecision>>,
}

impl fmt::Debug for PendingInboxEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingInboxEntry")
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct LiveState {
    nearby: BTreeMap<String, NearbyPeer>,
    my_devices: BTreeMap<String, MyDeviceSummary>,
    transfers: BTreeMap<String, TransferRecord>,
    cancel_handles: BTreeMap<String, CancelHandle>,
    pending_inbox: BTreeMap<String, PendingInboxEntry>,
    inbox_history: Vec<InboxItem>,
    gate: InboxGate,
}

pub(crate) type JoinedIdentityInput = (PublicKey, Vec<PrimaryEpoch>, DeviceCert, DeviceKey);

/// 持有异步运行时、QUIC 端点与持久化状态的引擎内核。
pub(crate) struct LiveRuntime {
    runtime: tokio::runtime::Runtime,
    endpoint: QuicEndpoint,
    local_addr: SocketAddr,
    data_dir: PathBuf,
    config_path: PathBuf,
    save_dir: PathBuf,
    save_root: Arc<GrantedRoot>,
    secrets: FileSecretStore,
    store: Mutex<StateStore>,
    config: Mutex<AppConfig>,
    identity: Mutex<LocalIdentityRecord>,
    state: Mutex<LiveState>,
    events: Arc<EventBus>,
    dispatcher: OnceLock<Weak<CommandDispatcher>>,
    shutdown_tx: watch::Sender<bool>,
    seq: AtomicU64,
}

impl fmt::Debug for LiveRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveRuntime")
            .field("local_addr", &self.local_addr)
            .field("data_dir", &self.data_dir)
            .finish_non_exhaustive()
    }
}

impl LiveRuntime {
    pub(crate) fn start(
        options: EngineOptions,
        joined: Option<JoinedIdentityInput>,
        events: Arc<EventBus>,
    ) -> Result<Arc<Self>, CommandError> {
        fs::create_dir_all(&options.data_dir)
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("create data dir: {e}")))?;
        let config_path = options.data_dir.join("config.toml");
        let mut config = AppConfig::load_or_default(&config_path)
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("load config: {e}")))?;
        if let Some(name) = options.device_name {
            config.me.device_name = name;
            config
                .save_atomic(&config_path)
                .map_err(|e| CommandError::new(ErrorCode::Io, format!("save config: {e}")))?;
        }

        let save_dir = options
            .save_dir
            .unwrap_or_else(|| options.data_dir.join("inbox"));
        fs::create_dir_all(&save_dir)
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("create inbox dir: {e}")))?;
        let save_root = Arc::new(
            GrantedRoot::open_ambient(&save_dir)
                .map_err(|e| CommandError::new(ErrorCode::Io, format!("open inbox root: {e}")))?,
        );

        let store = StateStore::open(&options.data_dir)
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("open state store: {e}")))?;
        let secrets = FileSecretStore::new(options.data_dir.join("secrets"))
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("open secret store: {e}")))?;

        let (identity, device_key) = match joined {
            Some((person, epoch_chain, device_cert, device_key)) => {
                let mut dev_seed = device_key.to_seed_bytes();
                secrets
                    .put_secret(SECRET_SLOT_DEVICE_KEY, &dev_seed)
                    .map_err(|e| {
                        CommandError::new(ErrorCode::Io, format!("save device key: {e}"))
                    })?;
                dev_seed.zeroize();
                let record = LocalIdentityRecord {
                    person,
                    device: device_key.public_key(),
                    epoch_chain,
                    device_cert,
                    root_offline: true,
                };
                store
                    .save_local_identity(&record)
                    .map_err(|e| CommandError::new(ErrorCode::Io, format!("save identity: {e}")))?;
                (record, device_key)
            }
            None => load_or_init_identity(&store, &secrets, &config.me.device_name)?,
        };

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| CommandError::internal(format!("start tokio runtime: {e}")))?;

        let endpoint = runtime
            .block_on(async { QuicEndpoint::bind(options.bind_addr, &device_key, ExpectPeer::Any) })
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("bind quic endpoint: {e}")))?;
        let local_addr = endpoint
            .local_addr()
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("local addr: {e}")))?;

        let mut initial_state = LiveState::default();
        initial_state.my_devices.insert(
            identity.device.to_hex(),
            MyDeviceSummary {
                device_hex: identity.device.to_hex(),
                device_fingerprint: identity.device.fingerprint().short_hex(),
                name: identity.device_cert.name.clone(),
                platform: identity.device_cert.platform.clone(),
                role: identity.device_cert.role,
                addr: Some(local_addr),
                is_self: true,
                revoked: false,
            },
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let live = Arc::new(Self {
            runtime,
            endpoint,
            local_addr,
            data_dir: options.data_dir,
            config_path,
            save_dir,
            save_root,
            secrets,
            store: Mutex::new(store),
            config: Mutex::new(config),
            identity: Mutex::new(identity),
            state: Mutex::new(initial_state),
            events,
            dispatcher: OnceLock::new(),
            shutdown_tx,
            seq: AtomicU64::new(1),
        });

        spawn_accept_loop(live.clone(), shutdown_rx);
        Ok(live)
    }

    pub(crate) fn attach_dispatcher(&self, dispatcher: Weak<CommandDispatcher>) {
        let _ = self.dispatcher.set(dispatcher);
    }

    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub(crate) fn save_dir(&self) -> &PathBuf {
        &self.save_dir
    }

    pub(crate) fn local_identity(&self) -> LocalIdentityRecord {
        self.identity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn config(&self) -> AppConfig {
        self.config
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn update_config<F>(&self, f: F) -> Result<AppConfig, CommandError>
    where
        F: FnOnce(&mut AppConfig) -> Result<(), CommandError>,
    {
        let mut guard = self.config.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = guard.clone();
        f(&mut next)?;
        next.save_atomic(&self.config_path)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        *guard = next.clone();
        Ok(next)
    }

    pub(crate) fn receive_policy(&self) -> Result<ReceivePolicy, CommandError> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        store
            .receive_policy()
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))
    }

    pub(crate) fn set_receive_policy(&self, policy: &ReceivePolicy) -> Result<(), CommandError> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        store
            .set_receive_policy(policy)
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))
    }

    /// 导出恢复码；若 `go_offline = true`，则安全擦除本机身份根私钥并标记 `root_offline = true`。
    pub(crate) fn export_recovery_code(
        &self,
        go_offline: bool,
    ) -> Result<(String, bool), CommandError> {
        let secret = self
            .secrets
            .get_secret(SECRET_SLOT_IDENTITY_ROOT)
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
            .ok_or_else(|| {
                CommandError::not_found("identity root key is already offline on this device")
            })?;
        let mut seed: [u8; 32] = secret
            .expose()
            .try_into()
            .map_err(|_| CommandError::internal("corrupt identity root seed"))?;
        let root = IdentityRootKey::from_seed(seed);
        seed.zeroize();
        let code = encode_recovery_code(&root);

        if go_offline {
            self.secrets
                .delete_secret(SECRET_SLOT_IDENTITY_ROOT)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            let mut id_guard = self.identity.lock().unwrap_or_else(PoisonError::into_inner);
            id_guard.root_offline = true;
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .save_local_identity(&id_guard)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }

        let offline = self.local_identity().root_offline;
        Ok((code, offline))
    }

    /// 由当前有效主设备为新设备签发普通设备证书（不复制任何私钥，ADR 0021）。
    pub(crate) fn issue_standard_device_join(
        &self,
        new_device_key: PublicKey,
        name: &str,
        platform: &str,
        addr: Option<SocketAddr>,
    ) -> Result<(LocalIdentityRecord, DeviceCert), CommandError> {
        let id = self.local_identity();
        let active_epoch = id
            .epoch_chain
            .last()
            .ok_or_else(|| CommandError::internal("empty primary epoch chain"))?;
        if !active_epoch.contains_primary(&id.device) {
            return Err(CommandError::permission_denied(
                "only an active primary device can issue new device certificates",
            )
            .with_hint("perform devices.join.accept on one of your primary devices"));
        }

        let dev_key = self.load_device_key()?;
        let cert = DeviceCert::issue_standard_by_primary(
            id.person,
            &dev_key,
            new_device_key,
            name,
            platform,
            now_secs(),
        )
        .map_err(|e| CommandError::invalid_params(e.to_string()))?;

        self.register_my_device(MyDeviceSummary {
            device_hex: new_device_key.to_hex(),
            device_fingerprint: new_device_key.fingerprint().short_hex(),
            name: name.to_string(),
            platform: platform.to_string(),
            role: DeviceRole::Standard,
            addr,
            is_self: false,
            revoked: false,
        });

        Ok((id, cert))
    }

    /// 吊销我的一台设备：普通设备由单台主设备立即吊销；≥2 台主设备时吊销主设备须恢复码（或 2-of-N 联签）。
    pub(crate) fn revoke_my_device(
        &self,
        target_device: PublicKey,
        reason: &str,
        recovery_code: Option<&str>,
    ) -> Result<Revocation, CommandError> {
        let mut id_guard = self.identity.lock().unwrap_or_else(PoisonError::into_inner);
        let active_epoch = id_guard
            .epoch_chain
            .last()
            .cloned()
            .ok_or_else(|| CommandError::internal("empty primary epoch chain"))?;
        let target_is_primary = active_epoch.contains_primary(&target_device);

        let rev = if let Some(code) = recovery_code {
            let root = decode_recovery_code(code)
                .map_err(|e| CommandError::invalid_params(format!("invalid recovery code: {e}")))?;
            if root.public_key() != id_guard.person {
                return Err(CommandError::permission_denied(
                    "recovery code does not belong to this person",
                ));
            }
            if target_is_primary && active_epoch.primaries.len() >= 2 {
                let remaining: Vec<PublicKey> = active_epoch
                    .primaries
                    .iter()
                    .copied()
                    .filter(|k| *k != target_device)
                    .collect();
                let next_epoch = active_epoch
                    .propose_next(remaining, now_secs(), IssuerType::IdentityRoot)
                    .and_then(|d| d.sign_with_root(&root))
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                id_guard.epoch_chain.push(next_epoch);
                let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                store
                    .save_local_identity(&id_guard)
                    .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            }
            Revocation::by_root(&root, target_device, now_secs(), reason)
                .map_err(|e| CommandError::invalid_params(e.to_string()))?
        } else {
            if !active_epoch.contains_primary(&id_guard.device) {
                return Err(CommandError::permission_denied(
                    "standard devices cannot revoke other devices",
                )
                .with_hint("revoke devices from a primary device"));
            }
            if target_is_primary && active_epoch.primaries.len() >= 2 {
                return Err(CommandError::permission_denied(
                    "revoking a primary device requires a second primary device or the recovery code",
                )
                .with_hint("provide recovery_code or cosign with another primary device"));
            }
            let dev_key = self.load_device_key()?;
            Revocation::by_primary(id_guard.person, &dev_key, target_device, now_secs(), reason)
                .map_err(|e| CommandError::invalid_params(e.to_string()))?
        };
        drop(id_guard);

        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .record_revocation(&rev)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(dev) = state.my_devices.get_mut(&target_device.to_hex()) {
                dev.revoked = true;
            }
        }
        Ok(rev)
    }

    pub(crate) fn list_my_devices(&self) -> Vec<MyDeviceSummary> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.my_devices.values().cloned().collect()
    }

    pub(crate) fn register_my_device(&self, dev: MyDeviceSummary) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.my_devices.insert(dev.device_hex.clone(), dev);
    }

    pub(crate) fn add_contact(
        &self,
        contact: &ContactRecord,
        secret: &DiscoverySecret,
    ) -> Result<(), CommandError> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        store
            .accept_contact(contact, secret)
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))
    }

    pub(crate) fn list_contacts(&self) -> Result<Vec<ContactRecord>, CommandError> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        store
            .list_contacts()
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))
    }

    pub(crate) fn update_contact<F>(
        &self,
        person_query: &str,
        f: F,
    ) -> Result<ContactRecord, CommandError>
    where
        F: FnOnce(&mut ContactRecord),
    {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let contacts = store
            .list_contacts()
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        let secrets = store
            .list_contact_discovery_secrets()
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        let mut target = contacts
            .into_iter()
            .find(|c| {
                c.person.to_hex() == person_query
                    || c.person.fingerprint().short_hex() == person_query
                    || c.remark == person_query
            })
            .ok_or_else(|| {
                CommandError::not_found(format!("contact `{person_query}` not found"))
            })?;
        let secret = secrets
            .into_iter()
            .find(|(p, _)| *p == target.person)
            .map(|(_, s)| s)
            .unwrap_or_else(|| DiscoverySecret::from_bytes([0u8; 32]));
        f(&mut target);
        store
            .accept_contact(&target, &secret)
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        Ok(target)
    }

    pub(crate) fn remove_contact(&self, person_query: &str) -> Result<bool, CommandError> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let contacts = store
            .list_contacts()
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        let Some(found) = contacts.into_iter().find(|c| {
            c.person.to_hex() == person_query
                || c.person.fingerprint().short_hex() == person_query
                || c.remark == person_query
        }) else {
            return Err(CommandError::not_found(format!(
                "contact `{person_query}` not found"
            )));
        };
        store
            .remove_contact(&found.person)
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))
    }

    pub(crate) fn register_nearby(&self, peer: NearbyPeer) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.nearby.insert(peer.device_hex.clone(), peer.clone());
        drop(guard);
        self.events.publish(
            "nearby.changed",
            json!({
                "device": peer.device_fingerprint,
                "name": peer.display_name,
                "relation": peer.relation,
                "addr": peer.addr.to_string(),
            }),
        );
    }

    pub(crate) fn list_nearby(&self) -> Vec<NearbyPeer> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.nearby.values().cloned().collect()
    }

    pub(crate) fn list_transfers(&self) -> Vec<TransferRecord> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.transfers.values().cloned().collect()
    }

    pub(crate) fn get_transfer(&self, id: &str) -> Option<TransferRecord> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.transfers.get(id).cloned()
    }

    pub(crate) fn inbox_snapshot(&self) -> (Vec<PendingInboxSummary>, Vec<InboxItem>) {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let pending = guard
            .pending_inbox
            .values()
            .map(|e| e.summary.clone())
            .collect();
        let history = guard.inbox_history.clone();
        (pending, history)
    }

    pub(crate) fn resolve_my_device(
        &self,
        query: &str,
    ) -> Result<(PublicKey, SocketAddr), CommandError> {
        let needle = query.strip_prefix("my:").unwrap_or(query);
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let matches: Vec<&MyDeviceSummary> = guard
            .my_devices
            .values()
            .filter(|d| {
                !d.is_self
                    && !d.revoked
                    && (d.device_hex == needle
                        || d.device_fingerprint == needle
                        || d.name == needle)
            })
            .collect();
        match matches.as_slice() {
            [only] => {
                let key = PublicKey::from_hex(&only.device_hex)
                    .map_err(|_| CommandError::internal("corrupt my device public key"))?;
                let addr = only.addr.ok_or_else(|| {
                    CommandError::new(
                        ErrorCode::Unreachable,
                        format!("no known address for device `{}`", only.name),
                    )
                })?;
                Ok((key, addr))
            }
            [] => Err(CommandError::not_found(format!(
                "my device `{query}` not found"
            ))),
            _ => Err(CommandError::invalid_params(format!(
                "my device `{query}` is ambiguous"
            ))),
        }
    }

    pub(crate) fn resolve_target(&self, to: &str) -> Result<(PublicKey, SocketAddr), CommandError> {
        if let Some((hex, addr_str)) = to.split_once('@') {
            let key = PublicKey::from_hex(hex)
                .map_err(|_| CommandError::invalid_params("invalid target device public key"))?;
            let addr: SocketAddr = addr_str
                .parse()
                .map_err(|_| CommandError::invalid_params("invalid target socket address"))?;
            return Ok((key, addr));
        }

        if to.starts_with("my:")
            && let Ok(found) = self.resolve_my_device(to)
        {
            return Ok(found);
        }

        let needle = to.strip_prefix("my:").unwrap_or(to);
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let matches: Vec<&NearbyPeer> = guard
            .nearby
            .values()
            .filter(|p| {
                p.device_hex == needle || p.device_fingerprint == needle || p.display_name == needle
            })
            .collect();
        match matches.as_slice() {
            [only] => {
                let key = PublicKey::from_hex(&only.device_hex)
                    .map_err(|_| CommandError::internal("corrupt nearby device key"))?;
                Ok((key, only.addr))
            }
            [] => Err(
                CommandError::not_found(format!("target `{to}` is not in nearby devices"))
                    .with_hint("run nearby.list or pass <device_pubkey_hex>@<ip:port>"),
            ),
            _ => Err(
                CommandError::invalid_params(format!("target `{to}` is ambiguous"))
                    .with_hint("specify the device fingerprint instead of the display name"),
            ),
        }
    }

    /// 跨设备执行一个 `read` 或 `act` 命令（`devices.run` -> `cmd.call` / `cmd.result`，ADR 0018）。
    pub(crate) fn run_remote_command(
        &self,
        peer_key: PublicKey,
        peer_addr: SocketAddr,
        command_id: String,
        params: Value,
    ) -> Result<Value, CommandError> {
        let handshake_ctx = self.handshake_context()?;
        let request_id = format!("req-{}", self.seq.fetch_add(1, Ordering::Relaxed));

        self.runtime.block_on(async {
            let fut = async {
                let raw = self
                    .endpoint
                    .dial(peer_addr, peer_key)
                    .await
                    .map_err(|e| CommandError::new(ErrorCode::Unreachable, e.to_string()))?;
                let peer = handshake_outbound(raw, &handshake_ctx)
                    .await
                    .map_err(|e| CommandError::permission_denied(e.to_string()))?;
                if !matches!(peer.relation(), PeerRelation::MyDevice(_)) {
                    peer.close(b"not my device");
                    return Err(CommandError::permission_denied(
                        "devices.run is only allowed across my own devices",
                    ));
                }

                let (mut send, mut recv) = peer
                    .open_bi()
                    .await
                    .map_err(|e| CommandError::new(ErrorCode::Unreachable, e.to_string()))?;
                write_frame(
                    &mut send,
                    &WireMessage::CmdCall(CmdCall {
                        request_id: request_id.clone(),
                        command_id,
                        params,
                    }),
                )
                .await
                .map_err(|e| CommandError::new(ErrorCode::Unreachable, e.to_string()))?;

                let reply = read_frame(&mut recv)
                    .await
                    .map_err(|e| CommandError::new(ErrorCode::Unreachable, e.to_string()))?;
                finish_gracefully(&mut send, &mut recv).await;
                peer.close(b"done");

                match reply {
                    WireMessage::CmdResult(res) if res.request_id == request_id => {
                        if res.ok {
                            Ok(res.result.unwrap_or_else(|| json!({})))
                        } else if let Some(err) = res.error {
                            let mut ce = CommandError::new(err.code, err.message);
                            if let Some(hint) = err.hint {
                                ce = ce.with_hint(hint);
                            }
                            if err.retryable {
                                ce = ce.retryable();
                            }
                            Err(ce)
                        } else {
                            Err(CommandError::internal(
                                "remote command failed without details",
                            ))
                        }
                    }
                    _ => Err(CommandError::internal("unexpected reply to cmd.call")),
                }
            };

            tokio::time::timeout(Duration::from_secs(15), fut)
                .await
                .map_err(|_| {
                    CommandError::new(ErrorCode::Unreachable, "remote command timed out")
                })?
        })
    }

    pub(crate) fn start_send(
        self: &Arc<Self>,
        peer_key: PublicKey,
        peer_addr: SocketAddr,
        plan: SendPlan,
    ) -> Result<String, CommandError> {
        let transfer_id = plan.transfer_id.clone();
        let total_bytes: u64 = plan.entries.iter().map(|e| e.entry.size).sum();
        let file_names: Vec<String> = plan
            .entries
            .iter()
            .filter(|e| e.entry.kind == aa4c_wire::EntryKind::File)
            .map(|e| e.entry.path.clone())
            .collect();

        let (cancel_tx, cancel_rx) = cancel_channel();
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.transfers.insert(
                transfer_id.clone(),
                TransferRecord {
                    id: transfer_id.clone(),
                    direction: "send".to_string(),
                    peer_device: peer_key.fingerprint().short_hex(),
                    status: "running".to_string(),
                    files: file_names,
                    text: plan.text.clone(),
                    bytes_done: 0,
                    bytes_total: total_bytes,
                    error: None,
                },
            );
            guard.cancel_handles.insert(transfer_id.clone(), cancel_tx);
        }

        let this = Arc::clone(self);
        let tx_id = transfer_id.clone();
        self.runtime.spawn(async move {
            let handshake_ctx = match this.handshake_context() {
                Ok(c) => c,
                Err(err) => {
                    this.finish_transfer_err(&tx_id, "failed", &err.message);
                    return;
                }
            };
            let raw = match this.endpoint.dial(peer_addr, peer_key).await {
                Ok(c) => c,
                Err(err) => {
                    this.finish_transfer_err(&tx_id, "failed", &err.to_string());
                    return;
                }
            };
            let peer = match handshake_outbound(raw, &handshake_ctx).await {
                Ok(p) => p,
                Err(err) => {
                    this.finish_transfer_err(&tx_id, "failed", &err.to_string());
                    return;
                }
            };

            let progress_this = Arc::clone(&this);
            let res = send_transfer(&peer, &plan, &cancel_rx, |p| {
                progress_this.update_transfer_progress(&p.transfer_id, p.bytes_done, p.bytes_total);
            })
            .await;

            match res {
                Ok(outcome) => {
                    let mut guard = this.state.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(rec) = guard.transfers.get_mut(&tx_id) {
                        rec.status = "done".to_string();
                        rec.bytes_done = rec.bytes_total;
                    }
                    guard.cancel_handles.remove(&tx_id);
                    drop(guard);
                    this.events.publish(
                        "transfer.done",
                        json!({
                            "transfer": tx_id,
                            "direction": "send",
                            "files_sent": outcome.files_sent,
                            "bytes_transferred": outcome.bytes_transferred,
                            "resumed_bytes": outcome.resumed_bytes,
                        }),
                    );
                }
                Err(aa4c_files::FilesError::Rejected(reason)) => {
                    this.finish_transfer_err(
                        &tx_id,
                        "rejected",
                        reason.as_deref().unwrap_or("rejected by peer"),
                    );
                }
                Err(aa4c_files::FilesError::Cancelled(reason)) => {
                    this.finish_transfer_err(
                        &tx_id,
                        "cancelled",
                        reason.as_deref().unwrap_or("cancelled"),
                    );
                }
                Err(err) => {
                    this.finish_transfer_err(&tx_id, "failed", &err.to_string());
                }
            }
            peer.close(b"done");
        });

        Ok(transfer_id)
    }

    pub(crate) fn cancel_transfer(&self, transfer_id: &str) -> Result<(), CommandError> {
        let handle = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.cancel_handles.get(transfer_id).cloned()
        };
        let Some(cancel) = handle else {
            return Err(CommandError::not_found(format!(
                "no active transfer `{transfer_id}`"
            )));
        };
        cancel.cancel();
        Ok(())
    }

    pub(crate) fn accept_inbox(
        &self,
        transfer_id: &str,
        allow_stranger: bool,
    ) -> Result<(), CommandError> {
        let tx = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = guard.pending_inbox.get(transfer_id) else {
                return Err(CommandError::not_found(format!(
                    "no pending inbox request `{transfer_id}`"
                )));
            };
            if entry.summary.relation == "stranger" && !allow_stranger {
                return Err(CommandError::permission_denied(
                    "stranger transfers must be accepted via inbox.accept_stranger",
                )
                .with_hint("a person must confirm stranger requests via inbox.accept_stranger"));
            }
            let Some(mut removed) = guard.pending_inbox.remove(transfer_id) else {
                return Err(CommandError::not_found("pending inbox vanished"));
            };
            guard.gate.mark_accepted(&removed.peer_device, transfer_id);
            removed.decision_tx.take()
        };
        if let Some(sender) = tx {
            let _ = sender.send(OfferDecision::Accept);
        }
        Ok(())
    }

    pub(crate) fn reject_inbox(
        &self,
        transfer_id: &str,
        reason: Option<String>,
    ) -> Result<(), CommandError> {
        let tx = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(mut removed) = guard.pending_inbox.remove(transfer_id) else {
                return Err(CommandError::not_found(format!(
                    "no pending inbox request `{transfer_id}`"
                )));
            };
            guard
                .gate
                .mark_rejected(removed.peer_device, transfer_id, now_secs());
            removed.decision_tx.take()
        };
        if let Some(sender) = tx {
            let _ = sender.send(OfferDecision::Reject(reason));
        }
        Ok(())
    }

    pub(crate) fn next_transfer_id(&self) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        format!("tx-{}-{n}", now_secs())
    }

    pub(crate) fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.runtime.block_on(async {
            self.endpoint.shutdown().await;
        });
    }

    fn load_device_key(&self) -> Result<DeviceKey, CommandError> {
        let secret = self
            .secrets
            .get_secret(SECRET_SLOT_DEVICE_KEY)
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
            .ok_or_else(|| CommandError::internal("device private key missing"))?;
        let mut seed: [u8; 32] = secret
            .expose()
            .try_into()
            .map_err(|_| CommandError::internal("corrupt device key seed"))?;
        let key = DeviceKey::from_seed(seed);
        seed.zeroize();
        Ok(key)
    }

    fn handshake_context(&self) -> Result<LocalHandshakeContext, CommandError> {
        let identity = self.local_identity();
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let policy = store
            .receive_policy()
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        let effective_mode = match policy.mode {
            ReceiveMode::Everyone => {
                if let Some(until) = policy.everyone_until
                    && now_secs() > until
                {
                    ReceiveMode::ContactsOnly
                } else {
                    ReceiveMode::Everyone
                }
            }
            other => other,
        };
        let mut contacts = BTreeMap::new();
        for c in store
            .list_contacts()
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        {
            contacts.insert(c.person, c.remark);
        }
        let mut revocations = BTreeMap::new();
        let own_revs = store
            .list_revocations_for(&identity.person)
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        if !own_revs.is_empty() {
            revocations.insert(identity.person, own_revs);
        }
        for person in contacts.keys() {
            let revs = store
                .list_revocations_for(person)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            if !revs.is_empty() {
                revocations.insert(*person, revs);
            }
        }
        Ok(LocalHandshakeContext {
            person: identity.person,
            epoch_chain: identity.epoch_chain,
            device_cert: identity.device_cert,
            revocations,
            contacts,
            receive_mode: effective_mode,
            features: vec!["resume".to_string()],
        })
    }

    fn contact_auto_accept(&self, person: &PublicKey) -> bool {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        store
            .list_contacts()
            .ok()
            .and_then(|list| list.into_iter().find(|c| c.person == *person))
            .is_some_and(|c| c.auto_accept)
    }

    fn update_transfer_progress(&self, transfer_id: &str, bytes_done: u64, bytes_total: u64) {
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(rec) = guard.transfers.get_mut(transfer_id) {
                rec.bytes_done = bytes_done;
                rec.bytes_total = bytes_total;
            }
        }
        self.events.publish(
            "transfer.progress",
            json!({
                "transfer": transfer_id,
                "bytes_done": bytes_done,
                "bytes_total": bytes_total,
            }),
        );
    }

    fn finish_transfer_err(&self, transfer_id: &str, status: &str, message: &str) {
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(rec) = guard.transfers.get_mut(transfer_id) {
                rec.status = status.to_string();
                rec.error = Some(message.to_string());
            }
            guard.cancel_handles.remove(transfer_id);
        }
        self.events.publish(
            "transfer.failed",
            json!({
                "transfer": transfer_id,
                "status": status,
                "message": message,
            }),
        );
    }
}

fn spawn_accept_loop(live: Arc<LiveRuntime>, mut shutdown_rx: watch::Receiver<bool>) {
    live.runtime.spawn({
        let live = Arc::clone(&live);
        async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = live.endpoint.accept() => {
                        let Some(conn_res) = accepted else {
                            break;
                        };
                        let Ok(raw_conn) = conn_res else {
                            continue;
                        };
                        let handler_live = Arc::clone(&live);
                        tokio::spawn(async move {
                            handle_inbound_connection(handler_live, raw_conn).await;
                        });
                    }
                }
            }
        }
    });
}

async fn handle_inbound_connection(live: Arc<LiveRuntime>, raw_conn: aa4c_net::Connection) {
    let Ok(handshake_ctx) = live.handshake_context() else {
        raw_conn.close(1u32.into(), b"internal");
        return;
    };
    let Ok(peer) = handshake_inbound(raw_conn, &handshake_ctx).await else {
        return;
    };

    let Ok((mut send, mut recv)) = peer.accept_bi().await else {
        peer.close(b"no stream");
        return;
    };
    let Ok(first_msg) = read_frame(&mut recv).await else {
        peer.close(b"bad frame");
        return;
    };

    match first_msg {
        WireMessage::SendOffer(offer) => {
            handle_inbound_send(live, &peer, send, recv, offer).await;
        }
        WireMessage::CmdCall(call) => {
            handle_inbound_cmd_call(live, &peer, &mut send, &mut recv, call).await;
        }
        WireMessage::Unknown { msg_type, .. } => {
            let _ = write_frame(&mut send, &WireMessage::unsupported_for(&msg_type)).await;
            finish_gracefully(&mut send, &mut recv).await;
        }
        _ => {}
    }
    peer.close(b"done");
}

async fn handle_inbound_cmd_call(
    live: Arc<LiveRuntime>,
    peer: &PeerConnection,
    send: &mut aa4c_net::SendStream,
    recv: &mut aa4c_net::RecvStream,
    call: CmdCall,
) {
    let reply = if !matches!(peer.relation(), PeerRelation::MyDevice(_)) {
        cmd_err_reply(
            &call.request_id,
            CommandError::permission_denied("only my own devices may invoke remote commands"),
        )
    } else if !live.config().agents.accept_from_my_devices {
        cmd_err_reply(
            &call.request_id,
            CommandError::permission_denied(
                "this device has disabled remote commands from other devices",
            ),
        )
    } else if let Some(dispatcher) = live.dispatcher.get().and_then(Weak::upgrade) {
        let remote_ctx = CallerContext::remote_device(Arc::clone(&live.save_root));
        match dispatcher.run(&remote_ctx, &call.command_id, call.params) {
            Ok(result) => WireMessage::CmdResult(CmdResult {
                request_id: call.request_id,
                ok: true,
                result: Some(result),
                error: None,
            }),
            Err(err) => cmd_err_reply(&call.request_id, err),
        }
    } else {
        cmd_err_reply(
            &call.request_id,
            CommandError::internal("dispatcher not initialized"),
        )
    };

    let _ = write_frame(send, &reply).await;
    finish_gracefully(send, recv).await;
}

fn cmd_err_reply(request_id: &str, err: CommandError) -> WireMessage {
    WireMessage::CmdResult(CmdResult {
        request_id: request_id.to_string(),
        ok: false,
        result: None,
        error: Some(WireErrorMessage {
            code: err.code,
            message: err.message,
            hint: err.hint,
            retryable: err.retryable,
        }),
    })
}

async fn handle_inbound_send(
    live: Arc<LiveRuntime>,
    peer: &PeerConnection,
    ctrl_send: aa4c_net::SendStream,
    ctrl_recv: aa4c_net::RecvStream,
    offer: SendOffer,
) {
    let peer_device = peer.peer_device();
    let relation = peer.relation().clone();
    let relation_label = match &relation {
        PeerRelation::MyDevice(_) => "my_device",
        PeerRelation::Contact { .. } => "contact",
        PeerRelation::Stranger { .. } => "stranger",
    };
    let contact_auto = match &relation {
        PeerRelation::Contact { verified, .. } => live.contact_auto_accept(&verified.person),
        _ => false,
    };

    let live_for_decide = Arc::clone(&live);
    let live_for_progress = Arc::clone(&live);
    let rel_for_decide = relation.clone();

    let res = receive_transfer_on_stream(
        peer,
        ctrl_send,
        ctrl_recv,
        offer,
        &live.save_root,
        |offer: &SendOffer| {
            let offer = offer.clone();
            let live_d = Arc::clone(&live_for_decide);
            let rel_d = rel_for_decide.clone();
            async move {
                let total_bytes: u64 = offer.entries.iter().map(|e| e.size).sum();
                let files: Vec<String> = offer
                    .entries
                    .iter()
                    .filter(|e| e.kind == aa4c_wire::EntryKind::File)
                    .map(|e| e.path.clone())
                    .collect();

                let decision = {
                    let mut guard = live_d.state.lock().unwrap_or_else(PoisonError::into_inner);
                    let gate_res = guard.gate.evaluate_offer(
                        peer_device,
                        &rel_d,
                        contact_auto,
                        &offer.transfer_id,
                        now_secs(),
                    );
                    guard.transfers.insert(
                        offer.transfer_id.clone(),
                        TransferRecord {
                            id: offer.transfer_id.clone(),
                            direction: "receive".to_string(),
                            peer_device: peer_device.fingerprint().short_hex(),
                            status: "pending".to_string(),
                            files: files.clone(),
                            text: offer.text.clone(),
                            bytes_done: 0,
                            bytes_total: total_bytes,
                            error: None,
                        },
                    );
                    gate_res
                };

                match decision {
                    GateDecision::AutoAccept => OfferDecision::Accept,
                    GateDecision::InCooldown { retry_after_secs } => OfferDecision::Reject(Some(
                        format!("peer in cooldown, retry after {retry_after_secs}s"),
                    )),
                    GateDecision::Busy => {
                        OfferDecision::Reject(Some("receiver inbox is busy".to_string()))
                    }
                    GateDecision::NeedsConfirmation => {
                        let (tx, rx) = oneshot::channel();
                        let summary = PendingInboxSummary {
                            transfer_id: offer.transfer_id.clone(),
                            from_device: peer_device.fingerprint().short_hex(),
                            relation: relation_label.to_string(),
                            files: files.clone(),
                            text: offer.text.clone(),
                        };
                        {
                            let mut guard =
                                live_d.state.lock().unwrap_or_else(PoisonError::into_inner);
                            guard.pending_inbox.insert(
                                offer.transfer_id.clone(),
                                PendingInboxEntry {
                                    summary: summary.clone(),
                                    peer_device,
                                    decision_tx: Some(tx),
                                },
                            );
                        }
                        live_d.events.publish(
                            "inbox.request",
                            json!({
                                "transfer": summary.transfer_id,
                                "from_device": summary.from_device,
                                "relation": summary.relation,
                                "files": summary.files,
                                "text": summary.text,
                            }),
                        );
                        match rx.await {
                            Ok(d) => d,
                            Err(_) => {
                                let mut guard =
                                    live_d.state.lock().unwrap_or_else(PoisonError::into_inner);
                                guard.gate.release_pending(&peer_device, &offer.transfer_id);
                                OfferDecision::Reject(Some("receiver closed".to_string()))
                            }
                        }
                    }
                }
            }
        },
        |p| {
            live_for_progress.update_transfer_progress(&p.transfer_id, p.bytes_done, p.bytes_total);
        },
    )
    .await;

    match res {
        Ok(outcome) => {
            let mut guard = live.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(rec) = guard.transfers.get_mut(&outcome.transfer_id) {
                rec.status = "done".to_string();
                rec.bytes_done = rec.bytes_total;
            }
            guard.inbox_history.push(InboxItem {
                transfer_id: outcome.transfer_id.clone(),
                from_device: peer_device.fingerprint().short_hex(),
                relation: relation_label.to_string(),
                status: "done".to_string(),
                files: outcome.files_received.clone(),
                text: outcome.text.clone(),
                received_at: now_secs(),
            });
            drop(guard);
            live.events.publish(
                "transfer.done",
                json!({
                    "transfer": outcome.transfer_id,
                    "direction": "receive",
                    "files": outcome.files_received,
                    "text": outcome.text,
                    "bytes_transferred": outcome.bytes_transferred,
                    "resumed_bytes": outcome.resumed_bytes,
                }),
            );
        }
        Err(aa4c_files::FilesError::Rejected(reason)) => {
            live.events.publish(
                "transfer.failed",
                json!({
                    "direction": "receive",
                    "status": "rejected",
                    "message": reason.unwrap_or_else(|| "rejected".to_string()),
                }),
            );
        }
        Err(err) => {
            live.events.publish(
                "transfer.failed",
                json!({
                    "direction": "receive",
                    "status": "failed",
                    "message": err.to_string(),
                }),
            );
        }
    }
}

fn load_or_init_identity(
    store: &StateStore,
    secrets: &FileSecretStore,
    device_name: &str,
) -> Result<(LocalIdentityRecord, DeviceKey), CommandError> {
    if let Some(existing) = store
        .load_local_identity()
        .map_err(|e| CommandError::new(ErrorCode::Io, format!("load identity: {e}")))?
    {
        let secret = secrets
            .get_secret(SECRET_SLOT_DEVICE_KEY)
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("load device key: {e}")))?
            .ok_or_else(|| {
                CommandError::internal("device private key missing from secret store")
            })?;
        let mut seed: [u8; 32] = secret
            .expose()
            .try_into()
            .map_err(|_| CommandError::internal("corrupt device key seed length"))?;
        let key = DeviceKey::from_seed(seed);
        seed.zeroize();
        return Ok((existing, key));
    }

    let root = IdentityRootKey::generate()
        .map_err(|e| CommandError::internal(format!("generate root key: {e}")))?;
    let device_key = DeviceKey::generate()
        .map_err(|e| CommandError::internal(format!("generate device key: {e}")))?;
    let now = now_secs();
    let e0 = PrimaryEpoch::genesis(&root, device_key.public_key(), now)
        .map_err(|e| CommandError::internal(format!("genesis epoch: {e}")))?;
    let cert = DeviceCert::issue_by_root(
        &root,
        device_key.public_key(),
        DeviceRole::Primary,
        device_name,
        current_platform(),
        now,
    )
    .map_err(|e| CommandError::internal(format!("issue initial cert: {e}")))?;

    let mut root_seed = root.to_seed_bytes();
    let mut dev_seed = device_key.to_seed_bytes();
    secrets
        .put_secret(SECRET_SLOT_IDENTITY_ROOT, &root_seed)
        .map_err(|e| CommandError::new(ErrorCode::Io, format!("save root key: {e}")))?;
    secrets
        .put_secret(SECRET_SLOT_DEVICE_KEY, &dev_seed)
        .map_err(|e| CommandError::new(ErrorCode::Io, format!("save device key: {e}")))?;
    root_seed.zeroize();
    dev_seed.zeroize();

    let record = LocalIdentityRecord {
        person: root.public_key(),
        device: device_key.public_key(),
        epoch_chain: vec![e0],
        device_cert: cert,
        root_offline: false,
    };
    store
        .save_local_identity(&record)
        .map_err(|e| CommandError::new(ErrorCode::Io, format!("save identity: {e}")))?;
    Ok((record, device_key))
}

fn current_platform() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        "other"
    }
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
