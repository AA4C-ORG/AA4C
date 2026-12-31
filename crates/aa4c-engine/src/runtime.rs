//! 引擎持久化运行时：管理 `tokio` 执行器、身份与状态库、QUIC 监听、附近设备表、收件箱、传输与跨设备调用。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aa4c_files::{
    CancelHandle, GateDecision, InboxGate, OfferDecision, SendPlan, StagedWebUpload,
    WEBDROP_SECURITY_WARNING_ZH, WebDropConfig, WebDropHandle, WebDropMode, WebDropSharedFile,
    WebDropSnapshot, cancel_channel, commit_staged_upload, discard_staged_upload,
    receive_transfer_on_stream, send_transfer,
};
use aa4c_id::{
    DeviceCert, DeviceKey, DeviceRole, IdentityRootKey, IssuerType, PrimaryEpoch, PublicKey,
    Revocation, decode_recovery_code, encode_recovery_code,
};
use aa4c_net::{
    ConnectionTier, DEFAULT_BEACON_MULTICAST_V4, DEFAULT_BEACON_PORT, DirectCandidate, ExpectPeer,
    LocalHandshakeContext, PeerConnection, PeerRelation, QuicEndpoint, RelayClientBridge,
    RelayServer, RelayTcpBridgeGuard, RelayTcpFallbackServer, bridge_quic_and_io,
    bridge_quic_and_tcp, detect_local_lan_ip, finish_gracefully, handshake_inbound, read_frame,
    write_frame,
};
use aa4c_state::{
    AppConfig, ContactRecord, DiscoverySecret, FileFingerprint, FileSecretStore, GrantedRoot,
    LocalIdentityRecord, PersistedMyDevice, PersistedQueuedSend, PublishedService, ReceiveMode,
    ReceivePolicy, SecretStore, StateStore,
};
use aa4c_types::{CommandError, ErrorCode};
use aa4c_wire::{
    CmdCall, CmdResult, SendOffer, TunnelOk, TunnelOpen, WireErrorMessage, WireMessage,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{oneshot, watch};
use zeroize::Zeroize;

use crate::context::CallerContext;
use crate::engine::CommandDispatcher;
use crate::events::EventBus;
use crate::proximity::{
    DefaultHeadlessProximityAdapter, HandoffOutcome, LocalLinkKind, PreparedLocalLink,
    ProximityPlatformAdapter,
};
use crate::relay_runtime::{
    handle_inbound_contact_invite, handle_inbound_relay_message, handle_inbound_share_redeem,
    limits_from_settings,
};
use crate::space_runtime::{
    PendingSpaceInvite, handle_inbound_space_fetch, handle_inbound_space_index,
    handle_inbound_space_invite,
};

const SECRET_SLOT_DEVICE_KEY: &str = "device_key";
pub(crate) const SECRET_SLOT_IDENTITY_ROOT: &str = "identity_root";

/// 启动运行中引擎所需的配置项。
#[derive(Debug, Clone)]
pub struct EngineOptions {
    pub data_dir: PathBuf,
    pub device_name: Option<String>,
    pub bind_addr: SocketAddr,
    pub save_dir: Option<PathBuf>,
    /// 是否允许本设备作为远程访问目标发布本机服务（iOS 仅作前台发起端，须置为 `false`）。
    pub remote_target_enabled: bool,
    /// 是否启用真实局域网 UDP 组播信标发现循环（面向用户的桌面/手机/`aa4c up` 开启，进程内单测默认关闭防互串）。
    pub lan_discovery: bool,
    /// 局域网组播发现组地址与端口（默认 `239.255.41.43:41236`）。
    pub beacon_group: SocketAddrV4,
    /// 可选显式指定自建中转站 UDP 数据面监听地址。
    pub relay_udp_bind: Option<SocketAddr>,
    /// 可选显式指定自建中转站 TLS 1.3/TCP 回退监听地址。
    pub relay_tcp_bind: Option<SocketAddr>,
    /// 是否启动本地 IPC 监听（供同一数据目录的桌面 / CLI / MCP 共享此常驻引擎）。
    pub ipc_enabled: bool,
    /// P1-04：共享空间分页索引单页最大编码字节预算（默认 512 KiB，硬顶永不超过 1 MiB 帧上限）。
    pub space_sync_page_max_bytes: usize,
    /// P1-04：是否在 Hello 中声明支持 `space-sync-paged`（测试模拟旧节点时可设为 `false`）。
    pub advertise_paged_space_sync: bool,
    /// P1-04 测试钩子：若设为 `Some(k)`，入站空间分页同步收到第 `k` 页并持久化断点后主动断开一次连接，用于验证断点续传。
    pub fail_space_sync_after_inbound_pages: Option<u32>,
    /// 3.1 P0：在默认数据目录尚无数据库但检测到历史旧目录时，拒绝静默新建陌生身份，要求先迁移或显式选择。
    pub enforce_legacy_migration_guard: bool,
    /// 3.1 P0：可选覆盖历史旧目录扫描清单（为 `None` 时使用默认 `legacy_temp_data_dirs()`，便于隔离测试）。
    pub legacy_candidate_dirs: Option<Vec<PathBuf>>,
    /// 3.1 P0 测试钩子：模拟下一次身份加入/恢复落盘事务失败，验证内存、磁盘与私钥不分裂。
    pub fail_next_identity_commit: bool,
    /// 3.2 P0 测试钩子：模拟下一次一次性取件传输完成后终态核销写盘失败，验证重启后不可二次兑现。
    pub fail_next_share_finalize: bool,
}

impl EngineOptions {
    /// 进程内回环默认配置（用于自动化测试与短生命周期命令，不主动对外广播）。
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            device_name: None,
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            save_dir: None,
            remote_target_enabled: true,
            lan_discovery: false,
            beacon_group: SocketAddrV4::new(DEFAULT_BEACON_MULTICAST_V4, DEFAULT_BEACON_PORT),
            relay_udp_bind: None,
            relay_tcp_bind: None,
            ipc_enabled: false,
            space_sync_page_max_bytes: 512 * 1024,
            advertise_paged_space_sync: true,
            fail_space_sync_after_inbound_pages: None,
            enforce_legacy_migration_guard: false,
            legacy_candidate_dirs: None,
            fail_next_identity_commit: false,
            fail_next_share_finalize: false,
        }
    }

    /// 面向真实用户的桌面/移动端外壳配置：监听非回环网卡、开启局域网信标自动发现与本地 IPC。
    pub fn for_shell(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            bind_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            lan_discovery: true,
            ipc_enabled: true,
            ..Self::new(data_dir)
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

    pub fn with_remote_target_enabled(mut self, enabled: bool) -> Self {
        self.remote_target_enabled = enabled;
        self
    }

    pub fn with_lan_discovery(mut self, enabled: bool) -> Self {
        self.lan_discovery = enabled;
        self
    }

    pub fn with_beacon_group(mut self, group: SocketAddrV4) -> Self {
        self.beacon_group = group;
        self
    }

    pub fn with_relay_udp_bind(mut self, addr: SocketAddr) -> Self {
        self.relay_udp_bind = Some(addr);
        self
    }

    pub fn with_relay_tcp_bind(mut self, addr: SocketAddr) -> Self {
        self.relay_tcp_bind = Some(addr);
        self
    }

    pub fn with_ipc(mut self, enabled: bool) -> Self {
        self.ipc_enabled = enabled;
        self
    }

    /// 设置共享空间分页同步的单页最大编码字节预算（用于 P1-04 大目录分页及测试）。
    pub fn with_space_sync_page_max_bytes(mut self, max_bytes: usize) -> Self {
        self.space_sync_page_max_bytes = max_bytes;
        self
    }

    /// 控制是否广播 `space-sync-paged` 能力（测试模拟旧节点行为时可置 `false`）。
    pub fn with_advertise_paged_space_sync(mut self, enabled: bool) -> Self {
        self.advertise_paged_space_sync = enabled;
        self
    }

    /// 启用建库前历史旧目录守卫（默认目录存在旧身份时拒绝静默创建陌生新身份）。
    pub fn with_legacy_migration_guard(mut self, enabled: bool) -> Self {
        self.enforce_legacy_migration_guard = enabled;
        self
    }

    /// 覆盖历史旧目录扫描清单（隔离测试用）。
    pub fn with_legacy_candidate_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.legacy_candidate_dirs = Some(dirs);
        self
    }

    /// 测试钩子：注入下一次身份加入/恢复落盘事务失败。
    pub fn with_fail_next_identity_commit(mut self, fail: bool) -> Self {
        self.fail_next_identity_commit = fail;
        self
    }

    /// 测试钩子：注入下一次一次性取件终态落盘失败。
    pub fn with_fail_next_share_finalize(mut self, fail: bool) -> Self {
        self.fail_next_share_finalize = fail;
        self
    }

    /// 测试钩子：入站分页同步落盘第 `pages` 页断点后中断一次连接以验证断点续传。
    pub fn with_fail_space_sync_after_inbound_pages(mut self, pages: Option<u32>) -> Self {
        self.fail_space_sync_after_inbound_pages = pages;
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
    peer_device: Option<PublicKey>,
    decision_tx: Option<oneshot::Sender<OfferDecision>>,
    webdrop_staged: Option<StagedWebUpload>,
}

impl fmt::Debug for PendingInboxEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingInboxEntry")
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

/// 端口转发（Tunnel）摘要，发起端只监听 `127.0.0.1`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelSummary {
    pub id: String,
    pub device: String,
    pub service: String,
    pub local_addr: SocketAddr,
}

/// 目标设备上记录的远程访问审计条目（book/src/network/remote-access.md）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceAuditRecord {
    pub at: u64,
    pub peer_device: String,
    pub service: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

pub(crate) struct ActiveInboundTunnel {
    pub(crate) peer_device: PublicKey,
    service: String,
    pub(crate) cancel_tx: watch::Sender<bool>,
}

impl fmt::Debug for ActiveInboundTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveInboundTunnel")
            .field("peer_device", &self.peer_device)
            .field("service", &self.service)
            .finish_non_exhaustive()
    }
}

struct ActiveOutboundTunnel {
    summary: TunnelSummary,
    cancel_tx: watch::Sender<bool>,
}

impl fmt::Debug for ActiveOutboundTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveOutboundTunnel")
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

/// 等待接收方上线（如 iPhone 打开 AA4C）的发送排队条目摘要（S15 / 结项 #15）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedSendSummary {
    pub id: String,
    pub to: String,
    pub peer_device: String,
    pub relation: String,
    pub status: String,
    pub files: Vec<String>,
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

/// 等待邀请方人工确认的入站联系人请求摘要（P0-4 / flows.md）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingContactRequestSummary {
    pub approval_id: String,
    pub invite_id: String,
    pub peer_person_fingerprint: String,
    pub peer_name: String,
    pub safety_digits: String,
    pub safety_symbols: String,
    pub received_at: u64,
}

pub(crate) struct PendingContactRequest {
    pub(crate) summary: PendingContactRequestSummary,
    pub(crate) decision_tx: Option<oneshot::Sender<(bool, Option<String>)>>,
}

impl fmt::Debug for PendingContactRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingContactRequest")
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

pub(crate) struct QueuedSendEntry {
    pub(crate) summary: QueuedSendSummary,
    pub(crate) peer_key: PublicKey,
    plan: Option<SendPlan>,
    /// 非受限主机路径列表（`Some` 表示可跨重启恢复并重投前重新构建 `SendPlan`；受限会话为 `None` 不持久化）。
    persist_host_paths: Option<Vec<String>>,
    /// 确认入队时锁定的源文件字节数与 BLAKE3 摘要（重投前严格复核，防静默改写 P0-02）。
    file_fingerprints: Vec<FileFingerprint>,
}

impl fmt::Debug for QueuedSendEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueuedSendEntry")
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
pub(crate) struct LiveState {
    pub(crate) nearby: BTreeMap<String, NearbyPeer>,
    /// 由真实局域网信标自动发现的设备公钥集合（用于 15 秒超时离线清扫，不误删手动/测试条目）。
    pub(crate) discovered_nearby_keys: BTreeSet<String>,
    pub(crate) my_devices: BTreeMap<String, MyDeviceSummary>,
    pub(crate) transfers: BTreeMap<String, TransferRecord>,
    pub(crate) cancel_handles: BTreeMap<String, CancelHandle>,
    pub(crate) send_queue: BTreeMap<String, QueuedSendEntry>,
    pending_inbox: BTreeMap<String, PendingInboxEntry>,
    pub(crate) pending_contact_requests: BTreeMap<String, PendingContactRequest>,
    pub(crate) active_join_ticket: Option<crate::device_join::ActiveJoinTicket>,
    pub(crate) pending_device_join_requests:
        BTreeMap<String, crate::device_join::PendingDeviceJoinRequest>,
    pub(crate) in_flight_invites: BTreeSet<String>,
    pub(crate) in_flight_shares: BTreeSet<String>,
    /// 已成功向对端传输但本地核销落盘失败的一次性取件链接集合（禁止回退为可取，防重复交付 P0-05）。
    pub(crate) delivered_unfinalized_shares: BTreeSet<String>,
    pub(crate) inbox_history: Vec<InboxItem>,
    pub(crate) gate: InboxGate,
    pub(crate) inbound_tunnels: BTreeMap<u64, ActiveInboundTunnel>,
    outbound_tunnels: BTreeMap<String, ActiveOutboundTunnel>,
    service_audits: Vec<ServiceAuditRecord>,
    pub(crate) peer_tiers: BTreeMap<PublicKey, ConnectionTier>,
    webdrop_sessions: BTreeMap<String, WebDropHandle>,
    pub(crate) pending_space_invites: BTreeMap<String, PendingSpaceInvite>,
    pub(crate) known_member_devices: BTreeMap<PublicKey, Vec<(PublicKey, SocketAddr)>>,
    pub(crate) plugin_notify_windows: BTreeMap<String, VecDeque<u64>>,
}

pub(crate) type JoinedIdentityInput = (PublicKey, Vec<PrimaryEpoch>, DeviceCert, DeviceKey);

/// 持有异步运行时句柄、QUIC 端点、自建中转站与持久化状态的引擎内核。
///
/// 注意：真正的 `tokio::runtime::Runtime` 由外层 `Engine` 独占持有，不在 `Arc<LiveRuntime>` 内，
/// 避免后台异步任务在退出时成为最后一个强引用而在 tokio worker 线程里 drop Runtime 导致 panic，
/// 同时确保 `Engine::shutdown` / `Drop` 同步回收全部后台任务后再释放 `redb` 数据库锁。
pub(crate) struct LiveRuntime {
    pub(crate) runtime: tokio::runtime::Handle,
    pub(crate) endpoint: QuicEndpoint,
    pub(crate) relay_server: RelayServer,
    pub(crate) relay_tcp_server: OnceLock<RelayTcpFallbackServer>,
    pub(crate) relay_bridges: Mutex<Vec<RelayClientBridge>>,
    pub(crate) relay_tcp_guards: Mutex<Vec<RelayTcpBridgeGuard>>,
    pub(crate) local_addr: SocketAddr,
    pub(crate) data_dir: PathBuf,
    config_path: PathBuf,
    save_dir: PathBuf,
    pub(crate) save_root: Arc<GrantedRoot>,
    pub(crate) secrets: FileSecretStore,
    pub(crate) store: Mutex<StateStore>,
    config: Mutex<AppConfig>,
    pub(crate) identity: Mutex<LocalIdentityRecord>,
    pub(crate) state: Mutex<LiveState>,
    pub(crate) events: Arc<EventBus>,
    proximity_adapter: Mutex<Arc<dyn ProximityPlatformAdapter>>,
    dispatcher: OnceLock<Weak<CommandDispatcher>>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    remote_target_enabled: bool,
    pub(crate) space_sync_page_max_bytes: usize,
    advertise_paged_space_sync: bool,
    pub(crate) fail_space_sync_after_inbound_pages: AtomicU32,
    pub(crate) startup_legacy_migration: aa4c_state::LegacyMigrationReport,
    pub(crate) fail_next_identity_commit: AtomicBool,
    pub(crate) fail_next_share_finalize: AtomicBool,
    in_background: AtomicBool,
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
    ) -> Result<(Arc<Self>, tokio::runtime::Runtime), CommandError> {
        // 3.1 P0：在创建任何目录、数据库或新身份之前独立只读探测全部历史默认目录。
        let legacy_candidates = options
            .legacy_candidate_dirs
            .clone()
            .unwrap_or_else(aa4c_state::legacy_temp_data_dirs);
        let startup_legacy_migration =
            aa4c_state::inspect_legacy_data_migration_report(&options.data_dir, &legacy_candidates);
        if options.enforce_legacy_migration_guard
            && matches!(
                startup_legacy_migration.status,
                aa4c_state::LegacyDataMigrationStatus::LegacyOnly
                    | aa4c_state::LegacyDataMigrationStatus::MultipleLegacyCandidates
            )
        {
            let found_paths: Vec<String> = startup_legacy_migration
                .candidates
                .iter()
                .map(|c| c.path.display().to_string())
                .collect();
            let first = found_paths.first().cloned().unwrap_or_default();
            return Err(CommandError::needs_human(format!(
                "检测到早期版本旧数据目录（{}），而新默认目录 {} 尚未初始化；已停止启动以避免静默创建陌生新身份",
                found_paths.join(", "),
                options.data_dir.display()
            ))
            .with_hint(format!(
                "请运行 `aa4c doctor --json` 查看旧身份候选，使用 `aa4c migrate --from \"{first}\"` 安全暂存迁移，或传 `--home \"{first}\"` 继续使用旧目录；若确认放弃旧身份全新初始化，请加 `--fresh-identity`"
            )));
        }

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
        // 3.2 P0：启动时隔离上次崩溃或核销写盘失败遗留的 Reserved 一次性链接，绝不重启后再次交付。
        if let Ok(quarantined) = store.reconcile_shares_on_startup()
            && !quarantined.is_empty()
        {
            events.publish(
                "share.startup_quarantined",
                json!({
                    "share_ids": quarantined,
                    "state": "delivered_pending_finalize",
                    "notice_zh": "检测到上次退出时未完成核销确认的一次性发送链接，已隔离为「需核对」状态以防重复取件。",
                }),
            );
        }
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

        let relay_settings = store.relay_settings().unwrap_or_default();
        // 推导中转站 UDP 数据面与 TCP 回退监听地址：
        // - 回环测试默认绑定 127.0.0.1:0（零端口冲突）；
        // - 非回环显式端口（如 Docker 0.0.0.0:41234）时，TCP 回退复用同端口（41234/TCP），
        //   UDP 数据面默认使用下一端口（41235/UDP），均可经选项显式覆盖。
        let relay_bind = options.relay_udp_bind.unwrap_or_else(|| {
            if options.bind_addr.ip().is_loopback() {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
            } else if options.bind_addr.port() != 0 {
                SocketAddr::new(
                    options.bind_addr.ip(),
                    options.bind_addr.port().saturating_add(1),
                )
            } else {
                SocketAddr::new(options.bind_addr.ip(), 0)
            }
        });
        let relay_server = runtime
            .block_on(async {
                RelayServer::bind(
                    identity.person,
                    relay_bind,
                    limits_from_settings(&relay_settings),
                )
                .await
            })
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("bind relay server: {e}")))?;

        let mut initial_state = LiveState::default();
        // 从持久化状态库恢复已加入过的「我的其他设备」（分离身份与短期在线地址）及吊销状态。
        let revoked_set: BTreeSet<PublicKey> = store
            .list_revocations_for(&identity.person)
            .unwrap_or_default()
            .into_iter()
            .map(|r| r.target_device)
            .collect();
        for dev in store.list_my_devices().unwrap_or_default() {
            if dev.device_hex == identity.device.to_hex() {
                continue;
            }
            let is_revoked = dev.revoked
                || PublicKey::from_hex(&dev.device_hex).is_ok_and(|k| revoked_set.contains(&k));
            initial_state.my_devices.insert(
                dev.device_hex.clone(),
                MyDeviceSummary {
                    device_hex: dev.device_hex,
                    device_fingerprint: dev.device_fingerprint,
                    name: dev.name,
                    platform: dev.platform,
                    role: dev.role,
                    addr: None,
                    is_self: false,
                    revoked: is_revoked,
                },
            );
        }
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
        // 恢复跨重启持久化的非受限待发送队列（delivering 复位为 waiting_peer；
        // 若旧版记录含文件但缺少已验证文件指纹，强制置为 needs_reconfirm 绝不静默发送当前磁盘文件）。
        let mut max_queue_seq: u64 = 0;
        for item in store.list_send_queue().unwrap_or_default() {
            if let Some(num) = item
                .id
                .strip_prefix("q-")
                .and_then(|s| s.parse::<u64>().ok())
            {
                max_queue_seq = max_queue_seq.max(num);
            }
            let Ok(peer_key) = PublicKey::from_hex(&item.peer_key_hex) else {
                continue;
            };
            let lacks_file_fingerprint =
                !item.files.is_empty() && item.file_fingerprints.is_empty();
            let (restored_status, restored_err) = if lacks_file_fingerprint
                && matches!(item.status.as_str(), "waiting_peer" | "delivering")
            {
                (
                    "needs_reconfirm".to_string(),
                    Some(
                        "legacy queued task lacks verified source file fingerprint; please reconfirm before sending"
                            .to_string(),
                    ),
                )
            } else if item.status == "delivering" {
                ("waiting_peer".to_string(), item.last_error)
            } else {
                (item.status.clone(), item.last_error)
            };
            let persist_host_paths = Some(item.host_paths.clone());
            initial_state.send_queue.insert(
                item.id.clone(),
                QueuedSendEntry {
                    summary: QueuedSendSummary {
                        id: item.id,
                        to: item.to,
                        peer_device: item.peer_device,
                        relation: item.relation,
                        status: restored_status,
                        files: item.files,
                        text: item.text,
                        attempts: item.attempts,
                        transfer_id: item.transfer_id,
                        last_error: restored_err,
                        created_at: item.created_at,
                        last_attempt_at: item.last_attempt_at,
                    },
                    peer_key,
                    plan: None,
                    persist_host_paths,
                    file_fingerprints: item.file_fingerprints,
                },
            );
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let live = Arc::new(Self {
            runtime: runtime.handle().clone(),
            endpoint,
            relay_server,
            relay_tcp_server: OnceLock::new(),
            relay_bridges: Mutex::new(Vec::new()),
            relay_tcp_guards: Mutex::new(Vec::new()),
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
            proximity_adapter: Mutex::new(Arc::new(DefaultHeadlessProximityAdapter)),
            dispatcher: OnceLock::new(),
            shutdown_tx,
            remote_target_enabled: options.remote_target_enabled,
            space_sync_page_max_bytes: options.space_sync_page_max_bytes,
            advertise_paged_space_sync: options.advertise_paged_space_sync,
            fail_space_sync_after_inbound_pages: AtomicU32::new(
                options.fail_space_sync_after_inbound_pages.unwrap_or(0),
            ),
            startup_legacy_migration,
            fail_next_identity_commit: AtomicBool::new(options.fail_next_identity_commit),
            fail_next_share_finalize: AtomicBool::new(options.fail_next_share_finalize),
            in_background: AtomicBool::new(false),
            seq: AtomicU64::new(max_queue_seq.saturating_add(1)),
        });

        // 启动与 UDP RelayServer 共享策略/吊销/circuit 的极窄 TLS 1.3 over TCP 回退监听（ADR 0022）。
        let weak_live = Arc::downgrade(&live);
        let tcp_ctx_provider: aa4c_net::HandshakeContextProvider = Arc::new(move || {
            let Some(strong) = weak_live.upgrade() else {
                return Err(aa4c_net::NetError::RelayRejected(
                    "engine shutting down".to_string(),
                ));
            };
            strong
                .handshake_context()
                .map_err(|e| aa4c_net::NetError::RelayRejected(e.message))
        });
        let tcp_bind = options.relay_tcp_bind.unwrap_or_else(|| {
            if options.bind_addr.ip().is_loopback() {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
            } else if options.bind_addr.port() != 0 {
                SocketAddr::new(options.bind_addr.ip(), options.bind_addr.port())
            } else {
                SocketAddr::new(options.bind_addr.ip(), 0)
            }
        });
        let tcp_srv = live
            .runtime
            .block_on(async {
                RelayTcpFallbackServer::bind(
                    tcp_bind,
                    &device_key,
                    live.relay_server.clone(),
                    tcp_ctx_provider,
                )
                .await
            })
            .map_err(|e| {
                CommandError::new(ErrorCode::Io, format!("bind relay tcp fallback: {e}"))
            })?;
        let _ = live.relay_tcp_server.set(tcp_srv);

        // 同步展开持久化中转策略（包含空间社交中转成员列表）。
        live.refresh_relay_limits();

        if options.lan_discovery {
            crate::discovery::spawn_lan_discovery(
                live.clone(),
                options.beacon_group,
                shutdown_rx.clone(),
            );
        }

        spawn_accept_loop(live.clone(), shutdown_rx);
        Ok((live, runtime))
    }

    pub(crate) fn attach_dispatcher(&self, dispatcher: Weak<CommandDispatcher>) {
        let _ = self.dispatcher.set(dispatcher);
    }

    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// 返回对外可供同局域网设备访问的地址（将 `0.0.0.0` / `::` 解析为探测到的真实本地局域网 IP）。
    pub(crate) fn advertise_addr(&self) -> Option<SocketAddr> {
        if self.local_addr.ip().is_loopback() {
            return Some(self.local_addr);
        }
        if self.local_addr.ip().is_unspecified() {
            return detect_local_lan_ip().map(|ip| SocketAddr::new(ip, self.local_addr.port()));
        }
        Some(self.local_addr)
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

    /// 吊销我的一台设备：普通设备由单台主设备立即吊销；≥2 台主设备时吊销主设备须恢复码（或 2-of-N 联签），
    /// 并立即清理未发队列、切断活跃通道并广播 `identity.sync`（P1-01 / ADR 0021）。
    pub(crate) fn revoke_my_device(
        self: &Arc<Self>,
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
        self.purge_revoked_device_state(target_device);
        self.broadcast_identity_sync(None);
        Ok(rev)
    }

    pub(crate) fn list_services(
        &self,
    ) -> Result<(Vec<PublishedService>, Vec<ServiceAuditRecord>), CommandError> {
        let services = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .list_services()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        };
        let audits = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.service_audits.clone()
        };
        Ok((services, audits))
    }

    pub(crate) fn remote_target_enabled(&self) -> bool {
        self.remote_target_enabled
    }

    pub(crate) fn in_background(&self) -> bool {
        self.in_background.load(Ordering::Relaxed)
    }

    /// 移动端（尤其 iOS）切入后台时调用：主动关闭前台临时本地端口转发并发出诚实生命周期事件。
    pub(crate) fn enter_background(&self) -> usize {
        self.in_background.store(true, Ordering::Relaxed);
        let closed_ids: Vec<String> = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let drained: Vec<(String, ActiveOutboundTunnel)> =
                std::mem::take(&mut state.outbound_tunnels)
                    .into_iter()
                    .collect();
            let mut ids = Vec::with_capacity(drained.len());
            for (id, active) in drained {
                let _ = active.cancel_tx.send(true);
                ids.push(id);
            }
            ids
        };
        let closed_count = closed_ids.len();
        for tunnel_id in closed_ids {
            self.events.publish(
                "tunnel.changed",
                json!({
                    "action": "closed",
                    "tunnel": tunnel_id,
                    "reason": "app_backgrounded",
                }),
            );
        }
        self.events.publish(
            "lifecycle.background",
            json!({
                "in_background": true,
                "closed_tunnels": closed_count,
                "notice_zh": "已切到后台：临时本地转发已停止；打开 AA4C 即可接收新文件。",
            }),
        );
        closed_count
    }

    /// 移动端回到前台时调用：恢复前台标记、发出事件并尝试重投本机积压的发送排队项。
    pub(crate) fn enter_foreground(self: &Arc<Self>) -> usize {
        self.in_background.store(false, Ordering::Relaxed);
        self.events.publish(
            "lifecycle.foreground",
            json!({
                "in_background": false,
                "notice_zh": "AA4C 已回到前台，可以正常收发文件与打开远程转发。",
            }),
        );
        let (started, _) = self.flush_send_queue(None, None);
        started.len()
    }

    pub(crate) fn publish_service(&self, service: &PublishedService) -> Result<(), CommandError> {
        if !self.remote_target_enabled {
            return Err(CommandError::unsupported(
                "publishing remote services is disabled on this platform (iOS foreground-only initiator)",
            )
            .with_hint("open tunnel.open from iOS foreground to connect to your desktop or NAS"));
        }
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        store
            .publish_service(service)
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))
    }

    pub(crate) fn unpublish_service(&self, name: &str) -> Result<bool, CommandError> {
        let removed = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .unpublish_service(name)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        };
        // 下线服务后立即断开该服务的全部活跃转发。
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for active in state.inbound_tunnels.values() {
            if active.service == name {
                let _ = active.cancel_tx.send(true);
            }
        }
        Ok(removed)
    }

    pub(crate) fn list_tunnels(&self) -> Vec<TunnelSummary> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .outbound_tunnels
            .values()
            .map(|t| t.summary.clone())
            .collect()
    }

    /// 在发起设备上开启一个只监听 `127.0.0.1` 的端口转发，将本机 TCP 连接送到我另一台设备开放的服务。
    pub(crate) fn open_tunnel(
        self: &Arc<Self>,
        device_label: String,
        peer_key: PublicKey,
        peer_addr: Option<SocketAddr>,
        service: String,
        local_port: u16,
    ) -> Result<TunnelSummary, CommandError> {
        // 严格只监听回环地址 127.0.0.1，绝不监听 0.0.0.0（remote-access.md）。
        let bind_addr = SocketAddr::from(([127, 0, 0, 1], local_port));
        let listener = self
            .runtime
            .block_on(async { tokio::net::TcpListener::bind(bind_addr).await })
            .map_err(|e| {
                CommandError::new(ErrorCode::Io, format!("bind 127.0.0.1:{local_port}: {e}"))
            })?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;

        let tunnel_id = format!("tun-{}", self.seq.fetch_add(1, Ordering::Relaxed));
        let summary = TunnelSummary {
            id: tunnel_id.clone(),
            device: device_label,
            service: service.clone(),
            local_addr,
        };
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.outbound_tunnels.insert(
                tunnel_id.clone(),
                ActiveOutboundTunnel {
                    summary: summary.clone(),
                    cancel_tx,
                },
            );
        }

        let this = Arc::clone(self);
        let svc_name = service;
        self.runtime.spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_rx.changed() => {
                        if *cancel_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else {
                            break;
                        };
                        let conn_this = Arc::clone(&this);
                        let conn_svc = svc_name.clone();
                        let conn_cancel = cancel_rx.clone();
                        tokio::spawn(async move {
                            let _ = forward_single_tcp_to_peer(
                                conn_this,
                                peer_key,
                                peer_addr,
                                conn_svc,
                                tcp,
                                conn_cancel,
                            )
                            .await;
                        });
                    }
                }
            }
        });

        self.events.publish(
            "tunnel.changed",
            json!({
                "action": "opened",
                "tunnel": summary.id,
                "device": summary.device,
                "service": summary.service,
                "local_addr": summary.local_addr.to_string(),
            }),
        );
        Ok(summary)
    }

    pub(crate) fn close_tunnel(&self, tunnel_id: &str) -> Result<(), CommandError> {
        let removed = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.outbound_tunnels.remove(tunnel_id)
        };
        let Some(active) = removed else {
            return Err(CommandError::not_found(format!(
                "tunnel `{tunnel_id}` not found"
            )));
        };
        let _ = active.cancel_tx.send(true);
        self.events.publish(
            "tunnel.changed",
            json!({
                "action": "closed",
                "tunnel": tunnel_id,
            }),
        );
        Ok(())
    }

    /// 将任意异步读写流连接到目标我的设备的指定服务（供本地 `aa4c connect` 与 IPC 透传共用）。
    ///
    /// 若提供 `ready_banner`，将在远端返回 `TunnelOk` 后先写出握手响应再开始原始字节双向桥接；
    /// 握手失败时归还 `writer`，便于 IPC 服务端向客户端写出结构化错误帧。
    pub(crate) async fn connect_service_over_io<R, W>(
        &self,
        peer_key: PublicKey,
        peer_addr: Option<SocketAddr>,
        service: String,
        reader: R,
        mut writer: W,
        ready_banner: Option<&[u8]>,
    ) -> Result<(), (CommandError, Option<W>)>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        use tokio::io::AsyncWriteExt;

        let cancel_rx = self.shutdown_tx.subscribe();
        let candidates = peer_addr
            .map(|addr| {
                vec![DirectCandidate {
                    addr,
                    tier: ConnectionTier::Lan,
                }]
            })
            .unwrap_or_default();

        let conn = match self
            .dial_peer_via_ladder(peer_key, candidates, None, None)
            .await
        {
            Ok(c) => c,
            Err(err) => return Err((err, Some(writer))),
        };
        if !matches!(conn.peer.relation(), PeerRelation::MyDevice(_)) {
            conn.peer.close(b"not my device");
            return Err((
                CommandError::permission_denied(
                    "remote access is only allowed across my own devices",
                ),
                Some(writer),
            ));
        }
        let (mut send, mut recv) = match conn.peer.open_bi().await {
            Ok(pair) => pair,
            Err(e) => {
                return Err((
                    CommandError::new(ErrorCode::Unreachable, e.to_string()),
                    Some(writer),
                ));
            }
        };
        if let Err(e) =
            write_frame(&mut send, &WireMessage::TunnelOpen(TunnelOpen { service })).await
        {
            return Err((
                CommandError::new(ErrorCode::Unreachable, e.to_string()),
                Some(writer),
            ));
        }
        match read_frame(&mut recv).await {
            Ok(WireMessage::TunnelOk(_)) => {}
            Ok(WireMessage::Error(err)) => {
                conn.peer.close(b"rejected");
                return Err((CommandError::new(err.code, err.message), Some(writer)));
            }
            Ok(_) => {
                conn.peer.close(b"bad reply");
                return Err((
                    CommandError::internal("unexpected reply to tunnel.open"),
                    Some(writer),
                ));
            }
            Err(e) => {
                return Err((
                    CommandError::new(ErrorCode::Unreachable, e.to_string()),
                    Some(writer),
                ));
            }
        }

        if let Some(banner) = ready_banner {
            if let Err(e) = writer.write_all(banner).await {
                conn.peer.close(b"ipc write failed");
                return Err((CommandError::new(ErrorCode::Io, e.to_string()), None));
            }
            if let Err(e) = writer.flush().await {
                conn.peer.close(b"ipc flush failed");
                return Err((CommandError::new(ErrorCode::Io, e.to_string()), None));
            }
        }

        let _ = bridge_quic_and_io(send, recv, reader, writer, cancel_rx).await;
        conn.peer.close(b"done");
        drop(conn.bridge);
        Ok(())
    }

    /// 标准输入输出直连目标我的设备的指定服务（供 `aa4c connect` 作 SSH `ProxyCommand`）。
    pub(crate) fn connect_stdio(
        &self,
        peer_key: PublicKey,
        peer_addr: Option<SocketAddr>,
        service: String,
    ) -> Result<(), CommandError> {
        self.runtime
            .block_on(self.connect_service_over_io(
                peer_key,
                peer_addr,
                service,
                tokio::io::stdin(),
                tokio::io::stdout(),
                None,
            ))
            .map_err(|(err, _)| err)
    }

    pub(crate) fn list_my_devices(&self) -> Vec<MyDeviceSummary> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.my_devices.values().cloned().collect()
    }

    pub(crate) fn persist_my_devices(&self) -> Result<(), CommandError> {
        let records: Vec<PersistedMyDevice> = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .my_devices
                .values()
                .filter(|d| !d.is_self)
                .map(|d| PersistedMyDevice {
                    device_hex: d.device_hex.clone(),
                    device_fingerprint: d.device_fingerprint.clone(),
                    name: d.name.clone(),
                    platform: d.platform.clone(),
                    role: d.role,
                    revoked: d.revoked,
                })
                .collect()
        };
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        store
            .save_my_devices(&records)
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))
    }

    pub(crate) fn persist_send_queue(&self) -> Result<(), CommandError> {
        let records: Vec<PersistedQueuedSend> = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .send_queue
                .values()
                .filter_map(|e| {
                    let host_paths = e.persist_host_paths.as_ref()?.clone();
                    Some(PersistedQueuedSend {
                        id: e.summary.id.clone(),
                        to: e.summary.to.clone(),
                        peer_key_hex: e.peer_key.to_hex(),
                        peer_device: e.summary.peer_device.clone(),
                        relation: e.summary.relation.clone(),
                        status: e.summary.status.clone(),
                        files: e.summary.files.clone(),
                        host_paths,
                        file_fingerprints: e.file_fingerprints.clone(),
                        text: e.summary.text.clone(),
                        attempts: e.summary.attempts,
                        transfer_id: e.summary.transfer_id.clone(),
                        last_error: e.summary.last_error.clone(),
                        created_at: e.summary.created_at,
                        last_attempt_at: e.summary.last_attempt_at,
                    })
                })
                .collect()
        };
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        store
            .save_send_queue(&records)
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))
    }

    pub(crate) fn register_my_device(&self, dev: MyDeviceSummary) {
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.my_devices.insert(dev.device_hex.clone(), dev);
        }
        let _ = self.persist_my_devices();
    }

    pub(crate) fn register_my_device_live(self: &Arc<Self>, dev: MyDeviceSummary) {
        let peer_hex = dev.device_hex.clone();
        let addr = dev.addr;
        let revoked = dev.revoked;
        self.register_my_device(dev);
        if !revoked && let Some(peer_addr) = addr {
            self.trigger_queued_sends_for_peer(&peer_hex, peer_addr);
        }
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

    pub(crate) fn classify_nearby_device_relation(&self, device: &PublicKey) -> String {
        let hex = device.to_hex();
        let candidate_persons: Vec<PublicKey> = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard
                .my_devices
                .get(&hex)
                .is_some_and(|d| !d.is_self && !d.revoked)
            {
                return "my_device".to_string();
            }
            guard
                .known_member_devices
                .iter()
                .filter_map(|(person, devs)| {
                    devs.iter().any(|(dk, _)| dk == device).then_some(*person)
                })
                .collect()
        };
        if !candidate_persons.is_empty() {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            if let Ok(list) = store.list_contacts()
                && candidate_persons
                    .iter()
                    .any(|person| list.iter().any(|c| c.person == *person))
            {
                return "contact".to_string();
            }
        }
        "stranger".to_string()
    }

    /// 由真实局域网信标循环上报发现的设备：仅在新增或地址/关系变化时发 `nearby.changed` 避免刷屏，
    /// 同时自动唤醒等待该设备的 `send.queue` 条目。
    pub(crate) fn observe_discovered_nearby(self: &Arc<Self>, peer: NearbyPeer) {
        let peer_hex = peer.device_hex.clone();
        let peer_addr = peer.addr;
        let changed = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.discovered_nearby_keys.insert(peer_hex.clone());
            let prev = guard.nearby.get(&peer_hex);
            let is_changed = match prev {
                None => true,
                Some(old) => {
                    old.addr != peer.addr
                        || old.display_name != peer.display_name
                        || old.relation != peer.relation
                }
            };
            guard.nearby.insert(peer_hex.clone(), peer.clone());
            is_changed
        };
        if changed {
            self.events.publish(
                "nearby.changed",
                json!({
                    "action": "found",
                    "device": peer.device_fingerprint,
                    "name": peer.display_name,
                    "relation": peer.relation,
                    "addr": peer.addr.to_string(),
                }),
            );
        }
        self.trigger_queued_sends_for_peer(&peer_hex, peer_addr);
    }

    /// 清扫超过 `expiry_secs` 秒未续期的组播发现设备并发出离线事件。
    pub(crate) fn expire_stale_nearby(&self, now: u64, expiry_secs: u64) {
        let expired: Vec<NearbyPeer> = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let stale_keys: Vec<String> = guard
                .discovered_nearby_keys
                .iter()
                .filter(|k| {
                    guard
                        .nearby
                        .get(*k)
                        .is_some_and(|p| now.saturating_sub(p.last_seen) > expiry_secs)
                })
                .cloned()
                .collect();
            let mut out = Vec::with_capacity(stale_keys.len());
            for k in stale_keys {
                guard.discovered_nearby_keys.remove(&k);
                if let Some(p) = guard.nearby.remove(&k) {
                    out.push(p);
                }
            }
            out
        };
        for peer in expired {
            self.events.publish(
                "nearby.changed",
                json!({
                    "action": "expired",
                    "device": peer.device_fingerprint,
                    "name": peer.display_name,
                    "relation": peer.relation,
                }),
            );
        }
    }

    pub(crate) fn register_nearby(self: &Arc<Self>, peer: NearbyPeer) {
        let peer_hex = peer.device_hex.clone();
        let peer_addr = peer.addr;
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
        self.trigger_queued_sends_for_peer(&peer_hex, peer_addr);
    }

    /// 解析 `send.queue` 的目标：仅允许「我的设备」与「已知联系人」，严禁对陌生人静默排队；
    /// 遇重名歧义或已吊销目标立即终止，绝不自动猜测第一台（P0-03）。
    pub(crate) fn resolve_queue_target(
        &self,
        to: &str,
    ) -> Result<(PublicKey, Option<SocketAddr>, String), CommandError> {
        let (needle, explicit_addr) = if let Some((hex, addr_str)) = to.split_once('@') {
            let addr: SocketAddr = addr_str
                .parse()
                .map_err(|_| CommandError::invalid_params("invalid target socket address"))?;
            (hex, Some(addr))
        } else {
            (to, None)
        };

        // 1. 显式 `my:` 作用域严格只在「我的设备」中解析：歧义/已吊销/未找到均直接返回，绝不越界回退。
        if needle.starts_with("my:") {
            let (key, known_addr) = self.resolve_my_device(needle)?;
            let nearby_addr = {
                let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.nearby.get(&key.to_hex()).map(|p| p.addr)
            };
            return Ok((
                key,
                explicit_addr.or(nearby_addr).or(known_addr),
                "my_device".to_string(),
            ));
        }

        // 2. 先查「我的设备」：只有 NotFound 才继续向下查，歧义或已吊销立即终止。
        match self.resolve_my_device(needle) {
            Ok((key, known_addr)) => {
                let nearby_addr = {
                    let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.nearby.get(&key.to_hex()).map(|p| p.addr)
                };
                return Ok((
                    key,
                    explicit_addr.or(nearby_addr).or(known_addr),
                    "my_device".to_string(),
                ));
            }
            Err(err) if err.code != ErrorCode::NotFound => return Err(err),
            Err(_) => {}
        }

        // 3. 查附近表里已知关系的「我的设备」或「联系人」：收集全部匹配，多于一个报歧义。
        {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let matches: Vec<&NearbyPeer> = guard
                .nearby
                .values()
                .filter(|p| {
                    (p.device_hex == needle
                        || p.device_fingerprint == needle
                        || p.display_name == needle)
                        && matches!(p.relation.as_str(), "my_device" | "contact")
                })
                .collect();
            match matches.as_slice() {
                [only] => {
                    let key = PublicKey::from_hex(&only.device_hex)
                        .map_err(|_| CommandError::internal("corrupt nearby device key"))?;
                    return Ok((
                        key,
                        explicit_addr.or(Some(only.addr)),
                        only.relation.clone(),
                    ));
                }
                [] => {}
                many => {
                    let candidates: Vec<String> = many
                        .iter()
                        .map(|p| format!("{} ({})", p.display_name, p.device_fingerprint))
                        .collect();
                    return Err(CommandError::invalid_params(format!(
                        "target `{to}` is ambiguous ({} matching devices)",
                        many.len()
                    ))
                    .with_hint(format!(
                        "specify a unique device fingerprint: {}",
                        candidates.join(", ")
                    )));
                }
            }
        }

        // 4. 查联系人表（支持个人公钥、短指纹或唯一备注名）；重名或联系人有多台设备均报歧义。
        let contacts = self.list_contacts()?;
        let matched_contacts: Vec<&ContactRecord> = contacts
            .iter()
            .filter(|c| {
                c.person.to_hex() == needle
                    || c.person.fingerprint().short_hex() == needle
                    || c.remark == needle
            })
            .collect();
        match matched_contacts.as_slice() {
            [contact] => {
                let (key, addr) = self.resolve_unique_contact_device(contact, to, explicit_addr)?;
                return Ok((key, addr, "contact".to_string()));
            }
            [] => {}
            many => {
                let candidates: Vec<String> = many
                    .iter()
                    .map(|c| format!("{} ({})", c.remark, c.person.fingerprint().short_hex()))
                    .collect();
                return Err(CommandError::invalid_params(format!(
                    "contact `{to}` is ambiguous ({} matching contacts)",
                    many.len()
                ))
                .with_hint(format!(
                    "specify a unique contact fingerprint: {}",
                    candidates.join(", ")
                )));
            }
        }

        // 5. 若直接传 64 位设备公钥，确认其属于未吊销的「我的设备」或已知联系人设备，绝不放行陌生人。
        if let Ok(key) = PublicKey::from_hex(needle) {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(dev) = guard.my_devices.get(&key.to_hex()) {
                if dev.revoked {
                    return Err(CommandError::permission_denied(format!(
                        "my device `{}` has been revoked",
                        dev.device_fingerprint
                    )));
                }
                if !dev.is_self {
                    let nearby_addr = guard.nearby.get(&key.to_hex()).map(|p| p.addr);
                    return Ok((
                        key,
                        explicit_addr.or(nearby_addr).or(dev.addr),
                        "my_device".to_string(),
                    ));
                }
            }
            for (person, devices) in &guard.known_member_devices {
                if contacts.iter().any(|c| c.person == *person)
                    && let Some((_, addr)) = devices.iter().find(|(dk, _)| *dk == key)
                {
                    return Ok((key, explicit_addr.or(Some(*addr)), "contact".to_string()));
                }
            }
        }

        Err(CommandError::permission_denied(
            "send.queue is only allowed for my devices or contacts",
        )
        .with_hint(
            "add the device or contact first, or use proximity.send for one-time nearby transfers",
        ))
    }

    fn resolve_unique_contact_device(
        &self,
        contact: &ContactRecord,
        query: &str,
        explicit_addr: Option<SocketAddr>,
    ) -> Result<(PublicKey, Option<SocketAddr>), CommandError> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut candidates: BTreeMap<PublicKey, Option<SocketAddr>> = BTreeMap::new();
        if let Some(devices) = guard.known_member_devices.get(&contact.person) {
            for (dev_key, addr) in devices {
                candidates.insert(*dev_key, Some(*addr));
            }
        }
        for peer in guard.nearby.values() {
            if peer.relation == "contact"
                && (peer.display_name == contact.remark
                    || peer.display_name == contact.person.fingerprint().short_hex())
                && let Ok(pk) = PublicKey::from_hex(&peer.device_hex)
            {
                candidates.insert(pk, Some(peer.addr));
            }
        }
        match candidates.len() {
            0 => Err(CommandError::not_found(format!(
                "contact `{query}` has no known device address yet"
            ))
            .with_hint("pass the contact's device public key once discovered")),
            1 => {
                let Some((dev_key, addr)) = candidates.into_iter().next() else {
                    return Err(CommandError::not_found("contact device disappeared"));
                };
                Ok((dev_key, explicit_addr.or(addr)))
            }
            n => {
                let fps: Vec<String> = candidates
                    .keys()
                    .map(|k| k.fingerprint().short_hex())
                    .collect();
                Err(CommandError::invalid_params(format!(
                    "contact `{query}` has {n} devices; target is ambiguous"
                ))
                .with_hint(format!(
                    "specify the exact device fingerprint: {}",
                    fps.join(", ")
                )))
            }
        }
    }

    pub(crate) fn enqueue_send(
        self: &Arc<Self>,
        to: String,
        peer_key: PublicKey,
        relation: String,
        addr_hint: Option<SocketAddr>,
        mut plan: SendPlan,
        persist_host_paths: Option<Vec<String>>,
    ) -> Result<QueuedSendSummary, CommandError> {
        let file_fingerprints = compute_plan_fingerprints(&mut plan)?;
        let queue_id = format!("q-{}", self.next_seq());
        let files: Vec<String> = plan
            .entries
            .iter()
            .filter(|e| e.entry.kind == aa4c_wire::EntryKind::File)
            .map(|e| e.entry.path.clone())
            .collect();
        let summary = QueuedSendSummary {
            id: queue_id.clone(),
            to,
            peer_device: peer_key.fingerprint().short_hex(),
            relation,
            status: "waiting_peer".to_string(),
            files,
            text: plan.text.clone(),
            attempts: 0,
            transfer_id: None,
            last_error: None,
            created_at: now_secs(),
            last_attempt_at: None,
        };
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.send_queue.insert(
                queue_id.clone(),
                QueuedSendEntry {
                    summary: summary.clone(),
                    peer_key,
                    plan: Some(plan),
                    persist_host_paths,
                    file_fingerprints,
                },
            );
        }
        self.persist_send_queue()?;
        self.events.publish(
            "send.queued",
            json!({
                "queue_id": summary.id,
                "to": summary.to,
                "peer_device": summary.peer_device,
                "relation": summary.relation,
                "status": summary.status,
                "notice_zh": "目标设备暂不在线或未打开 AA4C，已加入待发送队列，将在对方上线后自动重投。",
            }),
        );

        let has_relay = !self
            .relay_bridges
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty();
        if addr_hint.is_some() || has_relay {
            self.try_deliver_queued_item(queue_id.clone(), addr_hint);
        }

        let current = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .send_queue
                .get(&queue_id)
                .map(|e| e.summary.clone())
                .unwrap_or(summary)
        };
        Ok(current)
    }

    pub(crate) fn list_send_queue(&self) -> Vec<QueuedSendSummary> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .send_queue
            .values()
            .map(|e| e.summary.clone())
            .collect()
    }

    pub(crate) fn cancel_send_queue(
        &self,
        queue_id: &str,
    ) -> Result<QueuedSendSummary, CommandError> {
        let (summary, active_transfer) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = guard.send_queue.get_mut(queue_id) else {
                return Err(CommandError::not_found(format!(
                    "queued send `{queue_id}` not found"
                )));
            };
            if entry.summary.status == "delivered" {
                return Err(CommandError::new(
                    ErrorCode::Rejected,
                    "queued send has already been delivered",
                ));
            }
            entry.summary.status = "cancelled".to_string();
            (entry.summary.clone(), entry.summary.transfer_id.clone())
        };
        self.persist_send_queue()?;
        if let Some(tx_id) = active_transfer {
            let _ = self.cancel_transfer(&tx_id);
        }
        self.events.publish(
            "send.queue_cancelled",
            json!({
                "queue_id": summary.id,
                "to": summary.to,
            }),
        );
        Ok(summary)
    }

    pub(crate) fn flush_send_queue(
        self: &Arc<Self>,
        queue_id_filter: Option<&str>,
        to_filter: Option<&str>,
    ) -> (Vec<String>, Vec<String>) {
        let targets: Vec<(String, Option<SocketAddr>, bool)> = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let has_relay = !self
                .relay_bridges
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty();
            guard
                .send_queue
                .values()
                .filter(|entry| entry.summary.status == "waiting_peer")
                .filter(|entry| {
                    queue_id_filter.is_none_or(|qid| entry.summary.id == qid)
                        && to_filter.is_none_or(|needle| {
                            let clean = needle.strip_prefix("my:").unwrap_or(needle);
                            entry.summary.to == needle
                                || entry.summary.to.strip_prefix("my:") == Some(clean)
                                || entry.summary.peer_device == clean
                                || entry.peer_key.to_hex() == clean
                        })
                })
                .map(|entry| {
                    let hex = entry.peer_key.to_hex();
                    let addr = guard
                        .nearby
                        .get(&hex)
                        .map(|p| p.addr)
                        .or_else(|| guard.my_devices.get(&hex).and_then(|d| d.addr));
                    (entry.summary.id.clone(), addr, addr.is_some() || has_relay)
                })
                .collect()
        };

        let mut started = Vec::new();
        let mut still_waiting = Vec::new();
        for (qid, addr, can_try) in targets {
            if can_try {
                self.try_deliver_queued_item(qid.clone(), addr);
                started.push(qid);
            } else {
                still_waiting.push(qid);
            }
        }
        (started, still_waiting)
    }

    fn trigger_queued_sends_for_peer(self: &Arc<Self>, peer_hex: &str, peer_addr: SocketAddr) {
        let matching_ids: Vec<String> = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .send_queue
                .values()
                .filter(|e| e.summary.status == "waiting_peer" && e.peer_key.to_hex() == peer_hex)
                .map(|e| e.summary.id.clone())
                .collect()
        };
        for qid in matching_ids {
            self.try_deliver_queued_item(qid, Some(peer_addr));
        }
    }

    fn try_deliver_queued_item(
        self: &Arc<Self>,
        queue_id: String,
        addr_override: Option<SocketAddr>,
    ) {
        let prepared = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let (peer_key, cached_plan, host_paths, text, expected_fps, addr) = {
                let Some(entry) = guard.send_queue.get(&queue_id) else {
                    return;
                };
                if entry.summary.status != "waiting_peer" {
                    return;
                }
                let hex = entry.peer_key.to_hex();
                // 重投前复核目标设备未被吊销，绝不向已吊销设备续投（P0-6）。
                if entry.summary.relation == "my_device"
                    && guard.my_devices.get(&hex).is_some_and(|d| d.revoked)
                {
                    drop(guard);
                    self.abort_queued_item(&queue_id, "target device has been revoked");
                    return;
                }
                let resolved_addr = addr_override
                    .or_else(|| guard.nearby.get(&hex).map(|p| p.addr))
                    .or_else(|| guard.my_devices.get(&hex).and_then(|d| d.addr));
                (
                    entry.peer_key,
                    entry.plan.clone(),
                    entry.persist_host_paths.clone(),
                    entry.summary.text.clone(),
                    entry.file_fingerprints.clone(),
                    resolved_addr,
                )
            };
            let transfer_id = self.next_transfer_id();
            let mut plan = match cached_plan {
                Some(p) => p,
                None => {
                    let rebuilt = if let Some(t) = text {
                        SendPlan::text(&transfer_id, t)
                    } else if let Some(paths) = host_paths {
                        let bufs: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
                        SendPlan::from_host_paths(&transfer_id, &bufs)
                    } else {
                        Err(aa4c_files::FilesError::InvalidPlan(
                            "queued send has no restorable source",
                        ))
                    };
                    match rebuilt {
                        Ok(p) => p,
                        Err(err) => {
                            drop(guard);
                            self.mark_queued_item_needs_reconfirm(
                                &queue_id,
                                &format!("source unavailable: {err}"),
                            );
                            return;
                        }
                    }
                }
            };
            plan.transfer_id = transfer_id.clone();
            // P0-02：重投前强制复核源文件版本指纹（字节数 + BLAKE3），任何改写均停止并要求重新确认。
            if let Err(err) = verify_plan_fingerprints(&mut plan, &expected_fps) {
                drop(guard);
                self.mark_queued_item_needs_reconfirm(&queue_id, &err.message);
                return;
            }
            if let Some(entry) = guard.send_queue.get_mut(&queue_id) {
                entry.summary.status = "delivering".to_string();
                entry.summary.attempts = entry.summary.attempts.saturating_add(1);
                entry.summary.last_attempt_at = Some(now_secs());
                entry.summary.transfer_id = Some(transfer_id.clone());
            }
            let total_bytes: u64 = plan.entries.iter().map(|e| e.entry.size).sum();
            let files: Vec<String> = plan
                .entries
                .iter()
                .filter(|e| e.entry.kind == aa4c_wire::EntryKind::File)
                .map(|e| e.entry.path.clone())
                .collect();
            let (cancel_tx, cancel_rx) = cancel_channel();
            guard.transfers.insert(
                transfer_id.clone(),
                TransferRecord {
                    id: transfer_id.clone(),
                    direction: "send".to_string(),
                    peer_device: peer_key.fingerprint().short_hex(),
                    status: "running".to_string(),
                    files,
                    text: plan.text.clone(),
                    bytes_done: 0,
                    bytes_total: total_bytes,
                    error: None,
                },
            );
            guard.cancel_handles.insert(transfer_id.clone(), cancel_tx);
            (peer_key, plan, addr, transfer_id, cancel_rx)
        };

        let _ = self.persist_send_queue();
        let (peer_key, plan, peer_addr, tx_id, cancel_rx) = prepared;
        let this = Arc::clone(self);
        let candidates = peer_addr
            .map(|addr| {
                vec![DirectCandidate {
                    addr,
                    tier: ConnectionTier::Lan,
                }]
            })
            .unwrap_or_default();

        self.runtime.spawn(async move {
            let conn = match this
                .dial_peer_via_ladder(peer_key, candidates, None, None)
                .await
            {
                Ok(c) => c,
                Err(err) => {
                    this.finish_transfer_err(&tx_id, "failed", &err.message);
                    let mut guard = this.state.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(entry) = guard.send_queue.get_mut(&queue_id)
                        && entry.summary.status == "delivering"
                    {
                        entry.summary.status = "waiting_peer".to_string();
                        entry.summary.last_error = Some(err.message.clone());
                    }
                    drop(guard);
                    let _ = this.persist_send_queue();
                    this.events.publish(
                        "send.queue_retry_deferred",
                        json!({
                            "queue_id": queue_id,
                            "transfer": tx_id,
                            "error": err.message,
                        }),
                    );
                    return;
                }
            };

            let progress_this = Arc::clone(&this);
            let res = send_transfer(&conn.peer, &plan, &cancel_rx, |p| {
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
                    if let Some(entry) = guard.send_queue.get_mut(&queue_id) {
                        entry.summary.status = "delivered".to_string();
                        entry.summary.last_error = None;
                        entry.summary.transfer_id = Some(tx_id.clone());
                    }
                    drop(guard);
                    let _ = this.persist_send_queue();
                    this.events.publish(
                        "transfer.done",
                        json!({
                            "transfer": tx_id,
                            "direction": "send",
                            "queue_id": queue_id,
                            "files_sent": outcome.files_sent,
                            "bytes_transferred": outcome.bytes_transferred,
                            "resumed_bytes": outcome.resumed_bytes,
                            "connection_tier": conn.tier.as_str(),
                        }),
                    );
                    this.events.publish(
                        "send.queue_delivered",
                        json!({
                            "queue_id": queue_id,
                            "transfer": tx_id,
                            "files_sent": outcome.files_sent,
                            "bytes_transferred": outcome.bytes_transferred,
                        }),
                    );
                }
                Err(aa4c_files::FilesError::Rejected(reason)) => {
                    let msg = reason.as_deref().unwrap_or("rejected by peer").to_string();
                    this.finish_transfer_err(&tx_id, "rejected", &msg);
                    let mut guard = this.state.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(entry) = guard.send_queue.get_mut(&queue_id)
                        && entry.summary.status != "cancelled"
                    {
                        entry.summary.status = "rejected".to_string();
                        entry.summary.last_error = Some(msg);
                    }
                    drop(guard);
                    let _ = this.persist_send_queue();
                }
                Err(aa4c_files::FilesError::SourceChanged { path }) => {
                    let msg = format!(
                        "source file `{path}` changed during transfer; please cancel this queued task and re-select after verifying the file"
                    );
                    this.finish_transfer_err(&tx_id, "cancelled", &msg);
                    // 3.4 P0：传输过程中源文件被改写时同步更新队列为 needs_reconfirm，
                    // 但绝不覆写用户已显式取消（cancelled）的终态。
                    let already_cancelled = {
                        let guard = this.state.lock().unwrap_or_else(PoisonError::into_inner);
                        guard
                            .send_queue
                            .get(&queue_id)
                            .is_some_and(|e| e.summary.status == "cancelled")
                    };
                    if !already_cancelled {
                        this.mark_queued_item_needs_reconfirm(&queue_id, &msg);
                    }
                }
                Err(aa4c_files::FilesError::Cancelled(reason)) => {
                    let msg = reason.as_deref().unwrap_or("cancelled").to_string();
                    this.finish_transfer_err(&tx_id, "cancelled", &msg);
                    let mut guard = this.state.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(entry) = guard.send_queue.get_mut(&queue_id)
                        && entry.summary.status != "cancelled"
                    {
                        entry.summary.status = "cancelled".to_string();
                        entry.summary.last_error = Some(msg);
                    }
                    drop(guard);
                    let _ = this.persist_send_queue();
                }
                Err(err) => {
                    let msg = err.to_string();
                    this.finish_transfer_err(&tx_id, "failed", &msg);
                    let mut guard = this.state.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(entry) = guard.send_queue.get_mut(&queue_id)
                        && entry.summary.status == "delivering"
                    {
                        entry.summary.status = "waiting_peer".to_string();
                        entry.summary.last_error = Some(msg.clone());
                    }
                    drop(guard);
                    let _ = this.persist_send_queue();
                    this.events.publish(
                        "send.queue_retry_deferred",
                        json!({
                            "queue_id": queue_id,
                            "transfer": tx_id,
                            "error": msg,
                        }),
                    );
                }
            }
            conn.peer.close(b"done");
            drop(conn.bridge);
        });
    }

    fn mark_queued_item_needs_reconfirm(&self, queue_id: &str, reason: &str) {
        let updated = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = guard.send_queue.get_mut(queue_id)
                && entry.summary.status != "cancelled"
            {
                entry.summary.status = "needs_reconfirm".to_string();
                entry.summary.last_error = Some(reason.to_string());
                true
            } else {
                false
            }
        };
        if !updated {
            return;
        }
        let _ = self.persist_send_queue();
        self.events.publish(
            "send.queue_needs_reconfirm",
            json!({
                "queue_id": queue_id,
                "reason": reason,
                "notice_zh": "待发送的源文件已变更或不可用，已停止自动重投，请先取消旧任务并重新核对文件后再发送。",
            }),
        );
    }

    fn abort_queued_item(&self, queue_id: &str, reason: &str) {
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = guard.send_queue.get_mut(queue_id) {
                entry.summary.status = "cancelled".to_string();
                entry.summary.last_error = Some(reason.to_string());
            }
        }
        let _ = self.persist_send_queue();
        self.events.publish(
            "send.queue_cancelled",
            json!({
                "queue_id": queue_id,
                "reason": reason,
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
    ) -> Result<(PublicKey, Option<SocketAddr>), CommandError> {
        let needle = query.strip_prefix("my:").unwrap_or(query);
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);

        // 1. 优先精确匹配唯一设备公钥或短指纹（稳定身份优先于可变显示名）。
        let id_matches: Vec<&MyDeviceSummary> = guard
            .my_devices
            .values()
            .filter(|d| !d.is_self && (d.device_hex == needle || d.device_fingerprint == needle))
            .collect();
        if let [only] = id_matches.as_slice() {
            if only.revoked {
                return Err(CommandError::permission_denied(format!(
                    "my device `{}` has been revoked",
                    only.device_fingerprint
                )));
            }
            let key = PublicKey::from_hex(&only.device_hex)
                .map_err(|_| CommandError::internal("corrupt my device public key"))?;
            let addr = guard
                .nearby
                .get(&only.device_hex)
                .map(|p| p.addr)
                .or(only.addr);
            return Ok((key, addr));
        }

        // 2. 按显示名匹配所有未吊销非本机设备：重名一律报歧义并给出可区分的指纹候选（P0-03）。
        let name_matches: Vec<&MyDeviceSummary> = guard
            .my_devices
            .values()
            .filter(|d| !d.is_self && !d.revoked && d.name == needle)
            .collect();
        match name_matches.as_slice() {
            [only] => {
                let key = PublicKey::from_hex(&only.device_hex)
                    .map_err(|_| CommandError::internal("corrupt my device public key"))?;
                let addr = guard
                    .nearby
                    .get(&only.device_hex)
                    .map(|p| p.addr)
                    .or(only.addr);
                Ok((key, addr))
            }
            [] => Err(CommandError::not_found(format!(
                "my device `{query}` not found"
            ))),
            many => {
                let candidates: Vec<String> = many
                    .iter()
                    .map(|d| format!("{} (my:{})", d.name, d.device_fingerprint))
                    .collect();
                Err(CommandError::invalid_params(format!(
                    "my device `{query}` is ambiguous ({} matching devices)",
                    many.len()
                ))
                .with_hint(format!(
                    "specify a unique device fingerprint: {}",
                    candidates.join(", ")
                )))
            }
        }
    }

    pub(crate) fn resolve_target(
        &self,
        to: &str,
    ) -> Result<(PublicKey, Option<SocketAddr>), CommandError> {
        if let Some((hex, addr_str)) = to.split_once('@') {
            let key = PublicKey::from_hex(hex)
                .map_err(|_| CommandError::invalid_params("invalid target device public key"))?;
            let addr: SocketAddr = addr_str
                .parse()
                .map_err(|_| CommandError::invalid_params("invalid target socket address"))?;
            return Ok((key, Some(addr)));
        }

        // 显式 `my:` 作用域严禁回退查附近陌生人或联系人，歧义/已吊销/未找到立即返回（P0-03）。
        if to.starts_with("my:") {
            return self.resolve_my_device(to);
        }

        // 1. 先检查我的设备表（仅 NotFound 才继续向下查，歧义或已吊销立即终止）。
        match self.resolve_my_device(to) {
            Ok(found) => return Ok(found),
            Err(err) if err.code != ErrorCode::NotFound => return Err(err),
            Err(_) => {}
        }

        // 2. 查附近表：多于一个匹配直接报歧义并给出候选指纹。
        {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let matches: Vec<&NearbyPeer> = guard
                .nearby
                .values()
                .filter(|p| {
                    p.device_hex == to || p.device_fingerprint == to || p.display_name == to
                })
                .collect();
            match matches.as_slice() {
                [only] => {
                    let key = PublicKey::from_hex(&only.device_hex)
                        .map_err(|_| CommandError::internal("corrupt nearby device key"))?;
                    return Ok((key, Some(only.addr)));
                }
                [] => {}
                many => {
                    let candidates: Vec<String> = many
                        .iter()
                        .map(|p| format!("{} ({})", p.display_name, p.device_fingerprint))
                        .collect();
                    return Err(CommandError::invalid_params(format!(
                        "target `{to}` is ambiguous ({} matching devices)",
                        many.len()
                    ))
                    .with_hint(format!(
                        "specify a unique device fingerprint: {}",
                        candidates.join(", ")
                    )));
                }
            }
        }

        // 3. 查联系人表（支持稳定 person_fingerprint、person_hex 或唯一备注名，供桌面稳定身份发送）。
        let contacts = self.list_contacts()?;
        let matched_contacts: Vec<&ContactRecord> = contacts
            .iter()
            .filter(|c| {
                c.person.to_hex() == to
                    || c.person.fingerprint().short_hex() == to
                    || c.remark == to
            })
            .collect();
        match matched_contacts.as_slice() {
            [contact] => return self.resolve_unique_contact_device(contact, to, None),
            [] => {}
            many => {
                let candidates: Vec<String> = many
                    .iter()
                    .map(|c| format!("{} ({})", c.remark, c.person.fingerprint().short_hex()))
                    .collect();
                return Err(CommandError::invalid_params(format!(
                    "contact `{to}` is ambiguous ({} matching contacts)",
                    many.len()
                ))
                .with_hint(format!(
                    "specify a unique contact fingerprint: {}",
                    candidates.join(", ")
                )));
            }
        }

        // 4. 支持直接传 64 位设备公钥走地址缓存 / 中转站连接阶梯（跨网发送场景）。
        if let Ok(key) = PublicKey::from_hex(to) {
            return Ok((key, None));
        }

        Err(
            CommandError::not_found(format!("target `{to}` is not in nearby devices")).with_hint(
                "run nearby.list or pass <device_pubkey_hex> or <device_pubkey_hex>@<ip:port>",
            ),
        )
    }

    /// 跨设备执行一个 `read` 或 `act` 命令（`devices.run` -> `cmd.call` / `cmd.result`，ADR 0018）。
    pub(crate) fn run_remote_command(
        &self,
        peer_key: PublicKey,
        peer_addr: Option<SocketAddr>,
        command_id: String,
        params: Value,
    ) -> Result<Value, CommandError> {
        let request_id = format!("req-{}", self.seq.fetch_add(1, Ordering::Relaxed));
        let candidates = peer_addr
            .map(|addr| {
                vec![DirectCandidate {
                    addr,
                    tier: ConnectionTier::Lan,
                }]
            })
            .unwrap_or_default();

        self.runtime.block_on(async {
            let fut = async {
                let conn = self
                    .dial_peer_via_ladder(peer_key, candidates, None, None)
                    .await?;
                if !matches!(conn.peer.relation(), PeerRelation::MyDevice(_)) {
                    conn.peer.close(b"not my device");
                    return Err(CommandError::permission_denied(
                        "devices.run is only allowed across my own devices",
                    ));
                }

                let (mut send, mut recv) = conn
                    .peer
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
                conn.peer.close(b"done");
                drop(conn.bridge);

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
        peer_addr: Option<SocketAddr>,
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
        let candidates = peer_addr
            .map(|addr| {
                vec![DirectCandidate {
                    addr,
                    tier: ConnectionTier::Lan,
                }]
            })
            .unwrap_or_default();
        self.runtime.spawn(async move {
            let conn = match this
                .dial_peer_via_ladder(peer_key, candidates, None, None)
                .await
            {
                Ok(c) => c,
                Err(err) => {
                    this.finish_transfer_err(&tx_id, "failed", &err.message);
                    return;
                }
            };

            let progress_this = Arc::clone(&this);
            let res = send_transfer(&conn.peer, &plan, &cancel_rx, |p| {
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
                            "connection_tier": conn.tier.as_str(),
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
                Err(aa4c_files::FilesError::SourceChanged { path }) => {
                    let msg = format!(
                        "source file `{path}` changed during transfer; please retry after verifying the file"
                    );
                    this.finish_transfer_err(&tx_id, "cancelled", &msg);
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
            conn.peer.close(b"done");
            drop(conn.bridge);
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
        let (tx, staged) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = guard.pending_inbox.get(transfer_id) else {
                return Err(CommandError::not_found(format!(
                    "no pending inbox request `{transfer_id}`"
                )));
            };
            if matches!(entry.summary.relation.as_str(), "stranger" | "web_drop") && !allow_stranger
            {
                return Err(CommandError::permission_denied(
                    "stranger and web drop transfers must be accepted via inbox.accept_stranger",
                )
                .with_hint(
                    "a person must confirm unauthenticated requests via inbox.accept_stranger",
                ));
            }
            let Some(mut removed) = guard.pending_inbox.remove(transfer_id) else {
                return Err(CommandError::not_found("pending inbox vanished"));
            };
            if let Some(peer_dev) = removed.peer_device {
                guard.gate.mark_accepted(&peer_dev, transfer_id);
            }
            (removed.decision_tx.take(), removed.webdrop_staged.take())
        };
        if let Some(sender) = tx {
            let _ = sender.send(OfferDecision::Accept);
        }
        if let Some(staged) = staged {
            let final_name = commit_staged_upload(
                &self.save_root,
                &staged.staged_rel_path,
                &staged.suggested_filename,
            )
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.inbox_history.push(InboxItem {
                    transfer_id: transfer_id.to_string(),
                    from_device: staged.remote_addr.clone(),
                    relation: "web_drop".to_string(),
                    status: "done".to_string(),
                    files: vec![final_name.clone()],
                    text: None,
                    received_at: now_secs(),
                });
            }
            self.events.publish(
                "transfer.done",
                json!({
                    "transfer": transfer_id,
                    "direction": "receive",
                    "via": "web_drop",
                    "files": [final_name],
                    "bytes_transferred": staged.size,
                }),
            );
        }
        Ok(())
    }

    pub(crate) fn reject_inbox(
        &self,
        transfer_id: &str,
        reason: Option<String>,
    ) -> Result<(), CommandError> {
        let (tx, staged) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(mut removed) = guard.pending_inbox.remove(transfer_id) else {
                return Err(CommandError::not_found(format!(
                    "no pending inbox request `{transfer_id}`"
                )));
            };
            if let Some(peer_dev) = removed.peer_device {
                guard.gate.mark_rejected(peer_dev, transfer_id, now_secs());
            }
            (removed.decision_tx.take(), removed.webdrop_staged.take())
        };
        if let Some(sender) = tx {
            let _ = sender.send(OfferDecision::Reject(reason));
        }
        if let Some(staged) = staged {
            discard_staged_upload(&self.save_root, &staged.staged_rel_path);
        }
        Ok(())
    }

    /// 启动临时局域网扫码收发页（Web drop，纯 HTML 零 JS，最长 10 分钟）。
    pub(crate) fn start_webdrop(
        self: &Arc<Self>,
        mode: WebDropMode,
        files: Vec<WebDropSharedFile>,
        ttl_secs: u64,
        max_upload_bytes: u64,
        bind_addr: Option<SocketAddr>,
        auto_close_after_done: bool,
    ) -> Result<Value, CommandError> {
        let session_id = format!("wd-{}-{}", now_secs(), self.next_seq());
        let (bind, advertise_ip) = match bind_addr {
            Some(explicit) => {
                let adv = if explicit.ip().is_unspecified() {
                    detect_local_lan_ip().or_else(|| {
                        if self.local_addr.ip().is_loopback() {
                            Some(self.local_addr.ip())
                        } else {
                            None
                        }
                    })
                } else {
                    Some(explicit.ip())
                };
                (explicit, adv)
            }
            None if self.local_addr.ip().is_loopback() => (
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ),
            None => {
                let Some(lan_ip) = detect_local_lan_ip() else {
                    return Err(CommandError::new(
                        ErrorCode::Unreachable,
                        "未检测到可用的局域网 IP 地址，无法启动跨设备扫码收发页",
                    )
                    .with_hint("请先连接同一 Wi-Fi / 局域网，或通过 Wi-Fi Direct / 临时热点建链"));
                };
                (
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    Some(lan_ip),
                )
            }
        };
        let cfg = WebDropConfig {
            session_id: session_id.clone(),
            device_name: self.config().me.device_name,
            mode,
            bind_addr: bind,
            advertise_ip,
            ttl_secs,
            files,
            max_upload_bytes,
            auto_close_after_done,
        };

        let (upload_tx, upload_rx) = if mode == WebDropMode::Receive {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let save_root = if mode == WebDropMode::Receive {
            Some(Arc::clone(&self.save_root))
        } else {
            None
        };

        let handle = self
            .runtime
            .block_on(async { WebDropHandle::start(cfg, save_root, upload_tx).await })
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;

        let url = handle.url().to_string();
        let listen_addr = handle.listen_addr().to_string();
        let expires_at = handle.expires_at();

        if let Some(mut rx) = upload_rx {
            let this = Arc::clone(self);
            let mut shutdown_rx = self.shutdown_tx.subscribe();
            self.runtime.spawn(async move {
                loop {
                    let staged = tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            continue;
                        }
                        item = rx.recv() => match item {
                            Some(s) => s,
                            None => break,
                        }
                    };
                    let tx_id = this.next_transfer_id();
                    let summary = PendingInboxSummary {
                        transfer_id: tx_id.clone(),
                        from_device: staged.remote_addr.clone(),
                        relation: "web_drop".to_string(),
                        files: vec![staged.suggested_filename.clone()],
                        text: None,
                    };
                    {
                        let mut guard = this.state.lock().unwrap_or_else(PoisonError::into_inner);
                        guard.pending_inbox.insert(
                            tx_id.clone(),
                            PendingInboxEntry {
                                summary: summary.clone(),
                                peer_device: None,
                                decision_tx: None,
                                webdrop_staged: Some(staged.clone()),
                            },
                        );
                    }
                    this.events.publish(
                        "inbox.request",
                        json!({
                            "transfer": tx_id,
                            "from_device": summary.from_device,
                            "relation": "web_drop",
                            "files": summary.files,
                            "bytes": staged.size,
                        }),
                    );
                }
            });
        }

        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.webdrop_sessions.insert(session_id.clone(), handle);
        }

        Ok(json!({
            "session_id": session_id,
            "mode": mode.as_str(),
            "url": url,
            "listen_addr": listen_addr,
            "expires_at": expires_at,
            "security_warning": WEBDROP_SECURITY_WARNING_ZH,
        }))
    }

    pub(crate) fn list_webdrops(&self) -> Vec<WebDropSnapshot> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .webdrop_sessions
            .values()
            .map(WebDropHandle::snapshot)
            .collect()
    }

    pub(crate) fn stop_webdrop(&self, session_id: &str) -> Result<bool, CommandError> {
        let (removed, staged_to_clean) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let removed = guard.webdrop_sessions.remove(session_id);
            let mut to_clean = Vec::new();
            let mut drop_ids = Vec::new();
            for (tid, entry) in &guard.pending_inbox {
                if let Some(ref st) = entry.webdrop_staged
                    && st.session_id == session_id
                {
                    drop_ids.push(tid.clone());
                }
            }
            for tid in drop_ids {
                if let Some(mut e) = guard.pending_inbox.remove(&tid)
                    && let Some(st) = e.webdrop_staged.take()
                {
                    to_clean.push(st);
                }
            }
            (removed, to_clean)
        };
        for st in staged_to_clean {
            discard_staged_upload(&self.save_root, &st.staged_rel_path);
        }
        if let Some(handle) = removed {
            handle.stop();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub(crate) fn set_proximity_adapter(&self, adapter: Arc<dyn ProximityPlatformAdapter>) {
        {
            let mut slot = self
                .proximity_adapter
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *slot = adapter;
        }
        self.publish_proximity_routes_changed();
    }

    pub(crate) fn proximity_adapter(&self) -> Arc<dyn ProximityPlatformAdapter> {
        let slot = self
            .proximity_adapter
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&*slot)
    }

    pub(crate) fn publish_proximity_routes_changed(&self) {
        let routes = self.proximity_routes_json();
        self.events.publish("proximity.routes_changed", routes);
    }

    pub(crate) fn proximity_routes_json(&self) -> Value {
        let caps = self.proximity_adapter().capabilities();
        let aa4c_recommended = caps.lan_available;
        let web_drop_recommended = !aa4c_recommended && caps.lan_available;
        let mut routes = vec![
            json!({
                "id": "aa4c_direct",
                "label_zh": "用 AA4C 接收",
                "available": caps.lan_available,
                "recommended": aa4c_recommended,
                "requires_install": true,
                "human_step": false,
                "security": "AA4C 设备认证 + 端到端加密（支持续传与大文件）",
                "command": "proximity.send",
                "unavailable_reason": if caps.lan_available { Value::Null } else { json!("当前未连接到可用局域网或本地 IP 链路") },
            }),
            json!({
                "id": "web_drop",
                "label_zh": "扫码直接收（共同局域网，免安装）",
                "available": caps.lan_available,
                "recommended": web_drop_recommended,
                "requires_install": false,
                "human_step": true,
                "security": WEBDROP_SECURITY_WARNING_ZH,
                "command": "proximity.send",
                "unavailable_reason": if caps.lan_available { Value::Null } else { json!("当前未连接到共同局域网；可尝试 Wi-Fi Direct 或临时热点建立本地链路") },
            }),
            json!({
                "id": "web_drop_wifi_direct",
                "label_zh": "扫码直接收（无路由器 · Wi-Fi Direct）",
                "available": caps.wifi_direct_available,
                "recommended": !caps.lan_available && caps.wifi_direct_available,
                "requires_install": false,
                "human_step": true,
                "security": WEBDROP_SECURITY_WARNING_ZH,
                "command": "proximity.send",
                "unavailable_reason": if caps.wifi_direct_available { Value::Null } else { json!(caps.wifi_direct_reason.unwrap_or_else(|| "当前设备不支持 Wi-Fi Direct".to_string())) },
            }),
            json!({
                "id": "web_drop_hotspot",
                "label_zh": "扫码直接收（无路由器 · 临时本地热点）",
                "available": caps.local_hotspot_available,
                "recommended": !caps.lan_available && !caps.wifi_direct_available && caps.local_hotspot_available,
                "requires_install": false,
                "human_step": true,
                "security": WEBDROP_SECURITY_WARNING_ZH,
                "command": "proximity.send",
                "unavailable_reason": if caps.local_hotspot_available { Value::Null } else { json!(caps.local_hotspot_reason.unwrap_or_else(|| "当前设备不支持临时本地热点".to_string())) },
            }),
            json!({
                "id": "system_handoff",
                "label_zh": caps.system_handoff_label.unwrap_or_else(|| "用系统直接发送".to_string()),
                "available": caps.system_handoff_available,
                "recommended": false,
                "requires_install": false,
                "human_step": true,
                "security": "使用操作系统自带分享/近场配对与加密语义；AA4C 只记录已提交，不证明对方已收到",
                "command": "proximity.handoff",
                "unavailable_reason": if caps.system_handoff_available { Value::Null } else { json!(caps.system_handoff_reason.unwrap_or_else(|| "当前平台未提供系统分享面板适配器".to_string())) },
            }),
        ];
        // 保持不可用原因字段干净：可用时移除 null 的 unavailable_reason。
        for item in &mut routes {
            if let Some(obj) = item.as_object_mut()
                && obj.get("unavailable_reason").is_some_and(Value::is_null)
            {
                obj.remove("unavailable_reason");
            }
        }
        json!({ "routes": routes })
    }

    pub(crate) fn prepare_proximity_local_link(
        &self,
        kind: LocalLinkKind,
    ) -> Result<PreparedLocalLink, CommandError> {
        let adapter = self.proximity_adapter();
        let caps = adapter.capabilities();
        let available = match kind {
            LocalLinkKind::WifiDirect => caps.wifi_direct_available,
            LocalLinkKind::LocalHotspot => caps.local_hotspot_available,
        };
        if !available {
            return Err(CommandError::unsupported(
                "所选无路由器本地链路当前不可用（可能已关闭或权限被撤销）",
            ));
        }
        adapter.prepare_local_ip_link(kind).map_err(|reason| {
            let lower = reason.to_ascii_lowercase();
            if lower.contains("permission") || reason.contains("权限") {
                CommandError::permission_denied(reason)
            } else if lower.contains("cancel") || reason.contains("取消") {
                CommandError::new(ErrorCode::Rejected, reason)
            } else {
                CommandError::new(ErrorCode::Unreachable, reason)
            }
        })
    }

    pub(crate) fn run_proximity_handoff(&self, paths: &[PathBuf]) -> Result<Value, CommandError> {
        let adapter = self.proximity_adapter();
        let caps = adapter.capabilities();
        if !caps.system_handoff_available {
            return Err(CommandError::unsupported(
                caps.system_handoff_reason
                    .unwrap_or_else(|| "当前平台不支持系统直接发送".to_string()),
            ));
        }
        match adapter.handoff_files(paths) {
            HandoffOutcome::Submitted { detail } => Ok(json!({
                "route_id": "system_handoff",
                "status": "submitted",
                "delivered_verified": false,
                "files_count": paths.len(),
                "detail": detail,
                "notice": "已交给操作系统处理；AA4C 无法证明对方已收到，请以系统结果为准。",
            })),
            HandoffOutcome::Cancelled => Ok(json!({
                "route_id": "system_handoff",
                "status": "cancelled",
                "delivered_verified": false,
                "files_count": paths.len(),
                "notice": "用户已取消系统发送。",
            })),
            HandoffOutcome::PermissionDenied { reason } => {
                Err(CommandError::permission_denied(reason))
            }
            HandoffOutcome::Unsupported { reason } => Err(CommandError::unsupported(reason)),
            HandoffOutcome::Failed { reason } => Err(CommandError::new(ErrorCode::Io, reason)),
        }
    }

    pub(crate) fn next_transfer_id(&self) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        format!("tx-{}-{n}", now_secs())
    }

    pub(crate) fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn push_relay_bridge(&self, bridge: RelayClientBridge) {
        let mut bridges = self
            .relay_bridges
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        bridges.push(bridge);
    }

    pub(crate) fn push_relay_tcp_guard(&self, guard: RelayTcpBridgeGuard) {
        let mut guards = self
            .relay_tcp_guards
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guards.push(guard);
    }

    pub(crate) fn relay_tcp_addr(&self) -> Option<SocketAddr> {
        self.relay_tcp_server
            .get()
            .map(RelayTcpFallbackServer::listen_addr)
    }

    pub(crate) fn record_connected_tier(
        &self,
        peer: PublicKey,
        tier: ConnectionTier,
        direct_addr: Option<SocketAddr>,
    ) {
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.peer_tiers.insert(peer, tier);
        }
        if let Some(addr) = direct_addr {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = store.record_address_success(
                &peer.to_hex(),
                &addr.to_string(),
                tier.as_str(),
                now_secs(),
            );
        }
    }

    pub(crate) fn peer_connection_tier(&self, peer: &PublicKey) -> Option<ConnectionTier> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.peer_tiers.get(peer).copied()
    }

    pub(crate) fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.relay_server.shutdown();
        if let Some(tcp_srv) = self.relay_tcp_server.get() {
            tcp_srv.shutdown();
        }
        {
            let mut bridges = self
                .relay_bridges
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for b in bridges.drain(..) {
                b.shutdown();
            }
        }
        {
            let mut guards = self
                .relay_tcp_guards
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for g in guards.drain(..) {
                g.shutdown();
            }
        }
        let staged_leftovers = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            for active in state.inbound_tunnels.values() {
                let _ = active.cancel_tx.send(true);
            }
            for active in state.outbound_tunnels.values() {
                let _ = active.cancel_tx.send(true);
            }
            for (_, wd) in std::mem::take(&mut state.webdrop_sessions) {
                wd.stop();
            }
            let mut leftovers = Vec::new();
            for (_, mut entry) in std::mem::take(&mut state.pending_inbox) {
                if let Some(st) = entry.webdrop_staged.take() {
                    leftovers.push(st);
                }
            }
            leftovers
        };
        for st in staged_leftovers {
            discard_staged_upload(&self.save_root, &st.staged_rel_path);
        }
        self.runtime.block_on(async {
            self.endpoint.shutdown().await;
        });
    }

    pub(crate) fn data_dir_path(&self) -> &Path {
        &self.data_dir
    }

    pub(crate) fn save_dir_path(&self) -> &Path {
        &self.save_dir
    }

    pub(crate) fn load_root_key_optional(&self) -> Result<Option<IdentityRootKey>, CommandError> {
        let Some(secret) = self
            .secrets
            .get_secret(SECRET_SLOT_IDENTITY_ROOT)
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        else {
            return Ok(None);
        };
        let mut seed: [u8; 32] = secret
            .expose()
            .try_into()
            .map_err(|_| CommandError::internal("corrupt identity root key seed"))?;
        let key = IdentityRootKey::from_seed(seed);
        seed.zeroize();
        Ok(Some(key))
    }

    pub(crate) fn load_device_key(&self) -> Result<DeviceKey, CommandError> {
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

    pub(crate) fn handshake_context(&self) -> Result<LocalHandshakeContext, CommandError> {
        let identity = self.local_identity();
        let now = now_secs();
        // 先独立读取 state 中的活跃加入码，再锁 store，避免与 state -> store 路径形成 AB-BA 嵌套锁。
        let has_active_join = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active_join_ticket
            .as_ref()
            .is_some_and(|t| t.expires_at > now);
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
        let has_active_token = has_active_join
            || store.relay_settings().map(|r| r.enabled).unwrap_or(false)
            || store
                .list_invites()
                .map(|l| {
                    l.iter()
                        .any(|i| !i.used && !i.revoked && i.expires_at > now)
                })
                .unwrap_or(false)
            || store
                .list_shares()
                .map(|l| {
                    l.iter()
                        .any(|s| !s.used && !s.revoked && s.expires_at > now)
                })
                .unwrap_or(false);
        let mut space_members: BTreeMap<PublicKey, Vec<String>> = BTreeMap::new();
        if let Ok(spaces) = store.list_spaces() {
            for sp in spaces {
                if sp.left {
                    continue;
                }
                if let Ok(verified) = aa4c_id::verify_space_chain(&sp.chain, &revocations)
                    && verified.is_member(&identity.person)
                {
                    for m in &verified.members {
                        if m.person != identity.person {
                            space_members
                                .entry(m.person)
                                .or_default()
                                .push(verified.space_id.clone());
                            if let Ok(revs) = store.list_revocations_for(&m.person)
                                && !revs.is_empty()
                            {
                                revocations.insert(m.person, revs);
                            }
                        }
                    }
                }
            }
        }
        let mut features = vec![
            "resume".to_string(),
            "relay".to_string(),
            "space-sync".to_string(),
        ];
        if self.advertise_paged_space_sync {
            features.push("space-sync-paged".to_string());
        }
        Ok(LocalHandshakeContext {
            person: identity.person,
            epoch_chain: identity.epoch_chain,
            device_cert: identity.device_cert,
            revocations,
            contacts,
            space_members,
            receive_mode: effective_mode,
            allow_stranger_with_token: has_active_token,
            features,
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
    let receive_mode = handshake_ctx.receive_mode;
    let Ok(peer) = handshake_inbound(raw_conn, &handshake_ctx).await else {
        return;
    };
    let is_restricted_stranger = matches!(peer.relation(), PeerRelation::Stranger { .. })
        && receive_mode != ReceiveMode::Everyone;

    while let Ok((mut send, mut recv)) = peer.accept_bi().await {
        let Ok(first_msg) = read_frame(&mut recv).await else {
            break;
        };

        // 严密安全门控：非 Everyone 模式下的陌生人仅可提交一次性口令或中转担保查询/建连请求。
        if is_restricted_stranger
            && !matches!(
                first_msg,
                WireMessage::ContactInvite(_)
                    | WireMessage::ShareRedeem(_)
                    | WireMessage::DeviceJoinOffer(_)
                    | WireMessage::RelayLookup(_)
                    | WireMessage::RelayPunch(_)
                    | WireMessage::RelayOpenCircuit(_)
            )
        {
            let _ = write_frame(
                &mut send,
                &WireMessage::Error(WireErrorMessage {
                    code: ErrorCode::PermissionDenied,
                    message: "stranger connection rejected by receive mode".to_string(),
                    hint: None,
                    retryable: false,
                }),
            )
            .await;
            finish_gracefully(&mut send, &mut recv).await;
            break;
        }

        match first_msg {
            WireMessage::SendOffer(offer) => {
                handle_inbound_send(Arc::clone(&live), &peer, send, recv, offer).await;
                break;
            }
            WireMessage::CmdCall(call) => {
                handle_inbound_cmd_call(Arc::clone(&live), &peer, &mut send, &mut recv, call).await;
                break;
            }
            WireMessage::TunnelOpen(open) => {
                handle_inbound_tunnel_open(Arc::clone(&live), &peer, send, recv, open).await;
                break;
            }
            WireMessage::ContactInvite(invite) => {
                handle_inbound_contact_invite(Arc::clone(&live), &peer, send, recv, invite).await;
                break;
            }
            WireMessage::ShareRedeem(redeem) => {
                handle_inbound_share_redeem(Arc::clone(&live), &peer, send, recv, redeem).await;
                break;
            }
            WireMessage::SpaceInvite(invite) => {
                handle_inbound_space_invite(Arc::clone(&live), &peer, send, recv, invite).await;
                break;
            }
            WireMessage::SpaceIndex(idx) => {
                handle_inbound_space_index(Arc::clone(&live), &peer, send, recv, idx).await;
            }
            WireMessage::SpaceFetch(req) => {
                handle_inbound_space_fetch(Arc::clone(&live), &peer, send, recv, req).await;
            }
            WireMessage::DeviceJoinOffer(offer) => {
                crate::device_join::handle_inbound_device_join_offer(
                    Arc::clone(&live),
                    &peer,
                    send,
                    recv,
                    offer,
                )
                .await;
                break;
            }
            WireMessage::IdentitySync(sync) => {
                crate::device_join::handle_inbound_identity_sync(
                    Arc::clone(&live),
                    &peer,
                    send,
                    recv,
                    sync,
                )
                .await;
                break;
            }
            msg @ WireMessage::RelayRegister(_) => {
                handle_inbound_relay_message(Arc::clone(&live), &peer, send, recv, msg).await;
                break;
            }
            msg @ (WireMessage::RelayLookup(_)
            | WireMessage::RelayPunch(_)
            | WireMessage::RelayOpenCircuit(_)
            | WireMessage::RelayVoucherRegister(_)) => {
                handle_inbound_relay_message(Arc::clone(&live), &peer, send, recv, msg).await;
            }
            WireMessage::Unknown { msg_type, .. } => {
                let _ = write_frame(&mut send, &WireMessage::unsupported_for(&msg_type)).await;
                finish_gracefully(&mut send, &mut recv).await;
                break;
            }
            _ => break,
        }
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

async fn forward_single_tcp_to_peer(
    live: Arc<LiveRuntime>,
    peer_key: PublicKey,
    peer_addr: Option<SocketAddr>,
    service: String,
    tcp: tokio::net::TcpStream,
    cancel_rx: watch::Receiver<bool>,
) -> Result<(), CommandError> {
    let candidates = peer_addr
        .map(|addr| {
            vec![DirectCandidate {
                addr,
                tier: ConnectionTier::Lan,
            }]
        })
        .unwrap_or_default();
    let conn = live
        .dial_peer_via_ladder(peer_key, candidates, None, None)
        .await?;
    if !matches!(conn.peer.relation(), PeerRelation::MyDevice(_)) {
        conn.peer.close(b"not my device");
        return Err(CommandError::permission_denied(
            "tunnel target is not one of my devices",
        ));
    }

    let (mut send, mut recv) = conn
        .peer
        .open_bi()
        .await
        .map_err(|e| CommandError::new(ErrorCode::Unreachable, e.to_string()))?;
    write_frame(&mut send, &WireMessage::TunnelOpen(TunnelOpen { service }))
        .await
        .map_err(|e| CommandError::new(ErrorCode::Unreachable, e.to_string()))?;
    match read_frame(&mut recv)
        .await
        .map_err(|e| CommandError::new(ErrorCode::Unreachable, e.to_string()))?
    {
        WireMessage::TunnelOk(_) => {}
        WireMessage::Error(err) => {
            conn.peer.close(b"rejected");
            return Err(CommandError::new(err.code, err.message));
        }
        _ => {
            conn.peer.close(b"bad reply");
            return Err(CommandError::internal("unexpected reply to tunnel.open"));
        }
    }

    let _ = bridge_quic_and_tcp(send, recv, tcp, cancel_rx).await;
    conn.peer.close(b"done");
    drop(conn.bridge);
    Ok(())
}

async fn handle_inbound_tunnel_open(
    live: Arc<LiveRuntime>,
    peer: &PeerConnection,
    mut send: aa4c_net::SendStream,
    mut recv: aa4c_net::RecvStream,
    open: TunnelOpen,
) {
    // 0. 平台侧禁用了远程访问目标（例如 iOS 仅作前台发起端）时直接拒绝入站转发。
    if !live.remote_target_enabled() {
        let _ = write_frame(
            &mut send,
            &WireMessage::Error(WireErrorMessage {
                code: ErrorCode::Unsupported,
                message: "target device does not accept remote access tunnels".to_string(),
                hint: Some("iOS devices act only as foreground initiators".to_string()),
                retryable: false,
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    }

    // 1. 仅允许「我的设备」访问本机开放的服务（ADR 0017）。
    if !matches!(peer.relation(), PeerRelation::MyDevice(_)) {
        let _ = write_frame(
            &mut send,
            &WireMessage::Error(WireErrorMessage {
                code: ErrorCode::PermissionDenied,
                message: "remote access is only allowed for my own devices".to_string(),
                hint: None,
                retryable: false,
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    }

    // 2. 查找本机已开放服务（只连自己登记的目标地址，绝不接受发起方自定义地址）。
    let service = {
        let store = live.store.lock().unwrap_or_else(PoisonError::into_inner);
        store
            .list_services()
            .ok()
            .and_then(|list| list.into_iter().find(|s| s.name == open.service))
    };
    let Some(service) = service else {
        let _ = write_frame(
            &mut send,
            &WireMessage::Error(WireErrorMessage {
                code: ErrorCode::NotFound,
                message: format!("service `{}` is not published", open.service),
                hint: Some("publish the service on the target device first".to_string()),
                retryable: false,
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    };

    // 3. 检查并发上限并登记活跃入站转发（供吊销/下线立即强断）。
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let slot_id = live.seq.fetch_add(1, Ordering::Relaxed);
    let peer_device = peer.peer_device();
    let busy = {
        let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
        let active_for_service = state
            .inbound_tunnels
            .values()
            .filter(|t| t.service == service.name)
            .count();
        if active_for_service >= usize::try_from(service.max_connections).unwrap_or(usize::MAX) {
            true
        } else {
            state.inbound_tunnels.insert(
                slot_id,
                ActiveInboundTunnel {
                    peer_device,
                    service: service.name.clone(),
                    cancel_tx,
                },
            );
            false
        }
    };
    if busy {
        let _ = write_frame(
            &mut send,
            &WireMessage::Error(WireErrorMessage {
                code: ErrorCode::Busy,
                message: format!("service `{}` reached max_connections", service.name),
                hint: None,
                retryable: true,
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    }

    // 4. 连接本机服务目标地址。
    let tcp = match tokio::net::TcpStream::connect(&service.target_addr).await {
        Ok(stream) => stream,
        Err(err) => {
            live.state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .inbound_tunnels
                .remove(&slot_id);
            let _ = write_frame(
                &mut send,
                &WireMessage::Error(WireErrorMessage {
                    code: ErrorCode::Unreachable,
                    message: format!("cannot connect local service `{}`: {err}", service.name),
                    hint: None,
                    retryable: true,
                }),
            )
            .await;
            finish_gracefully(&mut send, &mut recv).await;
            return;
        }
    };

    if write_frame(
        &mut send,
        &WireMessage::TunnelOk(TunnelOk {
            service: service.name.clone(),
        }),
    )
    .await
    .is_err()
    {
        live.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .inbound_tunnels
            .remove(&slot_id);
        return;
    }

    // 5. 全双工裸字节转发，结束后清理活跃记录并写入审计日志。
    let started_at = now_secs();
    let stats = bridge_quic_and_tcp(send, recv, tcp, cancel_rx)
        .await
        .unwrap_or_default();

    let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
    state.inbound_tunnels.remove(&slot_id);
    state.service_audits.push(ServiceAuditRecord {
        at: started_at,
        peer_device: peer_device.fingerprint().short_hex(),
        service: service.name,
        bytes_in: stats.quic_to_local_bytes,
        bytes_out: stats.local_to_quic_bytes,
    });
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
        PeerRelation::SpaceMember { .. } => "space_member",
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
                                    peer_device: Some(peer_device),
                                    decision_tx: Some(tx),
                                    webdrop_staged: None,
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
            live.run_on_receive_plugins(
                &outcome.files_received,
                &peer_device.fingerprint().short_hex(),
                relation_label,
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

/// P0-02：在用户确认排队或创建一次性分享时，为计划内所有文件锁定内容版本指纹（字节数 + BLAKE3），
/// 同时写入 `PlannedEntry.expected_blake3` 以在流式发送时做二次防改写复验。
pub(crate) fn compute_plan_fingerprints(
    plan: &mut SendPlan,
) -> Result<Vec<FileFingerprint>, CommandError> {
    let mut out = Vec::new();
    for item in &mut plan.entries {
        if item.entry.kind != aa4c_wire::EntryKind::File {
            continue;
        }
        let Some(ref src) = item.source else {
            return Err(CommandError::internal(format!(
                "file entry `{}` missing readable source",
                item.entry.path
            )));
        };
        let (size, blake3_hex) = src
            .compute_fingerprint()
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("hash source file: {e}")))?;
        if size != item.entry.size {
            return Err(CommandError::new(
                ErrorCode::Io,
                format!(
                    "source file `{}` changed while preparing transfer",
                    item.entry.path
                ),
            ));
        }
        item.expected_blake3 = Some(blake3_hex.clone());
        out.push(FileFingerprint {
            path: item.entry.path.clone(),
            size,
            blake3_hex,
        });
    }
    Ok(out)
}

/// P0-02：在重投或取件兑现前复核计划内全部文件的大小与 BLAKE3 摘要是否仍与确认版本完全一致，
/// 并将期望摘要注入 `PlannedEntry.expected_blake3`，阻止传输中途的 TOCTOU 静默替换。
pub(crate) fn verify_plan_fingerprints(
    plan: &mut SendPlan,
    expected: &[FileFingerprint],
) -> Result<(), CommandError> {
    let file_count = plan
        .entries
        .iter()
        .filter(|item| item.entry.kind == aa4c_wire::EntryKind::File)
        .count();

    if file_count == 0 {
        if !expected.is_empty() {
            return Err(CommandError::new(
                ErrorCode::Io,
                "source files missing compared to confirmed version; reconfirmation required",
            ));
        }
        return Ok(());
    }

    if expected.is_empty() {
        return Err(CommandError::new(
            ErrorCode::Io,
            "missing source version fingerprints; reconfirmation required",
        ));
    }

    if file_count != expected.len() {
        return Err(CommandError::new(
            ErrorCode::Io,
            format!(
                "source file count changed (expected {}, found {}); reconfirmation required",
                expected.len(),
                file_count
            ),
        ));
    }

    let expected_map: BTreeMap<&str, &FileFingerprint> =
        expected.iter().map(|f| (f.path.as_str(), f)).collect();

    for item in &mut plan.entries {
        if item.entry.kind != aa4c_wire::EntryKind::File {
            continue;
        }
        let Some(exp) = expected_map.get(item.entry.path.as_str()) else {
            return Err(CommandError::new(
                ErrorCode::Io,
                format!(
                    "source entry `{}` does not match confirmed version; reconfirmation required",
                    item.entry.path
                ),
            ));
        };
        let Some(ref src) = item.source else {
            return Err(CommandError::new(
                ErrorCode::Io,
                format!(
                    "source file `{}` missing readable source; reconfirmation required",
                    item.entry.path
                ),
            ));
        };
        let (size, blake3_hex) = src.compute_fingerprint().map_err(|e| {
            CommandError::new(
                ErrorCode::Io,
                format!(
                    "source file `{}` unavailable ({e}); reconfirmation required",
                    item.entry.path
                ),
            )
        })?;
        if size != exp.size || item.entry.size != exp.size || blake3_hex != exp.blake3_hex {
            return Err(CommandError::new(
                ErrorCode::Io,
                format!(
                    "source file `{}` content changed since confirmation; reconfirmation required",
                    item.entry.path
                ),
            ));
        }
        item.expected_blake3 = Some(exp.blake3_hex.clone());
    }

    Ok(())
}
