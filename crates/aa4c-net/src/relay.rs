//! 自建 UDP 中转站数据面、控制面策略引擎与客户端透明 QUIC 桥接
//! （ADR 0010 / book/src/network/relay.md）。
//!
//! 硬边界：
//! - 中转站**不终止**设备之间的端到端 QUIC，只按短期随机 `circuit_id` 转发不可靠 UDP 密文数据报；
//! - 不落盘保存数据报，拥塞或超限时直接丢包（绝不把内层 QUIC 塞进外层可靠流）；
//! - 授权区分「我的设备」「社交中转（显式授权联系人/独立配额）」与「一次性链接担保（单次、仅通向担保设备）」。

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aa4c_id::PublicKey;
use aa4c_wire::{
    ObservedAddr, RelayCircuitReady, RelayLookup, RelayLookupResult, RelayOpenCircuit, RelayPunch,
    RelayPunchAck, RelayRegister, RelayRegisterAck, RelayVoucherAck, RelayVoucherRegister,
};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

use crate::error::NetError;

/// 中转数据面 UDP 帧魔数：`A4RC`（4 字节）+ `circuit_id`（16 字节）+ `side`（1 字节）。
pub const RELAY_PACKET_MAGIC: [u8; 4] = *b"A4RC";
/// 中转数据面封装头长度。
pub const RELAY_HEADER_LEN: usize = 4 + 16 + 1;
/// 单条不可靠 UDP 数据报总长度上限（book/src/network/relay.md）。
pub const MAX_RELAY_DATAGRAM_BYTES: usize = 1452;
/// 单条转发净荷上限。
pub const MAX_RELAY_PAYLOAD_BYTES: usize = MAX_RELAY_DATAGRAM_BYTES - RELAY_HEADER_LEN;

/// 单 circuit 默认空闲超时：60 秒。
pub const DEFAULT_CIRCUIT_IDLE_SECS: u64 = 60;
/// 单 circuit 默认最长寿命：30 分钟。
pub const DEFAULT_CIRCUIT_MAX_LIFETIME_SECS: u64 = 30 * 60;
/// 单 circuit 默认最大累计字节：2 GiB。
pub const DEFAULT_CIRCUIT_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// 每来源设备在 10 秒窗口内的最大新建 circuit 数。
pub const DEFAULT_CREATE_RATE_WINDOW_SECS: u64 = 10;
pub const DEFAULT_CREATE_RATE_LIMIT: usize = 20;

/// 计算链接担保口令的域分离派生值（中转站只拿到此派生值，拿不到原始口令）。
pub fn derive_voucher_digest(raw_token: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aa4c/relay-voucher/v1\0");
    hasher.update(raw_token.as_bytes());
    *hasher.finalize().as_bytes()
}

/// 将 32 字节摘要转为小写十六进制字符串。
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if let (Some(&hi), Some(&lo)) =
            (HEX.get(usize::from(b >> 4)), HEX.get(usize::from(b & 0x0f)))
        {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    out
}

/// 解析固定长度十六进制字节。
pub fn hex_decode_exact<const N: usize>(hex: &str) -> Option<[u8; N]> {
    if hex.len() != N * 2 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(*bytes.get(idx * 2)?)?;
        let lo = hex_nibble(*bytes.get(idx * 2 + 1)?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 中转站运行时策略与资源限额。
#[derive(Debug, Clone)]
pub struct RelayPolicyLimits {
    pub enabled: bool,
    pub max_circuits_total: usize,
    pub social_max_circuits: usize,
    pub max_bandwidth_bytes_per_sec: u64,
    pub social_max_bandwidth_bytes_per_sec: u64,
    pub circuit_idle_secs: u64,
    pub circuit_max_lifetime_secs: u64,
    pub circuit_max_bytes: u64,
    pub social_allowed_persons: BTreeSet<PublicKey>,
    pub create_rate_limit_per_10s: usize,
}

impl Default for RelayPolicyLimits {
    fn default() -> Self {
        Self {
            enabled: false,
            max_circuits_total: 32,
            social_max_circuits: 4,
            max_bandwidth_bytes_per_sec: 20 * 1024 * 1024 / 8,
            social_max_bandwidth_bytes_per_sec: 20 * 1024 * 1024 / 8,
            circuit_idle_secs: DEFAULT_CIRCUIT_IDLE_SECS,
            circuit_max_lifetime_secs: DEFAULT_CIRCUIT_MAX_LIFETIME_SECS,
            circuit_max_bytes: DEFAULT_CIRCUIT_MAX_BYTES,
            social_allowed_persons: BTreeSet::new(),
            create_rate_limit_per_10s: DEFAULT_CREATE_RATE_LIMIT,
        }
    }
}

/// 中转站聚合统计（不记录逐包数据、完整公钥或 circuit_id，见 relay.md）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayStats {
    pub registered_peers: usize,
    pub active_circuits: usize,
    pub active_social_circuits: usize,
    pub total_circuits_created: u64,
    pub total_bytes_forwarded: u64,
    pub total_packets_forwarded: u64,
    pub total_packets_dropped: u64,
    pub total_requests_rejected: u64,
}

/// 推给在线已登记设备的控制面通知（建 circuit 或打洞协调）。
#[derive(Debug, Clone)]
pub enum RelayPeerPush {
    CircuitReady(RelayCircuitReady),
    PunchRequest {
        from_device: PublicKey,
        peer_punch_addr: String,
        nonce: String,
    },
}

#[derive(Debug)]
struct RegisteredPeer {
    person: PublicKey,
    addrs: Vec<ObservedAddr>,
    data_udp_addr: Option<SocketAddr>,
    observed_addr: SocketAddr,
    expires_at: u64,
    push_tx: Option<mpsc::Sender<RelayPeerPush>>,
}

#[derive(Debug, Clone)]
struct RelayVoucher {
    host_device: PublicKey,
    expires_at: u64,
    max_bytes: u64,
    used: bool,
}

#[derive(Debug)]
struct ActiveCircuit {
    a_device: PublicKey,
    b_device: PublicKey,
    a_addr: Option<SocketAddr>,
    b_addr: Option<SocketAddr>,
    a_tcp_tx: Option<mpsc::Sender<Vec<u8>>>,
    b_tcp_tx: Option<mpsc::Sender<Vec<u8>>>,
    is_social: bool,
    expires_at: u64,
    last_activity: Instant,
    max_bytes: u64,
    bytes_forwarded: u64,
}

#[derive(Debug)]
struct BandwidthWindow {
    window_start: Instant,
    bytes_in_window: u64,
}

impl BandwidthWindow {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            bytes_in_window: 0,
        }
    }

    fn try_consume(&mut self, bytes: u64, limit_per_sec: u64) -> bool {
        if limit_per_sec == 0 {
            return true;
        }
        let now = Instant::now();
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.bytes_in_window = 0;
        }
        if self.bytes_in_window.saturating_add(bytes) > limit_per_sec {
            return false;
        }
        self.bytes_in_window = self.bytes_in_window.saturating_add(bytes);
        true
    }
}

struct RelayState {
    owner_person: PublicKey,
    limits: RelayPolicyLimits,
    revoked_devices: BTreeSet<PublicKey>,
    registrations: BTreeMap<PublicKey, RegisteredPeer>,
    vouchers: BTreeMap<[u8; 32], RelayVoucher>,
    circuits: HashMap<[u8; 16], ActiveCircuit>,
    create_history: BTreeMap<PublicKey, VecDeque<Instant>>,
    owner_bw: BandwidthWindow,
    social_bw: BandwidthWindow,
    stats: RelayStats,
    /// 对外通告的数据面地址（如配置了公网地址/LAN IP，避免容器 0.0.0.0 通配地址泄露给客户端）。
    advertised_data_addr: Option<String>,
    /// 测试审计抓包样本（默认关闭，仅在显式开启时收集，上限 128 条）。
    capture_enabled: bool,
    captured_payloads: Vec<Vec<u8>>,
}

/// 自建 UDP 中转站实例：管理控制面授权/汇合/打洞/担保与数据面不可靠 UDP/TCP 回退转发。
#[derive(Clone)]
pub struct RelayServer {
    data_addr: SocketAddr,
    data_socket: Arc<UdpSocket>,
    state: Arc<Mutex<RelayState>>,
    shutdown_tx: watch::Sender<bool>,
}

impl std::fmt::Debug for RelayServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayServer")
            .field("data_addr", &self.data_addr)
            .finish_non_exhaustive()
    }
}

impl RelayServer {
    /// 绑定数据面 UDP 套接字并启动后台不可靠转发循环。
    pub async fn bind(
        owner_person: PublicKey,
        bind_addr: SocketAddr,
        limits: RelayPolicyLimits,
    ) -> Result<Self, NetError> {
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        let data_addr = socket.local_addr()?;
        let state = Arc::new(Mutex::new(RelayState {
            owner_person,
            limits,
            revoked_devices: BTreeSet::new(),
            registrations: BTreeMap::new(),
            vouchers: BTreeMap::new(),
            circuits: HashMap::new(),
            create_history: BTreeMap::new(),
            owner_bw: BandwidthWindow::new(),
            social_bw: BandwidthWindow::new(),
            stats: RelayStats::default(),
            advertised_data_addr: None,
            capture_enabled: false,
            captured_payloads: Vec::new(),
        }));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        tokio::spawn(run_data_plane_loop(
            Arc::clone(&socket),
            Arc::clone(&state),
            shutdown_rx,
        ));

        Ok(Self {
            data_addr,
            data_socket: socket,
            state,
            shutdown_tx,
        })
    }

    pub fn data_addr(&self) -> SocketAddr {
        self.data_addr
    }

    /// 设置对外通告的数据面地址（例如公网映射地址或局域网非通配地址），避免向远端发 `0.0.0.0`。
    pub fn set_advertised_data_addr(&self, addr: Option<String>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.advertised_data_addr = addr;
        }
    }

    /// 返回当前对外通告的数据面地址（若未显式设置则回退到实际绑定地址）。
    pub fn advertised_data_addr(&self) -> String {
        self.state
            .lock()
            .ok()
            .and_then(|g| g.advertised_data_addr.clone())
            .unwrap_or_else(|| self.data_addr.to_string())
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// 热更新中转站策略与限额；若关闭中转站则立刻清理全部活跃 circuit。
    pub fn update_limits(&self, limits: RelayPolicyLimits) {
        if let Ok(mut guard) = self.state.lock() {
            let disabled = !limits.enabled;
            let allowed = limits.social_allowed_persons.clone();
            guard.limits = limits;
            if disabled {
                guard.circuits.clear();
            } else {
                let owner = guard.owner_person;
                // 若取消了某联系人的社交中转权限，立即切断其社交 circuit。
                let active_devices: BTreeMap<PublicKey, PublicKey> = guard
                    .registrations
                    .iter()
                    .map(|(d, r)| (*d, r.person))
                    .collect();
                guard.circuits.retain(|_, c| {
                    if !c.is_social {
                        return true;
                    }
                    let a_ok = active_devices
                        .get(&c.a_device)
                        .is_some_and(|p| *p == owner || allowed.contains(p));
                    let b_ok = active_devices
                        .get(&c.b_device)
                        .is_some_and(|p| *p == owner || allowed.contains(p));
                    a_ok && b_ok
                });
            }
            refresh_counts(&mut guard);
        }
    }

    pub fn current_limits(&self) -> RelayPolicyLimits {
        self.state
            .lock()
            .map(|g| g.limits.clone())
            .unwrap_or_default()
    }

    /// 将 TCP 回退连接的一侧（0 或 1）绑定到活跃 circuit 的有界发送队列（ADR 0022）。
    pub fn bind_tcp_circuit_side(
        &self,
        circuit_id: [u8; 16],
        side: u8,
        tx: mpsc::Sender<Vec<u8>>,
    ) -> bool {
        if side > 1 {
            return false;
        }
        if let Ok(mut guard) = self.state.lock()
            && let Some(circuit) = guard.circuits.get_mut(&circuit_id)
        {
            if side == 0 {
                circuit.a_tcp_tx = Some(tx);
            } else {
                circuit.b_tcp_tx = Some(tx);
            }
            return true;
        }
        false
    }

    /// 处理来自 TLS/TCP 回退通道的数据报帧（ADR 0022）：
    /// 共享同一套开关、限速、字节上限、吊销与抓包边界；拥塞时丢包不阻塞，同时支持 TCP↔TCP 与 TCP↔UDP 互通。
    pub async fn forward_datagram_from_tcp(
        &self,
        circuit_id: [u8; 16],
        side: u8,
        payload: &[u8],
        sender_tcp_tx: &mpsc::Sender<Vec<u8>>,
    ) {
        if side > 1 || payload.len() > MAX_RELAY_PAYLOAD_BYTES {
            if let Ok(mut g) = self.state.lock() {
                g.stats.total_packets_dropped += 1;
            }
            return;
        }
        let delivery = route_circuit_datagram(
            &self.state,
            circuit_id,
            side,
            None,
            Some(sender_tcp_tx.clone()),
            payload,
        );
        deliver_routed(&self.data_socket, &self.state, delivery).await;
    }

    /// 吊销设备：立即移除登记并废止其所有活跃 circuit。
    pub fn revoke_device(&self, device: PublicKey) {
        if let Ok(mut guard) = self.state.lock() {
            guard.revoked_devices.insert(device);
            guard.registrations.remove(&device);
            guard
                .circuits
                .retain(|_, c| c.a_device != device && c.b_device != device);
            refresh_counts(&mut guard);
        }
    }

    /// 设备断开控制连接时立刻注销在线登记，让后续 lookup 毫秒级准确报告离线。
    pub fn unregister_device(&self, device: PublicKey) {
        if let Ok(mut guard) = self.state.lock() {
            guard.registrations.remove(&device);
            refresh_counts(&mut guard);
        }
    }

    /// 获取聚合统计快照（不含隐私元数据）。
    pub fn stats(&self) -> RelayStats {
        if let Ok(mut guard) = self.state.lock() {
            prune_expired(&mut guard, now_unix_secs());
            refresh_counts(&mut guard);
            guard.stats.clone()
        } else {
            RelayStats::default()
        }
    }

    /// 测试用：开启抓包样本收集以验证中转站只能看到密文数据报。
    pub fn enable_payload_capture(&self, enabled: bool) {
        if let Ok(mut guard) = self.state.lock() {
            guard.capture_enabled = enabled;
            if !enabled {
                guard.captured_payloads.clear();
            }
        }
    }

    /// 测试用：读取收集到的数据面净荷样本。
    pub fn captured_payloads(&self) -> Vec<Vec<u8>> {
        self.state
            .lock()
            .map(|g| g.captured_payloads.clone())
            .unwrap_or_default()
    }

    /// 处理控制面 `relay.register`：设备向中转站登记地址并可选挂载推送通道。
    pub fn handle_register(
        &self,
        caller_person: PublicKey,
        caller_device: PublicKey,
        observed_addr: SocketAddr,
        req: &RelayRegister,
        push_tx: Option<mpsc::Sender<RelayPeerPush>>,
    ) -> Result<RelayRegisterAck, NetError> {
        let now = now_unix_secs();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| NetError::RelayRejected("relay state poisoned".to_string()))?;
        prune_expired(&mut guard, now);

        if !guard.limits.enabled {
            guard.stats.total_requests_rejected += 1;
            return Err(NetError::RelayRejected("relay is disabled".to_string()));
        }
        if guard.revoked_devices.contains(&caller_device) {
            guard.stats.total_requests_rejected += 1;
            return Err(NetError::PeerRevoked);
        }
        if !is_person_authorized_to_register(&guard, caller_person) {
            guard.stats.total_requests_rejected += 1;
            return Err(NetError::RelayRejected(
                "caller not authorized on this relay".to_string(),
            ));
        }

        let data_udp_addr = req
            .data_udp_addr
            .as_deref()
            .and_then(|s| s.parse::<SocketAddr>().ok());
        let expires_at = now.saturating_add(req.ttl_secs.clamp(30, 3600));
        guard.registrations.insert(
            caller_device,
            RegisteredPeer {
                person: caller_person,
                addrs: req.addrs.clone(),
                data_udp_addr,
                observed_addr,
                expires_at,
                push_tx,
            },
        );
        refresh_counts(&mut guard);

        let relay_data_addr = guard
            .advertised_data_addr
            .clone()
            .unwrap_or_else(|| self.data_addr.to_string());
        Ok(RelayRegisterAck {
            observed_addr: observed_addr.to_string(),
            relay_data_addr,
            expires_at,
        })
    }

    /// 登记一次性链接担保许可（仅限主人自己的设备为其邀请或一次性分享链接登记）。
    pub fn handle_voucher_register(
        &self,
        caller_person: PublicKey,
        caller_device: PublicKey,
        req: &RelayVoucherRegister,
    ) -> Result<RelayVoucherAck, NetError> {
        let now = now_unix_secs();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| NetError::RelayRejected("relay state poisoned".to_string()))?;
        prune_expired(&mut guard, now);

        if !guard.limits.enabled {
            guard.stats.total_requests_rejected += 1;
            return Err(NetError::RelayRejected("relay is disabled".to_string()));
        }
        if guard.revoked_devices.contains(&caller_device) {
            guard.stats.total_requests_rejected += 1;
            return Err(NetError::PeerRevoked);
        }
        if caller_person != guard.owner_person {
            guard.stats.total_requests_rejected += 1;
            return Err(NetError::RelayRejected(
                "only owner devices can register link vouchers".to_string(),
            ));
        }
        let digest = hex_decode_exact::<32>(&req.voucher_digest).ok_or_else(|| {
            guard.stats.total_requests_rejected += 1;
            NetError::RelayRejected("invalid voucher digest".to_string())
        })?;
        if req.expires_at <= now {
            guard.stats.total_requests_rejected += 1;
            return Err(NetError::RelayRejected(
                "voucher already expired".to_string(),
            ));
        }
        let capped_bytes = req.max_bytes.min(guard.limits.circuit_max_bytes);
        guard.vouchers.insert(
            digest,
            RelayVoucher {
                host_device: caller_device,
                expires_at: req.expires_at,
                max_bytes: capped_bytes,
                used: false,
            },
        );
        let relay_data_addr = guard
            .advertised_data_addr
            .clone()
            .unwrap_or_else(|| self.data_addr.to_string());
        Ok(RelayVoucherAck {
            ok: true,
            relay_data_addr,
        })
    }

    /// 处理控制面 `relay.lookup`：查询对端在线状态与候选地址。
    pub fn handle_lookup(
        &self,
        caller_person: PublicKey,
        caller_device: PublicKey,
        req: &RelayLookup,
    ) -> Result<RelayLookupResult, NetError> {
        let now = now_unix_secs();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| NetError::RelayRejected("relay state poisoned".to_string()))?;
        prune_expired(&mut guard, now);

        if !guard.limits.enabled {
            guard.stats.total_requests_rejected += 1;
            return Err(NetError::RelayRejected("relay is disabled".to_string()));
        }
        if guard.revoked_devices.contains(&caller_device) {
            guard.stats.total_requests_rejected += 1;
            return Err(NetError::PeerRevoked);
        }
        let target_device = PublicKey::from_hex(&req.target_device).map_err(|_| {
            guard.stats.total_requests_rejected += 1;
            NetError::RelayRejected("invalid target_device".to_string())
        })?;
        if guard.revoked_devices.contains(&target_device) {
            guard.stats.total_requests_rejected += 1;
            return Err(NetError::PeerRevoked);
        }

        let auth = authorize_pair(
            &guard,
            caller_person,
            caller_device,
            target_device,
            req.voucher_digest.as_deref(),
            now,
        );
        if auth.is_err() {
            guard.stats.total_requests_rejected += 1;
            return Err(auth
                .err()
                .unwrap_or_else(|| NetError::RelayRejected("authorization rejected".to_string())));
        }

        let Some(target) = guard.registrations.get(&target_device) else {
            return Ok(RelayLookupResult {
                online: false,
                addrs: Vec::new(),
                can_relay: false,
            });
        };
        Ok(RelayLookupResult {
            online: true,
            addrs: target.addrs.clone(),
            can_relay: true,
        })
    }

    /// 处理控制面 `relay.punch`：协调双方同时发 UDP 打洞探测包。
    pub fn handle_punch(
        &self,
        caller_person: PublicKey,
        caller_device: PublicKey,
        req: &RelayPunch,
    ) -> Result<RelayPunchAck, NetError> {
        let now = now_unix_secs();
        let (push_tx, peer_punch_addr) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| NetError::RelayRejected("relay state poisoned".to_string()))?;
            prune_expired(&mut guard, now);

            if !guard.limits.enabled {
                guard.stats.total_requests_rejected += 1;
                return Err(NetError::RelayRejected("relay is disabled".to_string()));
            }
            if guard.revoked_devices.contains(&caller_device) {
                guard.stats.total_requests_rejected += 1;
                return Err(NetError::PeerRevoked);
            }
            let target_device = PublicKey::from_hex(&req.target_device).map_err(|_| {
                guard.stats.total_requests_rejected += 1;
                NetError::RelayRejected("invalid target_device".to_string())
            })?;
            if let Err(err) = authorize_pair(
                &guard,
                caller_person,
                caller_device,
                target_device,
                req.voucher_digest.as_deref(),
                now,
            ) {
                guard.stats.total_requests_rejected += 1;
                return Err(err);
            }
            let Some(target) = guard.registrations.get(&target_device) else {
                return Ok(RelayPunchAck {
                    accepted: false,
                    peer_punch_addr: None,
                    reason: Some("target offline".to_string()),
                });
            };
            let peer_addr = target
                .addrs
                .first()
                .map(|a| a.addr.clone())
                .unwrap_or_else(|| target.observed_addr.to_string());
            (target.push_tx.clone(), peer_addr)
        };

        if let Some(tx) = push_tx {
            let _ = tx.try_send(RelayPeerPush::PunchRequest {
                from_device: caller_device,
                peer_punch_addr: req.punch_addr.clone(),
                nonce: req.nonce.clone(),
            });
        }

        Ok(RelayPunchAck {
            accepted: true,
            peer_punch_addr: Some(peer_punch_addr),
            reason: None,
        })
    }

    /// 处理控制面 `relay.open_circuit`：为已授权双方建立短期不可靠 UDP circuit。
    pub fn handle_open_circuit(
        &self,
        caller_person: PublicKey,
        caller_device: PublicKey,
        req: &RelayOpenCircuit,
    ) -> Result<RelayCircuitReady, NetError> {
        let now = now_unix_secs();
        let (initiator_ready, responder_push) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| NetError::RelayRejected("relay state poisoned".to_string()))?;
            prune_expired(&mut guard, now);

            if !guard.limits.enabled {
                guard.stats.total_requests_rejected += 1;
                return Err(NetError::RelayRejected("relay is disabled".to_string()));
            }
            if guard.revoked_devices.contains(&caller_device) {
                guard.stats.total_requests_rejected += 1;
                return Err(NetError::PeerRevoked);
            }
            let target_device = PublicKey::from_hex(&req.target_device).map_err(|_| {
                guard.stats.total_requests_rejected += 1;
                NetError::RelayRejected("invalid target_device".to_string())
            })?;
            if guard.revoked_devices.contains(&target_device) {
                guard.stats.total_requests_rejected += 1;
                return Err(NetError::PeerRevoked);
            }
            if target_device == caller_device {
                guard.stats.total_requests_rejected += 1;
                return Err(NetError::RelayRejected(
                    "cannot open circuit to self".to_string(),
                ));
            }

            // 速率限制：防止单设备高频创建 circuit 耗尽资源。
            let rate_limit = guard.limits.create_rate_limit_per_10s;
            let now_inst = Instant::now();
            let history = guard.create_history.entry(caller_device).or_default();
            while history.front().is_some_and(|t| {
                now_inst.duration_since(*t) > Duration::from_secs(DEFAULT_CREATE_RATE_WINDOW_SECS)
            }) {
                history.pop_front();
            }
            if history.len() >= rate_limit {
                guard.stats.total_requests_rejected += 1;
                return Err(NetError::RelayRejected(
                    "circuit creation rate limit exceeded".to_string(),
                ));
            }

            let grant = match authorize_pair(
                &guard,
                caller_person,
                caller_device,
                target_device,
                req.voucher_digest.as_deref(),
                now,
            ) {
                Ok(g) => g,
                Err(err) => {
                    guard.stats.total_requests_rejected += 1;
                    return Err(err);
                }
            };

            let target_push_and_addr = match guard.registrations.get(&target_device) {
                Some(peer) => (peer.push_tx.clone(), peer.data_udp_addr),
                None => {
                    guard.stats.total_requests_rejected += 1;
                    return Err(NetError::RelayRejected(
                        "target device is offline".to_string(),
                    ));
                }
            };

            // 并发配额检查：社交配额与总配额分离，社交不能挤死主人设备。
            let active_total = guard.circuits.len();
            let active_social = guard.circuits.values().filter(|c| c.is_social).count();
            if active_total >= guard.limits.max_circuits_total {
                guard.stats.total_requests_rejected += 1;
                return Err(NetError::RelayRejected(
                    "relay total circuit limit reached".to_string(),
                ));
            }
            if grant.is_social && active_social >= guard.limits.social_max_circuits {
                guard.stats.total_requests_rejected += 1;
                return Err(NetError::RelayRejected(
                    "social relay circuit limit reached".to_string(),
                ));
            }

            // 若经一次性链接担保授权，立即标记该许可已消费（绝不可重放）。
            if let Some(digest) = grant.consumed_voucher
                && let Some(voucher) = guard.vouchers.get_mut(&digest)
            {
                voucher.used = true;
            }

            let mut circuit_id = [0u8; 16];
            getrandom::fill(&mut circuit_id)
                .map_err(|_| NetError::Crypto("getrandom failed for circuit_id".to_string()))?;
            let circuit_hex = hex_encode(&circuit_id);

            let max_lifetime = now.saturating_add(guard.limits.circuit_max_lifetime_secs);
            let expires_at = grant
                .voucher_expires_at
                .map_or(max_lifetime, |ve| ve.min(max_lifetime));
            let max_bytes = grant.max_bytes.min(guard.limits.circuit_max_bytes);

            let a_addr = req.client_data_addr.parse::<SocketAddr>().ok();
            guard.circuits.insert(
                circuit_id,
                ActiveCircuit {
                    a_device: caller_device,
                    b_device: target_device,
                    a_addr,
                    b_addr: target_push_and_addr.1,
                    a_tcp_tx: None,
                    b_tcp_tx: None,
                    is_social: grant.is_social,
                    expires_at,
                    last_activity: now_inst,
                    max_bytes,
                    bytes_forwarded: 0,
                },
            );
            guard
                .create_history
                .entry(caller_device)
                .or_default()
                .push_back(now_inst);
            guard.stats.total_circuits_created += 1;
            refresh_counts(&mut guard);

            let advertised_data_addr = guard
                .advertised_data_addr
                .clone()
                .unwrap_or_else(|| self.data_addr.to_string());
            let initiator = RelayCircuitReady {
                circuit_id: circuit_hex.clone(),
                relay_data_addr: advertised_data_addr.clone(),
                peer_device: target_device.to_hex(),
                expires_at,
                max_bytes,
                side: 0,
            };
            let responder = RelayCircuitReady {
                circuit_id: circuit_hex,
                relay_data_addr: advertised_data_addr,
                peer_device: caller_device.to_hex(),
                expires_at,
                max_bytes,
                side: 1,
            };
            (initiator, target_push_and_addr.0.map(|tx| (tx, responder)))
        };

        if let Some((tx, responder_msg)) = responder_push {
            let _ = tx.try_send(RelayPeerPush::CircuitReady(responder_msg));
        }

        Ok(initiator_ready)
    }
}

struct PairAuthGrant {
    is_social: bool,
    max_bytes: u64,
    voucher_expires_at: Option<u64>,
    consumed_voucher: Option<[u8; 32]>,
}

fn is_person_authorized_to_register(state: &RelayState, person: PublicKey) -> bool {
    person == state.owner_person || state.limits.social_allowed_persons.contains(&person)
}

fn authorize_pair(
    state: &RelayState,
    caller_person: PublicKey,
    _caller_device: PublicKey,
    target_device: PublicKey,
    voucher_digest_hex: Option<&str>,
    now: u64,
) -> Result<PairAuthGrant, NetError> {
    // 1. 优先检查一次性链接担保许可：只允许连向登记它的 host_device，且一次有效。
    if let Some(hex) = voucher_digest_hex {
        let digest = hex_decode_exact::<32>(hex)
            .ok_or_else(|| NetError::RelayRejected("malformed voucher digest".to_string()))?;
        let voucher = state
            .vouchers
            .get(&digest)
            .ok_or_else(|| NetError::RelayRejected("unknown relay voucher".to_string()))?;
        if voucher.used {
            return Err(NetError::RelayRejected(
                "relay voucher already used".to_string(),
            ));
        }
        if voucher.expires_at <= now {
            return Err(NetError::RelayRejected("relay voucher expired".to_string()));
        }
        if voucher.host_device != target_device {
            return Err(NetError::RelayRejected(
                "relay voucher is bound to another host device".to_string(),
            ));
        }
        return Ok(PairAuthGrant {
            is_social: true,
            max_bytes: voucher.max_bytes,
            voucher_expires_at: Some(voucher.expires_at),
            consumed_voucher: Some(digest),
        });
    }

    // 2. 目标必须在线登记，才能确认目标所属 Person（不能只听发起方一面之词）。
    let target = state
        .registrations
        .get(&target_device)
        .ok_or_else(|| NetError::RelayRejected("target device is not registered".to_string()))?;

    // 3. 我的设备之间互连（非社交配额）。
    if caller_person == state.owner_person && target.person == state.owner_person {
        return Ok(PairAuthGrant {
            is_social: false,
            max_bytes: state.limits.circuit_max_bytes,
            voucher_expires_at: None,
            consumed_voucher: None,
        });
    }

    // 4. 社交中转：双方均须为 owner 或显式授权联系人。
    let caller_ok = caller_person == state.owner_person
        || state.limits.social_allowed_persons.contains(&caller_person);
    let target_ok = target.person == state.owner_person
        || state.limits.social_allowed_persons.contains(&target.person);
    if caller_ok && target_ok {
        return Ok(PairAuthGrant {
            is_social: true,
            max_bytes: state.limits.circuit_max_bytes,
            voucher_expires_at: None,
            consumed_voucher: None,
        });
    }

    Err(NetError::RelayRejected(
        "peer pair not authorized for relay or social relay".to_string(),
    ))
}

fn prune_expired(state: &mut RelayState, now: u64) {
    state.registrations.retain(|_, r| r.expires_at > now);
    state.vouchers.retain(|_, v| v.expires_at > now && !v.used);
    let idle_limit = Duration::from_secs(state.limits.circuit_idle_secs.max(5));
    let now_inst = Instant::now();
    state.circuits.retain(|_, c| {
        c.expires_at > now
            && now_inst.duration_since(c.last_activity) <= idle_limit
            && c.bytes_forwarded <= c.max_bytes
    });
}

fn refresh_counts(state: &mut RelayState) {
    state.stats.registered_peers = state.registrations.len();
    state.stats.active_circuits = state.circuits.len();
    state.stats.active_social_circuits = state.circuits.values().filter(|c| c.is_social).count();
}

async fn run_data_plane_loop(
    socket: Arc<UdpSocket>,
    state: Arc<Mutex<RelayState>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; MAX_RELAY_DATAGRAM_BYTES + 64];
    loop {
        let recv_res = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = socket.recv_from(&mut buf) => res,
        };
        let Ok((len, src_addr)) = recv_res else {
            break;
        };
        if !(RELAY_HEADER_LEN..=MAX_RELAY_DATAGRAM_BYTES).contains(&len) {
            if let Ok(mut g) = state.lock() {
                g.stats.total_packets_dropped += 1;
            }
            continue;
        }
        let Some(packet) = buf.get(..len) else {
            continue;
        };
        if packet.get(..4) != Some(&RELAY_PACKET_MAGIC) {
            if let Ok(mut g) = state.lock() {
                g.stats.total_packets_dropped += 1;
            }
            continue;
        }
        let Some(cid_slice) = packet.get(4..20) else {
            continue;
        };
        let Ok(circuit_id): Result<[u8; 16], _> = cid_slice.try_into() else {
            continue;
        };
        let Some(&side) = packet.get(20) else {
            continue;
        };
        if side > 1 {
            continue;
        }
        let payload = packet.get(RELAY_HEADER_LEN..).unwrap_or(&[]);
        let delivery =
            route_circuit_datagram(&state, circuit_id, side, Some(src_addr), None, payload);
        deliver_routed(&socket, &state, delivery).await;
    }
}

enum RoutedDelivery {
    None,
    Udp(SocketAddr, Vec<u8>),
    Tcp(mpsc::Sender<Vec<u8>>, Vec<u8>),
}

fn route_circuit_datagram(
    state: &Arc<Mutex<RelayState>>,
    circuit_id: [u8; 16],
    side: u8,
    udp_src: Option<SocketAddr>,
    tcp_src_tx: Option<mpsc::Sender<Vec<u8>>>,
    payload: &[u8],
) -> RoutedDelivery {
    let now = now_unix_secs();
    let Ok(mut guard) = state.lock() else {
        return RoutedDelivery::None;
    };
    if !guard.limits.enabled {
        guard.stats.total_packets_dropped += 1;
        return RoutedDelivery::None;
    }

    let idle_secs = guard.limits.circuit_idle_secs.max(5);
    let owner_bw_limit = guard.limits.max_bandwidth_bytes_per_sec;
    let social_bw_limit = guard.limits.social_max_bandwidth_bytes_per_sec;
    let now_inst = Instant::now();

    let mut expired_or_over = false;
    let mut is_social = false;
    let mut target_udp = None;
    let mut target_tcp = None;

    if let Some(circuit) = guard.circuits.get_mut(&circuit_id) {
        if circuit.expires_at <= now
            || now_inst.duration_since(circuit.last_activity) > Duration::from_secs(idle_secs)
        {
            expired_or_over = true;
        } else {
            circuit.last_activity = now_inst;
            is_social = circuit.is_social;
            if side == 0 {
                if let Some(addr) = udp_src {
                    circuit.a_addr = Some(addr);
                }
                if let Some(tx) = tcp_src_tx {
                    circuit.a_tcp_tx = Some(tx);
                }
                target_tcp = circuit.b_tcp_tx.clone();
                target_udp = circuit.b_addr;
            } else {
                if let Some(addr) = udp_src {
                    circuit.b_addr = Some(addr);
                }
                if let Some(tx) = tcp_src_tx {
                    circuit.b_tcp_tx = Some(tx);
                }
                target_tcp = circuit.a_tcp_tx.clone();
                target_udp = circuit.a_addr;
            }
            if !payload.is_empty() {
                let next_bytes = circuit.bytes_forwarded.saturating_add(payload.len() as u64);
                if next_bytes > circuit.max_bytes {
                    expired_or_over = true;
                    target_tcp = None;
                    target_udp = None;
                } else {
                    circuit.bytes_forwarded = next_bytes;
                }
            }
        }
    } else {
        guard.stats.total_packets_dropped += 1;
    }

    if expired_or_over {
        guard.circuits.remove(&circuit_id);
        guard.stats.total_packets_dropped += 1;
        refresh_counts(&mut guard);
        return RoutedDelivery::None;
    }
    if payload.is_empty() {
        // 纯绑定/保活包只学习地址或绑定队列，不转发。
        return RoutedDelivery::None;
    }
    if target_tcp.is_none() && target_udp.is_none() {
        guard.stats.total_packets_dropped += 1;
        return RoutedDelivery::None;
    }

    let allowed_bw = if is_social {
        guard
            .social_bw
            .try_consume(payload.len() as u64, social_bw_limit)
    } else {
        guard
            .owner_bw
            .try_consume(payload.len() as u64, owner_bw_limit)
    };
    if !allowed_bw {
        guard.stats.total_packets_dropped += 1;
        return RoutedDelivery::None;
    }

    guard.stats.total_packets_forwarded += 1;
    guard.stats.total_bytes_forwarded = guard
        .stats
        .total_bytes_forwarded
        .saturating_add(payload.len() as u64);
    if guard.capture_enabled && guard.captured_payloads.len() < 128 {
        guard.captured_payloads.push(payload.to_vec());
    }

    let flipped_side = if side == 0 { 1 } else { 0 };
    if let Some(tcp_tx) = target_tcp {
        // TCP 回退载荷格式：circuit_id(16) + side(1) + raw_quic_payload
        let mut frame = Vec::with_capacity(17 + payload.len());
        frame.extend_from_slice(&circuit_id);
        frame.push(flipped_side);
        frame.extend_from_slice(payload);
        RoutedDelivery::Tcp(tcp_tx, frame)
    } else if let Some(dst) = target_udp {
        let mut out = Vec::with_capacity(RELAY_HEADER_LEN + payload.len());
        out.extend_from_slice(&RELAY_PACKET_MAGIC);
        out.extend_from_slice(&circuit_id);
        out.push(flipped_side);
        out.extend_from_slice(payload);
        RoutedDelivery::Udp(dst, out)
    } else {
        RoutedDelivery::None
    }
}

async fn deliver_routed(
    socket: &Arc<UdpSocket>,
    state: &Arc<Mutex<RelayState>>,
    delivery: RoutedDelivery,
) {
    match delivery {
        RoutedDelivery::None => {}
        RoutedDelivery::Udp(dst, out) => {
            if socket.send_to(&out, dst).await.is_err()
                && let Ok(mut guard) = state.lock()
            {
                guard.stats.total_packets_dropped += 1;
            }
        }
        RoutedDelivery::Tcp(tx, frame) => {
            // 严格有界队列非阻塞投递：满则直接丢包，杜绝 TCP 回退无限缓存（ADR 0022）。
            if tx.try_send(frame).is_err()
                && let Ok(mut guard) = state.lock()
            {
                guard.stats.total_packets_dropped += 1;
            }
        }
    }
}

/// 客户端透明 UDP 桥接器：让本机标准 `QuicEndpoint` 通过中转站 circuit 跑完整端到端 QUIC。
pub struct RelayClientBridge {
    /// 发起端用于 `QuicEndpoint::connect(local_entry_addr, peer_key)` 的本地 UDP 地址。
    local_entry_addr: SocketAddr,
    /// 面向中转站侧的本地 UDP 地址（供注册/学习使用）。
    relay_facing_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
}

impl std::fmt::Debug for RelayClientBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayClientBridge")
            .field("local_entry_addr", &self.local_entry_addr)
            .field("relay_facing_addr", &self.relay_facing_addr)
            .finish()
    }
}

impl Drop for RelayClientBridge {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl RelayClientBridge {
    pub fn local_entry_addr(&self) -> SocketAddr {
        self.local_entry_addr
    }

    pub fn relay_facing_addr(&self) -> SocketAddr {
        self.relay_facing_addr
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// 发起端桥接：本机 `QuicEndpoint` 连 `local_entry_addr`，桥接器加头走不可靠 UDP 发给中转站。
    pub async fn spawn_initiator(
        relay_data_addr: SocketAddr,
        circuit_id: [u8; 16],
    ) -> Result<Self, NetError> {
        let local_sock =
            Arc::new(UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?);
        // P0-07：面向中转站的出站套接字按目标地址族与是否回环绑定，跨主机时用通配地址交由路由表选出口。
        let relay_sock = Arc::new(UdpSocket::bind(bind_addr_for_remote(relay_data_addr)).await?);
        let local_entry_addr = local_sock.local_addr()?;
        let relay_facing_addr = relay_sock.local_addr()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // 先发送 2 个绑定包让中转站学习本端地址。
        let bind_pkt = build_relay_packet(&circuit_id, 0, &[]);
        let _ = relay_sock.send_to(&bind_pkt, relay_data_addr).await;
        let _ = relay_sock.send_to(&bind_pkt, relay_data_addr).await;

        tokio::spawn(run_bridge_loop(
            local_sock,
            relay_sock,
            relay_data_addr,
            circuit_id,
            0,
            None,
            shutdown_rx,
        ));

        Ok(Self {
            local_entry_addr,
            relay_facing_addr,
            shutdown_tx,
        })
    }

    /// 响应端桥接：收到中转站包后剥头喂给本机 `QuicEndpoint` 监听地址，回包再加头走中转站。
    pub async fn spawn_responder(
        relay_data_addr: SocketAddr,
        circuit_id: [u8; 16],
        local_quic_listen_addr: SocketAddr,
    ) -> Result<Self, NetError> {
        // 如果本机 QUIC 绑在通配地址（0.0.0.0 或 ::），回环投递需用明确 loopback 地址。
        let target_quic = normalize_loopback_target(local_quic_listen_addr);
        let local_bind = match target_quic.ip() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 0),
        };
        let local_sock = Arc::new(UdpSocket::bind(local_bind).await?);
        // P0-07：面向中转站的出站套接字按目标地址族与是否回环绑定，支持跨主机 IPv4/IPv6。
        let relay_sock = Arc::new(UdpSocket::bind(bind_addr_for_remote(relay_data_addr)).await?);
        let local_entry_addr = local_sock.local_addr()?;
        let relay_facing_addr = relay_sock.local_addr()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // 先发送 2 个绑定包让中转站学习响应端地址。
        let bind_pkt = build_relay_packet(&circuit_id, 1, &[]);
        let _ = relay_sock.send_to(&bind_pkt, relay_data_addr).await;
        let _ = relay_sock.send_to(&bind_pkt, relay_data_addr).await;

        tokio::spawn(run_bridge_loop(
            local_sock,
            relay_sock,
            relay_data_addr,
            circuit_id,
            1,
            Some(target_quic),
            shutdown_rx,
        ));

        Ok(Self {
            local_entry_addr,
            relay_facing_addr,
            shutdown_tx,
        })
    }
}

/// P0-07：根据目标中转地址决定出站 UDP 套接字绑定地址——回环目标用对应族 loopback，
/// 跨主机目标用对应族通配地址让内核路由选择出口网卡。
fn bind_addr_for_remote(remote: SocketAddr) -> SocketAddr {
    match remote {
        SocketAddr::V4(v4) if v4.ip().is_loopback() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        }
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(v6) if v6.ip().is_loopback() => {
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 0)
        }
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
    }
}

fn normalize_loopback_target(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), v6.port())
        }
        other => other,
    }
}

pub fn build_relay_packet(circuit_id: &[u8; 16], side: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RELAY_HEADER_LEN + payload.len());
    out.extend_from_slice(&RELAY_PACKET_MAGIC);
    out.extend_from_slice(circuit_id);
    out.push(side);
    out.extend_from_slice(payload);
    out
}

async fn run_bridge_loop(
    local_sock: Arc<UdpSocket>,
    relay_sock: Arc<UdpSocket>,
    relay_data_addr: SocketAddr,
    circuit_id: [u8; 16],
    side: u8,
    mut local_peer_addr: Option<SocketAddr>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut local_buf = vec![0u8; MAX_RELAY_PAYLOAD_BYTES + 128];
    let mut relay_buf = vec![0u8; MAX_RELAY_DATAGRAM_BYTES + 128];
    let mut keepalive = tokio::time::interval(Duration::from_secs(10));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut drain_deadline: Option<tokio::time::Instant> = None;

    loop {
        if let Some(deadline) = drain_deadline {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break,
                res = local_sock.recv_from(&mut local_buf) => {
                    let Ok((len, src)) = res else {
                        break;
                    };
                    if local_peer_addr.is_none() {
                        local_peer_addr = Some(src);
                    }
                    if len <= MAX_RELAY_PAYLOAD_BYTES
                        && let Some(payload) = local_buf.get(..len)
                    {
                        let pkt = build_relay_packet(&circuit_id, side, payload);
                        let _ = relay_sock.send_to(&pkt, relay_data_addr).await;
                    }
                }
                res = relay_sock.recv_from(&mut relay_buf) => {
                    let Ok((len, _)) = res else {
                        break;
                    };
                    if len <= RELAY_HEADER_LEN || len > MAX_RELAY_DATAGRAM_BYTES {
                        continue;
                    }
                    let Some(pkt) = relay_buf.get(..len) else {
                        continue;
                    };
                    if pkt.get(..4) != Some(&RELAY_PACKET_MAGIC)
                        || pkt.get(4..20) != Some(circuit_id.as_slice())
                    {
                        continue;
                    }
                    let payload = pkt.get(RELAY_HEADER_LEN..).unwrap_or(&[]);
                    if let Some(dst) = local_peer_addr {
                        let _ = local_sock.send_to(payload, dst).await;
                    }
                }
            }
            continue;
        }

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    // 优雅排水 150ms：确保 QUIC 尾部的 ACK 与 CONNECTION_CLOSE 帧经中转站送达对端。
                    drain_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(150));
                }
            }
            _ = keepalive.tick() => {
                let bind_pkt = build_relay_packet(&circuit_id, side, &[]);
                let _ = relay_sock.send_to(&bind_pkt, relay_data_addr).await;
            }
            res = local_sock.recv_from(&mut local_buf) => {
                let Ok((len, src)) = res else {
                    break;
                };
                if local_peer_addr.is_none() {
                    local_peer_addr = Some(src);
                }
                if len <= MAX_RELAY_PAYLOAD_BYTES
                    && let Some(payload) = local_buf.get(..len)
                {
                    let pkt = build_relay_packet(&circuit_id, side, payload);
                    let _ = relay_sock.send_to(&pkt, relay_data_addr).await;
                }
            }
            res = relay_sock.recv_from(&mut relay_buf) => {
                let Ok((len, _)) = res else {
                    break;
                };
                if len <= RELAY_HEADER_LEN || len > MAX_RELAY_DATAGRAM_BYTES {
                    continue;
                }
                let Some(pkt) = relay_buf.get(..len) else {
                    continue;
                };
                if pkt.get(..4) != Some(&RELAY_PACKET_MAGIC)
                    || pkt.get(4..20) != Some(circuit_id.as_slice())
                {
                    continue;
                }
                let payload = pkt.get(RELAY_HEADER_LEN..).unwrap_or(&[]);
                if let Some(dst) = local_peer_addr {
                    let _ = local_sock.send_to(payload, dst).await;
                }
            }
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
