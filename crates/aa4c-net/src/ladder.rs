//! 跨网连接阶梯、假后端 UPnP 端口映射与失败诊断（book/src/network/ladder.md）。
//!
//! 档位优先级（高 → 低）：
//! `Lan` > `PublicV6` > `PublicV4` > `PortMapped` > `Punched` > `Relayed`。
//! 直连候选采用并发尝试（非串行），取优先级最高/最先成功的一条，并立即关闭其余连接。

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aa4c_id::PublicKey;
use aa4c_wire::AddrKind;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::error::NetError;
use crate::quic::QuicEndpoint;
use crate::relay::{RelayClientBridge, hex_decode_exact};
use crate::session::{LocalHandshakeContext, PeerConnection, handshake_outbound};

/// 连接档位（严格对齐 book/src/network/ladder.md 与 ADR 0022）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionTier {
    Lan = 0,
    PublicV6 = 1,
    PublicV4 = 2,
    PortMapped = 3,
    Punched = 4,
    Relayed = 5,
    RelayedTcp = 6,
}

impl ConnectionTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lan => "lan",
            Self::PublicV6 => "public_v6",
            Self::PublicV4 => "public_v4",
            Self::PortMapped => "port_mapped",
            Self::Punched => "punched",
            Self::Relayed => "relayed",
            Self::RelayedTcp => "relayed_tcp",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Lan => "本地直连",
            Self::PublicV6 => "公网直连（IPv6）",
            Self::PublicV4 => "公网直连",
            Self::PortMapped => "公网直连（路由器转发）",
            Self::Punched => "打洞",
            Self::Relayed => "经中转站（较慢）",
            Self::RelayedTcp => "经中转站（TCP 回退，较慢）",
        }
    }

    pub fn from_addr_kind(kind: AddrKind) -> Self {
        match kind {
            AddrKind::Lan => Self::Lan,
            AddrKind::PublicV6 => Self::PublicV6,
            AddrKind::PublicV4 => Self::PublicV4,
            AddrKind::PortMapped => Self::PortMapped,
            AddrKind::Relay => Self::Relayed,
        }
    }

    pub fn from_cache_kind(kind: &str) -> Self {
        match kind {
            "lan" => Self::Lan,
            "public_v6" => Self::PublicV6,
            "public_v4" => Self::PublicV4,
            "port_mapped" => Self::PortMapped,
            "punched" => Self::Punched,
            "relay" | "relayed" => Self::Relayed,
            "relayed_tcp" => Self::RelayedTcp,
            _ => Self::PublicV4,
        }
    }
}

/// 无法连上时的明确诊断类别（book/src/network/ladder.md）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectFailureKind {
    /// 对方设备不在线（所有地址无响应，且中转站明确报告对方未在线）。
    PeerOffline,
    /// 没有可用中转站且旧地址失效，不知道对方现在在哪个网络。
    AddressUnknown,
    /// 双方都在对称 NAT / 运营商共享网络后，直连与打洞失败且无可用中转站。
    SymmetricNatNoRelay,
    /// 对方拒绝连接或接收模式已关闭。
    RejectedOrClosed,
}

impl ConnectFailureKind {
    pub fn user_message_zh(self) -> &'static str {
        match self {
            Self::PeerOffline => "对方的设备现在都不在线",
            Self::AddressUnknown => "找不到对方现在在哪个网络",
            Self::SymmetricNatNoRelay => "双方都在运营商的共享网络后面，没法直接连上",
            Self::RejectedOrClosed => "对方拒绝连接或未开启接收",
        }
    }

    pub fn suggestion_zh(self) -> &'static str {
        match self {
            Self::PeerOffline => "等待对方上线后再试（一次性链接也要求发送设备在线）",
            Self::AddressUnknown => "让任一方将一台常开设备设为中转站，或当面/用邀请链接重新连接",
            Self::SymmetricNatNoRelay => {
                "让任一方在常开设备上打开中转站，或请共同的联系人开放社交中转"
            }
            Self::RejectedOrClosed => "请确认对方已开启对应接收模式或接受请求",
        }
    }
}

/// 单个候选直连地址。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectCandidate {
    pub addr: SocketAddr,
    pub tier: ConnectionTier,
}

/// 阶梯建连成功结果（若走 `Relayed` / `RelayedTcp` 档位，附带需要伴随连接存活的桥接守卫）。
#[derive(Debug)]
pub struct LadderConnection {
    pub peer: PeerConnection,
    pub tier: ConnectionTier,
    pub remote_addr: SocketAddr,
    pub bridge: Option<RelayClientBridge>,
    pub tcp_guard: Option<crate::relay_tcp::RelayTcpBridgeGuard>,
}

/// 并发尝试一组候选直连地址，选择优先级最高（同档位最先成功）的一条连接，并关闭其余连接。
pub async fn connect_direct_candidates(
    endpoint: &QuicEndpoint,
    peer_device: PublicKey,
    candidates: &[DirectCandidate],
    local_ctx: &LocalHandshakeContext,
    attempt_timeout: Duration,
) -> Result<LadderConnection, Vec<(DirectCandidate, String)>> {
    if candidates.is_empty() {
        return Err(Vec::new());
    }

    let mut set = JoinSet::new();
    for candidate in candidates.iter().cloned() {
        let ep = endpoint.clone();
        let ctx = local_ctx.clone();
        set.spawn(async move {
            let fut = async {
                let conn = ep.dial(candidate.addr, peer_device).await?;
                handshake_outbound(conn, &ctx).await
            };
            match tokio::time::timeout(attempt_timeout, fut).await {
                Ok(Ok(peer)) => Ok((candidate, peer)),
                Ok(Err(err)) => Err((candidate, err.to_string())),
                Err(_) => Err((candidate, "timed out".to_string())),
            }
        });
    }

    let mut winner: Option<LadderConnection> = None;
    let mut failures = Vec::new();
    // 拿到第一条成功连接后，给更高档位一个短暂宽限窗口（60ms），避免低档位仅快 5ms 就压过 LAN。
    let grace = Duration::from_millis(60);
    let mut grace_deadline: Option<tokio::time::Instant> = None;

    loop {
        let next = if let Some(deadline) = grace_deadline {
            match tokio::time::timeout_at(deadline, set.join_next()).await {
                Ok(Some(item)) => item,
                Ok(None) | Err(_) => break,
            }
        } else {
            let Some(item) = set.join_next().await else {
                break;
            };
            item
        };

        match next {
            Ok(Ok((cand, peer))) => {
                let better = match &winner {
                    None => true,
                    Some(prev) => cand.tier < prev.tier,
                };
                if better {
                    if let Some(old) = winner.take() {
                        old.peer.close(b"superseded by higher tier");
                    }
                    let is_best_possible = cand.tier == ConnectionTier::Lan;
                    winner = Some(LadderConnection {
                        peer,
                        tier: cand.tier,
                        remote_addr: cand.addr,
                        bridge: None,
                        tcp_guard: None,
                    });
                    if is_best_possible {
                        break;
                    }
                    if grace_deadline.is_none() {
                        grace_deadline = Some(tokio::time::Instant::now() + grace);
                    }
                } else {
                    peer.close(b"lower tier superseded");
                }
            }
            Ok(Err(fail)) => failures.push(fail),
            Err(join_err) => {
                if let Some(first) = candidates.first() {
                    failures.push((first.clone(), format!("join error: {join_err}")));
                }
            }
        }
    }

    set.abort_all();
    match winner {
        Some(win) => Ok(win),
        None => Err(failures),
    }
}

/// 通过已就绪的中转站 circuit 建立真正的端到端原始公钥 QUIC 连接（`ConnectionTier::Relayed`）。
pub async fn connect_via_relay_circuit(
    endpoint: &QuicEndpoint,
    peer_device: PublicKey,
    relay_data_addr: SocketAddr,
    circuit_id_hex: &str,
    local_ctx: &LocalHandshakeContext,
    attempt_timeout: Duration,
) -> Result<LadderConnection, NetError> {
    let circuit_id = hex_decode_exact::<16>(circuit_id_hex)
        .ok_or_else(|| NetError::RelayRejected("invalid circuit_id hex".to_string()))?;
    let bridge = RelayClientBridge::spawn_initiator(relay_data_addr, circuit_id).await?;
    let entry_addr = bridge.local_entry_addr();

    // 留一点极短时间让对端响应桥接发完绑定包到中转站。
    tokio::time::sleep(Duration::from_millis(25)).await;

    let connect_fut = async {
        let conn = endpoint.dial(entry_addr, peer_device).await?;
        handshake_outbound(conn, local_ctx).await
    };
    let peer = match tokio::time::timeout(attempt_timeout, connect_fut).await {
        Ok(Ok(peer)) => peer,
        Ok(Err(err)) => {
            bridge.shutdown();
            return Err(err);
        }
        Err(_) => {
            bridge.shutdown();
            return Err(NetError::Quic(
                "relayed QUIC handshake timed out".to_string(),
            ));
        }
    };

    Ok(LadderConnection {
        peer,
        tier: ConnectionTier::Relayed,
        remote_addr: relay_data_addr,
        bridge: Some(bridge),
        tcp_guard: None,
    })
}

/// 根据尝试记录生成精确的失败诊断，绝不静默失败（book/src/network/ladder.md）。
pub fn diagnose_connect_failure(
    relay_reported_offline: bool,
    has_any_relay: bool,
    had_direct_candidates: bool,
    saw_rejection: bool,
) -> ConnectFailureKind {
    if saw_rejection {
        ConnectFailureKind::RejectedOrClosed
    } else if relay_reported_offline {
        ConnectFailureKind::PeerOffline
    } else if !has_any_relay && !had_direct_candidates {
        ConnectFailureKind::AddressUnknown
    } else if !has_any_relay {
        ConnectFailureKind::SymmetricNatNoRelay
    } else {
        ConnectFailureKind::PeerOffline
    }
}

/// 端口映射结果（UPnP / NAT-PMP）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMappingLease {
    pub internal_port: u16,
    pub external_addr: SocketAddr,
}

/// 可插拔路由器端口映射接口（默认 `NoopPortMapper`，测试与 S8 阶梯使用 `FakeUpnpMapper`）。
pub trait PortMapper: Send + Sync {
    /// 必须同时满足 `network.remote == true` 且 `network.port_mapping == true` 两道闸才允许开启。
    fn open_mapping(
        &self,
        internal_port: u16,
        remote_enabled: bool,
        port_mapping_enabled: bool,
    ) -> Result<Option<PortMappingLease>, NetError>;

    /// 退出或关闭时拆除映射。
    fn remove_mapping(&self, internal_port: u16) -> Result<bool, NetError>;
}

/// 空实现：不操作路由器。
#[derive(Debug, Default)]
pub struct NoopPortMapper;

impl PortMapper for NoopPortMapper {
    fn open_mapping(
        &self,
        _internal_port: u16,
        _remote_enabled: bool,
        _port_mapping_enabled: bool,
    ) -> Result<Option<PortMappingLease>, NetError> {
        Ok(None)
    }

    fn remove_mapping(&self, _internal_port: u16) -> Result<bool, NetError> {
        Ok(false)
    }
}

/// 假后端 UPnP 映射器（roadmap S8：用于严格验证两道闸、PortMapped 档位与退出拆除映射）。
#[derive(Debug, Clone)]
pub struct FakeUpnpMapper {
    external_ip: std::net::IpAddr,
    available: bool,
    active: Arc<Mutex<BTreeMap<u16, SocketAddr>>>,
    removed_ports: Arc<Mutex<Vec<u16>>>,
}

impl FakeUpnpMapper {
    pub fn new(external_ip: std::net::IpAddr, available: bool) -> Self {
        Self {
            external_ip,
            available,
            active: Arc::new(Mutex::new(BTreeMap::new())),
            removed_ports: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn active_mappings(&self) -> BTreeMap<u16, SocketAddr> {
        self.active.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn removed_ports(&self) -> Vec<u16> {
        self.removed_ports
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl PortMapper for FakeUpnpMapper {
    fn open_mapping(
        &self,
        internal_port: u16,
        remote_enabled: bool,
        port_mapping_enabled: bool,
    ) -> Result<Option<PortMappingLease>, NetError> {
        // 硬规则（ladder.md）：端口映射必须同时开启「允许远程连接」和「自动在路由器上开端口」两道闸。
        if !remote_enabled || !port_mapping_enabled || !self.available {
            return Ok(None);
        }
        let external_addr = SocketAddr::new(self.external_ip, internal_port);
        if let Ok(mut guard) = self.active.lock() {
            guard.insert(internal_port, external_addr);
        }
        Ok(Some(PortMappingLease {
            internal_port,
            external_addr,
        }))
    }

    fn remove_mapping(&self, internal_port: u16) -> Result<bool, NetError> {
        let removed = self
            .active
            .lock()
            .map(|mut g| g.remove(&internal_port).is_some())
            .unwrap_or(false);
        if removed && let Ok(mut hist) = self.removed_ports.lock() {
            hist.push(internal_port);
        }
        Ok(removed)
    }
}
