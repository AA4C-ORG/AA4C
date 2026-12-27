//! `netsim` 进程内跨网与 NAT 模拟台（book/src/network/ladder.md）。
//!
//! 在不依赖 root 权限与外部路由器的前提下，在 Linux / macOS / Windows 上真实模拟：
//! - 多网段（家 / 单位 / 手机 / 公网）与不同 NAT 行为（公网直通 / 锥形 NAT 打洞 / 对称 NAT / UDP 黑洞）；
//! - 屏蔽直连路径、丢包、延迟、地址变更失效；
//! - 双向 UDP 代理通道，直接承载真实 `QuicEndpoint` 端到端 QUIC 流量。

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::error::NetError;

/// 模拟网段类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SimZone {
    HomeLan,
    OfficeLan,
    Cellular,
    PublicInternet,
}

/// 网段出口 NAT 行为。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatBehavior {
    /// 公网 IPv6 / 公网 IPv4 / 已开启 UPnP 映射：允许外部主动入站。
    Open,
    /// 锥形 NAT：直连入站被拦，但双方通过中转站协调同时发包（打洞）后放行。
    FullCone,
    /// 对称 NAT：直连与打洞均被拦，只能经可达中转站转发。
    Symmetric,
    /// UDP 黑洞：丢弃全部 UDP 包（用于故障诊断与 S12 TCP 回退验证）。
    UdpBlocked,
}

#[derive(Debug, Clone)]
struct SimNode {
    name: String,
    zone: SimZone,
    nat: NatBehavior,
    real_addr: SocketAddr,
    address_epoch: u64,
}

#[derive(Debug, Default)]
struct SimState {
    nodes: BTreeMap<String, SimNode>,
    /// 已打通打洞关系的无序节点对。
    punched_pairs: BTreeSet<(String, String)>,
    /// 显式屏蔽直连的无序节点对。
    blocked_direct_pairs: BTreeSet<(String, String)>,
    /// 确定性丢包步长：`drop_every_n = Some(5)` 表示每 5 个包丢 1 个（用于可复现测试）。
    drop_every_n: Option<u64>,
    packet_counter: u64,
    /// 人工注入的单向延迟。
    one_way_delay: Duration,
    /// 统计通过模拟器的包数与丢包数。
    forwarded_packets: u64,
    dropped_packets: u64,
}

/// 进程内 UDP 网络拓扑模拟器。
#[derive(Clone)]
pub struct NetSim {
    state: Arc<Mutex<SimState>>,
    shutdown_tx: watch::Sender<bool>,
}

impl std::fmt::Debug for NetSim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetSim").finish_non_exhaustive()
    }
}

impl Default for NetSim {
    fn default() -> Self {
        Self::new()
    }
}

impl NetSim {
    pub fn new() -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            state: Arc::new(Mutex::new(SimState::default())),
            shutdown_tx,
        }
    }

    /// 停止所有模拟链路任务。
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// 注册一个真实本地 UDP 节点到指定网段与 NAT 行为。
    pub fn register_node(
        &self,
        name: impl Into<String>,
        zone: SimZone,
        nat: NatBehavior,
        real_addr: SocketAddr,
    ) {
        let name = name.into();
        if let Ok(mut guard) = self.state.lock() {
            guard.nodes.insert(
                name.clone(),
                SimNode {
                    name,
                    zone,
                    nat,
                    real_addr,
                    address_epoch: 1,
                },
            );
        }
    }

    /// 模拟节点切换网络或路由器重启（旧地址失效、地址版本号递增）。
    pub fn rotate_node_address(&self, name: &str, new_real_addr: SocketAddr) {
        if let Ok(mut guard) = self.state.lock()
            && let Some(node) = guard.nodes.get_mut(name)
        {
            node.real_addr = new_real_addr;
            node.address_epoch = node.address_epoch.saturating_add(1);
        }
    }

    /// 显式阻断或恢复两个节点间的直连路由。
    pub fn set_direct_blocked(&self, a: &str, b: &str, blocked: bool) {
        let key = ordered_pair(a, b);
        if let Ok(mut guard) = self.state.lock() {
            if blocked {
                guard.blocked_direct_pairs.insert(key);
            } else {
                guard.blocked_direct_pairs.remove(&key);
            }
        }
    }

    /// 模拟中转站协调双方打洞：仅当双侧均非 Symmetric/UdpBlocked 时打洞成功。
    pub fn coordinate_hole_punch(&self, a: &str, b: &str) -> bool {
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        let (Some(na), Some(nb)) = (guard.nodes.get(a), guard.nodes.get(b)) else {
            return false;
        };
        let can_punch = !matches!(na.nat, NatBehavior::Symmetric | NatBehavior::UdpBlocked)
            && !matches!(nb.nat, NatBehavior::Symmetric | NatBehavior::UdpBlocked);
        if can_punch {
            guard.punched_pairs.insert(ordered_pair(a, b));
        }
        can_punch
    }

    /// 设置确定性丢包策略（例如 `Some(10)` 表示每 10 个包丢 1 个）与单向延迟。
    pub fn set_impairment(&self, drop_every_n: Option<u64>, one_way_delay: Duration) {
        if let Ok(mut guard) = self.state.lock() {
            guard.drop_every_n = drop_every_n;
            guard.one_way_delay = one_way_delay;
        }
    }

    /// 查询模拟器全局转发/丢包统计。
    pub fn counters(&self) -> (u64, u64) {
        self.state
            .lock()
            .map(|g| (g.forwarded_packets, g.dropped_packets))
            .unwrap_or((0, 0))
    }

    /// 检查 `from` 主动发往 `to` 在当前拓扑规则下是否允许直接路由。
    pub fn is_direct_allowed(&self, from: &str, to: &str, bound_to_epoch: u64) -> bool {
        let Ok(guard) = self.state.lock() else {
            return false;
        };
        let (Some(src), Some(dst)) = (guard.nodes.get(from), guard.nodes.get(to)) else {
            return false;
        };
        if dst.address_epoch != bound_to_epoch {
            return false;
        }
        if src.nat == NatBehavior::UdpBlocked || dst.nat == NatBehavior::UdpBlocked {
            return false;
        }
        let pair = ordered_pair(&src.name, &dst.name);
        if guard.blocked_direct_pairs.contains(&pair) {
            return false;
        }
        if src.zone == dst.zone {
            return true;
        }
        if dst.nat == NatBehavior::Open {
            return true;
        }
        guard.punched_pairs.contains(&pair)
    }

    /// 创建一条受 `NetSim` 拓扑规则管控的真实 UDP 虚拟路由通道：
    /// 返回给 `from` 拨号的本地入口地址，所有双向 UDP 包均实时经过 NAT/丢包/延迟检查。
    pub async fn create_udp_link(&self, from: &str, to: &str) -> Result<SocketAddr, NetError> {
        let (target_real, target_epoch) = {
            let guard = self
                .state
                .lock()
                .map_err(|_| NetError::Quic("netsim lock poisoned".to_string()))?;
            let dst = guard
                .nodes
                .get(to)
                .ok_or_else(|| NetError::Quic(format!("netsim unknown target node: {to}")))?;
            if !guard.nodes.contains_key(from) {
                return Err(NetError::Quic(format!(
                    "netsim unknown source node: {from}"
                )));
            }
            (normalize_loopback(dst.real_addr), dst.address_epoch)
        };

        let ingress =
            Arc::new(UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?);
        let egress_bind = match target_real.ip() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 0),
        };
        let egress = Arc::new(UdpSocket::bind(egress_bind).await?);
        let entry_addr = ingress.local_addr()?;

        let sim = self.clone();
        let from_name = from.to_string();
        let to_name = to.to_string();
        let mut shutdown_rx = self.shutdown_tx.subscribe();

        tokio::spawn(async move {
            let mut in_buf = vec![0u8; 2048];
            let mut out_buf = vec![0u8; 2048];
            let mut client_src: Option<SocketAddr> = None;

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = ingress.recv_from(&mut in_buf) => {
                        let Ok((len, src)) = res else {
                            break;
                        };
                        client_src = Some(src);
                        if !sim.is_direct_allowed(&from_name, &to_name, target_epoch) {
                            sim.record_drop();
                            continue;
                        }
                        if sim.should_drop_packet() {
                            sim.record_drop();
                            continue;
                        }
                        let delay = sim.one_way_delay();
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        if let Some(pkt) = in_buf.get(..len) {
                            sim.record_forward();
                            let _ = egress.send_to(pkt, target_real).await;
                        }
                    }
                    res = egress.recv_from(&mut out_buf) => {
                        let Ok((len, _)) = res else {
                            break;
                        };
                        let Some(src) = client_src else {
                            continue;
                        };
                        if !sim.is_direct_allowed(&from_name, &to_name, target_epoch) {
                            sim.record_drop();
                            continue;
                        }
                        if sim.should_drop_packet() {
                            sim.record_drop();
                            continue;
                        }
                        let delay = sim.one_way_delay();
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        if let Some(pkt) = out_buf.get(..len) {
                            sim.record_forward();
                            let _ = ingress.send_to(pkt, src).await;
                        }
                    }
                }
            }
        });

        Ok(entry_addr)
    }

    fn should_drop_packet(&self) -> bool {
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        guard.packet_counter = guard.packet_counter.saturating_add(1);
        guard
            .drop_every_n
            .is_some_and(|n| n > 0 && guard.packet_counter % n == 0)
    }

    fn one_way_delay(&self) -> Duration {
        self.state
            .lock()
            .map(|g| g.one_way_delay)
            .unwrap_or_default()
    }

    fn record_forward(&self) {
        if let Ok(mut g) = self.state.lock() {
            g.forwarded_packets = g.forwarded_packets.saturating_add(1);
        }
    }

    fn record_drop(&self) {
        if let Ok(mut g) = self.state.lock() {
            g.dropped_packets = g.dropped_packets.saturating_add(1);
        }
    }
}

fn ordered_pair(a: &str, b: &str) -> (String, String) {
    if a <= b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    }
}

fn normalize_loopback(addr: SocketAddr) -> SocketAddr {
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
