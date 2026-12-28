//! 收件箱准入控制：自动接收策略、每来源/全局待确认上限与拒绝后 10 分钟冷却（ADR 0003 / security.md）。

use std::collections::{BTreeMap, BTreeSet};

use aa4c_id::PublicKey;
use aa4c_net::PeerRelation;

/// 每个来源允许的并发待确认请求数（security.md）。
pub const MAX_PENDING_PER_PEER: usize = 1;
/// 全局允许的并发待确认请求总数（security.md）。
pub const MAX_PENDING_GLOBAL: usize = 5;
/// 拒绝后的冷却时长：10 分钟（security.md）。
pub const REJECT_COOLDOWN_SECS: u64 = 600;

/// 准入判定结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateDecision {
    /// 无需确认，直接自动接收（我的设备，或已开启免确认的联系人）。
    AutoAccept,
    /// 进入待确认队列，等待人点击「接收」或「拒绝」。
    NeedsConfirmation,
    /// 来源处于拒绝冷却期，直接拒绝。
    InCooldown { retry_after_secs: u64 },
    /// 该来源已有待确认请求，或全局待确认队列已满。
    Busy,
}

/// 纯状态机收件箱门控器（外部注入 `now_secs` 时间戳，无隐式时钟，测试完全确定）。
#[derive(Debug, Default)]
pub struct InboxGate {
    /// 当前待确认的 `(peer_device, transfer_id)` 集合。
    pending_by_peer: BTreeMap<PublicKey, BTreeSet<String>>,
    /// 拒绝冷却到期时间戳（秒）：`peer_device -> until_secs`。
    cooldown_until: BTreeMap<PublicKey, u64>,
}

impl InboxGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// 根据对端关系、联系人免确认设置及当前限流/冷却状态判定如何处理一条 `send.offer`。
    pub fn evaluate_offer(
        &mut self,
        peer_device: PublicKey,
        relation: &PeerRelation,
        contact_auto_accept: bool,
        transfer_id: &str,
        now_secs: u64,
    ) -> GateDecision {
        self.purge_expired_cooldowns(now_secs);

        // 1. 我的设备默认免确认；已设免确认的联系人也可自动接收；陌生人永远不能自动接收。
        match relation {
            PeerRelation::MyDevice(_) => return GateDecision::AutoAccept,
            PeerRelation::Contact { .. } if contact_auto_accept => return GateDecision::AutoAccept,
            PeerRelation::Contact { .. }
            | PeerRelation::SpaceMember { .. }
            | PeerRelation::Stranger { .. } => {}
        }

        // 2. 冷却检查。
        if let Some(&until) = self.cooldown_until.get(&peer_device)
            && now_secs < until
        {
            return GateDecision::InCooldown {
                retry_after_secs: until.saturating_sub(now_secs),
            };
        }

        // 3. 每来源与全局待确认上限检查。
        let peer_count = self
            .pending_by_peer
            .get(&peer_device)
            .map_or(0, BTreeSet::len);
        if peer_count >= MAX_PENDING_PER_PEER {
            return GateDecision::Busy;
        }
        let global_count: usize = self.pending_by_peer.values().map(BTreeSet::len).sum();
        if global_count >= MAX_PENDING_GLOBAL {
            return GateDecision::Busy;
        }

        self.pending_by_peer
            .entry(peer_device)
            .or_default()
            .insert(transfer_id.to_string());
        GateDecision::NeedsConfirmation
    }

    /// 确认接受一条待确认传输，释放其待确认配额。
    pub fn mark_accepted(&mut self, peer_device: &PublicKey, transfer_id: &str) {
        self.remove_pending(peer_device, transfer_id);
    }

    /// 拒绝一条待确认传输：释放待确认配额，并让该来源进入 10 分钟冷却期。
    pub fn mark_rejected(&mut self, peer_device: PublicKey, transfer_id: &str, now_secs: u64) {
        self.remove_pending(&peer_device, transfer_id);
        self.cooldown_until
            .insert(peer_device, now_secs.saturating_add(REJECT_COOLDOWN_SECS));
    }

    /// 取消或超时释放待确认配额，不触发冷却。
    pub fn release_pending(&mut self, peer_device: &PublicKey, transfer_id: &str) {
        self.remove_pending(peer_device, transfer_id);
    }

    pub fn pending_count(&self) -> usize {
        self.pending_by_peer.values().map(BTreeSet::len).sum()
    }

    fn remove_pending(&mut self, peer_device: &PublicKey, transfer_id: &str) {
        if let Some(set) = self.pending_by_peer.get_mut(peer_device) {
            set.remove(transfer_id);
            if set.is_empty() {
                self.pending_by_peer.remove(peer_device);
            }
        }
    }

    fn purge_expired_cooldowns(&mut self, now_secs: u64) {
        self.cooldown_until.retain(|_, until| *until > now_secs);
    }
}
