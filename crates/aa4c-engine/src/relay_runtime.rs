//! S8 跨网连接阶梯、自建中转站控制流、邀请链接与一次性发送链接运行时逻辑。

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aa4c_files::{
    OfferDecision, SendPlan, cancel_channel, receive_transfer_on_stream, send_transfer,
};
use aa4c_id::{PublicKey, derive_safety_code};
use aa4c_net::{
    ConnectionTier, DirectCandidate, LadderConnection, PeerConnection, PeerRelation,
    RelayClientBridge, RelayPeerPush, RelayPolicyLimits, connect_direct_candidates,
    connect_via_relay_circuit, connect_via_relay_tcp_fallback, derive_voucher_digest,
    diagnose_connect_failure, finish_gracefully, handshake_outbound, hex_decode_exact, hex_encode,
    read_frame, register_voucher_with_relay_via_tcp, register_with_relay_via_tcp, write_frame,
};
use aa4c_state::{
    ContactRecord, DiscoverySecret, InviteRecord, KnownRelayRecord, RelaySettings, ShareRecord,
    ShareRedemptionState,
};
use aa4c_types::{CommandError, ErrorCode};
use aa4c_wire::{
    AddrKind, ContactInvite, ContactInviteAck, ObservedAddr, RelayLookup, RelayOpenCircuit,
    RelayRegister, RelayVoucherRegister, ShareRedeem, ShareRedeemAck, WireErrorMessage,
    WireMessage,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use crate::runtime::{
    InboxItem, LiveRuntime, PendingContactRequest, PendingContactRequestSummary, TransferRecord,
};

pub const INVITE_URL_PREFIX: &str = "https://aa4c.com/i/#";
pub const SHARE_URL_PREFIX: &str = "https://aa4c.com/s/#";
/// 默认链接有效期：7 天（book/src/identity/flows.md & share-links.md）。
pub const DEFAULT_LINK_TTL_SECS: u64 = 7 * 24 * 3600;
/// 链接担保默认单次最大字节：2 GiB。
const DEFAULT_VOUCHER_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct InviteLinkPayload {
    pub v: u32,
    pub person: String,
    pub device: String,
    pub name: String,
    pub token: String,
    #[serde(default)]
    pub addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_control_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_tcp_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_device: Option<String>,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ShareLinkPayload {
    pub v: u32,
    pub device: String,
    pub name: String,
    pub token: String,
    pub entries_count: usize,
    pub total_bytes: u64,
    #[serde(default)]
    pub addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_control_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_tcp_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_device: Option<String>,
    pub expires_at: u64,
}

/// 生成 256 位随机口令（64 位十六进制，不落明文到数据库）。
pub(crate) fn generate_random_token_hex() -> Result<String, CommandError> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw)
        .map_err(|_| CommandError::internal("failed to generate random token"))?;
    Ok(hex_encode(&raw))
}

/// 计算本地存储用的口令摘要（BLAKE3 域分离，不保存明文口令）。
pub(crate) fn hash_token_hex(raw_token: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aa4c/local-token-hash/v1\0");
    hasher.update(raw_token.as_bytes());
    hex_encode(hasher.finalize().as_bytes())
}

/// 将 `RelaySettings`（含按空间展开后的成员列表）转换为 `aa4c_net::RelayPolicyLimits`。
pub(crate) fn limits_from_settings(settings: &RelaySettings) -> RelayPolicyLimits {
    let allowed: BTreeSet<PublicKey> = settings.social_allowed_persons.iter().copied().collect();
    limits_from_settings_with_allowed(settings, allowed)
}

pub(crate) fn limits_from_settings_with_allowed(
    settings: &RelaySettings,
    allowed: BTreeSet<PublicKey>,
) -> RelayPolicyLimits {
    RelayPolicyLimits {
        enabled: settings.enabled,
        max_circuits_total: settings.max_circuits_total.max(1) as usize,
        social_max_circuits: settings.social_max_circuits as usize,
        max_bandwidth_bytes_per_sec: u64::from(settings.max_bandwidth_mbps.max(1))
            .saturating_mul(1024 * 1024 / 8),
        social_max_bandwidth_bytes_per_sec: u64::from(settings.social_max_bandwidth_mbps.max(1))
            .saturating_mul(1024 * 1024 / 8),
        social_allowed_persons: allowed,
        ..RelayPolicyLimits::default()
    }
}

/// URL-safe Base64（无 padding，零额外外部依赖）。
pub(crate) fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = *input.get(i).unwrap_or(&0);
        let b1 = input.get(i + 1).copied();
        let b2 = input.get(i + 2).copied();

        let n0 = usize::from(b0 >> 2);
        let n1 = usize::from(((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4));
        if let (Some(&c0), Some(&c1)) = (TABLE.get(n0), TABLE.get(n1)) {
            out.push(char::from(c0));
            out.push(char::from(c1));
        }
        if let Some(v1) = b1 {
            let n2 = usize::from(((v1 & 0x0f) << 2) | (b2.unwrap_or(0) >> 6));
            if let Some(&c2) = TABLE.get(n2) {
                out.push(char::from(c2));
            }
        }
        if let Some(v2) = b2 {
            let n3 = usize::from(v2 & 0x3f);
            if let Some(&c3) = TABLE.get(n3) {
                out.push(char::from(c3));
            }
        }
        i += 3;
    }
    out
}

pub(crate) fn base64url_decode(input: &str) -> Result<Vec<u8>, CommandError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return Err(CommandError::invalid_params("malformed link payload"));
    }
    let mut vals = Vec::with_capacity(bytes.len());
    for &b in bytes {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(CommandError::invalid_params("invalid base64url character")),
        };
        vals.push(v);
    }

    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    let mut i = 0;
    while i < vals.len() {
        let a = *vals.get(i).unwrap_or(&0);
        let b = *vals.get(i + 1).unwrap_or(&0);
        out.push((a << 2) | (b >> 4));
        if let Some(&c) = vals.get(i + 2) {
            out.push((b << 4) | (c >> 2));
            if let Some(&d) = vals.get(i + 3) {
                out.push((c << 6) | d);
            }
        }
        i += 4;
    }
    Ok(out)
}

/// 格式化 `host:port`（自动给 IPv6 字面量加方括号）。
fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// 从配置中的 `public_addr`（支持 `ip:port`、`[ipv6]:port`、`host:port` 或纯主机）提取主机部分与可选端口。
fn parse_public_host_port(public_addr: &str) -> Option<(String, Option<u16>)> {
    let trimmed = public_addr.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some((sock.ip().to_string(), Some(sock.port())));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some((ip.to_string(), None));
    }
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        if !host.is_empty() {
            return Some((host.to_string(), port));
        }
        return None;
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.is_empty()
        && let Ok(port) = port_str.parse::<u16>()
    {
        return Some((host.to_string(), Some(port)));
    }
    Some((trimmed.to_string(), None))
}

/// 解析 `SocketAddr` 或 `host:port`（支持 DDNS 域名）。
pub(crate) fn resolve_socket_addr(raw: &str) -> Option<SocketAddr> {
    if let Ok(sock) = raw.parse::<SocketAddr>() {
        return Some(sock);
    }
    raw.to_socket_addrs().ok()?.next()
}

/// P0-07：解析中转站通告的 `relay_data_addr`。若中转站在容器内绑定 `0.0.0.0:<port>` 等通配地址，
/// 或在跨主机场景错误通告了回环地址，自动使用控制面已连通的 `relay_ctrl_addr.ip()` 替换，保留数据面端口。
fn resolve_relay_data_addr(raw: &str, relay_ctrl_addr: SocketAddr) -> Option<SocketAddr> {
    let parsed = resolve_socket_addr(raw)?;
    if parsed.ip().is_unspecified()
        || (parsed.ip().is_loopback() && !relay_ctrl_addr.ip().is_loopback())
    {
        Some(SocketAddr::new(relay_ctrl_addr.ip(), parsed.port()))
    } else {
        Some(parsed)
    }
}

/// P0-07：计算某个中转端口对外通告的地址，严禁对外公布 `0.0.0.0` / `[::]` 通配地址。
fn compute_advertised_relay_addr(
    listen_addr: SocketAddr,
    public_addr: Option<&str>,
    lan_ip: Option<IpAddr>,
    preserve_public_port: bool,
) -> Option<String> {
    if let Some(pub_str) = public_addr
        && let Some((host, pub_port)) = parse_public_host_port(pub_str)
    {
        let port = if preserve_public_port {
            pub_port.unwrap_or(listen_addr.port())
        } else {
            listen_addr.port()
        };
        return Some(format_host_port(&host, port));
    }
    if listen_addr.ip().is_unspecified() {
        lan_ip.map(|ip| SocketAddr::new(ip, listen_addr.port()).to_string())
    } else {
        Some(listen_addr.to_string())
    }
}

struct AdvertisedRelayEndpoints {
    control_addr: Option<String>,
    data_addr: Option<String>,
    tcp_fallback_addr: Option<String>,
}

impl LiveRuntime {
    fn advertised_relay_endpoints(&self, settings: &RelaySettings) -> AdvertisedRelayEndpoints {
        let lan_ip = self
            .advertise_addr()
            .map(|a| a.ip())
            .filter(|ip| !ip.is_unspecified() && !ip.is_loopback());
        let pub_ref = settings.public_addr.as_deref();
        let control_addr = compute_advertised_relay_addr(self.local_addr, pub_ref, lan_ip, true);
        let data_addr =
            compute_advertised_relay_addr(self.relay_server.data_addr(), pub_ref, lan_ip, false);
        let tcp_fallback_addr = self.relay_tcp_addr().and_then(|tcp_listen| {
            // 若 TCP 回退与控制面同端口且配置了公网端口映射，沿用公网端口；否则保留 TCP 监听端口。
            let preserve_pub_port = tcp_listen.port() == self.local_addr.port();
            compute_advertised_relay_addr(tcp_listen, pub_ref, lan_ip, preserve_pub_port)
        });
        AdvertisedRelayEndpoints {
            control_addr,
            data_addr,
            tcp_fallback_addr,
        }
    }

    pub(crate) fn relay_status_json(&self) -> Result<Value, CommandError> {
        let settings = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .relay_settings()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        };
        let known_relays = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .list_known_relays()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        };
        let stats = self.relay_server.stats();
        let endpoints = self.advertised_relay_endpoints(&settings);
        let has_public_addr = settings.public_addr.is_some();
        let non_loopback_listen = !self.local_addr.ip().is_loopback();
        // P0-07：区分「已配置但未验证」与「已实测外网可达」，不再仅凭填了 public_addr 就把布尔值标成 true。
        let reachability_state = if !settings.enabled {
            "disabled"
        } else if has_public_addr {
            "configured_unverified"
        } else if non_loopback_listen && endpoints.control_addr.is_some() {
            "lan_only"
        } else {
            "loopback_only"
        };
        let reachability_note = match reachability_state {
            "disabled" => "中转站未开启",
            "configured_unverified" => {
                "中转站已开启并配置公网地址（尚未执行外部探针实测，请确认防火墙/路由器已放行控制面、UDP 数据面与 TCP 回退端口）"
            }
            "lan_only" => {
                "中转站已开启并监听本地网卡，但尚未配置公网地址/DDNS，当前仅保证同局域网可达"
            }
            _ => {
                "它暂时只能在回环/本机内被访问，暂帮不了外面的设备（请绑定非回环地址并配置公网 IPv6、DDNS 或路由器端口映射）"
            }
        };

        Ok(json!({
            "enabled": settings.enabled,
            "control_addr": endpoints.control_addr,
            "data_addr": endpoints.data_addr,
            "tcp_fallback_addr": endpoints.tcp_fallback_addr,
            "listen_control_addr": self.local_addr.to_string(),
            "listen_data_addr": self.relay_server.data_addr().to_string(),
            "listen_tcp_fallback_addr": self.relay_tcp_addr().map(|a| a.to_string()),
            "public_addr": settings.public_addr,
            "public_addr_configured": has_public_addr,
            "reachability_state": reachability_state,
            "externally_verified": false,
            "reachable_externally": false,
            "last_verified_at": Value::Null,
            "reachability_note": reachability_note,
            "limits": {
                "max_bandwidth_mbps": settings.max_bandwidth_mbps,
                "max_circuits_total": settings.max_circuits_total,
                "social_max_circuits": settings.social_max_circuits,
                "social_max_bandwidth_mbps": settings.social_max_bandwidth_mbps,
            },
            "social_allowed_persons": settings
                .social_allowed_persons
                .iter()
                .map(|p| p.fingerprint().short_hex())
                .collect::<Vec<_>>(),
            "stats": {
                "registered_peers": stats.registered_peers,
                "active_circuits": stats.active_circuits,
                "active_social_circuits": stats.active_social_circuits,
                "total_circuits_created": stats.total_circuits_created,
                "total_bytes_forwarded": stats.total_bytes_forwarded,
                "total_packets_forwarded": stats.total_packets_forwarded,
                "total_packets_dropped": stats.total_packets_dropped,
                "total_requests_rejected": stats.total_requests_rejected,
            },
            "known_relays": known_relays
                .into_iter()
                .map(|r| json!({
                    "device_fingerprint": r.device.fingerprint().short_hex(),
                    "control_addr": r.control_addr,
                    "data_addr": r.data_addr,
                    "tcp_fallback_addr": r.tcp_fallback_addr,
                    "is_social": r.is_social,
                }))
                .collect::<Vec<_>>(),
        }))
    }

    pub(crate) fn enable_relay(
        &self,
        public_addr: Option<String>,
        max_bandwidth_mbps: Option<u32>,
        max_circuits_total: Option<u32>,
    ) -> Result<Value, CommandError> {
        let mut settings = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .relay_settings()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        };
        settings.enabled = true;
        if let Some(addr) = public_addr {
            if addr.is_empty() || addr.chars().any(char::is_control) {
                return Err(CommandError::invalid_params("invalid public_addr"));
            }
            settings.public_addr = Some(addr);
        }
        if let Some(bw) = max_bandwidth_mbps {
            if bw == 0 || bw > 100_000 {
                return Err(CommandError::invalid_params(
                    "max_bandwidth_mbps must be in 1..=100000",
                ));
            }
            settings.max_bandwidth_mbps = bw;
        }
        if let Some(max_c) = max_circuits_total {
            if max_c == 0 || max_c > 1024 {
                return Err(CommandError::invalid_params(
                    "max_circuits_total must be in 1..=1024",
                ));
            }
            settings.max_circuits_total = max_c;
        }

        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .set_relay_settings(&settings)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        self.refresh_relay_limits();
        let endpoints = self.advertised_relay_endpoints(&settings);
        self.events.publish(
            "relay.changed",
            json!({
                "enabled": true,
                "control_addr": endpoints.control_addr,
                "data_addr": endpoints.data_addr,
            }),
        );
        self.relay_status_json()
    }

    pub(crate) fn disable_relay(&self) -> Result<Value, CommandError> {
        let mut settings = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .relay_settings()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        };
        settings.enabled = false;
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .set_relay_settings(&settings)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        self.relay_server
            .update_limits(limits_from_settings(&settings));
        self.events
            .publish("relay.changed", json!({ "enabled": false }));
        self.relay_status_json()
    }

    pub(crate) fn set_social_relay(
        &self,
        contact_query: &str,
        allow: bool,
        social_max_circuits: Option<u32>,
        social_max_bandwidth_mbps: Option<u32>,
    ) -> Result<Value, CommandError> {
        let updated_contact = self.update_contact(contact_query, |c| {
            c.allow_social_relay = allow;
        })?;
        let mut settings = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .relay_settings()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        };
        if allow {
            if !settings
                .social_allowed_persons
                .contains(&updated_contact.person)
            {
                settings.social_allowed_persons.push(updated_contact.person);
            }
        } else {
            settings
                .social_allowed_persons
                .retain(|p| *p != updated_contact.person);
        }
        if let Some(c) = social_max_circuits {
            settings.social_max_circuits = c.min(256);
        }
        if let Some(bw) = social_max_bandwidth_mbps {
            if bw == 0 || bw > 100_000 {
                return Err(CommandError::invalid_params(
                    "social_max_bandwidth_mbps must be in 1..=100000",
                ));
            }
            settings.social_max_bandwidth_mbps = bw;
        }
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .set_relay_settings(&settings)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        self.refresh_relay_limits();
        Ok(json!({
            "contact": updated_contact.remark,
            "person_fingerprint": updated_contact.person.fingerprint().short_hex(),
            "allow_social_relay": allow,
            "social_max_circuits": settings.social_max_circuits,
            "social_max_bandwidth_mbps": settings.social_max_bandwidth_mbps,
            "disclosure": "中转站能看到两端设备身份、来源地址、连接时间与总字节数，看不到文件内容、文件名与控制消息；开启社交中转会占用本机带宽并由本机网络发出密文包。",
        }))
    }

    /// 按空间开放或关闭社交中转（`trust` 级）。
    pub(crate) fn set_social_relay_for_space(
        &self,
        space_id: &str,
        allow: bool,
        social_max_circuits: Option<u32>,
        social_max_bandwidth_mbps: Option<u32>,
    ) -> Result<Value, CommandError> {
        let mut settings = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            if store
                .get_space(space_id)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
                .is_none()
            {
                return Err(CommandError::not_found(format!(
                    "space not found: {space_id}"
                )));
            }
            store
                .relay_settings()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        };
        if allow {
            if !settings.social_allowed_spaces.iter().any(|s| s == space_id) {
                settings.social_allowed_spaces.push(space_id.to_string());
            }
        } else {
            settings.social_allowed_spaces.retain(|s| s != space_id);
        }
        if let Some(c) = social_max_circuits {
            settings.social_max_circuits = c.min(256);
        }
        if let Some(bw) = social_max_bandwidth_mbps {
            if bw == 0 || bw > 100_000 {
                return Err(CommandError::invalid_params(
                    "social_max_bandwidth_mbps must be in 1..=100000",
                ));
            }
            settings.social_max_bandwidth_mbps = bw;
        }
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .set_relay_settings(&settings)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        self.refresh_relay_limits();
        Ok(json!({
            "space_id": space_id,
            "allow_social_relay": allow,
            "social_max_circuits": settings.social_max_circuits,
            "social_max_bandwidth_mbps": settings.social_max_bandwidth_mbps,
            "disclosure": "中转站能看到两端设备身份、来源地址、连接时间与总字节数，看不到文件内容、文件名与控制消息；开启社交中转会占用本机带宽并由本机网络发出密文包。",
        }))
    }

    /// 刷新中转站授权上限（合并按联系人授权与按空间展开后的活跃成员）及对外通告数据面地址（P0-07）。
    pub(crate) fn refresh_relay_limits(&self) {
        let settings = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store.relay_settings().unwrap_or_default()
        };
        let allowed = self.effective_social_allowed_persons(&settings);
        self.relay_server
            .update_limits(limits_from_settings_with_allowed(&settings, allowed));
        let endpoints = self.advertised_relay_endpoints(&settings);
        self.relay_server
            .set_advertised_data_addr(endpoints.data_addr);
    }

    /// 配置一台已知中转站并向其建立持久登记流：优先 UDP QUIC 控制面，UDP 不可达时自动回退至 TLS 1.3 over TCP（ADR 0022）。
    pub(crate) fn register_with_relay(
        self: &Arc<Self>,
        relay_device_hex: &str,
        relay_person_hex: Option<&str>,
        control_addr_str: &str,
        tcp_fallback_addr_str: Option<&str>,
        is_social: bool,
    ) -> Result<Value, CommandError> {
        let relay_device = PublicKey::from_hex(relay_device_hex)
            .map_err(|_| CommandError::invalid_params("invalid relay device public key"))?;
        let relay_person = match relay_person_hex {
            Some(hex) => PublicKey::from_hex(hex)
                .map_err(|_| CommandError::invalid_params("invalid relay person public key"))?,
            None => self.local_identity().person,
        };
        let control_addr: SocketAddr = resolve_socket_addr(control_addr_str)
            .ok_or_else(|| CommandError::invalid_params("invalid relay control_addr"))?;
        let tcp_fallback_addr: Option<SocketAddr> =
            match tcp_fallback_addr_str {
                Some(s) => Some(resolve_socket_addr(s).ok_or_else(|| {
                    CommandError::invalid_params("invalid relay tcp_fallback_addr")
                })?),
                None => None,
            };
        let handshake_ctx = self.handshake_context()?;
        let device_key = self.load_device_key()?;
        let advertised_addrs: Vec<ObservedAddr> = self
            .advertise_addr()
            .into_iter()
            .map(|addr| ObservedAddr {
                addr: addr.to_string(),
                kind: AddrKind::Lan,
                observed_at: now_secs(),
            })
            .collect();

        let this = Arc::clone(self);
        let udp_timeout = if tcp_fallback_addr.is_some() {
            Duration::from_millis(700)
        } else {
            Duration::from_secs(3)
        };
        let (ack_data_addr, observed_addr, expires_at, transport_used) =
            self.runtime.block_on(async move {
                let udp_attempt: Result<(String, String, u64), CommandError> = async {
                    let raw = tokio::time::timeout(
                        udp_timeout,
                        this.endpoint.dial(control_addr, relay_device),
                    )
                    .await
                    .map_err(|_| CommandError::new(ErrorCode::Unreachable, "relay dial timed out"))?
                    .map_err(|e| CommandError::new(ErrorCode::Unreachable, e.to_string()))?;

                    let peer = handshake_outbound(raw, &handshake_ctx)
                        .await
                        .map_err(|e| CommandError::permission_denied(e.to_string()))?;
                    let (mut send, mut recv) = peer
                        .open_bi()
                        .await
                        .map_err(|e| CommandError::new(ErrorCode::Unreachable, e.to_string()))?;

                    write_frame(
                        &mut send,
                        &WireMessage::RelayRegister(RelayRegister {
                            addrs: advertised_addrs.clone(),
                            data_udp_addr: None,
                            ttl_secs: 300,
                        }),
                    )
                    .await
                    .map_err(|e| CommandError::new(ErrorCode::Unreachable, e.to_string()))?;

                    let reply = tokio::time::timeout(Duration::from_secs(3), read_frame(&mut recv))
                        .await
                        .map_err(|_| {
                            CommandError::new(ErrorCode::Unreachable, "relay register timed out")
                        })?
                        .map_err(|e| CommandError::new(ErrorCode::Unreachable, e.to_string()))?;

                    let ack = match reply {
                        WireMessage::RelayRegisterAck(ack) => ack,
                        WireMessage::Error(err) => {
                            peer.close(b"rejected");
                            return Err(CommandError::new(err.code, err.message));
                        }
                        _ => {
                            peer.close(b"bad reply");
                            return Err(CommandError::internal(
                                "unexpected reply to relay.register",
                            ));
                        }
                    };

                    let data_addr_str = ack.relay_data_addr.clone();
                    let observed = ack.observed_addr.clone();
                    let expires = ack.expires_at;

                    let bg_this = Arc::clone(&this);
                    let mut shutdown_rx = this.shutdown_tx.subscribe();
                    tokio::spawn(async move {
                        let _hold_send = send;
                        let _hold_peer = peer;
                        loop {
                            let msg = tokio::select! {
                                _ = shutdown_rx.changed() => {
                                    if *shutdown_rx.borrow() {
                                        break;
                                    }
                                    continue;
                                }
                                frame = read_frame(&mut recv) => match frame {
                                    Ok(m) => m,
                                    Err(_) => break,
                                }
                            };
                            if let WireMessage::RelayCircuitReady(ready) = msg
                                && let Some(relay_data_addr) =
                                    resolve_relay_data_addr(&ready.relay_data_addr, control_addr)
                                && let Some(cid) = hex_decode_exact::<16>(&ready.circuit_id)
                                && let Ok(bridge) = RelayClientBridge::spawn_responder(
                                    relay_data_addr,
                                    cid,
                                    bg_this.local_addr,
                                )
                                .await
                            {
                                bg_this.push_relay_bridge(bridge);
                            }
                        }
                    });
                    Ok((data_addr_str, observed, expires))
                }
                .await;

                match udp_attempt {
                    Ok((d, o, e)) => Ok((d, o, e, "udp")),
                    Err(udp_err) => {
                        // 仅当 UDP 不可达且配置了中转站 TLS/TCP 回退地址时降级（ADR 0022）。
                        if udp_err.code == ErrorCode::PermissionDenied {
                            return Err(udp_err);
                        }
                        let Some(tcp_addr) = tcp_fallback_addr else {
                            return Err(udp_err);
                        };
                        let (ack, guard) = register_with_relay_via_tcp(
                            tcp_addr,
                            relay_device,
                            &device_key,
                            &handshake_ctx,
                            this.local_addr,
                            advertised_addrs,
                        )
                        .await
                        .map_err(|e| match e {
                            aa4c_net::NetError::PeerRevoked
                            | aa4c_net::NetError::RelayRejected(_) => {
                                CommandError::permission_denied(e.to_string())
                            }
                            other => CommandError::new(ErrorCode::Unreachable, other.to_string()),
                        })?;
                        this.push_relay_tcp_guard(guard);
                        Ok((
                            ack.relay_data_addr,
                            ack.observed_addr,
                            ack.expires_at,
                            "tcp_fallback",
                        ))
                    }
                }
            })?;

        let rec = KnownRelayRecord {
            device: relay_device,
            person: relay_person,
            control_addr: control_addr.to_string(),
            data_addr: ack_data_addr.clone(),
            tcp_fallback_addr: tcp_fallback_addr.map(|a| a.to_string()),
            is_social,
            updated_at: now_secs(),
        };
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .upsert_known_relay(&rec)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        Ok(json!({
            "registered": true,
            "transport": transport_used,
            "relay_device_fingerprint": relay_device.fingerprint().short_hex(),
            "control_addr": control_addr.to_string(),
            "relay_data_addr": ack_data_addr,
            "tcp_fallback_addr": tcp_fallback_addr.map(|a| a.to_string()),
            "observed_addr": observed_addr,
            "expires_at": expires_at,
        }))
    }

    /// 跨网连接阶梯统一建连入口：并发直连（候选 + 有效地址缓存）→ 中转站汇合与 circuit 端到端 QUIC。
    pub(crate) async fn dial_peer_via_ladder(
        &self,
        peer_key: PublicKey,
        direct_candidates: Vec<DirectCandidate>,
        explicit_relay: Option<(PublicKey, SocketAddr, Option<SocketAddr>)>,
        voucher_digest: Option<String>,
    ) -> Result<LadderConnection, CommandError> {
        let handshake_ctx = self.handshake_context()?;
        let now = now_secs();

        // 1. 合并传入候选地址与未失效的地址缓存。
        let mut all_direct = direct_candidates;
        let cached = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .list_valid_addresses_for(&peer_key.to_hex(), now)
                .unwrap_or_default()
        };
        for entry in cached {
            if let Ok(addr) = entry.addr.parse::<SocketAddr>()
                && !all_direct.iter().any(|c| c.addr == addr)
            {
                all_direct.push(DirectCandidate {
                    addr,
                    tier: ConnectionTier::from_cache_kind(&entry.kind),
                });
            }
        }

        let had_direct_candidates = !all_direct.is_empty();
        let mut saw_rejection = false;

        if had_direct_candidates {
            match connect_direct_candidates(
                &self.endpoint,
                peer_key,
                &all_direct,
                &handshake_ctx,
                Duration::from_millis(600),
            )
            .await
            {
                Ok(conn) => {
                    self.record_connected_tier(peer_key, conn.tier, Some(conn.remote_addr));
                    return Ok(conn);
                }
                Err(failures) => {
                    let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                    for (cand, msg) in &failures {
                        if msg.contains("rejected") || msg.contains("revoked") {
                            saw_rejection = true;
                        }
                        let _ = store
                            .record_address_failure(&peer_key.to_hex(), &cand.addr.to_string());
                    }
                }
            }
        }

        // 2. 收集候选可用中转站（显式指定优先，并与本地已知中转站/本机记录按 device 合并保留 TCP 回退地址；
        // 对全新接收端仅持链接且未携带独立 TCP 端口时，默认推导同端口 ctrl 作为 TLS/TCP 回退候选，P0-07）。
        let mut relays: Vec<(PublicKey, SocketAddr, Option<SocketAddr>)> = Vec::new();
        let known_relays = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store.list_known_relays().unwrap_or_default()
        };
        if let Some((dev, ctrl, explicit_tcp)) = explicit_relay {
            let merged_tcp = explicit_tcp
                .or_else(|| {
                    known_relays
                        .iter()
                        .find(|r| r.device == dev)
                        .and_then(|r| r.tcp_fallback_addr.as_deref())
                        .and_then(resolve_socket_addr)
                })
                .or_else(|| {
                    if self.relay_server.current_limits().enabled
                        && self.local_identity().device == dev
                    {
                        self.relay_tcp_addr()
                    } else {
                        None
                    }
                })
                .or(Some(ctrl));
            relays.push((dev, ctrl, merged_tcp));
        }
        for rec in known_relays {
            if let Some(addr) = resolve_socket_addr(&rec.control_addr) {
                let tcp_addr = rec
                    .tcp_fallback_addr
                    .as_deref()
                    .and_then(resolve_socket_addr);
                if let Some(existing) = relays.iter_mut().find(|(d, _, _)| *d == rec.device) {
                    if existing.2.is_none() && tcp_addr.is_some() {
                        existing.2 = tcp_addr;
                    }
                } else {
                    relays.push((rec.device, addr, tcp_addr));
                }
            }
        }
        // 若本机自己就开启了中转站，也纳入本地汇合候选。
        if self.relay_server.current_limits().enabled {
            let self_dev = self.local_identity().device;
            if let Some(existing) = relays.iter_mut().find(|(d, _, _)| *d == self_dev) {
                if existing.2.is_none() {
                    existing.2 = self.relay_tcp_addr();
                }
            } else {
                relays.push((self_dev, self.local_addr, self.relay_tcp_addr()));
            }
        }

        let has_any_relay = !relays.is_empty();
        let mut relay_reported_offline = false;

        // 2a. 先尝试 UDP 中转（严格优先于 TCP 回退，ADR 0022）。
        for (relay_dev, relay_ctrl_addr, tcp_opt) in &relays {
            let dial_timeout = if tcp_opt.is_some() {
                Duration::from_millis(700)
            } else {
                Duration::from_secs(2)
            };
            let Ok(raw) = tokio::time::timeout(
                dial_timeout,
                self.endpoint.dial(*relay_ctrl_addr, *relay_dev),
            )
            .await
            .map_err(|_| ())
            .and_then(|r| r.map_err(|_| ())) else {
                continue;
            };
            let Ok(relay_peer) = handshake_outbound(raw, &handshake_ctx).await else {
                continue;
            };

            // 2a. 先向中转站查询目标是否在线。
            let lookup_res = {
                let Ok((mut send, mut recv)) = relay_peer.open_bi().await else {
                    relay_peer.close(b"err");
                    continue;
                };
                if write_frame(
                    &mut send,
                    &WireMessage::RelayLookup(RelayLookup {
                        target_device: peer_key.to_hex(),
                        voucher_digest: voucher_digest.clone(),
                    }),
                )
                .await
                .is_err()
                {
                    relay_peer.close(b"err");
                    continue;
                }
                let frame = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut recv))
                    .await
                    .ok()
                    .and_then(Result::ok);
                finish_gracefully(&mut send, &mut recv).await;
                frame
            };

            match lookup_res {
                Some(WireMessage::RelayLookupResult(res)) => {
                    if !res.online {
                        relay_reported_offline = true;
                        relay_peer.close(b"offline");
                        continue;
                    }
                }
                Some(WireMessage::Error(err)) => {
                    if err.code == ErrorCode::PermissionDenied {
                        saw_rejection = true;
                    }
                    relay_peer.close(b"err");
                    continue;
                }
                _ => {
                    relay_peer.close(b"err");
                    continue;
                }
            }

            // 2b. 目标在线但直连不通，申请短期不可靠 UDP circuit。
            let circuit_res = {
                let Ok((mut send, mut recv)) = relay_peer.open_bi().await else {
                    relay_peer.close(b"err");
                    continue;
                };
                if write_frame(
                    &mut send,
                    &WireMessage::RelayOpenCircuit(RelayOpenCircuit {
                        target_device: peer_key.to_hex(),
                        client_data_addr: "127.0.0.1:0".to_string(),
                        voucher_digest: voucher_digest.clone(),
                    }),
                )
                .await
                .is_err()
                {
                    relay_peer.close(b"err");
                    continue;
                }
                let frame = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut recv))
                    .await
                    .ok()
                    .and_then(Result::ok);
                finish_gracefully(&mut send, &mut recv).await;
                frame
            };
            relay_peer.close(b"done");

            if let Some(WireMessage::RelayCircuitReady(ref ready)) = circuit_res
                && let Some(relay_data_addr) =
                    resolve_relay_data_addr(&ready.relay_data_addr, *relay_ctrl_addr)
            {
                match connect_via_relay_circuit(
                    &self.endpoint,
                    peer_key,
                    relay_data_addr,
                    &ready.circuit_id,
                    &handshake_ctx,
                    Duration::from_secs(3),
                )
                .await
                {
                    Ok(conn) => {
                        self.record_connected_tier(peer_key, ConnectionTier::Relayed, None);
                        return Ok(conn);
                    }
                    Err(aa4c_net::NetError::StrangerRejected | aa4c_net::NetError::PeerRevoked) => {
                        saw_rejection = true;
                    }
                    Err(_) => {}
                }
            } else if let Some(WireMessage::Error(ref err)) = circuit_res
                && err.code == ErrorCode::PermissionDenied
            {
                saw_rejection = true;
            }
        }

        // 2c. 最后一档：仅当 UDP 中转未成功且存在配置了 TLS/TCP 回退的中转站时启用（ADR 0022）。
        if let Ok(device_key) = self.load_device_key() {
            for (relay_dev, _, tcp_opt) in &relays {
                let Some(tcp_addr) = tcp_opt else {
                    continue;
                };
                match connect_via_relay_tcp_fallback(
                    &self.endpoint,
                    peer_key,
                    *tcp_addr,
                    *relay_dev,
                    &device_key,
                    &handshake_ctx,
                    voucher_digest.clone(),
                    Duration::from_secs(3),
                )
                .await
                {
                    Ok(conn) => {
                        self.record_connected_tier(peer_key, ConnectionTier::RelayedTcp, None);
                        return Ok(conn);
                    }
                    Err(aa4c_net::NetError::RelayRejected(msg)) if msg.contains("offline") => {
                        relay_reported_offline = true;
                    }
                    Err(
                        aa4c_net::NetError::StrangerRejected
                        | aa4c_net::NetError::PeerRevoked
                        | aa4c_net::NetError::RelayRejected(_),
                    ) => {
                        saw_rejection = true;
                    }
                    Err(_) => {}
                }
            }
        }

        let kind = diagnose_connect_failure(
            relay_reported_offline,
            has_any_relay,
            had_direct_candidates,
            saw_rejection,
        );
        let code = if saw_rejection {
            ErrorCode::PermissionDenied
        } else {
            ErrorCode::Unreachable
        };
        Err(CommandError::new(code, kind.user_message_zh()).with_hint(kind.suggestion_zh()))
    }

    /// 登记一张一次性链接担保许可到可用的中转站（若有，优先 UDP，失败自动回退 TLS/TCP，3.3 P0），
    /// 返回 `(control_addr, tcp_addr, relay_device_hex, transport_used)`。
    pub(crate) fn register_voucher_if_relay_available(
        &self,
        raw_token: &str,
        expires_at: u64,
    ) -> (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<&'static str>,
    ) {
        let digest_hex = hex_encode(&derive_voucher_digest(raw_token));
        let self_id = self.local_identity();

        // 优先使用已登记的自建中转站；若本机自己开启了中转站则直接登记到本机中转站。
        let known = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store.list_known_relays().unwrap_or_default()
        };
        if let Some(relay) = known.into_iter().find(|r| !r.is_social)
            && let Ok(handshake_ctx) = self.handshake_context()
        {
            let ctrl_opt = resolve_socket_addr(&relay.control_addr);
            let tcp_opt = relay
                .tcp_fallback_addr
                .as_deref()
                .and_then(resolve_socket_addr);
            let device_key = self.load_device_key().ok();

            let transport_used = self.runtime.block_on(async {
                if let Some(ctrl_addr) = ctrl_opt {
                    let udp_timeout = if tcp_opt.is_some() {
                        Duration::from_millis(700)
                    } else {
                        Duration::from_secs(2)
                    };
                    let udp_ok = async {
                        let raw = tokio::time::timeout(
                            udp_timeout,
                            self.endpoint.dial(ctrl_addr, relay.device),
                        )
                        .await
                        .ok()?
                        .ok()?;
                        let peer = handshake_outbound(raw, &handshake_ctx).await.ok()?;
                        let (mut send, mut recv) = peer.open_bi().await.ok()?;
                        write_frame(
                            &mut send,
                            &WireMessage::RelayVoucherRegister(RelayVoucherRegister {
                                voucher_digest: digest_hex.clone(),
                                expires_at,
                                max_bytes: DEFAULT_VOUCHER_MAX_BYTES,
                            }),
                        )
                        .await
                        .ok()?;
                        let reply =
                            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut recv))
                                .await
                                .ok()?
                                .ok()?;
                        finish_gracefully(&mut send, &mut recv).await;
                        peer.close(b"done");
                        matches!(reply, WireMessage::RelayVoucherAck(a) if a.ok).then_some(())
                    }
                    .await;
                    if udp_ok.is_some() {
                        return Some("udp");
                    }
                }

                // 3.3 P0：发送机仅可通过 TLS/TCP 联络独立中转站时，复用极窄 TCP 回退通道完成担保登记。
                if let (Some(tcp_addr), Some(ref dev_key)) = (tcp_opt, device_key)
                    && register_voucher_with_relay_via_tcp(
                        tcp_addr,
                        relay.device,
                        dev_key,
                        &handshake_ctx,
                        digest_hex.clone(),
                        expires_at,
                        DEFAULT_VOUCHER_MAX_BYTES,
                    )
                    .await
                    .is_ok()
                {
                    return Some("tcp_fallback");
                }

                None
            });

            if let Some(transport) = transport_used {
                return (
                    Some(relay.control_addr),
                    relay.tcp_fallback_addr,
                    Some(relay.device.to_hex()),
                    Some(transport),
                );
            }
        }

        if self.relay_server.current_limits().enabled {
            let settings = {
                let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                store.relay_settings().unwrap_or_default()
            };
            let endpoints = self.advertised_relay_endpoints(&settings);
            if let Some(advertised_ctrl) = endpoints.control_addr {
                let _ = self.relay_server.handle_voucher_register(
                    self_id.person,
                    self_id.device,
                    &RelayVoucherRegister {
                        voucher_digest: digest_hex,
                        expires_at,
                        max_bytes: DEFAULT_VOUCHER_MAX_BYTES,
                    },
                );
                return (
                    Some(advertised_ctrl),
                    endpoints.tcp_fallback_addr,
                    Some(self_id.device.to_hex()),
                    Some("local_relay"),
                );
            }
        }

        (None, None, None, None)
    }

    /// 创建一次性联系人邀请链接：`https://aa4c.com/i/#<载荷>`。
    pub(crate) fn create_invite_link(
        &self,
        ttl_secs: Option<u64>,
        include_direct_addr: bool,
    ) -> Result<Value, CommandError> {
        let now = now_secs();
        let ttl = ttl_secs
            .unwrap_or(DEFAULT_LINK_TTL_SECS)
            .clamp(60, 30 * 24 * 3600);
        let expires_at = now.saturating_add(ttl);
        let token = generate_random_token_hex()?;
        let token_hash_hex = hash_token_hex(&token);
        let id = format!("inv-{now}-{}", self.next_seq());

        let (relay_control_addr, relay_tcp_addr, relay_device, voucher_transport) =
            self.register_voucher_if_relay_available(&token, expires_at);

        let direct_addrs = if include_direct_addr {
            self.advertise_addr()
                .map(|addr| vec![addr.to_string()])
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if direct_addrs.is_empty() && relay_control_addr.is_none() {
            return Err(CommandError::new(
                ErrorCode::Unreachable,
                "当前既无可用直连地址，也未能向自建中转站登记担保凭证，无法生成可达的邀请链接",
            )
            .with_hint(
                "请先开启/接入可达的自建中转站（UDP 或 TLS/TCP 回退），或允许包含局域网直连地址",
            ));
        }
        let reachability_warning = if relay_control_addr.is_none()
            && direct_addrs
                .iter()
                .all(|s| s.parse::<SocketAddr>().is_ok_and(|a| a.ip().is_loopback()))
        {
            Some("当前链接仅含本机回环地址且无自建中转站担保，其他设备无法直接访问")
        } else {
            None
        };

        let local = self.local_identity();
        let payload = InviteLinkPayload {
            v: 1,
            person: local.person.to_hex(),
            device: local.device.to_hex(),
            name: self.config().me.device_name,
            token,
            addrs: direct_addrs,
            relay_control_addr: relay_control_addr.clone(),
            relay_tcp_addr,
            relay_device: relay_device.clone(),
            expires_at,
        };
        let encoded = serde_json::to_vec(&payload)
            .map_err(|e| CommandError::internal(format!("encode invite: {e}")))?;
        let link = format!("{INVITE_URL_PREFIX}{}", base64url_encode(&encoded));

        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            let mut list = store
                .list_invites()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            list.push(InviteRecord {
                id: id.clone(),
                token_hash_hex,
                created_at: now,
                expires_at,
                used: false,
                revoked: false,
                relay_control_addr: relay_control_addr.clone(),
                relay_device_hex: relay_device.clone(),
            });
            store
                .save_invites(&list)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }

        Ok(json!({
            "id": id,
            "link": link,
            "expires_at": expires_at,
            "has_relay_voucher": relay_control_addr.is_some(),
            "voucher_transport": voucher_transport,
            "reachability_warning": reachability_warning,
        }))
    }

    pub(crate) fn list_invites(&self) -> Result<Vec<InviteRecord>, CommandError> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        store
            .list_invites()
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))
    }

    pub(crate) fn revoke_invite(&self, id: &str) -> Result<bool, CommandError> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let mut list = store
            .list_invites()
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        let mut found = false;
        for item in &mut list {
            if item.id == id {
                item.revoked = true;
                found = true;
            }
        }
        if found {
            store
                .save_invites(&list)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        Ok(found)
    }

    /// 只读离线预览邀请链接元数据（不发网络请求、不消耗口令，供 UI 先展示邀请人与核对码再由人确认）。
    pub(crate) fn preview_invite_link(&self, link: &str) -> Result<Value, CommandError> {
        let Some(encoded) = link.strip_prefix(INVITE_URL_PREFIX) else {
            return Err(CommandError::invalid_params(
                "invite link must start with https://aa4c.com/i/#",
            ));
        };
        let raw = base64url_decode(encoded)?;
        let payload: InviteLinkPayload = serde_json::from_slice(&raw)
            .map_err(|e| CommandError::invalid_params(format!("invalid invite payload: {e}")))?;
        let peer_person = PublicKey::from_hex(&payload.person)
            .map_err(|_| CommandError::invalid_params("invalid inviter person key"))?;
        let my_person = self.local_identity().person;
        let code = derive_safety_code(&my_person, &peer_person, payload.token.as_bytes());
        Ok(json!({
            "inviter_name": payload.name,
            "inviter_fingerprint": peer_person.fingerprint().short_hex(),
            "expires_at": payload.expires_at,
            "expired": payload.expires_at <= now_secs(),
            "has_relay_voucher": payload.relay_control_addr.is_some(),
            "safety_code": {
                "digits": code.digits,
                "symbols": code.symbols,
            },
        }))
    }

    /// 列出正在等待邀请方人工审批的入站联系人请求（P0-4 / flows.md）。
    pub(crate) fn list_pending_contact_requests(&self) -> Vec<PendingContactRequestSummary> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .pending_contact_requests
            .values()
            .map(|r| r.summary.clone())
            .collect()
    }

    /// 邀请方人工批准或拒绝入站联系人邀请请求（`contacts.invite.approve`）。
    pub(crate) fn approve_contact_invite(
        &self,
        approval_id: &str,
        approve: bool,
        remark: Option<String>,
    ) -> Result<Value, CommandError> {
        let entry = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.pending_contact_requests.remove(approval_id)
        };
        let Some(mut pending) = entry else {
            return Err(CommandError::not_found(format!(
                "no pending contact invite request `{approval_id}`"
            )));
        };
        let Some(tx) = pending.decision_tx.take() else {
            return Err(CommandError::internal("contact request already decided"));
        };
        let _ = tx.send((approve, remark));
        Ok(json!({
            "approval_id": pending.summary.approval_id,
            "approved": approve,
            "peer_person_fingerprint": pending.summary.peer_person_fingerprint,
        }))
    }

    /// 接受远程邀请链接：沿连接阶梯连向邀请方、出示口令、等待邀请方人工确认并交换发现密钥。
    pub(crate) fn accept_invite_link(
        &self,
        link: &str,
        remark: Option<String>,
    ) -> Result<Value, CommandError> {
        let Some(encoded) = link.strip_prefix(INVITE_URL_PREFIX) else {
            return Err(CommandError::invalid_params(
                "invite link must start with https://aa4c.com/i/#",
            ));
        };
        let raw = base64url_decode(encoded)?;
        let payload: InviteLinkPayload = serde_json::from_slice(&raw)
            .map_err(|e| CommandError::invalid_params(format!("invalid invite payload: {e}")))?;
        if payload.expires_at <= now_secs() {
            return Err(CommandError::invalid_params("invite link has expired"));
        }
        let peer_person = PublicKey::from_hex(&payload.person)
            .map_err(|_| CommandError::invalid_params("invalid inviter person key"))?;
        let peer_device = PublicKey::from_hex(&payload.device)
            .map_err(|_| CommandError::invalid_params("invalid inviter device key"))?;
        if peer_person == self.local_identity().person {
            return Err(CommandError::invalid_params(
                "cannot accept your own invite link as a contact",
            ));
        }

        let direct_candidates: Vec<DirectCandidate> = payload
            .addrs
            .iter()
            .filter_map(|s| s.parse::<SocketAddr>().ok())
            .map(|addr| DirectCandidate {
                addr,
                tier: ConnectionTier::PublicV4,
            })
            .collect();
        let explicit_relay = match (&payload.relay_device, &payload.relay_control_addr) {
            (Some(dev_hex), Some(addr_str)) => {
                let tcp_opt = payload
                    .relay_tcp_addr
                    .as_deref()
                    .and_then(resolve_socket_addr);
                match (PublicKey::from_hex(dev_hex), resolve_socket_addr(addr_str)) {
                    (Ok(dev), Some(addr)) => Some((dev, addr, tcp_opt)),
                    _ => None,
                }
            }
            _ => None,
        };
        let voucher_digest = hex_encode(&derive_voucher_digest(&payload.token));
        let my_name = self.config().me.device_name;
        let my_person = self.local_identity().person;

        let (ack, tier) = self.runtime.block_on(async {
            let conn = self
                .dial_peer_via_ladder(
                    peer_device,
                    direct_candidates,
                    explicit_relay,
                    Some(voucher_digest),
                )
                .await?;
            let tier = conn.tier;
            let (mut send, mut recv) = conn.peer.open_bi().await.map_err(map_redeem_io_err)?;
            write_frame(
                &mut send,
                &WireMessage::ContactInvite(ContactInvite {
                    token: payload.token.clone(),
                    display_name: Some(my_name),
                }),
            )
            .await
            .map_err(map_redeem_io_err)?;
            let reply = tokio::time::timeout(Duration::from_secs(35), read_frame(&mut recv))
                .await
                .map_err(|_| {
                    CommandError::new(ErrorCode::Unreachable, "invite approval timed out")
                })?
                .map_err(map_redeem_io_err)?;
            finish_gracefully(&mut send, &mut recv).await;
            conn.peer.close(b"done");
            drop(conn.bridge);
            match reply {
                WireMessage::ContactInviteAck(ack) => Ok((ack, tier)),
                WireMessage::Error(err) => Err(CommandError::new(err.code, err.message)),
                _ => Err(CommandError::internal("unexpected reply to contact.invite")),
            }
        })?;

        if !ack.accepted {
            return Err(CommandError::permission_denied(
                ack.reason.unwrap_or_else(|| "invite rejected".to_string()),
            ));
        }
        let secret_hex = ack
            .discovery_secret_hex
            .ok_or_else(|| CommandError::internal("invite ack missing discovery secret"))?;
        let secret_bytes = hex_decode_exact::<32>(&secret_hex)
            .ok_or_else(|| CommandError::internal("corrupt discovery secret"))?;
        let contact_remark = remark.unwrap_or_else(|| payload.name.clone());

        self.add_contact(
            &ContactRecord {
                person: peer_person,
                remark: contact_remark.clone(),
                auto_accept: false,
                allow_social_relay: false,
                added_at: now_secs(),
            },
            &DiscoverySecret::from_bytes(secret_bytes),
        )?;

        let code = derive_safety_code(&my_person, &peer_person, payload.token.as_bytes());
        Ok(json!({
            "added": true,
            "person_fingerprint": peer_person.fingerprint().short_hex(),
            "remark": contact_remark,
            "connection_tier": tier.as_str(),
            "connection_tier_label": tier.label_zh(),
            "safety_code": {
                "digits": code.digits,
                "symbols": code.symbols,
            },
            "verification_tip": "不确定对方身份时，请打个电话核对上述核对码",
        }))
    }

    /// 创建一次性发送链接：`https://aa4c.com/s/#<载荷>`（只存口令哈希，不存明文口令）。
    pub(crate) fn create_share_link(
        &self,
        paths: Vec<String>,
        text: Option<String>,
        total_bytes: u64,
        ttl_secs: Option<u64>,
        include_direct_addr: bool,
    ) -> Result<Value, CommandError> {
        let now = now_secs();
        let ttl = ttl_secs
            .unwrap_or(DEFAULT_LINK_TTL_SECS)
            .clamp(60, 30 * 24 * 3600);
        let expires_at = now.saturating_add(ttl);
        let token = generate_random_token_hex()?;
        let token_hash_hex = hash_token_hex(&token);
        let id = format!("shr-{now}-{}", self.next_seq());

        let (relay_control_addr, relay_tcp_addr, relay_device, voucher_transport) =
            self.register_voucher_if_relay_available(&token, expires_at);

        let direct_addrs = if include_direct_addr {
            self.advertise_addr()
                .map(|addr| vec![addr.to_string()])
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if direct_addrs.is_empty() && relay_control_addr.is_none() {
            return Err(CommandError::new(
                ErrorCode::Unreachable,
                "当前既无可用直连地址，也未能向自建中转站登记担保凭证，无法生成可达的一次性发送链接",
            )
            .with_hint("请先开启/接入可达的自建中转站（UDP 或 TLS/TCP 回退），或允许包含局域网直连地址"));
        }
        let reachability_warning = if relay_control_addr.is_none()
            && direct_addrs
                .iter()
                .all(|s| s.parse::<SocketAddr>().is_ok_and(|a| a.ip().is_loopback()))
        {
            Some("当前链接仅含本机回环地址且无自建中转站担保，其他设备无法直接访问")
        } else {
            None
        };

        let (file_fingerprints, entries_count, verified_total_bytes) = if !paths.is_empty() {
            let path_bufs: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
            let mut plan = SendPlan::from_host_paths("share-fingerprint-check", &path_bufs)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            let fps = crate::runtime::compute_plan_fingerprints(&mut plan)?;
            let sum_bytes: u64 = fps.iter().fold(0u64, |acc, f| acc.saturating_add(f.size));
            (
                fps,
                plan.entries
                    .iter()
                    .filter(|e| e.entry.kind == aa4c_wire::EntryKind::File)
                    .count(),
                sum_bytes,
            )
        } else {
            (
                Vec::new(),
                0,
                text.as_ref().map_or(total_bytes, |t| t.len() as u64),
            )
        };

        let local = self.local_identity();
        let payload = ShareLinkPayload {
            v: 1,
            device: local.device.to_hex(),
            name: self.config().me.device_name,
            token,
            entries_count,
            total_bytes: verified_total_bytes,
            addrs: direct_addrs,
            relay_control_addr: relay_control_addr.clone(),
            relay_tcp_addr,
            relay_device: relay_device.clone(),
            expires_at,
        };
        let encoded = serde_json::to_vec(&payload)
            .map_err(|e| CommandError::internal(format!("encode share: {e}")))?;
        let link = format!("{SHARE_URL_PREFIX}{}", base64url_encode(&encoded));

        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            let mut list = store
                .list_shares()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            list.push(ShareRecord {
                id: id.clone(),
                token_hash_hex,
                created_at: now,
                expires_at,
                used: false,
                revoked: false,
                state: ShareRedemptionState::Available,
                last_delivery_id: None,
                paths,
                file_fingerprints,
                text,
                total_bytes: verified_total_bytes,
                relay_control_addr: relay_control_addr.clone(),
                relay_device_hex: relay_device.clone(),
            });
            store
                .save_shares(&list)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }

        Ok(json!({
            "id": id,
            "link": link,
            "expires_at": expires_at,
            "total_bytes": verified_total_bytes,
            "has_relay_voucher": relay_control_addr.is_some(),
            "voucher_transport": voucher_transport,
            "reachability_warning": reachability_warning,
            "warning": "一次性发送链接拿到即可取件（默认 1 次有效），请勿公开转发；发送设备须保持在线。",
        }))
    }

    pub(crate) fn list_shares(&self) -> Result<Vec<ShareRecord>, CommandError> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let mut list = store
            .list_shares()
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for rec in &mut list {
            if state.delivered_unfinalized_shares.contains(&rec.id)
                || rec.state == ShareRedemptionState::DeliveredPendingFinalize
            {
                rec.state = ShareRedemptionState::DeliveredPendingFinalize;
                rec.used = true;
            } else if rec.revoked {
                rec.state = ShareRedemptionState::Revoked;
            } else if rec.used {
                rec.state = ShareRedemptionState::Redeemed;
            } else if state.in_flight_shares.contains(&rec.id) {
                rec.state = ShareRedemptionState::Reserved;
            }
        }
        Ok(list)
    }

    pub(crate) fn revoke_share(&self, id: &str) -> Result<bool, CommandError> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let mut list = store
            .list_shares()
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        let mut found = false;
        for item in &mut list {
            if item.id == id {
                item.revoked = true;
                item.state = ShareRedemptionState::Revoked;
                found = true;
            }
        }
        if found {
            store
                .save_shares(&list)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        Ok(found)
    }

    /// 只读离线预览一次性发送链接信息（不发网络请求、绝不消耗口令，供接收方先确认发送人与大小）。
    pub(crate) fn preview_share_link(&self, link: &str) -> Result<Value, CommandError> {
        let Some(encoded) = link.strip_prefix(SHARE_URL_PREFIX) else {
            return Err(CommandError::invalid_params(
                "share link must start with https://aa4c.com/s/#",
            ));
        };
        let raw = base64url_decode(encoded)?;
        let payload: ShareLinkPayload = serde_json::from_slice(&raw)
            .map_err(|e| CommandError::invalid_params(format!("invalid share payload: {e}")))?;
        let sender_device = PublicKey::from_hex(&payload.device)
            .map_err(|_| CommandError::invalid_params("invalid sender device key"))?;
        Ok(json!({
            "sender_name": payload.name,
            "sender_device_fingerprint": sender_device.fingerprint().short_hex(),
            "entries_count": payload.entries_count,
            "total_bytes": payload.total_bytes,
            "expires_at": payload.expires_at,
            "expired": payload.expires_at <= now_secs(),
            "has_relay_voucher": payload.relay_control_addr.is_some(),
            "notice": "文件未上传到服务器；确认来源可信且发送设备在线后再执行 share.accept 加密取回。",
        }))
    }

    /// 兑现一次性发送链接：连向发送设备、验证口令、复用 S5 流收下文件/文字，且绝不建立联系人关系。
    pub(crate) fn accept_share_link(self: &Arc<Self>, link: &str) -> Result<Value, CommandError> {
        let Some(encoded) = link.strip_prefix(SHARE_URL_PREFIX) else {
            return Err(CommandError::invalid_params(
                "share link must start with https://aa4c.com/s/#",
            ));
        };
        let raw = base64url_decode(encoded)?;
        let payload: ShareLinkPayload = serde_json::from_slice(&raw)
            .map_err(|e| CommandError::invalid_params(format!("invalid share payload: {e}")))?;
        if payload.expires_at <= now_secs() {
            return Err(CommandError::invalid_params("share link has expired"));
        }
        let sender_device = PublicKey::from_hex(&payload.device)
            .map_err(|_| CommandError::invalid_params("invalid sender device key"))?;

        let direct_candidates: Vec<DirectCandidate> = payload
            .addrs
            .iter()
            .filter_map(|s| s.parse::<SocketAddr>().ok())
            .map(|addr| DirectCandidate {
                addr,
                tier: ConnectionTier::PublicV4,
            })
            .collect();
        let explicit_relay = match (&payload.relay_device, &payload.relay_control_addr) {
            (Some(dev_hex), Some(addr_str)) => {
                let tcp_opt = payload
                    .relay_tcp_addr
                    .as_deref()
                    .and_then(resolve_socket_addr);
                match (PublicKey::from_hex(dev_hex), resolve_socket_addr(addr_str)) {
                    (Ok(dev), Some(addr)) => Some((dev, addr, tcp_opt)),
                    _ => None,
                }
            }
            _ => None,
        };
        let voucher_digest = hex_encode(&derive_voucher_digest(&payload.token));
        let this = Arc::clone(self);

        let (outcome, tier, sender_name) = self.runtime.block_on(async move {
            let conn = this
                .dial_peer_via_ladder(
                    sender_device,
                    direct_candidates,
                    explicit_relay,
                    Some(voucher_digest),
                )
                .await
                .map_err(|err| {
                    if err.code == ErrorCode::Unreachable {
                        CommandError::new(
                            ErrorCode::Unreachable,
                            "发送这份内容的设备不在线或暂时找不到",
                        )
                        .with_hint("一次性发送链接无云端副本，需要发送方设备保持在线")
                    } else {
                        err
                    }
                })?;

            let tier = conn.tier;
            let (mut send, mut recv) = conn.peer.open_bi().await.map_err(map_redeem_io_err)?;
            write_frame(
                &mut send,
                &WireMessage::ShareRedeem(ShareRedeem {
                    token: payload.token.clone(),
                }),
            )
            .await
            .map_err(map_redeem_io_err)?;

            let ack = match tokio::time::timeout(Duration::from_secs(5), read_frame(&mut recv))
                .await
                .map_err(|_| CommandError::new(ErrorCode::Unreachable, "share redeem timed out"))?
                .map_err(map_redeem_io_err)?
            {
                WireMessage::ShareRedeemAck(a) => a,
                WireMessage::Error(err) => {
                    conn.peer.close(b"rejected");
                    return Err(CommandError::new(err.code, err.message));
                }
                _ => {
                    conn.peer.close(b"bad reply");
                    return Err(CommandError::internal("unexpected reply to share.redeem"));
                }
            };
            finish_gracefully(&mut send, &mut recv).await;

            if !ack.ok {
                conn.peer.close(b"rejected");
                return Err(CommandError::permission_denied(ack.reason.unwrap_or_else(
                    || "share link rejected or already used".to_string(),
                )));
            }

            // 在同一条已认证端到端 QUIC 连接上接收发送方推过来的标准 S5 SendOffer 流。
            let (offer_send, mut offer_recv) =
                tokio::time::timeout(Duration::from_secs(10), conn.peer.accept_bi())
                    .await
                    .map_err(|_| {
                        CommandError::new(ErrorCode::Unreachable, "timed out waiting for transfer")
                    })?
                    .map_err(|e| CommandError::new(ErrorCode::Unreachable, e.to_string()))?;

            let first = read_frame(&mut offer_recv)
                .await
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            let WireMessage::SendOffer(offer) = first else {
                conn.peer.close(b"bad stream");
                return Err(CommandError::internal(
                    "expected send.offer on share stream",
                ));
            };

            let expected_entries_count = payload.entries_count;
            let expected_total_bytes = payload.total_bytes;
            let outcome = receive_transfer_on_stream(
                &conn.peer,
                offer_send,
                offer_recv,
                offer,
                &this.save_root,
                move |o| {
                    // P0-02：接收端强校验实际收到的传输清单是否严格符合预览确认的条目数与总字节数。
                    let actual_files = o
                        .entries
                        .iter()
                        .filter(|e| e.kind == aa4c_wire::EntryKind::File)
                        .count();
                    let actual_bytes: u64 = if actual_files > 0 {
                        o.entries
                            .iter()
                            .filter(|e| e.kind == aa4c_wire::EntryKind::File)
                            .fold(0u64, |acc, e| acc.saturating_add(e.size))
                    } else {
                        o.text.as_ref().map_or(0, |t| t.len() as u64)
                    };
                    let decision = if actual_files != expected_entries_count
                        || actual_bytes != expected_total_bytes
                    {
                        OfferDecision::Reject(Some(format!(
                            "share offer mismatch: previewed {expected_entries_count} files / {expected_total_bytes} bytes, received {actual_files} files / {actual_bytes} bytes"
                        )))
                    } else {
                        OfferDecision::Accept
                    };
                    async move { decision }
                },
                |_p| {},
            )
            .await
            .map_err(|e| match e {
                aa4c_files::FilesError::Rejected(reason) => CommandError::new(
                    ErrorCode::Rejected,
                    reason.unwrap_or_else(|| "share offer rejected".to_string()),
                ),
                other => CommandError::new(ErrorCode::Io, other.to_string()),
            })?;

            conn.peer.close(b"done");
            drop(conn.bridge);

            // 记录入收件箱历史（标记 relation = "share_link"，绝不添加联系人）。
            {
                let mut guard = this.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.transfers.insert(
                    outcome.transfer_id.clone(),
                    TransferRecord {
                        id: outcome.transfer_id.clone(),
                        direction: "receive".to_string(),
                        peer_device: sender_device.fingerprint().short_hex(),
                        status: "done".to_string(),
                        files: outcome.files_received.clone(),
                        text: outcome.text.clone(),
                        bytes_done: outcome.bytes_transferred,
                        bytes_total: outcome.bytes_transferred,
                        error: None,
                    },
                );
                guard.inbox_history.push(InboxItem {
                    transfer_id: outcome.transfer_id.clone(),
                    from_device: sender_device.fingerprint().short_hex(),
                    relation: "share_link".to_string(),
                    status: "done".to_string(),
                    files: outcome.files_received.clone(),
                    text: outcome.text.clone(),
                    received_at: now_secs(),
                });
            }

            Ok::<_, CommandError>((
                outcome,
                tier,
                ack.sender_name.unwrap_or_else(|| payload.name.clone()),
            ))
        })?;

        Ok(json!({
            "accepted": true,
            "transfer_id": outcome.transfer_id,
            "sender_name": sender_name,
            "files": outcome.files_received,
            "text": outcome.text,
            "bytes_transferred": outcome.bytes_transferred,
            "connection_tier": tier.as_str(),
            "connection_tier_label": tier.label_zh(),
        }))
    }
}

/// 处理入站中转站控制面消息（`relay.register` / `lookup` / `punch` / `open_circuit` / `voucher.register`）。
pub(crate) async fn handle_inbound_relay_message(
    live: Arc<LiveRuntime>,
    peer: &PeerConnection,
    mut send: aa4c_net::SendStream,
    mut recv: aa4c_net::RecvStream,
    msg: WireMessage,
) {
    let caller_device = peer.peer_device();
    let caller_person = match peer.relation() {
        PeerRelation::MyDevice(v) => v.person,
        PeerRelation::Contact { verified, .. } | PeerRelation::SpaceMember { verified, .. } => {
            verified.person
        }
        PeerRelation::Stranger { verified, .. } => {
            verified.as_ref().map_or(caller_device, |v| v.person)
        }
    };
    let observed_addr = peer.quic().remote_address();

    match msg {
        WireMessage::RelayRegister(req) => {
            // 陌生人不允许向中转站登记，只有已认证的 MyDevice / Contact 可以。
            if matches!(peer.relation(), PeerRelation::Stranger { .. }) {
                let _ = write_frame(
                    &mut send,
                    &WireMessage::Error(WireErrorMessage {
                        code: ErrorCode::PermissionDenied,
                        message: "stranger cannot register on relay".to_string(),
                        hint: None,
                        retryable: false,
                    }),
                )
                .await;
                finish_gracefully(&mut send, &mut recv).await;
                return;
            }
            let (push_tx, mut push_rx) = mpsc::channel(16);
            match live.relay_server.handle_register(
                caller_person,
                caller_device,
                observed_addr,
                &req,
                Some(push_tx),
            ) {
                Ok(ack) => {
                    if write_frame(&mut send, &WireMessage::RelayRegisterAck(ack))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    // 保持流打开，实时转发 circuit 推送，并在对端断连时立刻注销在线登记。
                    let mut shutdown_rx = live.shutdown_tx.subscribe();
                    let mut eof_buf = [0u8; 16];
                    loop {
                        tokio::select! {
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            read_res = recv.read(&mut eof_buf) => {
                                match read_res {
                                    Ok(Some(_)) => {}
                                    Ok(None) | Err(_) => break,
                                }
                            }
                            pushed = push_rx.recv() => {
                                let Some(item) = pushed else {
                                    break;
                                };
                                if let RelayPeerPush::CircuitReady(ready) = item
                                    && write_frame(&mut send, &WireMessage::RelayCircuitReady(ready)).await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                    live.relay_server.unregister_device(caller_device);
                }
                Err(err) => {
                    let _ = write_frame(&mut send, &relay_err_frame(err)).await;
                    finish_gracefully(&mut send, &mut recv).await;
                }
            }
        }
        WireMessage::RelayVoucherRegister(req) => {
            if !matches!(peer.relation(), PeerRelation::MyDevice(_)) {
                let _ = write_frame(
                    &mut send,
                    &WireMessage::Error(WireErrorMessage {
                        code: ErrorCode::PermissionDenied,
                        message: "only owner devices may register relay vouchers".to_string(),
                        hint: None,
                        retryable: false,
                    }),
                )
                .await;
                finish_gracefully(&mut send, &mut recv).await;
                return;
            }
            let reply =
                match live
                    .relay_server
                    .handle_voucher_register(caller_person, caller_device, &req)
                {
                    Ok(ack) => WireMessage::RelayVoucherAck(ack),
                    Err(err) => relay_err_frame(err),
                };
            let _ = write_frame(&mut send, &reply).await;
            finish_gracefully(&mut send, &mut recv).await;
        }
        WireMessage::RelayLookup(req) => {
            let reply = match live
                .relay_server
                .handle_lookup(caller_person, caller_device, &req)
            {
                Ok(res) => WireMessage::RelayLookupResult(res),
                Err(err) => relay_err_frame(err),
            };
            let _ = write_frame(&mut send, &reply).await;
            finish_gracefully(&mut send, &mut recv).await;
        }
        WireMessage::RelayPunch(req) => {
            let reply = match live
                .relay_server
                .handle_punch(caller_person, caller_device, &req)
            {
                Ok(ack) => WireMessage::RelayPunchAck(ack),
                Err(err) => relay_err_frame(err),
            };
            let _ = write_frame(&mut send, &reply).await;
            finish_gracefully(&mut send, &mut recv).await;
        }
        WireMessage::RelayOpenCircuit(req) => {
            let reply =
                match live
                    .relay_server
                    .handle_open_circuit(caller_person, caller_device, &req)
                {
                    Ok(ready) => WireMessage::RelayCircuitReady(ready),
                    Err(err) => relay_err_frame(err),
                };
            let _ = write_frame(&mut send, &reply).await;
            finish_gracefully(&mut send, &mut recv).await;
        }
        _ => {}
    }
}

/// 处理入站邀请链接兑现：`contact.invite` → 校验一次性口令 → 发出 `contact.request` 等待邀请方人工批准
/// （`contacts.invite.approve`）→ 批准后才标记已用、落库联系人并交换发现密钥（P0-4 / flows.md）。
pub(crate) async fn handle_inbound_contact_invite(
    live: Arc<LiveRuntime>,
    peer: &PeerConnection,
    mut send: aa4c_net::SendStream,
    mut recv: aa4c_net::RecvStream,
    invite: ContactInvite,
) {
    let now = now_secs();
    let token_hash = hash_token_hex(&invite.token);

    let peer_person = match peer.relation() {
        PeerRelation::Stranger {
            verified: Some(v), ..
        } => v.person,
        PeerRelation::Contact { verified, .. } | PeerRelation::SpaceMember { verified, .. } => {
            verified.person
        }
        _ => {
            let _ = write_frame(
                &mut send,
                &WireMessage::ContactInviteAck(ContactInviteAck {
                    accepted: false,
                    discovery_secret_hex: None,
                    remark: None,
                    reason: Some("inviter could not verify peer identity certificate".to_string()),
                }),
            )
            .await;
            finish_gracefully(&mut send, &mut recv).await;
            return;
        }
    };

    // 1. 校验邀请有效并做排他并发预留（尚不标为 used，避免审批失败/超时时白白作废）。
    let invite_id: Option<String> = {
        let store = live.store.lock().unwrap_or_else(PoisonError::into_inner);
        let list = store.list_invites().unwrap_or_default();
        list.into_iter()
            .find(|rec| {
                rec.token_hash_hex == token_hash
                    && !rec.used
                    && !rec.revoked
                    && rec.expires_at > now
            })
            .map(|r| r.id)
    };
    let Some(invite_id) = invite_id else {
        let _ = write_frame(
            &mut send,
            &WireMessage::ContactInviteAck(ContactInviteAck {
                accepted: false,
                discovery_secret_hex: None,
                remark: None,
                reason: Some(
                    "invite token is invalid, expired, revoked, or already used".to_string(),
                ),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    };

    let reserved = {
        let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.in_flight_invites.insert(invite_id.clone())
    };
    if !reserved {
        let _ = write_frame(
            &mut send,
            &WireMessage::ContactInviteAck(ContactInviteAck {
                accepted: false,
                discovery_secret_hex: None,
                remark: None,
                reason: Some("invite is already awaiting inviter approval".to_string()),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    }

    // 2. 派发 `contact.request` 事件（携带对方名字与核对码），挂起等待邀请方人工调用 `contacts.invite.approve`。
    let my_person = live.local_identity().person;
    let safety = derive_safety_code(&my_person, &peer_person, invite.token.as_bytes());
    let peer_name = invite
        .display_name
        .unwrap_or_else(|| peer_person.fingerprint().short_hex());
    let approval_id = format!("creq-{}", live.next_seq());
    let (decision_tx, decision_rx) = oneshot::channel();
    let summary = PendingContactRequestSummary {
        approval_id: approval_id.clone(),
        invite_id: invite_id.clone(),
        peer_person_fingerprint: peer_person.fingerprint().short_hex(),
        peer_name: peer_name.clone(),
        safety_digits: safety.digits.clone(),
        safety_symbols: safety.symbols.join(" "),
        received_at: now,
    };
    {
        let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.pending_contact_requests.insert(
            approval_id.clone(),
            PendingContactRequest {
                summary: summary.clone(),
                decision_tx: Some(decision_tx),
            },
        );
    }
    live.events.publish(
        "contact.request",
        json!({
            "approval_id": summary.approval_id,
            "invite_id": summary.invite_id,
            "peer_name": summary.peer_name,
            "peer_person_fingerprint": summary.peer_person_fingerprint,
            "safety_code": {
                "digits": summary.safety_digits,
                "symbols": summary.safety_symbols,
            },
        }),
    );

    let decision = tokio::time::timeout(Duration::from_secs(30), decision_rx).await;

    // 释放并发预留与待处理槽位。
    {
        let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.pending_contact_requests.remove(&approval_id);
        state.in_flight_invites.remove(&invite_id);
    }

    let (approved, custom_remark) = match decision {
        Ok(Ok(d)) => d,
        Ok(Err(_)) | Err(_) => {
            let _ = write_frame(
                &mut send,
                &WireMessage::ContactInviteAck(ContactInviteAck {
                    accepted: false,
                    discovery_secret_hex: None,
                    remark: None,
                    reason: Some("inviter did not confirm in time".to_string()),
                }),
            )
            .await;
            finish_gracefully(&mut send, &mut recv).await;
            return;
        }
    };

    if !approved {
        let _ = write_frame(
            &mut send,
            &WireMessage::ContactInviteAck(ContactInviteAck {
                accepted: false,
                discovery_secret_hex: None,
                remark: None,
                reason: Some("invite rejected by inviter".to_string()),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    }

    // 3. 人工已批准：生成发现密钥、持久化联系人与核销一次性邀请（任何写盘失败立即拒返，绝不假成功）。
    let mut secret_bytes = [0u8; 32];
    if getrandom::fill(&mut secret_bytes).is_err() {
        let _ = write_frame(
            &mut send,
            &WireMessage::ContactInviteAck(ContactInviteAck {
                accepted: false,
                discovery_secret_hex: None,
                remark: None,
                reason: Some("rng failure".to_string()),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    }

    let remark = custom_remark.unwrap_or(peer_name);
    if let Err(err) = live.add_contact(
        &ContactRecord {
            person: peer_person,
            remark: remark.clone(),
            auto_accept: false,
            allow_social_relay: false,
            added_at: now,
        },
        &DiscoverySecret::from_bytes(secret_bytes),
    ) {
        let _ = write_frame(
            &mut send,
            &WireMessage::ContactInviteAck(ContactInviteAck {
                accepted: false,
                discovery_secret_hex: None,
                remark: None,
                reason: Some(format!("failed to save contact: {}", err.message)),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    }

    let save_err = {
        let store = live.store.lock().unwrap_or_else(PoisonError::into_inner);
        let mut list = store.list_invites().unwrap_or_default();
        for rec in &mut list {
            if rec.id == invite_id {
                rec.used = true;
            }
        }
        store.save_invites(&list).err()
    };
    if let Some(err) = save_err {
        let _ = write_frame(
            &mut send,
            &WireMessage::ContactInviteAck(ContactInviteAck {
                accepted: false,
                discovery_secret_hex: None,
                remark: None,
                reason: Some(format!("failed to persist invite state: {err}")),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    }

    let _ = write_frame(
        &mut send,
        &WireMessage::ContactInviteAck(ContactInviteAck {
            accepted: true,
            discovery_secret_hex: Some(hex_encode(&secret_bytes)),
            remark: Some(live.config().me.device_name),
            reason: None,
        }),
    )
    .await;
    finish_gracefully(&mut send, &mut recv).await;

    live.events.publish(
        "contact.added",
        json!({
            "person_fingerprint": peer_person.fingerprint().short_hex(),
            "remark": remark,
            "via": "invite_link",
        }),
    );
}

/// 处理入站一次性发送链接兑现：`share.redeem` → 存储层单事务条件预留 → 构造计划并完成传输 → 成功后核销口令（3.2 P0）。
pub(crate) async fn handle_inbound_share_redeem(
    live: Arc<LiveRuntime>,
    peer: &PeerConnection,
    mut send: aa4c_net::SendStream,
    mut recv: aa4c_net::RecvStream,
    redeem: ShareRedeem,
) {
    let now = now_secs();
    let token_hash = hash_token_hex(&redeem.token);
    let transfer_id = live.next_transfer_id();

    // 1. 存储层单事务条件预留（白名单仅允许 Available、未 used、未 revoked 且未过期，同时持久化 Reserved + delivery_id），
    // 彻底杜绝重启后磁盘残留 Reserved 被误当可取或并发双取（3.2 P0）。
    let reserved_record: Option<ShareRecord> = {
        let store = live.store.lock().unwrap_or_else(PoisonError::into_inner);
        store
            .try_reserve_share(&token_hash, &transfer_id, now)
            .ok()
            .flatten()
    };

    let Some(record) = reserved_record else {
        let _ = write_frame(
            &mut send,
            &WireMessage::ShareRedeemAck(ShareRedeemAck {
                ok: false,
                sender_name: None,
                entries: Vec::new(),
                text_preview_bytes: None,
                reason: Some(
                    "share token is invalid, expired, revoked, already used, or awaiting verification"
                        .to_string(),
                ),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    };

    // 2. 内存并发保护与待核销保护集合双保险（若已在内存保护集合中，立即拒绝且不回滚）。
    let in_flight_ok = {
        let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.delivered_unfinalized_shares.contains(&record.id) {
            false
        } else {
            state.in_flight_shares.insert(record.id.clone())
        }
    };
    if !in_flight_ok {
        let _ = write_frame(
            &mut send,
            &WireMessage::ShareRedeemAck(ShareRedeemAck {
                ok: false,
                sender_name: None,
                entries: Vec::new(),
                text_preview_bytes: None,
                reason: Some(
                    "share link is currently being redeemed or awaiting finalization".to_string(),
                ),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    }

    let plan = if !record.paths.is_empty() {
        let path_bufs: Vec<PathBuf> = record.paths.iter().map(PathBuf::from).collect();
        SendPlan::from_host_paths(transfer_id.clone(), &path_bufs).ok()
    } else if let Some(text) = record.text.clone() {
        SendPlan::text(transfer_id.clone(), text).ok()
    } else {
        None
    };

    let Some(mut plan) = plan else {
        {
            let store = live.store.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = store.rollback_share_reservation(&record.id, &transfer_id);
        }
        live.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .in_flight_shares
            .remove(&record.id);
        let _ = write_frame(
            &mut send,
            &WireMessage::ShareRedeemAck(ShareRedeemAck {
                ok: false,
                sender_name: None,
                entries: Vec::new(),
                text_preview_bytes: None,
                reason: Some("shared source files are no longer accessible".to_string()),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    };

    // P0-02：取件前严格校验磁盘源文件大小与 BLAKE3 是否与创建链接时确认的版本一致，防静默交付新内容。
    if let Err(err) = crate::runtime::verify_plan_fingerprints(&mut plan, &record.file_fingerprints)
    {
        {
            let store = live.store.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = store.rollback_share_reservation(&record.id, &transfer_id);
        }
        live.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .in_flight_shares
            .remove(&record.id);
        let _ = write_frame(
            &mut send,
            &WireMessage::ShareRedeemAck(ShareRedeemAck {
                ok: false,
                sender_name: None,
                entries: Vec::new(),
                text_preview_bytes: None,
                reason: Some(format!(
                    "shared source files changed after link creation: {}",
                    err.message
                )),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    }

    let entries: Vec<_> = plan.entries.iter().map(|e| e.entry.clone()).collect();
    let text_preview_bytes = plan.text.as_ref().map(|t| t.len() as u64);
    let _ = write_frame(
        &mut send,
        &WireMessage::ShareRedeemAck(ShareRedeemAck {
            ok: true,
            sender_name: Some(live.config().me.device_name),
            entries,
            text_preview_bytes,
            reason: None,
        }),
    )
    .await;
    finish_gracefully(&mut send, &mut recv).await;

    let (_cancel_tx, cancel_rx) = cancel_channel();
    let transfer_res = send_transfer(peer, &plan, &cancel_rx, |_| {}).await;

    // 3. 只有传输完整校验成功后才正式核销一次性链接；
    // 若已传输成功但落盘核销失败，磁盘上依然保留 Reserved（重启时自动升级为 DeliveredPendingFinalize 需核对），
    // 内存同步锁定在 delivered_unfinalized_shares 并上报告警，绝不恢复为可取（3.2 P0）。
    if transfer_res.is_ok() {
        let finalized = if live
            .fail_next_share_finalize
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            false
        } else {
            let store = live.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .finalize_share_redeemed(&record.id, &transfer_id)
                .unwrap_or(false)
        };
        if !finalized {
            let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.delivered_unfinalized_shares.insert(record.id.clone());
            state.in_flight_shares.remove(&record.id);
            drop(state);
            live.events.publish(
                "share.finalize_failed",
                json!({
                    "share_id": record.id,
                    "transfer_id": transfer_id,
                    "state": "delivered_pending_finalize",
                    "notice_zh": "一次性取件文件已发给对方，但本地核销落盘失败；已锁定该链接（重启后仍保持需核对）防止重复取件。",
                }),
            );
            return;
        }
    } else {
        // 仅当明确未完成交付时才按当前 delivery_id 条件回滚为 Available；
        // 若期间用户已撤销或回滚写盘失败，绝不覆盖撤销或强行放开。
        let store = live.store.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = store.rollback_share_reservation(&record.id, &transfer_id);
    }
    live.state
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .in_flight_shares
        .remove(&record.id);
}

fn map_redeem_io_err(err: aa4c_net::NetError) -> CommandError {
    let text = err.to_string();
    if text.contains("auth rejected") || text.contains("rejected") || text.contains("revoked") {
        CommandError::permission_denied("link token is invalid, expired, revoked, or already used")
    } else {
        CommandError::new(ErrorCode::Unreachable, text)
    }
}

fn relay_err_frame(err: aa4c_net::NetError) -> WireMessage {
    let code = match err {
        aa4c_net::NetError::PeerRevoked | aa4c_net::NetError::RelayRejected(_) => {
            ErrorCode::PermissionDenied
        }
        _ => ErrorCode::Unreachable,
    };
    WireMessage::Error(WireErrorMessage {
        code,
        message: err.to_string(),
        hint: None,
        retryable: false,
    })
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
