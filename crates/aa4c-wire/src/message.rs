//! 线路控制消息定义与版本协商（book/src/network/wire.md）。
//!
//! 向前兼容约定（ADR 0007）：
//! - 新增字段一律可选（`#[serde(default)]`）；
//! - 未知字段忽略；
//! - 未知消息类型解析为 `WireMessage::Unknown`，由接收方回复 `error(unsupported)`。

use std::collections::BTreeSet;

use aa4c_types::ErrorCode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::WireError;
use crate::path::{
    validate_hex_digest_32, validate_identifier, validate_reason_text, validate_relative_path,
};

/// QUIC ALPN 标识。
pub const ALPN: &[u8] = b"aa4c/1";
/// 当前线路协议主版本。
pub const PROTO_VERSION: u32 = 1;
/// 单次发送最大条目数（security.md）。
pub const MAX_SEND_ENTRIES: usize = 10_000;
/// 内联文字最大字节数：64 KiB（security.md）。
pub const MAX_INLINE_TEXT_BYTES: usize = 64 * 1024;
/// 续传分块对齐边界：4 MiB（wire.md）。
pub const RESUME_BLOCK_BYTES: u64 = 4 * 1024 * 1024;

const MAX_FEATURES: usize = 64;
const MAX_FEATURE_LEN: usize = 64;
const MAX_ID_LEN: usize = 64;
const MAX_REASON_LEN: usize = 256;
const MAX_ADDR_ENTRIES: usize = 64;
const MAX_ADDR_LEN: usize = 128;
const MAX_TOKEN_LEN: usize = 256;

/// 把已校验字节数按 4 MiB 续传边界向下截断（wire.md）。
pub fn align_resume_offset(verified_bytes: u64) -> u64 {
    (verified_bytes / RESUME_BLOCK_BYTES).saturating_mul(RESUME_BLOCK_BYTES)
}

/// 连接建立后的第一条消息：`hello`。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hello {
    pub proto: u32,
    #[serde(default)]
    pub features: Vec<String>,
    /// 主设备清单链（JSON 表示，交由 L1 `aa4c-id` 反序列化并验签）。
    #[serde(default)]
    pub epoch_chain: Vec<Value>,
    /// 本机设备证书（JSON 表示，交由 L1 `aa4c-id` 反序列化并验签）。
    pub device_cert: Value,
    /// 本机已知吊销列表摘要（可选，64 字符十六进制）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocations_digest: Option<String>,
}

/// 版本与特性协商结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedSession {
    pub proto: u32,
    pub shared_features: Vec<String>,
}

/// 校验双方 `hello` 的协议版本并计算共同支持的特性集合（有序去重）。
pub fn negotiate_hello(
    local_proto: u32,
    local_features: &[&str],
    peer: &Hello,
) -> Result<NegotiatedSession, WireError> {
    if peer.proto != local_proto {
        return Err(WireError::UnsupportedProtocol {
            local: local_proto,
            peer: peer.proto,
        });
    }
    let local_set: BTreeSet<&str> = local_features.iter().copied().collect();
    let mut shared = BTreeSet::new();
    for feat in &peer.features {
        if local_set.contains(feat.as_str()) {
            shared.insert(feat.clone());
        }
    }
    Ok(NegotiatedSession {
        proto: local_proto,
        shared_features: shared.into_iter().collect(),
    })
}

/// 线路错误消息。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireErrorMessage {
    pub code: ErrorCode,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(default)]
    pub retryable: bool,
}

/// 发送条目类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Directory,
}

/// `send.offer` 中的单个文件或目录描述。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendEntry {
    pub path: String,
    pub kind: EntryKind,
    #[serde(default)]
    pub size: u64,
}

/// 发送请求：`send.offer`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendOffer {
    pub transfer_id: String,
    #[serde(default)]
    pub entries: Vec<SendEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// 单个文件的续传起点。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeOffset {
    pub entry_index: u32,
    pub offset: u64,
}

/// 发送应答：`send.answer`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendAnswer {
    pub transfer_id: String,
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub resume_offsets: Vec<ResumeOffset>,
}

/// 单文件流开始：`file.begin`（紧随其后为文件裸字节）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileBegin {
    pub transfer_id: String,
    pub entry_index: u32,
    pub path: String,
    pub size: u64,
    #[serde(default)]
    pub offset: u64,
}

/// 单文件流结束：`file.end`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEnd {
    pub transfer_id: String,
    pub entry_index: u32,
    pub blake3: String,
}

/// 单文件校验确认：`file.ack`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAck {
    pub transfer_id: String,
    pub entry_index: u32,
    pub ok: bool,
    #[serde(default)]
    pub retry: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 传输全部完成：`send.done`（发出后须先半关闭写端、等对端关闭）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendDone {
    pub transfer_id: String,
}

/// 明确取消传输：`cancel`（接收方据此清理 `.aa4c-part`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cancel {
    pub transfer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 地址类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddrKind {
    Lan,
    PublicV6,
    PublicV4,
    PortMapped,
    Relay,
}

/// 单条候选地址。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedAddr {
    pub addr: String,
    pub kind: AddrKind,
    #[serde(default)]
    pub observed_at: u64,
}

/// 地址交换：`addr.update`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddrUpdate {
    #[serde(default)]
    pub addrs: Vec<ObservedAddr>,
}

/// 我的设备间增量状态同步：`peers.sync`。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeersSync {
    #[serde(default)]
    pub epoch_chain: Vec<Value>,
    #[serde(default)]
    pub revocations: Vec<Value>,
    #[serde(default)]
    pub payload: Value,
}

/// 远程访问打开服务流：`tunnel.open`（ADR 0017）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelOpen {
    pub service: String,
}

/// 远程访问确认：`tunnel.ok`（之后该流上为双向裸字节）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelOk {
    pub service: String,
}

/// 跨设备命令调用：`cmd.call`（ADR 0018）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CmdCall {
    pub request_id: String,
    pub command_id: String,
    #[serde(default)]
    pub params: Value,
}

/// 跨设备命令返回：`cmd.result`。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CmdResult {
    pub request_id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<WireErrorMessage>,
}

/// 邀请链接口令出示：`contact.invite`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactInvite {
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// 邀请链接应答：`contact.invite.ack`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactInviteAck {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_secret_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remark: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 一次性发送链接口令出示：`share.redeem`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareRedeem {
    pub token: String,
}

/// 一次性发送链接应答：`share.redeem.ack`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareRedeemAck {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_name: Option<String>,
    #[serde(default)]
    pub entries: Vec<SendEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_preview_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 中转站控制面：设备登记当前地址与数据面地址（`relay.register`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRegister {
    #[serde(default)]
    pub addrs: Vec<ObservedAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_udp_addr: Option<String>,
    #[serde(default = "default_relay_ttl_secs")]
    pub ttl_secs: u64,
}

fn default_relay_ttl_secs() -> u64 {
    300
}

/// 中转站控制面：登记确认（`relay.register.ack`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRegisterAck {
    pub observed_addr: String,
    pub relay_data_addr: String,
    pub expires_at: u64,
}

/// 中转站控制面：查询目标设备在线与候选地址（`relay.lookup`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayLookup {
    pub target_device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voucher_digest: Option<String>,
}

/// 中转站控制面：查询结果（`relay.lookup.result`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayLookupResult {
    pub online: bool,
    #[serde(default)]
    pub addrs: Vec<ObservedAddr>,
    #[serde(default)]
    pub can_relay: bool,
}

/// 中转站控制面：请求打洞协调（`relay.punch`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPunch {
    pub target_device: String,
    pub punch_addr: String,
    pub nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voucher_digest: Option<String>,
}

/// 中转站控制面：打洞协调应答（`relay.punch.ack`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPunchAck {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_punch_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 中转站控制面：申请短期不可靠 UDP circuit（`relay.open_circuit`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayOpenCircuit {
    pub target_device: String,
    pub client_data_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voucher_digest: Option<String>,
}

/// 中转站控制面：circuit 就绪通知（`relay.circuit.ready`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCircuitReady {
    pub circuit_id: String,
    pub relay_data_addr: String,
    pub peer_device: String,
    pub expires_at: u64,
    pub max_bytes: u64,
    /// 0 = 发起端，1 = 响应端。
    pub side: u8,
}

/// 中转站控制面：为邀请链接或一次性发送链接登记一次性担保许可（`relay.voucher.register`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayVoucherRegister {
    pub voucher_digest: String,
    pub expires_at: u64,
    pub max_bytes: u64,
}

/// 中转站控制面：链接担保登记应答（`relay.voucher.ack`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayVoucherAck {
    pub ok: bool,
    pub relay_data_addr: String,
}

/// 空间邀请：`space.invite`（所有者向联系人推送签名成员链与共享文件夹定义）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpaceInvite {
    pub space_id: String,
    pub inviter_name: String,
    #[serde(default)]
    pub chain: Vec<Value>,
    #[serde(default)]
    pub folders: Vec<Value>,
}

/// 空间邀请应答：`space.invite.ack`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceInviteAck {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 共享空间元数据索引交换：`space.index`（同空间成员/我的设备间同步成员链、文件夹与索引条目）。
///
/// P1-04：新增向后兼容的分页、快照版本与游标字段；支持按实际编码字节数切页与断点续传，
/// 对不支持 `"space-sync-paged"` 的旧节点仅允许单页完整发送并禁止静默截断。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpaceIndex {
    pub space_id: String,
    #[serde(default)]
    pub chain: Vec<Value>,
    #[serde(default)]
    pub folders: Vec<Value>,
    #[serde(default)]
    pub entries: Vec<Value>,
    /// 若为响应方回传则置 true，避免双方无限递归互推。
    #[serde(default)]
    pub is_reply: bool,
    /// 本次分页同步的快照标识（同一轮分页共享相同快照 ID，用于断点继续核对）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    /// 当前页号（从 0 开始）。
    #[serde(default)]
    pub page_index: u32,
    /// 是否还有后续页；仅当为 `false` 时表示本方向快照全部送完。
    #[serde(default)]
    pub has_more: bool,
    /// 是否采用 P1-04 多页确认流式协议（每页回复 `space.index.page_ack`）。
    #[serde(default)]
    pub paged: bool,
    /// 本页最后一条记录所属文件夹 ID（断点游标组成部分）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_folder_id: Option<String>,
    /// 本页最后一条记录相对路径（断点游标组成部分）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_rel_path: Option<String>,
    /// 本轮快照总条目数（含删除墓碑记录）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_entries: Option<u64>,
}

/// 共享空间分页索引单页确认与断点续传提示：`space.index.page_ack`（P1-04）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceIndexPageAck {
    pub space_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    #[serde(default)]
    pub page_index: u32,
    pub accepted: bool,
    #[serde(default)]
    pub entries_applied: u64,
    /// 若接收方本地已有同一 `snapshot_id` 的持久化断点，提示发送方直接从此游标之后续传。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_after_folder_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_after_rel_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 共享文件夹按需/完整拉取请求：`space.fetch`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceFetch {
    pub space_id: String,
    pub folder_id: String,
    pub rel_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_blake3: Option<String>,
}

/// 共享文件夹拉取应答：`space.fetch.ack`（`ok == true` 时紧随其后为 `size` 字节裸文件内容）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceFetchAck {
    pub ok: bool,
    #[serde(default)]
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 新设备加入「我的设备」请求：`device.join.offer`（由已有主设备连向新设备出示加入口令并下发证书与清单）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceJoinOffer {
    pub token: String,
    pub person: String,
    pub inviter_name: String,
    #[serde(default)]
    pub epoch_chain: Vec<Value>,
    pub device_cert: Value,
    #[serde(default)]
    pub known_devices: Vec<Value>,
    #[serde(default)]
    pub contacts: Vec<Value>,
    #[serde(default)]
    pub revocations: Vec<Value>,
}

/// 新设备对入组请求的人工确认应答：`device.join.ack`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceJoinAck {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 主设备向我的其他设备同步新版主设备清单、吊销列表与新加入设备摘要：`identity.sync`。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentitySync {
    #[serde(default)]
    pub epoch_chain: Vec<Value>,
    #[serde(default)]
    pub revocations: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_device: Option<Value>,
}

/// 线路控制消息枚举。
#[derive(Debug, Clone, PartialEq)]
pub enum WireMessage {
    Hello(Hello),
    Error(WireErrorMessage),
    SendOffer(SendOffer),
    SendAnswer(SendAnswer),
    FileBegin(FileBegin),
    FileEnd(FileEnd),
    FileAck(FileAck),
    SendDone(SendDone),
    Cancel(Cancel),
    AddrUpdate(AddrUpdate),
    PeersSync(PeersSync),
    TunnelOpen(TunnelOpen),
    TunnelOk(TunnelOk),
    CmdCall(CmdCall),
    CmdResult(CmdResult),
    ContactInvite(ContactInvite),
    ContactInviteAck(ContactInviteAck),
    ShareRedeem(ShareRedeem),
    ShareRedeemAck(ShareRedeemAck),
    RelayRegister(RelayRegister),
    RelayRegisterAck(RelayRegisterAck),
    RelayLookup(RelayLookup),
    RelayLookupResult(RelayLookupResult),
    RelayPunch(RelayPunch),
    RelayPunchAck(RelayPunchAck),
    RelayOpenCircuit(RelayOpenCircuit),
    RelayCircuitReady(RelayCircuitReady),
    RelayVoucherRegister(RelayVoucherRegister),
    RelayVoucherAck(RelayVoucherAck),
    SpaceInvite(SpaceInvite),
    SpaceInviteAck(SpaceInviteAck),
    SpaceIndex(SpaceIndex),
    SpaceIndexPageAck(SpaceIndexPageAck),
    SpaceFetch(SpaceFetch),
    SpaceFetchAck(SpaceFetchAck),
    DeviceJoinOffer(DeviceJoinOffer),
    DeviceJoinAck(DeviceJoinAck),
    IdentitySync(IdentitySync),
    /// 向前兼容的未知消息类型；接收方应回复 `WireMessage::unsupported_for(&msg_type)`。
    Unknown {
        msg_type: String,
        raw: Value,
    },
}

impl WireMessage {
    pub fn msg_type(&self) -> &str {
        match self {
            Self::Hello(_) => "hello",
            Self::Error(_) => "error",
            Self::SendOffer(_) => "send.offer",
            Self::SendAnswer(_) => "send.answer",
            Self::FileBegin(_) => "file.begin",
            Self::FileEnd(_) => "file.end",
            Self::FileAck(_) => "file.ack",
            Self::SendDone(_) => "send.done",
            Self::Cancel(_) => "cancel",
            Self::AddrUpdate(_) => "addr.update",
            Self::PeersSync(_) => "peers.sync",
            Self::TunnelOpen(_) => "tunnel.open",
            Self::TunnelOk(_) => "tunnel.ok",
            Self::CmdCall(_) => "cmd.call",
            Self::CmdResult(_) => "cmd.result",
            Self::ContactInvite(_) => "contact.invite",
            Self::ContactInviteAck(_) => "contact.invite.ack",
            Self::ShareRedeem(_) => "share.redeem",
            Self::ShareRedeemAck(_) => "share.redeem.ack",
            Self::RelayRegister(_) => "relay.register",
            Self::RelayRegisterAck(_) => "relay.register.ack",
            Self::RelayLookup(_) => "relay.lookup",
            Self::RelayLookupResult(_) => "relay.lookup.result",
            Self::RelayPunch(_) => "relay.punch",
            Self::RelayPunchAck(_) => "relay.punch.ack",
            Self::RelayOpenCircuit(_) => "relay.open_circuit",
            Self::RelayCircuitReady(_) => "relay.circuit.ready",
            Self::RelayVoucherRegister(_) => "relay.voucher.register",
            Self::RelayVoucherAck(_) => "relay.voucher.ack",
            Self::SpaceInvite(_) => "space.invite",
            Self::SpaceInviteAck(_) => "space.invite.ack",
            Self::SpaceIndex(_) => "space.index",
            Self::SpaceIndexPageAck(_) => "space.index.page_ack",
            Self::SpaceFetch(_) => "space.fetch",
            Self::SpaceFetchAck(_) => "space.fetch.ack",
            Self::DeviceJoinOffer(_) => "device.join.offer",
            Self::DeviceJoinAck(_) => "device.join.ack",
            Self::IdentitySync(_) => "identity.sync",
            Self::Unknown { msg_type, .. } => msg_type.as_str(),
        }
    }

    /// 按 ADR 0007 为未知消息类型构造标准 `unsupported` 错误回复。
    pub fn unsupported_for(msg_type: &str) -> Self {
        Self::Error(WireErrorMessage {
            code: ErrorCode::Unsupported,
            message: format!("unsupported message type: {msg_type}"),
            hint: None,
            retryable: false,
        })
    }

    pub(crate) fn from_json_str(text: &str) -> Result<Self, WireError> {
        let value: Value =
            serde_json::from_str(text).map_err(|e| WireError::InvalidJson(e.to_string()))?;
        let Some(obj) = value.as_object() else {
            return Err(WireError::MissingMessageType);
        };
        let Some(msg_type) = obj.get("type").and_then(Value::as_str) else {
            return Err(WireError::MissingMessageType);
        };
        if msg_type.is_empty() || msg_type.len() > MAX_ID_LEN {
            return Err(WireError::InvalidField("message type length"));
        }
        fn de<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, WireError> {
            serde_json::from_value(v).map_err(|e| WireError::InvalidJson(e.to_string()))
        }
        match msg_type {
            "hello" => Ok(Self::Hello(de(value)?)),
            "error" => Ok(Self::Error(de(value)?)),
            "send.offer" => Ok(Self::SendOffer(de(value)?)),
            "send.answer" => Ok(Self::SendAnswer(de(value)?)),
            "file.begin" => Ok(Self::FileBegin(de(value)?)),
            "file.end" => Ok(Self::FileEnd(de(value)?)),
            "file.ack" => Ok(Self::FileAck(de(value)?)),
            "send.done" => Ok(Self::SendDone(de(value)?)),
            "cancel" => Ok(Self::Cancel(de(value)?)),
            "addr.update" => Ok(Self::AddrUpdate(de(value)?)),
            "peers.sync" => Ok(Self::PeersSync(de(value)?)),
            "tunnel.open" => Ok(Self::TunnelOpen(de(value)?)),
            "tunnel.ok" => Ok(Self::TunnelOk(de(value)?)),
            "cmd.call" => Ok(Self::CmdCall(de(value)?)),
            "cmd.result" => Ok(Self::CmdResult(de(value)?)),
            "contact.invite" => Ok(Self::ContactInvite(de(value)?)),
            "contact.invite.ack" => Ok(Self::ContactInviteAck(de(value)?)),
            "share.redeem" => Ok(Self::ShareRedeem(de(value)?)),
            "share.redeem.ack" => Ok(Self::ShareRedeemAck(de(value)?)),
            "relay.register" => Ok(Self::RelayRegister(de(value)?)),
            "relay.register.ack" => Ok(Self::RelayRegisterAck(de(value)?)),
            "relay.lookup" => Ok(Self::RelayLookup(de(value)?)),
            "relay.lookup.result" => Ok(Self::RelayLookupResult(de(value)?)),
            "relay.punch" => Ok(Self::RelayPunch(de(value)?)),
            "relay.punch.ack" => Ok(Self::RelayPunchAck(de(value)?)),
            "relay.open_circuit" => Ok(Self::RelayOpenCircuit(de(value)?)),
            "relay.circuit.ready" => Ok(Self::RelayCircuitReady(de(value)?)),
            "relay.voucher.register" => Ok(Self::RelayVoucherRegister(de(value)?)),
            "relay.voucher.ack" => Ok(Self::RelayVoucherAck(de(value)?)),
            "space.invite" => Ok(Self::SpaceInvite(de(value)?)),
            "space.invite.ack" => Ok(Self::SpaceInviteAck(de(value)?)),
            "space.index" => Ok(Self::SpaceIndex(de(value)?)),
            "space.index.page_ack" => Ok(Self::SpaceIndexPageAck(de(value)?)),
            "space.fetch" => Ok(Self::SpaceFetch(de(value)?)),
            "space.fetch.ack" => Ok(Self::SpaceFetchAck(de(value)?)),
            "device.join.offer" => Ok(Self::DeviceJoinOffer(de(value)?)),
            "device.join.ack" => Ok(Self::DeviceJoinAck(de(value)?)),
            "identity.sync" => Ok(Self::IdentitySync(de(value)?)),
            other => Ok(Self::Unknown {
                msg_type: other.to_string(),
                raw: value,
            }),
        }
    }

    /// 对消息执行协议上限与安全字段校验。
    pub fn validate(&self) -> Result<(), WireError> {
        match self {
            Self::Hello(h) => {
                if h.proto == 0 {
                    return Err(WireError::InvalidField("hello.proto"));
                }
                if h.features.len() > MAX_FEATURES {
                    return Err(WireError::InvalidField("hello.features count"));
                }
                for feat in &h.features {
                    validate_identifier(feat, MAX_FEATURE_LEN, "hello.features item")?;
                }
                if !h.device_cert.is_object() {
                    return Err(WireError::InvalidField("hello.device_cert must be object"));
                }
                if let Some(digest) = &h.revocations_digest {
                    validate_hex_digest_32(digest, "hello.revocations_digest")?;
                }
            }
            Self::Error(e) => {
                validate_reason_text(&e.message, MAX_REASON_LEN, "error.message")?;
                if let Some(hint) = &e.hint {
                    validate_reason_text(hint, MAX_REASON_LEN, "error.hint")?;
                }
            }
            Self::SendOffer(offer) => {
                validate_identifier(&offer.transfer_id, MAX_ID_LEN, "send.offer.transfer_id")?;
                if offer.entries.len() > MAX_SEND_ENTRIES {
                    return Err(WireError::InvalidField("send.offer.entries exceeds limit"));
                }
                if offer.entries.is_empty() && offer.text.is_none() {
                    return Err(WireError::InvalidField(
                        "send.offer has neither entries nor text",
                    ));
                }
                for entry in &offer.entries {
                    validate_relative_path(&entry.path)?;
                    if entry.kind == EntryKind::Directory && entry.size != 0 {
                        return Err(WireError::InvalidField("directory entry size must be 0"));
                    }
                }
                if let Some(text) = &offer.text
                    && text.len() > MAX_INLINE_TEXT_BYTES
                {
                    return Err(WireError::InvalidField("send.offer.text exceeds 64 KiB"));
                }
            }
            Self::SendAnswer(ans) => {
                validate_identifier(&ans.transfer_id, MAX_ID_LEN, "send.answer.transfer_id")?;
                if ans.resume_offsets.len() > MAX_SEND_ENTRIES {
                    return Err(WireError::InvalidField(
                        "send.answer.resume_offsets exceeds limit",
                    ));
                }
                if let Some(reason) = &ans.reason {
                    validate_reason_text(reason, MAX_REASON_LEN, "send.answer.reason")?;
                }
                for item in &ans.resume_offsets {
                    if item.offset % RESUME_BLOCK_BYTES != 0 {
                        return Err(WireError::InvalidField(
                            "resume offset must align to 4 MiB boundary",
                        ));
                    }
                }
            }
            Self::FileBegin(begin) => {
                validate_identifier(&begin.transfer_id, MAX_ID_LEN, "file.begin.transfer_id")?;
                validate_relative_path(&begin.path)?;
                if begin.offset > begin.size {
                    return Err(WireError::InvalidField("file.begin.offset exceeds size"));
                }
                if begin.offset % RESUME_BLOCK_BYTES != 0 {
                    return Err(WireError::InvalidField(
                        "file.begin.offset must align to 4 MiB boundary",
                    ));
                }
            }
            Self::FileEnd(end) => {
                validate_identifier(&end.transfer_id, MAX_ID_LEN, "file.end.transfer_id")?;
                validate_hex_digest_32(&end.blake3, "file.end.blake3")?;
            }
            Self::FileAck(ack) => {
                validate_identifier(&ack.transfer_id, MAX_ID_LEN, "file.ack.transfer_id")?;
                if let Some(reason) = &ack.reason {
                    validate_reason_text(reason, MAX_REASON_LEN, "file.ack.reason")?;
                }
            }
            Self::SendDone(done) => {
                validate_identifier(&done.transfer_id, MAX_ID_LEN, "send.done.transfer_id")?;
            }
            Self::Cancel(cancel) => {
                validate_identifier(&cancel.transfer_id, MAX_ID_LEN, "cancel.transfer_id")?;
                if let Some(reason) = &cancel.reason {
                    validate_reason_text(reason, MAX_REASON_LEN, "cancel.reason")?;
                }
            }
            Self::AddrUpdate(update) => {
                if update.addrs.len() > MAX_ADDR_ENTRIES {
                    return Err(WireError::InvalidField("addr.update.addrs exceeds limit"));
                }
                for item in &update.addrs {
                    if item.addr.is_empty() || item.addr.len() > MAX_ADDR_LEN {
                        return Err(WireError::InvalidField("addr.update.addr length"));
                    }
                    validate_reason_text(&item.addr, MAX_ADDR_LEN, "addr.update.addr")?;
                }
            }
            Self::PeersSync(_) => {}
            Self::TunnelOpen(open) => {
                validate_identifier(&open.service, MAX_ID_LEN, "tunnel.open.service")?;
            }
            Self::TunnelOk(ok) => {
                validate_identifier(&ok.service, MAX_ID_LEN, "tunnel.ok.service")?;
            }
            Self::CmdCall(call) => {
                validate_identifier(&call.request_id, MAX_ID_LEN, "cmd.call.request_id")?;
                validate_identifier(&call.command_id, MAX_ID_LEN, "cmd.call.command_id")?;
            }
            Self::CmdResult(res) => {
                validate_identifier(&res.request_id, MAX_ID_LEN, "cmd.result.request_id")?;
                if let Some(err) = &res.error {
                    validate_reason_text(&err.message, MAX_REASON_LEN, "cmd.result.error.message")?;
                    if let Some(hint) = &err.hint {
                        validate_reason_text(hint, MAX_REASON_LEN, "cmd.result.error.hint")?;
                    }
                }
            }
            Self::ContactInvite(inv) => {
                validate_identifier(&inv.token, MAX_TOKEN_LEN, "contact.invite.token")?;
                if let Some(name) = &inv.display_name {
                    validate_reason_text(name, MAX_REASON_LEN, "contact.invite.display_name")?;
                }
            }
            Self::ContactInviteAck(ack) => {
                if let Some(secret) = &ack.discovery_secret_hex {
                    validate_hex_digest_32(secret, "contact.invite.ack.discovery_secret_hex")?;
                }
                if let Some(remark) = &ack.remark {
                    validate_reason_text(remark, MAX_REASON_LEN, "contact.invite.ack.remark")?;
                }
                if let Some(reason) = &ack.reason {
                    validate_reason_text(reason, MAX_REASON_LEN, "contact.invite.ack.reason")?;
                }
            }
            Self::ShareRedeem(redeem) => {
                validate_identifier(&redeem.token, MAX_TOKEN_LEN, "share.redeem.token")?;
            }
            Self::ShareRedeemAck(ack) => {
                if ack.entries.len() > MAX_SEND_ENTRIES {
                    return Err(WireError::InvalidField(
                        "share.redeem.ack.entries exceeds limit",
                    ));
                }
                for entry in &ack.entries {
                    validate_relative_path(&entry.path)?;
                }
                if let Some(name) = &ack.sender_name {
                    validate_reason_text(name, MAX_REASON_LEN, "share.redeem.ack.sender_name")?;
                }
                if let Some(reason) = &ack.reason {
                    validate_reason_text(reason, MAX_REASON_LEN, "share.redeem.ack.reason")?;
                }
            }
            Self::RelayRegister(reg) => {
                if reg.addrs.len() > MAX_ADDR_ENTRIES {
                    return Err(WireError::InvalidField(
                        "relay.register.addrs exceeds limit",
                    ));
                }
                for item in &reg.addrs {
                    if item.addr.is_empty() || item.addr.len() > MAX_ADDR_LEN {
                        return Err(WireError::InvalidField("relay.register.addr length"));
                    }
                    validate_reason_text(&item.addr, MAX_ADDR_LEN, "relay.register.addr")?;
                }
                if let Some(udp) = &reg.data_udp_addr {
                    validate_reason_text(udp, MAX_ADDR_LEN, "relay.register.data_udp_addr")?;
                }
                if reg.ttl_secs == 0 || reg.ttl_secs > 3600 {
                    return Err(WireError::InvalidField("relay.register.ttl_secs"));
                }
            }
            Self::RelayRegisterAck(ack) => {
                validate_reason_text(
                    &ack.observed_addr,
                    MAX_ADDR_LEN,
                    "relay.register.ack.observed_addr",
                )?;
                validate_reason_text(
                    &ack.relay_data_addr,
                    MAX_ADDR_LEN,
                    "relay.register.ack.relay_data_addr",
                )?;
            }
            Self::RelayLookup(req) => {
                validate_hex_digest_32(&req.target_device, "relay.lookup.target_device")?;
                if let Some(v) = &req.voucher_digest {
                    validate_hex_digest_32(v, "relay.lookup.voucher_digest")?;
                }
            }
            Self::RelayLookupResult(res) => {
                if res.addrs.len() > MAX_ADDR_ENTRIES {
                    return Err(WireError::InvalidField(
                        "relay.lookup.result.addrs exceeds limit",
                    ));
                }
                for item in &res.addrs {
                    validate_reason_text(&item.addr, MAX_ADDR_LEN, "relay.lookup.result.addr")?;
                }
            }
            Self::RelayPunch(req) => {
                validate_hex_digest_32(&req.target_device, "relay.punch.target_device")?;
                validate_reason_text(&req.punch_addr, MAX_ADDR_LEN, "relay.punch.punch_addr")?;
                validate_identifier(&req.nonce, MAX_ID_LEN, "relay.punch.nonce")?;
                if let Some(v) = &req.voucher_digest {
                    validate_hex_digest_32(v, "relay.punch.voucher_digest")?;
                }
            }
            Self::RelayPunchAck(ack) => {
                if let Some(addr) = &ack.peer_punch_addr {
                    validate_reason_text(addr, MAX_ADDR_LEN, "relay.punch.ack.peer_punch_addr")?;
                }
                if let Some(reason) = &ack.reason {
                    validate_reason_text(reason, MAX_REASON_LEN, "relay.punch.ack.reason")?;
                }
            }
            Self::RelayOpenCircuit(req) => {
                validate_hex_digest_32(&req.target_device, "relay.open_circuit.target_device")?;
                validate_reason_text(
                    &req.client_data_addr,
                    MAX_ADDR_LEN,
                    "relay.open_circuit.client_data_addr",
                )?;
                if let Some(v) = &req.voucher_digest {
                    validate_hex_digest_32(v, "relay.open_circuit.voucher_digest")?;
                }
            }
            Self::RelayCircuitReady(ready) => {
                if ready.circuit_id.len() != 32
                    || !ready.circuit_id.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err(WireError::InvalidField("relay.circuit.ready.circuit_id"));
                }
                validate_reason_text(
                    &ready.relay_data_addr,
                    MAX_ADDR_LEN,
                    "relay.circuit.ready.relay_data_addr",
                )?;
                validate_hex_digest_32(&ready.peer_device, "relay.circuit.ready.peer_device")?;
                if ready.side > 1 {
                    return Err(WireError::InvalidField("relay.circuit.ready.side"));
                }
            }
            Self::RelayVoucherRegister(reg) => {
                validate_hex_digest_32(
                    &reg.voucher_digest,
                    "relay.voucher.register.voucher_digest",
                )?;
                if reg.max_bytes == 0 {
                    return Err(WireError::InvalidField("relay.voucher.register.max_bytes"));
                }
            }
            Self::RelayVoucherAck(ack) => {
                validate_reason_text(
                    &ack.relay_data_addr,
                    MAX_ADDR_LEN,
                    "relay.voucher.ack.relay_data_addr",
                )?;
            }
            Self::SpaceInvite(inv) => {
                validate_identifier(&inv.space_id, MAX_ID_LEN, "space.invite.space_id")?;
                validate_reason_text(
                    &inv.inviter_name,
                    MAX_REASON_LEN,
                    "space.invite.inviter_name",
                )?;
                if inv.chain.is_empty() || inv.chain.len() > 256 {
                    return Err(WireError::InvalidField("space.invite.chain length"));
                }
                if inv.folders.len() > 256 {
                    return Err(WireError::InvalidField("space.invite.folders length"));
                }
            }
            Self::SpaceInviteAck(ack) => {
                if let Some(reason) = &ack.reason {
                    validate_reason_text(reason, MAX_REASON_LEN, "space.invite.ack.reason")?;
                }
            }
            Self::SpaceIndex(idx) => {
                validate_identifier(&idx.space_id, MAX_ID_LEN, "space.index.space_id")?;
                if idx.chain.len() > 256 {
                    return Err(WireError::InvalidField("space.index.chain length"));
                }
                if idx.folders.len() > 256 {
                    return Err(WireError::InvalidField("space.index.folders length"));
                }
                if idx.entries.len() > MAX_SEND_ENTRIES {
                    return Err(WireError::InvalidField("space.index.entries length"));
                }
                if let Some(snap) = &idx.snapshot_id {
                    validate_identifier(snap, MAX_ID_LEN, "space.index.snapshot_id")?;
                }
                if let Some(fid) = &idx.cursor_folder_id {
                    validate_identifier(fid, MAX_ID_LEN, "space.index.cursor_folder_id")?;
                }
                if let Some(rel) = &idx.cursor_rel_path {
                    validate_relative_path(rel)?;
                }
            }
            Self::SpaceIndexPageAck(ack) => {
                validate_identifier(&ack.space_id, MAX_ID_LEN, "space.index.page_ack.space_id")?;
                if let Some(snap) = &ack.snapshot_id {
                    validate_identifier(snap, MAX_ID_LEN, "space.index.page_ack.snapshot_id")?;
                }
                if let Some(fid) = &ack.resume_after_folder_id {
                    validate_identifier(
                        fid,
                        MAX_ID_LEN,
                        "space.index.page_ack.resume_after_folder_id",
                    )?;
                }
                if let Some(rel) = &ack.resume_after_rel_path {
                    validate_relative_path(rel)?;
                }
                if let Some(reason) = &ack.reason {
                    validate_reason_text(reason, MAX_REASON_LEN, "space.index.page_ack.reason")?;
                }
            }
            Self::SpaceFetch(req) => {
                validate_identifier(&req.space_id, MAX_ID_LEN, "space.fetch.space_id")?;
                validate_identifier(&req.folder_id, MAX_ID_LEN, "space.fetch.folder_id")?;
                validate_relative_path(&req.rel_path)?;
                if let Some(b3) = &req.expected_blake3 {
                    validate_hex_digest_32(b3, "space.fetch.expected_blake3")?;
                }
            }
            Self::SpaceFetchAck(ack) => {
                if let Some(b3) = &ack.blake3 {
                    validate_hex_digest_32(b3, "space.fetch.ack.blake3")?;
                }
                if let Some(reason) = &ack.reason {
                    validate_reason_text(reason, MAX_REASON_LEN, "space.fetch.ack.reason")?;
                }
            }
            Self::DeviceJoinOffer(offer) => {
                validate_identifier(&offer.token, MAX_TOKEN_LEN, "device.join.offer.token")?;
                validate_hex_digest_32(&offer.person, "device.join.offer.person")?;
                validate_reason_text(
                    &offer.inviter_name,
                    MAX_REASON_LEN,
                    "device.join.offer.inviter_name",
                )?;
                if offer.epoch_chain.is_empty() || offer.epoch_chain.len() > 256 {
                    return Err(WireError::InvalidField(
                        "device.join.offer.epoch_chain length",
                    ));
                }
                if offer.known_devices.len() > 256
                    || offer.contacts.len() > 1024
                    || offer.revocations.len() > 1024
                {
                    return Err(WireError::InvalidField("device.join.offer list limit"));
                }
            }
            Self::DeviceJoinAck(ack) => {
                if let Some(name) = &ack.device_name {
                    validate_reason_text(name, MAX_REASON_LEN, "device.join.ack.device_name")?;
                }
                if let Some(platform) = &ack.platform {
                    validate_identifier(platform, MAX_ID_LEN, "device.join.ack.platform")?;
                }
                if let Some(reason) = &ack.reason {
                    validate_reason_text(reason, MAX_REASON_LEN, "device.join.ack.reason")?;
                }
            }
            Self::IdentitySync(sync) => {
                if sync.epoch_chain.len() > 256 || sync.revocations.len() > 1024 {
                    return Err(WireError::InvalidField("identity.sync list limit"));
                }
            }
            Self::Unknown { msg_type, raw } => {
                if msg_type.is_empty() || msg_type.len() > MAX_ID_LEN {
                    return Err(WireError::InvalidField("unknown message type length"));
                }
                if !raw.is_object() {
                    return Err(WireError::MissingMessageType);
                }
            }
        }
        Ok(())
    }
}

impl Serialize for WireMessage {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = match self {
            Self::Hello(v) => to_object(v)?,
            Self::Error(v) => to_object(v)?,
            Self::SendOffer(v) => to_object(v)?,
            Self::SendAnswer(v) => to_object(v)?,
            Self::FileBegin(v) => to_object(v)?,
            Self::FileEnd(v) => to_object(v)?,
            Self::FileAck(v) => to_object(v)?,
            Self::SendDone(v) => to_object(v)?,
            Self::Cancel(v) => to_object(v)?,
            Self::AddrUpdate(v) => to_object(v)?,
            Self::PeersSync(v) => to_object(v)?,
            Self::TunnelOpen(v) => to_object(v)?,
            Self::TunnelOk(v) => to_object(v)?,
            Self::CmdCall(v) => to_object(v)?,
            Self::CmdResult(v) => to_object(v)?,
            Self::ContactInvite(v) => to_object(v)?,
            Self::ContactInviteAck(v) => to_object(v)?,
            Self::ShareRedeem(v) => to_object(v)?,
            Self::ShareRedeemAck(v) => to_object(v)?,
            Self::RelayRegister(v) => to_object(v)?,
            Self::RelayRegisterAck(v) => to_object(v)?,
            Self::RelayLookup(v) => to_object(v)?,
            Self::RelayLookupResult(v) => to_object(v)?,
            Self::RelayPunch(v) => to_object(v)?,
            Self::RelayPunchAck(v) => to_object(v)?,
            Self::RelayOpenCircuit(v) => to_object(v)?,
            Self::RelayCircuitReady(v) => to_object(v)?,
            Self::RelayVoucherRegister(v) => to_object(v)?,
            Self::RelayVoucherAck(v) => to_object(v)?,
            Self::SpaceInvite(v) => to_object(v)?,
            Self::SpaceInviteAck(v) => to_object(v)?,
            Self::SpaceIndex(v) => to_object(v)?,
            Self::SpaceIndexPageAck(v) => to_object(v)?,
            Self::SpaceFetch(v) => to_object(v)?,
            Self::SpaceFetchAck(v) => to_object(v)?,
            Self::DeviceJoinOffer(v) => to_object(v)?,
            Self::DeviceJoinAck(v) => to_object(v)?,
            Self::IdentitySync(v) => to_object(v)?,
            Self::Unknown { raw, .. } => {
                return raw.serialize(serializer);
            }
        };
        map.insert(
            "type".to_string(),
            Value::String(self.msg_type().to_string()),
        );
        Value::Object(map).serialize(serializer)
    }
}

fn to_object<T: Serialize, E: serde::ser::Error>(value: &T) -> Result<Map<String, Value>, E> {
    match serde_json::to_value(value).map_err(E::custom)? {
        Value::Object(map) => Ok(map),
        _ => Err(E::custom(
            "wire message payload must serialize as JSON object",
        )),
    }
}
