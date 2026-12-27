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

/// 一次性发送链接口令出示：`share.redeem`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareRedeem {
    pub token: String,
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
    ShareRedeem(ShareRedeem),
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
            Self::ShareRedeem(_) => "share.redeem",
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
            "share.redeem" => Ok(Self::ShareRedeem(de(value)?)),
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
            Self::ShareRedeem(redeem) => {
                validate_identifier(&redeem.token, MAX_TOKEN_LEN, "share.redeem.token")?;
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
            Self::ShareRedeem(v) => to_object(v)?,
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
