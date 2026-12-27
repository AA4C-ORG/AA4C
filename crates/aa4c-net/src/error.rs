use std::fmt;
use std::io;

use aa4c_id::IdError;
use aa4c_wire::WireError;

/// `aa4c-net` 结构化错误，永不 panic。
#[derive(Debug)]
pub enum NetError {
    /// 随机数或加密操作失败。
    Crypto(String),
    /// 底层套接字或 I/O 错误。
    Io(io::Error),
    /// QUIC 配置、建链或传输错误。
    Quic(String),
    /// 线路协议帧编解码或版本协商失败。
    Wire(WireError),
    /// 设备身份与证书链校验失败。
    Identity(IdError),
    /// 对端出示的证书设备公钥与 QUIC 握手公钥不匹配。
    IdentityMismatch,
    /// 对端设备已被合法吊销。
    PeerRevoked,
    /// 陌生人来电，但本机接收模式不是「所有人」。
    StrangerRejected,
    /// 握手首条消息不是 `hello` 或对端提前关闭。
    UnexpectedHandshake(&'static str),
    /// 中转站拒绝请求（未授权、已吊销、超限、无效担保等）。
    RelayRejected(String),
    /// 跨网连接阶梯所有候选路径均失败（附带明确诊断原因）。
    LadderFailed {
        kind: crate::ladder::ConnectFailureKind,
        detail: String,
    },
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(msg) => write!(f, "crypto error: {msg}"),
            Self::Io(err) => write!(f, "network io error: {err}"),
            Self::Quic(msg) => write!(f, "quic error: {msg}"),
            Self::Wire(err) => write!(f, "wire protocol error: {err}"),
            Self::Identity(err) => write!(f, "identity error: {err}"),
            Self::IdentityMismatch => write!(
                f,
                "peer device certificate public key does not match QUIC raw public key"
            ),
            Self::PeerRevoked => write!(f, "peer device has been revoked"),
            Self::StrangerRejected => write!(f, "stranger connection rejected by receive mode"),
            Self::UnexpectedHandshake(msg) => write!(f, "handshake failed: {msg}"),
            Self::RelayRejected(msg) => write!(f, "relay rejected: {msg}"),
            Self::LadderFailed { kind, detail } => {
                write!(f, "connect ladder failed ({kind:?}): {detail}")
            }
        }
    }
}

impl std::error::Error for NetError {}

impl From<io::Error> for NetError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<WireError> for NetError {
    fn from(value: WireError) -> Self {
        Self::Wire(value)
    }
}

impl From<IdError> for NetError {
    fn from(value: IdError) -> Self {
        Self::Identity(value)
    }
}
