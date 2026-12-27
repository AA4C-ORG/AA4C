use std::fmt;

/// `aa4c-id` 的结构化错误，纯计算无 I/O，永不 panic。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdError {
    /// 随机数生成失败。
    RngFailed,
    /// 公钥、签名或摘要字节格式无效。
    InvalidEncoding(&'static str),
    /// 不支持的证书或链格式版本。
    UnsupportedVersion(u8),
    /// 字段不符合长度、字符或上限约束。
    InvalidField(&'static str),
    /// 主设备清单链无效（空链、断链、序号不连续、重复主设备或超限）。
    InvalidEpochChain(&'static str),
    /// 签名验证失败。
    InvalidSignature,
    /// 签发者无权执行此操作（例如普通设备尝试签发/吊销，或跨 Person 签发）。
    UnauthorizedIssuer(&'static str),
    /// 未达到多主设备二次验证门槛（例如 ≥2 台主设备时单签变更主设备）。
    InsufficientQuorum { required: usize, actual: usize },
    /// 设备不在当前有效主设备清单中，却出示了主设备角色证书。
    NotInPrimarySet,
    /// 该设备已被合法吊销。
    DeviceRevoked,
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RngFailed => write!(f, "system randomness source failed"),
            Self::InvalidEncoding(msg) => write!(f, "invalid encoding: {msg}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported identity format version: {v}"),
            Self::InvalidField(msg) => write!(f, "invalid field: {msg}"),
            Self::InvalidEpochChain(msg) => write!(f, "invalid primary epoch chain: {msg}"),
            Self::InvalidSignature => write!(f, "signature verification failed"),
            Self::UnauthorizedIssuer(msg) => write!(f, "unauthorized issuer: {msg}"),
            Self::InsufficientQuorum { required, actual } => write!(
                f,
                "insufficient primary quorum: need at least {required} distinct primary signatures, got {actual}"
            ),
            Self::NotInPrimarySet => write!(f, "device is not in the active primary device set"),
            Self::DeviceRevoked => write!(f, "device has been revoked"),
        }
    }
}

impl std::error::Error for IdError {}
