use std::fmt;

/// `aa4c-wire` 编解码与协议校验错误（L0 纯计算，永不 panic）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// 帧长度头为 0。
    EmptyFrame,
    /// 帧长度超过 `MAX_FRAME_BYTES`（1 MiB）。
    FrameTooLarge { len: usize, max: usize },
    /// 缓冲区字节不足，截断帧。
    TruncatedFrame { expected: usize, actual: usize },
    /// 载荷不是合法 UTF-8。
    InvalidUtf8,
    /// JSON 嵌套超过上限（防深层嵌套攻击）。
    JsonTooDeep { max: usize },
    /// JSON 语法或字段类型错误。
    InvalidJson(String),
    /// 缺少或无效的 `"type"` 字段。
    MissingMessageType,
    /// 消息字段违反协议上限或安全约束（如非法相对路径、超条目上限、非法哈希等）。
    InvalidField(&'static str),
    /// 协议主版本不兼容。
    UnsupportedProtocol { local: u32, peer: u32 },
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyFrame => write!(f, "wire frame length must be at least 1 byte"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "wire frame length {len} exceeds maximum {max} bytes")
            }
            Self::TruncatedFrame { expected, actual } => {
                write!(
                    f,
                    "truncated wire frame: need {expected} bytes, got {actual}"
                )
            }
            Self::InvalidUtf8 => write!(f, "wire frame payload is not valid UTF-8"),
            Self::JsonTooDeep { max } => {
                write!(f, "JSON nesting exceeds maximum depth of {max}")
            }
            Self::InvalidJson(msg) => write!(f, "invalid JSON payload: {msg}"),
            Self::MissingMessageType => {
                write!(f, "wire message must be a JSON object with string `type`")
            }
            Self::InvalidField(msg) => write!(f, "invalid wire message field: {msg}"),
            Self::UnsupportedProtocol { local, peer } => {
                write!(
                    f,
                    "incompatible protocol version: local={local}, peer={peer}"
                )
            }
        }
    }
}

impl std::error::Error for WireError {}
