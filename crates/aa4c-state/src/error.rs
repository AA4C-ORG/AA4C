use std::fmt;
use std::io;

/// `aa4c-state` 结构化错误，永不 panic。
#[derive(Debug)]
pub enum StateError {
    /// 路径越界、含符号链接或违反沙箱规则。
    SandboxDenied(&'static str),
    /// 目标不存在。
    NotFound(&'static str),
    /// 目标已存在（例如独占新建冲突）。
    AlreadyExists(&'static str),
    /// 配置或状态字段非法。
    InvalidData(String),
    /// 数据格式版本不受支持（高于当前引擎）。
    UnsupportedSchemaVersion { found: u32, max_supported: u32 },
    /// 底层磁盘或目录句柄 I/O 错误。
    Io(io::Error),
    /// `redb` 数据库错误。
    Database(String),
    /// 随机数源失败。
    RngFailed,
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SandboxDenied(msg) => write!(f, "sandbox denied: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::AlreadyExists(msg) => write!(f, "already exists: {msg}"),
            Self::InvalidData(msg) => write!(f, "invalid state data: {msg}"),
            Self::UnsupportedSchemaVersion {
                found,
                max_supported,
            } => write!(
                f,
                "state schema version {found} is newer than supported version {max_supported}"
            ),
            Self::Io(err) => write!(f, "io error: {err}"),
            Self::Database(msg) => write!(f, "database error: {msg}"),
            Self::RngFailed => write!(f, "random number generation failed"),
        }
    }
}

impl std::error::Error for StateError {}

impl From<io::Error> for StateError {
    fn from(value: io::Error) -> Self {
        match value.kind() {
            io::ErrorKind::NotFound => Self::NotFound("no such file or directory"),
            io::ErrorKind::AlreadyExists => Self::AlreadyExists("target already exists"),
            io::ErrorKind::PermissionDenied => Self::SandboxDenied("os permission denied"),
            _ => Self::Io(value),
        }
    }
}
