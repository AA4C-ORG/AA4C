use std::fmt;
use std::io;

use aa4c_net::NetError;
use aa4c_state::StateError;
use aa4c_wire::WireError;

/// `aa4c-files` 文件与文字传输结构化错误，永不 panic。
#[derive(Debug)]
pub enum FilesError {
    /// 参数或传输计划不合法（如空计划、非普通文件、超出条目/内联文字上限）。
    InvalidPlan(&'static str),
    /// 对方拒绝接收。
    Rejected(Option<String>),
    /// 处于拒绝冷却期或待确认队列已满。
    CooldownOrBusy(&'static str),
    /// 传输被发送方或接收方明确取消（未完成 `.aa4c-part` 已清理）。
    Cancelled(Option<String>),
    /// 单文件 BLAKE3 校验失败且耗尽重试次数。
    ChecksumMismatch { path: String },
    /// 源文件在确认后或传输过程中发生内容/大小变化（P0-02）。
    SourceChanged { path: String },
    /// 对端发来不符合协议顺序或声明的帧。
    Protocol(&'static str),
    /// 网络与 QUIC 错误（不清理 `.aa4c-part`，保留以便续传）。
    Net(NetError),
    /// 线路协议编解码错误。
    Wire(WireError),
    /// 沙箱或状态存储错误。
    State(StateError),
    /// 本机磁盘 I/O 错误。
    Io(io::Error),
}

impl fmt::Display for FilesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPlan(msg) => write!(f, "invalid transfer plan: {msg}"),
            Self::Rejected(Some(reason)) => write!(f, "transfer rejected: {reason}"),
            Self::Rejected(None) => write!(f, "transfer rejected by peer"),
            Self::CooldownOrBusy(msg) => write!(f, "transfer throttled: {msg}"),
            Self::Cancelled(Some(reason)) => write!(f, "transfer cancelled: {reason}"),
            Self::Cancelled(None) => write!(f, "transfer cancelled"),
            Self::ChecksumMismatch { path } => write!(f, "BLAKE3 checksum mismatch for `{path}`"),
            Self::SourceChanged { path } => {
                write!(f, "source file `{path}` changed after confirmation")
            }
            Self::Protocol(msg) => write!(f, "transfer protocol violation: {msg}"),
            Self::Net(err) => write!(f, "network error: {err}"),
            Self::Wire(err) => write!(f, "wire error: {err}"),
            Self::State(err) => write!(f, "state error: {err}"),
            Self::Io(err) => write!(f, "io error: {err}"),
        }
    }
}

impl std::error::Error for FilesError {}

impl From<NetError> for FilesError {
    fn from(value: NetError) -> Self {
        Self::Net(value)
    }
}

impl From<WireError> for FilesError {
    fn from(value: WireError) -> Self {
        Self::Wire(value)
    }
}

impl From<StateError> for FilesError {
    fn from(value: StateError) -> Self {
        Self::State(value)
    }
}

impl From<io::Error> for FilesError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
