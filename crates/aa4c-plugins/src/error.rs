use std::fmt;

/// `aa4c-plugins` 沙箱与校验错误：任何畸形模块、越权或 trap 均转为受控错误，绝不崩溃宿主。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginError {
    /// `.wasm` 模块超过体积上限。
    ModuleTooLarge { size: usize, max: usize },
    /// 模块声明了宿主导入函数/内存（违反零导入沙箱原则，ADR 0008）。
    ImportsForbidden(String),
    /// Wasm 字节码解析或验证失败。
    InvalidModule(String),
    /// ABI 版本不受支持（仅支持 ABI v1）。
    UnsupportedAbi(i32),
    /// 缺少必需的 ABI v1 导出符号。
    MissingExport(&'static str),
    /// 嵌入的 manifest 不合法或超限。
    InvalidManifest(String),
    /// 指令燃料耗尽（死循环或超时计算被终止）。
    FuelExhausted,
    /// 线性内存分配超过沙箱上限。
    MemoryLimitExceeded,
    /// 墙钟执行超时。
    Timeout,
    /// Wasm 执行触发 trap（如除零、深递归栈溢出、越界访问）。
    Trap(String),
    /// 插件返回的指针越界、长度超限或非合法意图 JSON。
    InvalidOutput(String),
    /// 插件请求的意图超出语法或能力边界。
    IntentRejected(String),
    /// 解释器内部逃逸 panic 被安全兜底捕获。
    SandboxPanic(String),
}

impl fmt::Display for PluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ModuleTooLarge { size, max } => {
                write!(f, "wasm module too large: {size} bytes (max {max})")
            }
            Self::ImportsForbidden(name) => {
                write!(f, "plugin imports are forbidden in sandbox: {name}")
            }
            Self::InvalidModule(msg) => write!(f, "invalid wasm module: {msg}"),
            Self::UnsupportedAbi(v) => write!(f, "unsupported plugin ABI version: {v}"),
            Self::MissingExport(sym) => write!(f, "missing required ABI export: {sym}"),
            Self::InvalidManifest(msg) => write!(f, "invalid plugin manifest: {msg}"),
            Self::FuelExhausted => write!(f, "plugin fuel budget exhausted"),
            Self::MemoryLimitExceeded => write!(f, "plugin exceeded linear memory limit"),
            Self::Timeout => write!(f, "plugin execution timed out"),
            Self::Trap(msg) => write!(f, "plugin trapped: {msg}"),
            Self::InvalidOutput(msg) => write!(f, "invalid plugin output: {msg}"),
            Self::IntentRejected(msg) => write!(f, "plugin intent rejected: {msg}"),
            Self::SandboxPanic(msg) => write!(f, "plugin sandbox caught panic: {msg}"),
        }
    }
}

impl std::error::Error for PluginError {}
