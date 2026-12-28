//! Wasm 插件沙箱、ABI v1 宿主与意图校验（L3，ADR 0008 / book/src/plugins.md）。
//!
//! 约束：
//! - 纯 Rust `wasmi` 解释器（`portable-dispatch`），无 JIT，全平台（含 iOS）可用；
//! - 零宿主导入（任何含 import 的模块一律拒载）；
//! - 每次调用新建独立实例，受 fuel 指令预算、16 MiB 线性内存上限、墙钟超时与 panic 兜底保护；
//! - 插件只返回声明式意图（`move_to` / `tag` / `notify`），由引擎在受限上下文重新核验能力后执行。

mod error;
mod intent;
mod manifest;
mod sandbox;

pub use error::PluginError;
pub use intent::{
    MAX_INTENT_PATH_BYTES, MAX_INTENTS_PER_CALL, MAX_NOTIFY_TEXT_BYTES, MAX_TAG_BYTES,
    MAX_TAGS_PER_INTENT, PluginIntent, split_semantic_dir, validate_intents,
};
pub use manifest::{
    MAX_MOVE_WITHIN_SLOTS, MAX_PLUGIN_COMMANDS, MAX_PLUGIN_ID_LEN, MAX_PLUGIN_TEXT_LEN,
    PLUGIN_ABI_VERSION, PluginCapabilities, PluginCommandSpec, PluginHook, PluginManifest,
};
pub use sandbox::{
    DEFAULT_MAX_FUEL, DEFAULT_MAX_MANIFEST_BYTES, DEFAULT_MAX_MEMORY_BYTES,
    DEFAULT_MAX_MODULE_BYTES, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_WALL_TIMEOUT, SandboxLimits,
    WasmPluginHost,
};
