//! Session、命令注册表、CallerContext 与事件流。
//!
//! 所有外壳（CLI、MCP、桌面、手机、插件）只通过 [`Engine::run`] 调用命令；测试也打在这里。

mod commands;
mod context;
mod device_join;
mod discovery;
mod engine;
mod events;
mod ipc;
mod plugin_runtime;
mod policy;
mod proximity;
mod relay_runtime;
mod runtime;
mod space_runtime;

pub use aa4c_state::default_data_dir;
pub use context::{CallerContext, Origin, RootScope, Scope, TargetScope};
pub use engine::{Command, Engine, Session};
pub use ipc::{EngineClient, IpcSessionConfig};
pub use proximity::{
    DefaultHeadlessProximityAdapter, HandoffOutcome, LocalLinkKind, PlatformProximityCapabilities,
    PreparedLocalLink, ProximityPlatformAdapter,
};
pub use runtime::{
    EngineOptions, InboxItem, MyDeviceSummary, NearbyPeer, PendingInboxSummary, QueuedSendSummary,
    ServiceAuditRecord, TransferRecord, TunnelSummary,
};
pub use space_runtime::PendingSpaceInvite;

/// 计算内置命令注册表的确定性 BLAKE3 摘要（用于 `aa4c version --json` / `aa4c doctor --json` 区分开发版与发布包）。
pub fn registry_fingerprint() -> String {
    let engine = Engine::new();
    let descriptors = engine.descriptors();
    let bytes = serde_json::to_vec(&descriptors).unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}
