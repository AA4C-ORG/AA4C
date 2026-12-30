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
