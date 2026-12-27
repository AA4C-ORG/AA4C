use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use aa4c_state::{ContactRecord, DiscoverySecret, LocalIdentityRecord};
use aa4c_types::{CommandDescriptor, CommandError, Event};
use serde_json::Value;

use crate::context::CallerContext;
use crate::events::EventBus;
use crate::runtime::{EngineOptions, LiveRuntime, NearbyPeer};

/// 命令实现可用的引擎状态（无状态元数据模式为 `None`，`Engine::start` 后挂载持久化异步运行时）。
#[derive(Debug)]
pub struct Session {
    events: Arc<EventBus>,
    live: Option<Arc<LiveRuntime>>,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            events: Arc::new(EventBus::default()),
            live: None,
        }
    }
}

impl Session {
    pub fn emit(&self, kind: &str, data: Value) {
        self.events.publish(kind, data);
    }

    pub(crate) fn live(&self) -> Option<&Arc<LiveRuntime>> {
        self.live.as_ref()
    }
}

/// 注册表里的一个命令。
pub trait Command: Send + Sync {
    fn descriptor(&self) -> &CommandDescriptor;

    /// 能力级别与人类步骤之外的授权（根目录、目标、预算）。通过后才会调用 `run`。
    fn authorize(&self, _ctx: &CallerContext, _params: &Value) -> Result<(), CommandError> {
        Ok(())
    }

    fn run(
        &self,
        session: &Session,
        ctx: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError>;
}

/// `CallerContext` 的字段名；出现在参数里一律拒绝。
const RESERVED_PARAM_KEYS: &[&str] = &[
    "caller",
    "origin",
    "max_tier",
    "human_present",
    "read_roots",
    "write_roots",
    "allowed_targets",
    "allow_my_devices",
    "allow_share",
    "allow_tunnel",
    "max_send_bytes",
    "max_session_send_bytes",
    "request_id",
    "deadline_epoch_ms",
];

#[derive(Default)]
pub struct Engine {
    commands: BTreeMap<String, Box<dyn Command>>,
    session: Session,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("commands", &self.commands.keys().collect::<Vec<_>>())
            .field("live", &self.session.live.is_some())
            .finish()
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Some(live) = &self.session.live {
            live.shutdown();
        }
    }
}

impl Engine {
    /// 带全部内置命令的无状态引擎（用于 `aa4c commands --json` 发现与纯策略测试，不触碰磁盘/网络）。
    pub fn new() -> Self {
        let mut engine = Self::empty();
        crate::commands::register_all(&mut engine);
        engine
    }

    /// 启动带持久化状态库、身份密钥、QUIC 监听与收发运行时的完整引擎。
    pub fn start(options: EngineOptions) -> Result<Self, CommandError> {
        let events = Arc::new(EventBus::default());
        let live = LiveRuntime::start(options, Arc::clone(&events))?;
        let mut engine = Self {
            commands: BTreeMap::new(),
            session: Session {
                events,
                live: Some(live),
            },
        };
        crate::commands::register_all(&mut engine);
        Ok(engine)
    }

    pub fn empty() -> Self {
        Self::default()
    }

    pub fn register(&mut self, command: Box<dyn Command>) {
        self.commands
            .insert(command.descriptor().id.clone(), command);
    }

    /// 全部命令描述，按 id 排序。
    pub fn descriptors(&self) -> Vec<CommandDescriptor> {
        self.commands
            .values()
            .map(|c| c.descriptor().clone())
            .collect()
    }

    /// 该调用者能看到（也可能调用）的命令：能力级别不超过其上限。MCP 工具清单据此生成。
    pub fn visible_descriptors(&self, ctx: &CallerContext) -> Vec<CommandDescriptor> {
        self.descriptors()
            .into_iter()
            .filter(|d| d.tier <= ctx.max_tier)
            .collect()
    }

    pub fn subscribe(&self) -> Receiver<Event> {
        self.session.events.subscribe()
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.session.live.as_ref().map(|l| l.local_addr())
    }

    pub fn save_dir(&self) -> Option<PathBuf> {
        self.session.live.as_ref().map(|l| l.save_dir().clone())
    }

    pub fn local_identity(&self) -> Option<LocalIdentityRecord> {
        self.session.live.as_ref().map(|l| l.local_identity())
    }

    /// 登记一个附近发现的设备（供发现循环或进程内多设备测试台调用）。
    pub fn register_nearby_peer(&self, peer: NearbyPeer) -> Result<(), CommandError> {
        let Some(live) = self.session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.register_nearby(peer);
        Ok(())
    }

    /// 写入一条已建立信任的联系人记录及其发现密钥（供 S7 添加联系人命令与测试台使用）。
    pub fn add_contact(
        &self,
        contact: &ContactRecord,
        secret: &DiscoverySecret,
    ) -> Result<(), CommandError> {
        let Some(live) = self.session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.add_contact(contact, secret)
    }

    /// 优雅关停底层 QUIC 端点与后台任务，释放端口与线程。
    pub fn shutdown(&self) {
        if let Some(live) = &self.session.live {
            live.shutdown();
        }
    }

    /// 唯一的命令入口。顺序：查找 → 拒绝伪造上下文 → 能力级别 → 人类步骤 → 命令授权 → 执行（兜底捕获 panic）。
    pub fn run(&self, ctx: &CallerContext, id: &str, params: Value) -> Result<Value, CommandError> {
        let command = self
            .commands
            .get(id)
            .ok_or_else(|| CommandError::not_found(format!("unknown command: {id}")))?;
        let descriptor = command.descriptor();

        if let Some(object) = params.as_object()
            && let Some(key) = RESERVED_PARAM_KEYS
                .iter()
                .find(|k| object.contains_key(**k))
        {
            return Err(CommandError::invalid_params(format!(
                "parameter `{key}` is reserved"
            )));
        }
        if descriptor.tier > ctx.max_tier {
            return Err(CommandError::permission_denied(format!(
                "{id} needs a higher capability level"
            ))
            .with_hint("trust-level changes are made by a person in the app"));
        }
        if descriptor.human_step && !ctx.human_present {
            return Err(CommandError::needs_human(format!(
                "{id} must be completed by a person"
            )));
        }

        command.authorize(ctx, &params)?;
        catch_unwind(AssertUnwindSafe(|| {
            command.run(&self.session, ctx, &params)
        }))
        .unwrap_or_else(|_| Err(CommandError::internal(format!("{id} failed unexpectedly"))))
    }
}
