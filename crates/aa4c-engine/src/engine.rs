use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aa4c_id::{DeviceCert, DeviceKey, PrimaryEpoch, PublicKey};
use aa4c_state::{ContactRecord, DiscoverySecret, LocalIdentityRecord};
use aa4c_types::{CommandDescriptor, CommandError, Event};
use serde_json::Value;

use crate::context::CallerContext;
use crate::events::EventBus;
use crate::runtime::{EngineOptions, LiveRuntime, MyDeviceSummary, NearbyPeer};

/// 命令实现可用的引擎状态（无状态元数据模式为 `None`，`Engine::start` 后挂载持久化异步运行时）。
#[derive(Debug, Clone)]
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

/// 可供本机入口与跨设备入站 `cmd.call` 共同复用的只读命令分发器。
pub(crate) struct CommandDispatcher {
    commands: BTreeMap<String, Box<dyn Command>>,
    session: Session,
}

impl CommandDispatcher {
    pub(crate) fn descriptors(&self) -> Vec<CommandDescriptor> {
        let mut all: Vec<CommandDescriptor> = self
            .commands
            .values()
            .map(|c| c.descriptor().clone())
            .collect();
        if let Some(live) = self.session.live() {
            all.extend(live.plugin_command_descriptors());
        }
        all.sort_by(|a, b| a.id.cmp(&b.id));
        all
    }

    pub(crate) fn visible_descriptors(&self, ctx: &CallerContext) -> Vec<CommandDescriptor> {
        self.descriptors()
            .into_iter()
            .filter(|d| d.tier <= ctx.max_tier)
            .collect()
    }

    pub(crate) fn run(
        &self,
        ctx: &CallerContext,
        id: &str,
        params: Value,
    ) -> Result<Value, CommandError> {
        if let Some(object) = params.as_object()
            && let Some(key) = RESERVED_PARAM_KEYS
                .iter()
                .find(|k| object.contains_key(**k))
        {
            return Err(CommandError::invalid_params(format!(
                "parameter `{key}` is reserved"
            )));
        }

        // 先查内置命令，再查已安装插件动态注册的 `plugin.<id>.<name>` 命令。
        if let Some(command) = self.commands.get(id) {
            let descriptor = command.descriptor();
            if descriptor.tier > ctx.max_tier {
                return Err(CommandError::permission_denied(format!(
                    "{id} needs a higher capability level"
                ))
                .with_hint("trust-level changes are made by a person in the app"));
            }
            if descriptor.human_step && !ctx.human_present {
                return Err(CommandError::needs_human(format!(
                    "{id} must be completed by a person"
                ))
                .with_hint(
                    "stop and ask the user to complete this step in the AA4C app; do not switch to CLI to bypass",
                ));
            }

            command.authorize(ctx, &params)?;
            return catch_unwind(AssertUnwindSafe(|| {
                command.run(&self.session, ctx, &params)
            }))
            .unwrap_or_else(|_| Err(CommandError::internal(format!("{id} failed unexpectedly"))));
        }

        if id.starts_with("plugin.")
            && let Some(live) = self.session.live()
            && let Some(descriptor) = live.find_plugin_command_descriptor(id)
        {
            if descriptor.tier > ctx.max_tier {
                return Err(CommandError::permission_denied(format!(
                    "{id} needs a higher capability level"
                )));
            }
            return catch_unwind(AssertUnwindSafe(|| live.invoke_plugin_command(id, &params)))
                .unwrap_or_else(|_| {
                    Err(CommandError::internal(format!("{id} failed unexpectedly")))
                });
        }

        Err(CommandError::not_found(format!("unknown command: {id}")))
    }
}

#[derive(Default)]
pub struct Engine {
    commands: BTreeMap<String, Box<dyn Command>>,
    session: Session,
    dispatcher: Option<Arc<CommandDispatcher>>,
    /// 独占持有底层 tokio Runtime，保证只在同步线程安全关闭并回收全部后台任务后释放状态库锁。
    runtime: Mutex<Option<tokio::runtime::Runtime>>,
    /// 本地 IPC 监听清理守卫（仅在 `options.ipc_enabled` 时启用）。
    ipc_guard: Mutex<Option<crate::ipc::IpcServerGuard>>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("commands", &self.command_ids())
            .field("live", &self.session.live.is_some())
            .finish()
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.shutdown();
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
        let ipc_enabled = options.ipc_enabled;
        let events = Arc::new(EventBus::default());
        let (live, runtime) = LiveRuntime::start(options, None, Arc::clone(&events))?;
        Self::finish_live_start(events, live, runtime, ipc_enabled)
    }

    /// 以已有身份签发的设备证书（例如普通设备 NAS，无身份根私钥）启动节点。
    pub fn start_joined(
        options: EngineOptions,
        person: PublicKey,
        epoch_chain: Vec<PrimaryEpoch>,
        device_cert: DeviceCert,
        device_key: DeviceKey,
    ) -> Result<Self, CommandError> {
        let ipc_enabled = options.ipc_enabled;
        let events = Arc::new(EventBus::default());
        let (live, runtime) = LiveRuntime::start(
            options,
            Some((person, epoch_chain, device_cert, device_key)),
            Arc::clone(&events),
        )?;
        Self::finish_live_start(events, live, runtime, ipc_enabled)
    }

    fn finish_live_start(
        events: Arc<EventBus>,
        live: Arc<LiveRuntime>,
        runtime: tokio::runtime::Runtime,
        ipc_enabled: bool,
    ) -> Result<Self, CommandError> {
        let session = Session {
            events: Arc::clone(&events),
            live: Some(Arc::clone(&live)),
        };
        // 用无 live 的空壳收集注册命令，避免临时 Engine drop 时误触发 live.shutdown()。
        let mut registrar = Self::empty();
        crate::commands::register_all(&mut registrar);
        let dispatcher = Arc::new(CommandDispatcher {
            commands: std::mem::take(&mut registrar.commands),
            session: session.clone(),
        });
        live.attach_dispatcher(Arc::downgrade(&dispatcher));
        let ipc_guard = if ipc_enabled {
            match crate::ipc::start_ipc_server(
                live.data_dir_path(),
                Arc::clone(&live),
                Arc::clone(&dispatcher),
                Arc::clone(&events),
                live.shutdown_tx.subscribe(),
            ) {
                Ok(guard) => Some(guard),
                Err(err) => {
                    live.shutdown();
                    runtime.shutdown_timeout(Duration::from_secs(5));
                    return Err(err);
                }
            }
        } else {
            None
        };
        Ok(Self {
            commands: BTreeMap::new(),
            session,
            dispatcher: Some(dispatcher),
            runtime: Mutex::new(Some(runtime)),
            ipc_guard: Mutex::new(ipc_guard),
        })
    }

    pub fn empty() -> Self {
        Self::default()
    }

    pub fn register(&mut self, command: Box<dyn Command>) {
        self.commands
            .insert(command.descriptor().id.clone(), command);
    }

    fn command_map(&self) -> &BTreeMap<String, Box<dyn Command>> {
        match &self.dispatcher {
            Some(d) => &d.commands,
            None => &self.commands,
        }
    }

    fn command_ids(&self) -> Vec<&String> {
        self.command_map().keys().collect()
    }

    /// 全部命令描述（含已安装插件注册的 `plugin.<id>.<name>`），按 id 排序。
    pub fn descriptors(&self) -> Vec<CommandDescriptor> {
        let mut all: Vec<CommandDescriptor> = self
            .command_map()
            .values()
            .map(|c| c.descriptor().clone())
            .collect();
        if let Some(live) = self.session.live() {
            all.extend(live.plugin_command_descriptors());
        }
        all.sort_by(|a, b| a.id.cmp(&b.id));
        all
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

    pub fn advertise_addr(&self) -> Option<SocketAddr> {
        self.session.live.as_ref().and_then(|l| l.advertise_addr())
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

    /// 登记我的一台已知设备的地址与摘要（供 `devices.list`、跨设备 `devices.run` 与上线自动重投使用）。
    pub fn register_my_device(&self, device: MyDeviceSummary) -> Result<(), CommandError> {
        let Some(live) = self.session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.register_my_device_live(device);
        Ok(())
    }

    /// 移动端切入后台时调用：主动关闭前台本地转发隧道并发出 `lifecycle.background` 事件。
    pub fn enter_background(&self) -> usize {
        self.session
            .live()
            .map_or(0, |live| live.enter_background())
    }

    /// 移动端回到前台时调用：发出 `lifecycle.foreground` 事件并自动尝试重投本机发送队列。
    pub fn enter_foreground(&self) -> usize {
        self.session
            .live()
            .map_or(0, |live| live.enter_foreground())
    }

    /// 写入一条已建立信任的联系人记录及其发现密钥。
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

    /// 挂载平台薄壳提供的近场交付适配器（Android / iOS / 桌面 / 测试假适配器），并广播 `proximity.routes_changed`。
    pub fn set_proximity_adapter(
        &self,
        adapter: Arc<dyn crate::proximity::ProximityPlatformAdapter>,
    ) -> Result<(), CommandError> {
        let Some(live) = self.session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.set_proximity_adapter(adapter);
        Ok(())
    }

    /// 通知引擎平台近场能力已变化，立即发布 `proximity.routes_changed` 事件。
    pub fn notify_proximity_routes_changed(&self) {
        if let Some(live) = self.session.live() {
            live.publish_proximity_routes_changed();
        }
    }

    /// 标准输入输出直连目标我的设备的指定服务（供 `aa4c connect` 作 SSH `ProxyCommand`）。
    pub fn connect_stdio(&self, device: &str, service: &str) -> Result<(), CommandError> {
        let Some(live) = self.session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let (peer_key, peer_addr) = if device.contains('@') {
            live.resolve_target(device)?
        } else {
            live.resolve_my_device(device)?
        };
        live.connect_stdio(peer_key, peer_addr, service.to_string())
    }

    /// 当前引擎是否已开启本地 IPC 服务（可供本机 CLI / MCP / 桌面共享）。
    pub fn ipc_active(&self) -> bool {
        self.ipc_guard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// 优雅关停本地 IPC、底层 QUIC 端点、中转站与全部后台异步任务，确保释放端口与状态库文件锁。
    pub fn shutdown(&self) {
        if let Some(guard) = self
            .ipc_guard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            guard.cleanup();
        }
        if let Some(live) = &self.session.live {
            live.shutdown();
        }
        let runtime = self
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(rt) = runtime {
            if tokio::runtime::Handle::try_current().is_ok() {
                let _ = std::thread::spawn(move || {
                    rt.shutdown_timeout(Duration::from_secs(5));
                })
                .join();
            } else {
                rt.shutdown_timeout(Duration::from_secs(5));
            }
        }
    }

    /// 唯一的命令入口。顺序：查找 → 拒绝伪造上下文 → 能力级别 → 人类步骤 → 命令授权 → 执行（兜底捕获 panic）。
    pub fn run(&self, ctx: &CallerContext, id: &str, params: Value) -> Result<Value, CommandError> {
        if let Some(dispatcher) = &self.dispatcher {
            return dispatcher.run(ctx, id, params);
        }
        if let Some(object) = params.as_object()
            && let Some(key) = RESERVED_PARAM_KEYS
                .iter()
                .find(|k| object.contains_key(**k))
        {
            return Err(CommandError::invalid_params(format!(
                "parameter `{key}` is reserved"
            )));
        }

        // 先查内置命令，再查已安装插件动态注册的 `plugin.<id>.<name>` 命令。
        if let Some(command) = self.commands.get(id) {
            let descriptor = command.descriptor();
            if descriptor.tier > ctx.max_tier {
                return Err(CommandError::permission_denied(format!(
                    "{id} needs a higher capability level"
                ))
                .with_hint("trust-level changes are made by a person in the app"));
            }
            if descriptor.human_step && !ctx.human_present {
                return Err(CommandError::needs_human(format!(
                    "{id} must be completed by a person"
                ))
                .with_hint(
                    "stop and ask the user to complete this step in the AA4C app; do not switch to CLI to bypass",
                ));
            }

            command.authorize(ctx, &params)?;
            return catch_unwind(AssertUnwindSafe(|| {
                command.run(&self.session, ctx, &params)
            }))
            .unwrap_or_else(|_| Err(CommandError::internal(format!("{id} failed unexpectedly"))));
        }

        if id.starts_with("plugin.")
            && let Some(live) = self.session.live()
            && let Some(descriptor) = live.find_plugin_command_descriptor(id)
        {
            if descriptor.tier > ctx.max_tier {
                return Err(CommandError::permission_denied(format!(
                    "{id} needs a higher capability level"
                )));
            }
            return catch_unwind(AssertUnwindSafe(|| live.invoke_plugin_command(id, &params)))
                .unwrap_or_else(|_| {
                    Err(CommandError::internal(format!("{id} failed unexpectedly")))
                });
        }

        Err(CommandError::not_found(format!("unknown command: {id}")))
    }
}
