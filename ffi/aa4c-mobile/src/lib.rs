//! 移动端统一 UniFFI 绑定（L5 隔离 FFI 层，ADR 0001 / S13 + S15）。
//!
//! Android（Kotlin + Jetpack Compose）与 iOS（Swift + SwiftUI）共用本套极窄 FFI：
//! - 薄壳全部业务动作一律经 [`MobileEngine::run_command`] 走 Rust 引擎统一命令注册表；
//! - 引擎事件经 [`MobileEventListener`] 异步推送给薄壳刷新 UI；
//! - 薄壳通过 [`MobilePlatformBridge`] 与 [`MobileEngine::report_proximity_capabilities`]
//!   上报运行时无线/系统交付能力并执行受 Rust 规划的平台调用，绝不在 Kotlin/Swift 写业务策略。

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use aa4c_engine::{
    CallerContext, Engine, EngineOptions, HandoffOutcome, LocalLinkKind,
    PlatformProximityCapabilities, PreparedLocalLink, ProximityPlatformAdapter,
};
use aa4c_types::CommandError;
use serde_json::Value;

uniffi::setup_scaffolding!();

/// 暴露给 Kotlin / Swift 的结构化错误（与 `aa4c-types::CommandError` 保持一致）。
///
/// 字段名故意使用 `detail` 而非 `message`，避免 UniFFI 在 Kotlin 生成的 `Exception` 子类中
/// 与 `Throwable.message` 发生 `Conflicting declarations` 编译冲突。
#[derive(Debug, Clone, uniffi::Error)]
pub enum MobileError {
    CommandFailed {
        code: String,
        detail: String,
        hint: Option<String>,
        retryable: bool,
    },
    InvalidJson {
        detail: String,
    },
    EngineInit {
        detail: String,
    },
}

impl fmt::Display for MobileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CommandFailed { code, detail, .. } => write!(f, "{code}: {detail}"),
            Self::InvalidJson { detail } => write!(f, "invalid json: {detail}"),
            Self::EngineInit { detail } => write!(f, "engine init failed: {detail}"),
        }
    }
}

impl std::error::Error for MobileError {}

impl From<CommandError> for MobileError {
    fn from(err: CommandError) -> Self {
        let code = serde_json::to_value(err.code)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "internal".to_string());
        Self::CommandFailed {
            code,
            detail: err.message,
            hint: err.hint,
            retryable: err.retryable,
        }
    }
}

/// 引擎异步事件快照（推送给移动端主界面刷新）。
#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileEvent {
    pub kind: String,
    pub at_unix_ms: u64,
    pub data_json: String,
}

/// 移动端薄壳向引擎上报的实时近场能力快照。
#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileProximityCapabilities {
    pub lan_available: bool,
    pub wifi_direct_available: bool,
    pub wifi_direct_reason: Option<String>,
    pub local_hotspot_available: bool,
    pub local_hotspot_reason: Option<String>,
    pub system_handoff_available: bool,
    pub system_handoff_label: Option<String>,
    pub system_handoff_reason: Option<String>,
}

impl From<MobileProximityCapabilities> for PlatformProximityCapabilities {
    fn from(c: MobileProximityCapabilities) -> Self {
        Self {
            lan_available: c.lan_available,
            wifi_direct_available: c.wifi_direct_available,
            wifi_direct_reason: c.wifi_direct_reason,
            local_hotspot_available: c.local_hotspot_available,
            local_hotspot_reason: c.local_hotspot_reason,
            system_handoff_available: c.system_handoff_available,
            system_handoff_label: c.system_handoff_label,
            system_handoff_reason: c.system_handoff_reason,
        }
    }
}

/// 无路由器本地建链类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MobileLocalLinkKind {
    WifiDirect,
    LocalHotspot,
}

/// 平台建立无路由器本地 IP 链路后的返回结果。
#[derive(Debug, Clone, uniffi::Record)]
pub struct MobilePreparedLocalLink {
    pub ok: bool,
    pub bind_addr: Option<String>,
    pub network_name: Option<String>,
    pub passphrase: Option<String>,
    pub instructions_zh: String,
    pub error_reason: Option<String>,
}

/// 平台系统直传（Quick Share / AirDrop / 蓝牙）回调结果。
#[derive(Debug, Clone, uniffi::Enum)]
pub enum MobileHandoffOutcome {
    Submitted { detail: String },
    Cancelled,
    PermissionDenied { reason: String },
    Unsupported { reason: String },
    Failed { reason: String },
}

impl From<MobileHandoffOutcome> for HandoffOutcome {
    fn from(value: MobileHandoffOutcome) -> Self {
        match value {
            MobileHandoffOutcome::Submitted { detail } => Self::Submitted { detail },
            MobileHandoffOutcome::Cancelled => Self::Cancelled,
            MobileHandoffOutcome::PermissionDenied { reason } => Self::PermissionDenied { reason },
            MobileHandoffOutcome::Unsupported { reason } => Self::Unsupported { reason },
            MobileHandoffOutcome::Failed { reason } => Self::Failed { reason },
        }
    }
}

/// 移动端事件回调接口（Kotlin / Swift 实现，在后台线程回调）。
#[uniffi::export(callback_interface)]
pub trait MobileEventListener: Send + Sync {
    fn on_event(&self, event: MobileEvent);
}

/// 移动端窄平台适配器接口（Kotlin / Swift 实现，负责 Wi-Fi Direct / 热点 / 系统分享面板）。
#[uniffi::export(callback_interface)]
pub trait MobilePlatformBridge: Send + Sync {
    fn prepare_local_ip_link(&self, kind: MobileLocalLinkKind) -> MobilePreparedLocalLink;
    fn handoff_files(&self, paths: Vec<String>) -> MobileHandoffOutcome;
    fn cancel_proximity(&self);
}

struct BridgedProximityAdapter {
    caps: Mutex<Option<PlatformProximityCapabilities>>,
    bridge: Option<Box<dyn MobilePlatformBridge>>,
}

impl BridgedProximityAdapter {
    fn new(bridge: Option<Box<dyn MobilePlatformBridge>>) -> Self {
        Self {
            caps: Mutex::new(None),
            bridge,
        }
    }

    /// 仅当新能力与上次上报不同时更新并返回 `true`，避免薄壳重复上报触发事件风暴/自刷新循环。
    fn update_caps(&self, caps: PlatformProximityCapabilities) -> bool {
        let mut guard = self.caps.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.as_ref() == Some(&caps) {
            return false;
        }
        *guard = Some(caps);
        true
    }
}

impl ProximityPlatformAdapter for BridgedProximityAdapter {
    fn capabilities(&self) -> PlatformProximityCapabilities {
        self.caps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_default()
    }

    fn prepare_local_ip_link(&self, kind: LocalLinkKind) -> Result<PreparedLocalLink, String> {
        let Some(bridge) = &self.bridge else {
            return Err("platform bridge not attached".to_string());
        };
        let mobile_kind = match kind {
            LocalLinkKind::WifiDirect => MobileLocalLinkKind::WifiDirect,
            LocalLinkKind::LocalHotspot => MobileLocalLinkKind::LocalHotspot,
        };
        let res = bridge.prepare_local_ip_link(mobile_kind);
        if !res.ok {
            return Err(res
                .error_reason
                .unwrap_or_else(|| "platform failed to prepare local link".to_string()));
        }
        let bind_str = res
            .bind_addr
            .ok_or_else(|| "platform bridge returned empty bind_addr".to_string())?;
        let bind_addr: SocketAddr = bind_str
            .parse()
            .map_err(|e| format!("invalid bind_addr from platform bridge: {e}"))?;
        Ok(PreparedLocalLink {
            bind_addr,
            network_name: res.network_name,
            passphrase: res.passphrase,
            instructions_zh: res.instructions_zh,
        })
    }

    fn handoff_files(&self, paths: &[PathBuf]) -> HandoffOutcome {
        let Some(bridge) = &self.bridge else {
            return HandoffOutcome::Unsupported {
                reason: "platform bridge not attached".to_string(),
            };
        };
        let str_paths: Vec<String> = paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        bridge.handoff_files(str_paths).into()
    }

    fn cancel(&self) {
        if let Some(bridge) = &self.bridge {
            bridge.cancel_proximity();
        }
    }
}

/// 暴露给 Android Kotlin 与 iOS Swift 的唯一 AA4C 引擎句柄。
#[derive(uniffi::Object)]
pub struct MobileEngine {
    engine: Engine,
    adapter: Arc<BridgedProximityAdapter>,
    stopped: Arc<AtomicBool>,
}

impl fmt::Debug for MobileEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobileEngine")
            .field("local_addr", &self.engine.local_addr())
            .finish()
    }
}

#[uniffi::export]
impl MobileEngine {
    /// 启动内嵌 Rust 引擎并挂载平台近场适配器（通用/Android 模式，允许发布本机远程服务）。
    #[uniffi::constructor]
    pub fn start(
        data_dir: String,
        device_name: String,
        save_dir: Option<String>,
        bridge: Option<Box<dyn MobilePlatformBridge>>,
    ) -> Result<Arc<Self>, MobileError> {
        Self::start_internal(data_dir, device_name, save_dir, true, bridge)
    }

    /// 以 iOS 模式启动内嵌 Rust 引擎：显式禁用远程服务发布（只作前台发起端，S15 / 结项 #15）。
    #[uniffi::constructor]
    pub fn start_ios(
        data_dir: String,
        device_name: String,
        save_dir: Option<String>,
        bridge: Option<Box<dyn MobilePlatformBridge>>,
    ) -> Result<Arc<Self>, MobileError> {
        Self::start_internal(data_dir, device_name, save_dir, false, bridge)
    }

    /// 移动端切入后台时由薄壳调用：主动关闭前台临时本地转发隧道并发出 `lifecycle.background` 事件。
    pub fn enter_background(&self) -> u32 {
        u32::try_from(self.engine.enter_background()).unwrap_or(u32::MAX)
    }

    /// 移动端回到前台时由薄壳调用：发出 `lifecycle.foreground` 事件并触发积压队列自动重投。
    pub fn enter_foreground(&self) -> u32 {
        u32::try_from(self.engine.enter_foreground()).unwrap_or(u32::MAX)
    }

    /// 返回全部已注册命令描述的 JSON 数组（与 `aa4c commands --json` 同一份真源）。
    pub fn commands_json(&self) -> Result<String, MobileError> {
        serde_json::to_string(&self.engine.descriptors()).map_err(|e| MobileError::InvalidJson {
            detail: e.to_string(),
        })
    }

    /// 执行引擎命令注册表中的任意命令，返回结构化 JSON 字符串。
    pub fn run_command(
        &self,
        command_id: String,
        params_json: String,
        human_present: bool,
    ) -> Result<String, MobileError> {
        let params: Value = if params_json.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(&params_json).map_err(|e| MobileError::InvalidJson {
                detail: e.to_string(),
            })?
        };
        let ctx = CallerContext::ui(human_present);
        let result = self.engine.run(&ctx, &command_id, params)?;
        serde_json::to_string(&result).map_err(|e| MobileError::InvalidJson {
            detail: e.to_string(),
        })
    }

    /// 订阅引擎实时事件流（在专用后台线程中将事件回调给薄壳）。
    pub fn subscribe_events(&self, listener: Box<dyn MobileEventListener>) {
        let rx = self.engine.subscribe();
        let stopped = Arc::clone(&self.stopped);
        let _ = thread::Builder::new()
            .name("aa4c-mobile-events".to_string())
            .spawn(move || {
                for ev in rx {
                    if stopped.load(Ordering::Relaxed) {
                        break;
                    }
                    let data_json = serde_json::to_string(&ev.data).unwrap_or_else(|_| "{}".into());
                    listener.on_event(MobileEvent {
                        kind: ev.kind,
                        at_unix_ms: ev.at,
                        data_json,
                    });
                }
            });
    }

    /// 由薄壳在权限、Wi-Fi Direct 或网络状态变化时上报最新近场能力（相同快照自动去重，不重复触发事件）。
    pub fn report_proximity_capabilities(&self, caps: MobileProximityCapabilities) {
        if self.adapter.update_caps(caps.into()) {
            self.engine.notify_proximity_routes_changed();
        }
    }

    /// 返回当前引擎对外可达地址（若未探测到局域网地址则回退本地绑定地址）。
    pub fn local_addr(&self) -> Option<String> {
        self.engine
            .advertise_addr()
            .or_else(|| self.engine.local_addr())
            .map(|a| a.to_string())
    }

    /// 优雅关停引擎与事件转发线程。
    pub fn shutdown(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        self.engine.shutdown();
    }
}

impl MobileEngine {
    fn start_internal(
        data_dir: String,
        device_name: String,
        save_dir: Option<String>,
        remote_target_enabled: bool,
        bridge: Option<Box<dyn MobilePlatformBridge>>,
    ) -> Result<Arc<Self>, MobileError> {
        // 移动端真实外壳默认使用非回环监听并启用局域网组播信标发现（P0-1）；App 沙箱内无需本地 IPC 监听。
        let mut opts = EngineOptions::for_shell(PathBuf::from(data_dir))
            .with_ipc(false)
            .with_device_name(device_name)
            .with_remote_target_enabled(remote_target_enabled);
        if let Some(dir) = save_dir
            && !dir.trim().is_empty()
        {
            opts = opts.with_save_dir(PathBuf::from(dir));
        }
        let engine =
            Engine::start(opts).map_err(|e| MobileError::EngineInit { detail: e.message })?;
        let adapter = Arc::new(BridgedProximityAdapter::new(bridge));
        engine
            .set_proximity_adapter(adapter.clone())
            .map_err(|e| MobileError::EngineInit { detail: e.message })?;
        Ok(Arc::new(Self {
            engine,
            adapter,
            stopped: Arc::new(AtomicBool::new(false)),
        }))
    }
}
