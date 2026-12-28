//! 近场交付平台接缝（book/src/network/proximity.md / S13）。
//!
//! 约束：
//! - 平台薄壳（Android Kotlin / iOS Swift / 桌面）只提供窄能力报告与系统调用；
//! - 路线选择、文件授权、大小检查、安全语义与结果分类一律留在 Rust 引擎；
//! - 绝不根据设备名称或系统版本字符串猜测无线能力，必须以运行时探测为准。

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// 平台薄壳在运行时实时探测到的近场交付能力快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformProximityCapabilities {
    /// 当前是否处于可用的共同局域网/本地 IP 链路。
    pub lan_available: bool,
    /// 当前是否支持创建 Wi-Fi Direct 本地 IP 组（如 Android `WifiP2pManager`）。
    pub wifi_direct_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_direct_reason: Option<String>,
    /// 当前是否支持开启临时本地热点（如 Android LocalOnlyHotspot）。
    pub local_hotspot_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_hotspot_reason: Option<String>,
    /// 当前是否支持调起操作系统分享/近场面板（如 Quick Share / AirDrop / 蓝牙发送）。
    pub system_handoff_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_handoff_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_handoff_reason: Option<String>,
}

impl Default for PlatformProximityCapabilities {
    fn default() -> Self {
        Self {
            lan_available: true,
            wifi_direct_available: false,
            wifi_direct_reason: Some("当前运行环境未挂载无路由器 Wi-Fi Direct 适配器".to_string()),
            local_hotspot_available: false,
            local_hotspot_reason: Some("当前运行环境未挂载临时本地热点适配器".to_string()),
            system_handoff_available: false,
            system_handoff_label: None,
            system_handoff_reason: Some(
                "当前无界面引擎未挂载系统分享面板适配器（由移动端或系统外壳提供）".to_string(),
            ),
        }
    }
}

/// 无路由器本地 IP 建链类型（仅负责建立可互访 IP，上层仍复用 QUIC 或扫码收发 HTTP）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalLinkKind {
    WifiDirect,
    LocalHotspot,
}

/// 平台建链成功后返回给引擎的本地 IP 绑定信息与接收方加入指引。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedLocalLink {
    pub bind_addr: SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    pub instructions_zh: String,
}

/// 平台系统直传（分享面板）执行结果：绝不伪造系统未提供的「对方已收到」保证。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HandoffOutcome {
    /// 已成功交给操作系统分享/近场选择器，最终结果以系统为准。
    Submitted { detail: String },
    /// 用户在系统选择器中主动取消。
    Cancelled,
    /// 缺少系统权限（如附近设备/存储/蓝牙权限被拒）。
    PermissionDenied { reason: String },
    /// 当前平台或运行态不支持系统直传。
    Unsupported { reason: String },
    /// 调起系统交付失败。
    Failed { reason: String },
}

/// 窄平台适配器接缝：由 Android Kotlin（经 UniFFI）、iOS Swift 或桌面外壳实现。
pub trait ProximityPlatformAdapter: Send + Sync {
    fn capabilities(&self) -> PlatformProximityCapabilities;

    fn prepare_local_ip_link(&self, kind: LocalLinkKind) -> Result<PreparedLocalLink, String>;

    fn handoff_files(&self, paths: &[PathBuf]) -> HandoffOutcome;

    fn cancel(&self);
}

/// 默认无界面平台适配器：只报告局域网能力，不谎报不存在的无线或系统交付能力。
#[derive(Debug, Default)]
pub struct DefaultHeadlessProximityAdapter;

impl ProximityPlatformAdapter for DefaultHeadlessProximityAdapter {
    fn capabilities(&self) -> PlatformProximityCapabilities {
        PlatformProximityCapabilities::default()
    }

    fn prepare_local_ip_link(&self, kind: LocalLinkKind) -> Result<PreparedLocalLink, String> {
        let label = match kind {
            LocalLinkKind::WifiDirect => "Wi-Fi Direct",
            LocalLinkKind::LocalHotspot => "临时本地热点",
        };
        Err(format!("当前无界面环境不支持建立 {label} 本地链路"))
    }

    fn handoff_files(&self, _paths: &[PathBuf]) -> HandoffOutcome {
        HandoffOutcome::Unsupported {
            reason: "当前无界面环境没有系统分享面板".to_string(),
        }
    }

    fn cancel(&self) {}
}

impl fmt::Debug for dyn ProximityPlatformAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProximityPlatformAdapter")
            .field("capabilities", &self.capabilities())
            .finish()
    }
}
