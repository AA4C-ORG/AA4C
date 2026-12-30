# 手机版

Android（先）与 iOS。照片在手机上，手机是核心场景的一端。

## 技术

- **原生薄壳 + Rust 引擎**（[ADR 0001](../../../docs/adr/0001-rust-engine-native-mobile-shells.md)）：
  Android 用 Kotlin + Jetpack Compose，iOS 用 Swift + SwiftUI；引擎经 UniFFI 生成的绑定调用。
- 薄壳只做两件事：**画界面**、**接系统能力**（分享菜单、相册、通知、后台任务、权限、扫码相机、点对点网络与系统交付）。
  它只报告能力并执行 Rust 给出的计划，业务选择策略一行都不写。
- 薄壳调用的命令与桌面版完全相同；薄壳的界面状态尽量也由引擎事件驱动。

## 系统集成（决定用户体验的部分）

| 能力 | Android | iOS |
|---|---|---|
| 从别的 App 分享到 AA4C | 分享 Intent 目标 | 共享扩展（Share Extension）|
| 选照片 | Photo Picker | PHPicker |
| 相册自动上传到共享文件夹 | 前台服务 + WorkManager | 后台任务（BGProcessingTask）+ 「打开 App 时补传」|
| 局域网发现 | 需持有 MulticastLock | 需「本地网络」权限说明 |
| 无共同路由器时建立本地 IP | Wi-Fi Direct / 临时热点（运行时探测）| Network framework 点对点 Wi-Fi / Wi-Fi Aware（按系统与硬件能力）|
| 系统直传 | 调起系统分享面板（含 Quick Share、蓝牙发送）；不可用就隐藏 | 调起系统分享面板（含 AirDrop）；不可用就隐藏 |
| 收到请求 | 通知（带接收/拒绝按钮）| 通知；App 在后台时接收受系统限制 ⚠ |
| 扫码 | 相机扫码（加入设备、加联系人、扫码收发）| 同 |
| 远程访问 | 前台服务持有 `127.0.0.1` 端口作发起端；也可作目标 | 只在前台作发起端，不作目标 |
| 打开邀请链接 / 一次性发送链接 | App Links（`https://aa4c.com/i/`、`/s/`）+「粘贴链接」入口 | Universal Links +「粘贴链接」入口 |

微信等内置浏览器通常唤不起 App，所以「粘贴链接」不是备用功能，而是主路径之一；读剪贴板要由用户点「粘贴」触发，不静默读取。

这些能力由 Kotlin / Swift 薄壳接系统 API，但路线选择、文件授权、大小预算和状态机仍在 Rust。蓝牙、Wi-Fi Direct 等
不能按平台名称硬编码为「必定可用」，必须向引擎报告运行时能力与不支持原因。

## iOS 后台接收与生命周期定案（结项 #15）

iOS 不允许普通应用在后台长期驻留监听端口；AA4C 恪守「无账号、无官方服务器」原则，**不引入 APNs 推送服务器**。正式策略分为三层配合：

1. **发送方排队 + 上线自动重投（Rust 引擎内核）**：
   - 桌面版、Android、CLI 等发送方可通过 `send.queue`（及 `send.queue.list` / `send.queue.flush` / `send.queue.cancel`）将面向「我的设备」或「联系人」的待发文件/文字排入本地队列；陌生人不允许静默排队。
   - 当 iPhone 从口袋拿出并打开 AA4C（发出本地信标或恢复经中转站可达）时，发送方引擎在检测到对端在线后自动触发重投（或由用户点一次立即重试），文件完整落地并校验 BLAKE3。
2. **iOS 前台完整接收 + 退后台短时收尾**：
   - App 在前台时完整运行 QUIC 监听、近场发现、扫码收发页、空间同步与远程访问发起端。
   - App 切入后台时，iOS 薄壳通过 `UIApplication.beginBackgroundTask` 尽量收尾已在途的传输，同时通知引擎 `enter_background()` 释放前台临时本地转发端口；界面与状态提示始终如实告知「**打开 AA4C 即可接收新文件**」，绝不伪造后台常驻。
   - 相册自动上传通过 `BGProcessingTask`（iOS）/ `WorkManager`（Android）+ 「回到前台时立即补传」双轨执行，并严格读取 Rust 引擎 `folders.sync` 返回的分层 `delivery_status`（`idle` / `confirmed` / `waiting_peer` / `partial` / `rejected`）：仅当全部活跃空间处于 `idle` 或已在目标设备经 BLAKE3 校验确认（`confirmed`）时才视为完成；目标离线或部分未确认时退避重试并向用户如实展示未确认项，绝不把本地调度或导入成功误报为备份完成。
3. **iOS 远程访问边界**：
   - iOS 引擎启动时显式关闭远程服务发布（`remote_target_enabled = false`），`services.publish` 明确返回 `unsupported`，只在前台作为发起端打开 `127.0.0.1:<port>` 转发供 SSH / SubnetDesk 客户端使用。

## Android 实现注意事项

- 局域网发现需在前台服务生命周期内正确获取与释放 `WifiManager.MulticastLock`；
- 构建环境需固定 `compileSdk` 与 NDK/build-tools 版本，在代理网络下下载依赖与 SDK 须开启重试与校验。

## 交付状态

- **统一 FFI（`ffi/aa4c-mobile`）**：基于 `uniffi 0.29` 暴露极窄的 `MobileEngine` / `MobileEventListener` / `MobilePlatformBridge`，Android 与 iOS 共用同一份 Rust 引擎契约。
- **Android 薄壳（`apps/aa4c-android`，S13）**：Kotlin + Jetpack Compose 四页主界面、`Aa4cEngineService`（持有 `MulticastLock` 与通知栏确认）、`AndroidProximityBridge`、`CameraUploadWorker`，已实测 NDK 27 ARM64 `.so` 与自动生成 Kotlin 绑定。
- **iOS 薄壳（`apps/aa4c-ios`，S15）**：Swift + SwiftUI 四页主界面、`ShareExtension` 共享扩展、`IosProximityBridge`（`Network.framework` 实时探测 + `UIActivityViewController` / AirDrop 交付）、`CameraUploadScheduler`（`BGProcessingTask` + 前台补传）与前台远程访问发起端，已实测自动生成 Swift 绑定与本机 Swift 编译联调。
