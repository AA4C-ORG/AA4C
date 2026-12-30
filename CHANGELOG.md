# 更新日志（Changelog）

本文件记录 AA4C 的重要版本变更。版本号遵循语义化版本（SemVer）；`v0.0.x` 系列为早期开发者预览版。

## [v0.0.3] - 2026-12-29（预览版）

完成路线图**阶段三收官模块**：**S13（近场平台适配器 + 统一移动端 UniFFI + Android Kotlin/Compose 薄壳）**与 **S15（结项 #15 iOS 后台接收、发送排队自动重投 + iOS SwiftUI 原生薄壳）**。至此阶段一至阶段三（S0–S16）全部核心模块均已落地并合入 `main`。

### 新增功能

- **近场交付窄平台适配与统一移动端 FFI（S13，`aa4c-engine` + `ffi/aa4c-mobile`，[ADR 0001](docs/adr/0001-rust-engine-native-mobile-shells.md)）**
  - 定义窄平台接缝 `ProximityPlatformAdapter` / `PlatformProximityCapabilities` / `PreparedLocalLink` / `HandoffOutcome`，补齐 `proximity.send`（拒绝 `"auto"`，严禁从加密 `aa4c_direct` 静默降级，路径在执行前消失返回 `unsupported`，支持无路由器 Wi-Fi Direct / 临时热点建链后复用 Web drop 扫码收发页）与 `proximity.handoff`（静态标记 `human_step = true`，MCP 返回 `needs_human`，只报告 `submitted` + `delivered_verified: false`）。
  - 产出五平台（Android / iOS / macOS / Windows / Linux）近场能力矩阵与权限边界（[proximity.md](book/src/network/proximity.md)）。
  - 在 L5 隔离层 `ffi/aa4c-mobile` 引入 `uniffi 0.29` 与内置 `uniffi-bindgen`，向 Android 与 iOS 暴露统一的 `MobileEngine`、`MobileEventListener` 与 `MobilePlatformBridge`，不进入 L0–L4，不影响无界面版依赖预算。
- **Android 原生薄壳（S13，`apps/aa4c-android` + `scripts/build-android-ffi.sh`）**
  - 交付 Kotlin + Jetpack Compose 四页主界面、`Aa4cEngineService`（持有 `WifiManager.MulticastLock` 与带「接收/拒绝」按钮的系统通知）、`AndroidProximityBridge`（运行时探测局域网/Wi-Fi Direct/系统分享面板，调起 Quick Share / 蓝牙）、`CameraUploadWorker`（`WorkManager` 周期相册补传）、系统分享菜单目标、`Photo Picker`、`App Links` 与主动点「粘贴链接」。
  - 实测使用 Android NDK 27 交叉编译 `aarch64-linux-android` release `libaa4c_mobile.so` 并自动生成 Kotlin 绑定。
- **结项 #15：零推送服务器的发送排队自动重投与 iOS 前台生命周期（S15，`aa4c-engine` + `ffi/aa4c-mobile`）**
  - 恪守无官方服务器原则（不引入 APNs）：新增 `send.queue`、`send.queue.list`、`send.queue.flush`、`send.queue.cancel` 四条命令，仅允许面向「我的设备」与「已知联系人」排队（拒绝陌生人静默排队）；当接收端上线（如 iPhone 打开 AA4C）或发端回到前台时自动唤醒重投。
  - `EngineOptions::with_remote_target_enabled(false)` 与 `MobileEngine::start_ios` 在命令层与入站 `TunnelOpen` 层双重禁用远程服务发布（`services.publish` 返回 `unsupported`），确保 iOS 仅在前台作远程访问发起端；新增 `enter_background()`（切后台主动关闭临时 `127.0.0.1` 转发隧道并发出 `lifecycle.background`）与 `enter_foreground()`（发出 `lifecycle.foreground` 并重投积压队列）。
- **iOS 原生薄壳与共享扩展（S15，`apps/aa4c-ios` + `scripts/build-ios-ffi.sh`）**
  - 交付 Swift 6 + SwiftUI 四页主界面、`AA4CShareExtension` 系统共享扩展、`IosProximityBridge`（`Network.framework` `NWPathMonitor` 实时探测 + `UIActivityViewController` / AirDrop 交付）、`PHPicker` 选图、`AVCaptureSession` 相机扫码、`BGProcessingTask` 相册补传、Universal Links、主动点「粘贴链接」与前台远程访问发起端。
  - 实测自动生成 `aa4c_mobile.swift` 绑定、Swift 6 编译链接并跑通 Swift→UniFFI→Rust 端到端冒烟，并通过 iOS 16 Simulator SDK `-swift-version 6 -warnings-as-errors` 全量类型检查。

### 工程与质量指标

- `aa4c` 无界面版运行时外部依赖：**91 / 130** 个唯一 crate（S13 + S15 零新增无界面版外部依赖）
- 注册表命令：**69 条**内置命令 + 动态 `plugin.<id>.<name>` 命令，全量通过 `panic_hunt` 与 `xtask commands`
- 自动化测试：**91 项全绿**（含近场假适配器、离线发送排队自动重投、iOS 前台远程发起端/退后台断隧道、UniFFI Android/iOS 集成测试与本机 Swift 6 实编译冒烟）

### 已知限制（迈向 v1.0 剩余事项）

- 移动端与桌面/NAS 的跨平台真机互传联调、应用商店签名打包与国内应用商店备案调研（[open-questions.md #17](book/src/open-questions.md)）待真机验收阶段推进；联系人远程协助（#21）规划在 `v1.0` 之后。

---

## [v0.0.2] - 2026-12-28（预览版）

落地路线图阶段三核心后端、桌面联动与交付能力：**S11 扫码收发页**、**S12 中转站极窄 TLS/TCP 回退**、**S14 共享空间与常开设备备份**、**S16 `wasmi` Wasm 插件沙箱与容器化交付**。

### 新增功能

- **扫码收发页 Web drop（S11，`aa4c-files` + `aa4c-engine`，[ADR 0001](docs/adr/0001-rust-engine-native-mobile-shells.md)）**
  - 结项待定问题 #16：维持纯 HTML 零 JavaScript，叠加 256 位随机口令路径、10 分钟自动超时、强 `Content-Security-Policy` 禁脚本响应头与明文局域网提醒。
  - 零新增依赖纯 Rust HTTP/1.1 临时服务：支持 UTF-8 `filename*` 流式下载与 `multipart/form-data` 上传（413 超限保护 + RFC 9112 半关闭防 RST、文件名净化、`.aa4c-webdrop-*.part` 暂存、人工确认入收件箱）。
  - 新增 `proximity.routes`、`webdrop.start`（`trust` 级）、`webdrop.list`、`webdrop.stop` 命令，并接入桌面端收件箱确认。
- **中转站极窄 TLS 1.3 over TCP 回退（S12，`aa4c-net` + `aa4c-engine`，[ADR 0022](docs/adr/0022-narrow-tcp-fallback-for-relay-only.md)）**
  - 零新增依赖复用 `rustls 0.23` TLS 1.3 + RFC 7250 Ed25519 原始公钥双向认证（ALPN `aa4c-relay-tcp/1`）；直连仍只走 QUIC，仅作封 UDP 网络下连向自建中转站的最后一档回退（`ConnectionTier::RelayedTcp` / 「经中转站（TCP 回退，较慢）」）。
  - 两端设备依然终止完整端到端 QUIC，中转站零明文；与 UDP 中转共享授权、限额与 circuit 表，支持 TCP↔TCP 与 TCP↔UDP 互通，单连接出站队列硬上限 64 帧拥塞丢包、明文缓冲上限 256 KiB。
  - `relay.status` 暴露 `tcp_fallback_addr`，`relay.use` 支持 UDP 不可达自动回退 TLS/TCP 登记；经 `netsim` `UdpBlocked` 场景实测跑通文件传输与 SSH 转发。
- **共享空间、签名成员链与常开设备备份（S14，`aa4c-id` + `aa4c-state` + `aa4c-files` + `aa4c-engine` + `aa4c-desktop`）**
  - 结项待定问题 #11 / #12 并关闭 [ADR 0006](docs/adr/0006-redb-not-sqlite.md) 全部验证条件：`redb` 百万级 `folder_index` 压测实测 5.64s 写入 1,000,000 条（177k 条/s）、4.22 µs 点查、85.9 ms 千文件目录前缀扫描、`compact()` 1.58s 回收 87.4% 空间。
  - 单所有者空间成员签名链（`SpaceRole`: `Owner` / `Editor` / `Viewer`，防离线双所有者分叉，支持主设备签发与显式移交所有权）；状态库升级至 Schema `v2`（自动备份 `v1` 旧库）；线路新增 `space.invite` / `space.index` / `space.fetch` 与 `PeerRelation::SpaceMember`。
  - 每台设备可按共享文件夹独立选择 `full`（完整副本）或 `on_demand`（按需取回）；删除同步进入各设备「AA4C 回收站」（`.aa4c-trash/` 保留 30 天）；并发编辑冲突保留两份（`文件名（<成员名>的版本）`）；`Viewer` 只读修改绝不上传；支持相机相册自动增量上传与 `devices.run` 远程管理常开 NAS；`relay.social.set` 支持按空间开放社交中转。
  - 新增 13 条空间/共享文件夹命令（`spaces.*` / `folders.*`），桌面端「空间」页正式接入真实引擎命令（46 项桌面动作 100% 映射核验）。
- **Wasm 插件沙箱、Docker 中转站与静态站（S16，`aa4c-plugins` + `aa4c-engine` + `apps/aa4c`，[ADR 0008](docs/adr/0008-wasm-plugins-not-lua.md) / [ADR 0012](docs/adr/0012-aa4c-com-static-only.md)）**
  - 固定引入纯 Rust `wasmi 2.0.6`（`portable-dispatch` + `validate`，无 JIT、无 C 代码、全平台含 iOS 可用）：零宿主导入、单次调用全新实例、fuel 指令预算、16 MiB 线性内存上限、墙钟超时与 `catch_unwind` panic 兜底。
  - 落地 ABI v1 导出校验与声明式意图执行（`move_to` / `tag` / `notify`，禁止通用意图调任意命令）；新增 `plugin.list`、`plugin.install`（`trust`）、`plugin.remove`（`trust`），安装后自动注册 `plugin.<id>.<name>` 到统一命令注册表与 MCP，并在收文件时触发 `on_receive` 钩子；8 类恶意插件与「归档规则」示例端到端测试全绿。
  - 新增 `aa4c up --relay`、多阶段非 root `Dockerfile` / `docker-compose.relay.yml` 一键常开中转站与纯静态 `website/` 落地页（`/`、`/download/`、`/i/`、`/s/`、`/privacy/`、`/security/`）。

### 工程与质量指标

- `aa4c` 无界面版运行时外部依赖：**91 / 130** 个唯一 crate（`wasmi 2.0.6` 仅增 7 个纯 Rust crate，零 C 代码）
- 注册表命令：**63 条**内置命令 + 动态 `plugin.<id>.<name>` 命令，全量通过 `panic_hunt` 与 `xtask commands`
- 自动化测试：**85 项全绿** + 1 项 100 万条 `redb` release 压测通过

### 已知限制（阶段三剩余项）

- 尚未交付 Android Kotlin 原生薄壳与近场平台能力适配（S13）及 iOS SwiftUI 原生薄壳（S15）；国内应用商店上架待 #17 备案调研与移动端薄壳完成后统一推进。

---

## [v0.0.1] - 2026-12-28（早期预览版）

完成路线图**阶段一（S1–S7）**与**阶段二（S8–S10）**全部模块，交付可运行的纯 Rust 引擎、无界面版 `aa4c`（CLI / MCP / 自建中转站 / 远程访问）与 `egui` 桌面版外壳。

### 新增功能

- **身份与多主设备信任核心（S1，`aa4c-id`，[ADR 0021](docs/adr/0021-primary-devices-and-two-step-trust.md)）**
  - 身份根密钥、主设备清单链（`PrimaryEpoch`）、主设备/普通设备分层证书、多主设备 2-of-N 二次验证联签、设备吊销、核对码（6 位数字 + 6 符号）与 Crockford Base32 离线恢复码导出（`me.recovery.export`）。
- **线路协议编解码（S2，`aa4c-wire`，[ADR 0007](docs/adr/0007-json-control-messages.md)）**
  - 4 字节大端长度前缀 JSON 帧（单帧上限 1 MiB、JSON 嵌套深度上限 32）、版本与特性协商、4 MiB 续传对齐、严格相对路径净化（拒绝路径穿越、Windows 保留设备名、控制字符与双向控制符）。
- **本地持久化与句柄级文件沙箱（S3，`aa4c-state`，[ADR 0006](docs/adr/0006-redb-not-sqlite.md) / [ADR 0020](docs/adr/0020-cap-std-for-granted-roots.md)）**
  - `redb` 单写者事务库（核心信任表强持久化 `Durability::Immediate`、升级前自动释放锁并备份旧库、删除联系人时擦除发现密钥）、`config.toml` 原子读写、0600 零覆写密钥文件存储、`cap-std` `GrantedRoot` 预打开目录句柄沙箱（拒绝对根内外符号链接与目录改名替换）。
- **私密发现与原始公钥 QUIC（S4，`aa4c-net`，[ADR 0005](docs/adr/0005-raw-public-keys.md) / [ADR 0015](docs/adr/0015-private-nearby-discovery.md)）**
  - 复用 `DeviceKey` 的 TLS 1.3 RFC 7250 原始公钥双向认证 QUIC（ALPN `aa4c/1`、60s 空闲超时、15s 保活、双栈监听）、`Hello` 设备证书链验签与显式关系判定（`MyDevice` / `Contact` / `Stranger`）、默认零稳定字节泄漏的加密组播信标。
- **文件、文件夹与内联文字传输（S5，`aa4c-files`）**
  - 真实 QUIC 多文件/文件夹/内联文字收发、`.aa4c-part` 4 MiB 断点续传、BLAKE3 流式完整性校验与失败重传、`send.done` 半关闭收尾、显式取消清理残件、`InboxGate` 自动接收与拒绝后 10 分钟冷却。
- **引擎命令注册表、CLI、跨设备调用与 MCP 服务（S6–S7，`aa4c-engine` + `apps/aa4c`，[ADR 0011](docs/adr/0011-trust-changes-are-human-only.md) / [ADR 0018](docs/adr/0018-agents-act-directly-across-my-devices.md)）**
  - 统一命令注册表（43 条命令、`aa4c commands --json` 完整 Schema 发现）与固定 CLI 退出码（0/1/2/3/4/5）。
  - 跨设备 `devices.run`（`cmd.call` / `cmd.result`，对端自动重建受限上下文）。
  - 零新增依赖的标准 JSON-RPC 2.0 over stdio MCP 服务（`aa4c mcp`），自动隐藏全部 `trust` 级命令，提供 3 个只读资源并强制执行句柄级根目录、目标与字节预算策略。
- **跨网连接阶梯、自建 UDP 中转站、`netsim` 与一次性链接（S8，[ADR 0010](docs/adr/0010-self-hosted-relays-only.md)）**
  - 6 档连接阶梯（`Lan` / `PublicV6` / `PublicV4` / `PortMapped` / `Punched` / `Relayed`）并发竞速、假后端 UPnP 两道闸接口、4 类清晰中文失败诊断与建议、地址缓存 7 天 TTL 与连续失败 3 次失效。
  - `RelayServer` 控制面授权（我的设备 / 独立配额社交中转 / 仅绑定担保设备的一次性链接担保）+ 不可靠 UDP 数据面转发（不终止端到端 QUIC，中转站只看到密文；吊销与断连立即生效）；内置 `NetSim` 跨网/NAT 模拟台。
  - 远程邀请链接（`https://aa4c.com/i/#...`，`contacts.invite.*`）与一次性发送链接（`https://aa4c.com/s/#...`，`share.*`，仅存口令哈希、不建立联系人）。
- **远程访问服务转发（S9，[ADR 0017](docs/adr/0017-remote-access-by-service-forwarding.md)）**
  - `services.publish` / `unpublish`、`tunnel.open` / `close`（仅监听 `127.0.0.1`）、`aa4c connect`（SSH `ProxyCommand`）、`aa4c ssh-config`、转发审计与设备吊销/服务下线毫秒级强断。
- **桌面版外壳（S10，`apps/aa4c-desktop`，[ADR 0023](docs/adr/0023-egui-for-desktop-shell.md)）**
  - 基于 `egui` / `eframe 0.33.3` 的四页主界面（首页、收到的、空间、设置）、跨平台系统 CJK 字体自动回落、文件拖放、关闭最小化常驻、SSH/远程桌面快捷入口。
  - 38 项桌面动作 100% 映射到引擎命令注册表；内置零 GPU 纯 Rust 离屏 PNG 渲染器（`aa4c-desktop --screenshot <dir>`）与 `egui_kittest` 自动化交互测试。

### 工程与质量指标

- `aa4c` 无界面版运行时外部依赖：**84 / 130** 个唯一 crate（`cargo xtask deps`）
- 严格分层守卫：`egui` / `eframe` 仅存在于 L5 `apps/aa4c-desktop`（`cargo xtask layers`）
- 零 `unsafe`（仅隔离的 FFI crate 例外）、非测试代码零 `unwrap`/`expect`/`panic!`/`indexing_slicing`
- 自动化测试：**72 项全绿**（含多设备局域网、跨网中转、`netsim`、远程访问、MCP stdio 与桌面 UI 交互/离屏测试）

### 已知限制（阶段三待交付）

- 尚未包含局域网扫码收发页（S11）、封 UDP 环境的中转站极窄 TLS/TCP 回退（S12，[ADR 0022](docs/adr/0022-narrow-tcp-fallback-for-relay-only.md)）、Android/iOS 原生薄壳（S13/S15）、共享空间文件夹同步（S14）与 Wasm 插件运行时（S16）。
- 当前版本为早期预览版，命令行参数、内部状态存储与线路细节在 `v1.0` 前仍可能调整。
