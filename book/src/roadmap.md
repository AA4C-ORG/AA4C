# 路线图

按**小步可验证模块 + 真实用户场景**切分推进。核心原则：

1. **每一步都能看到可运行结果**，并有自动化测试守住接缝，不长期停留在空壳或未集成的实验上。
2. **先打实纯 Rust 内核与无界面闭环，再叠外壳与高复杂度扩展**：平台依赖重、实验成本高、测试环境复杂的项（桌面 UI 选型、中转站 TCP 回退、Android/iOS、分布式文件夹同步、Wasm 插件）按依赖关系放到对应前置阶段开工前验证，不阻塞核心内核落地。

## 已完成地基（S0）

- 仓库骨架与门禁：本书、`AGENTS.md`、`GLOSSARY.md`、ADR；Cargo 工作区与 11 个分层 crate 骨架、`[workspace.lints]`、`xtask layers/deps`、三平台 CI（Linux / macOS / Windows + mdBook）。
- 核心技术验证：原始公钥 QUIC（[ADR 0005](../../docs/adr/0005-raw-public-keys.md)，三平台 CI 通过）与默认隐私信标（[ADR 0015](../../docs/adr/0015-private-nearby-discovery.md)）。
- 命令注册表骨架：`aa4c-types`、`aa4c-engine`（`CallerContext`、事件流、4 个骨架命令）、`aa4c commands --json`、`registry` / `panic_hunt` / `policy_hunt`。
- 基础决定：Apache-2.0 许可证（[ADR 0019](../../docs/adr/0019-apache-2-license.md)）、redb（[ADR 0006](../../docs/adr/0006-redb-not-sqlite.md)）、cap-std（[ADR 0020](../../docs/adr/0020-cap-std-for-granted-roots.md)）、主设备分层与二次验证（[ADR 0021](../../docs/adr/0021-primary-devices-and-two-step-trust.md)）、中转站极窄 TLS/TCP 回退预留（[ADR 0022](../../docs/adr/0022-narrow-tcp-fallback-for-relay-only.md)）。

## 阶段一：纯 Rust 内核与 CLI / MCP 闭环（S1–S7，已完成 · `v0.0.1`）

每一步都是纯 Rust、可独立运行自动化测试的模块，不依赖手机 SDK、GUI 框架或真实路由器。

| 步骤 | 模块与内容 | 可见结果与完成标准 |
|---|---|---|
| **S1 身份与信任核心** | `aa4c-id`：身份根、主设备清单（`PrimaryEpoch`）、主设备/普通设备证书、多主设备 2-of-N 二次验证、吊销、核对码、确定性二进制签名布局（[ADR 0021](../../docs/adr/0021-primary-devices-and-two-step-trust.md)）| 纯计算单元测试全绿；覆盖「单设备上手」「普通设备失窃无权签发/吊销」「2 台主设备下失窃 1 台无法独自吊销其他主设备」「身份根强制吊销」与畸形字节拒绝 |
| **S2 线路协议编解码** | `aa4c-wire`：4 字节长度前缀 JSON 帧、版本协商、`hello` / `send.*` / `file.*` / `cancel` / `tunnel.*` / `cmd.*` 消息编解码与上限检查 | 往返测试 + 敌意畸形/超限帧拒绝测试全绿 |
| **S3 本地状态与沙箱文件根** | `aa4c-state`（`redb` 核心表强持久化、强杀恢复、升级备份、`config.toml` 原子读写、密钥与发现密钥擦除）+ `cap-std` 封装 `GrantedRoot` 并对齐命令路径契约（[ADR 0006](../../docs/adr/0006-redb-not-sqlite.md)、[ADR 0020](../../docs/adr/0020-cap-std-for-granted-roots.md)）| 三平台 CI 跑通 `cap-std` 越权/符号链接/Windows 设备名测试；`redb` 强杀恢复与删除联系人擦除发现密钥测试全绿 |
| **S4 本地发现与 QUIC 收口** | `aa4c-net`：将 `experiments/raw-quic` 与 `experiments/beacon` 收口为生产模块并删除实验目录；补齐 `hello` 证书链验签、关系判定、双栈监听与优雅关停 | 进程内多设备回环自动发现并建立双向认证 QUIC 连接，关停无端口/线程泄漏 |
| **S5 文件与文字传输** | `aa4c-files`：文件/文件夹/文字发送与接收、路径净化、BLAKE3 流式校验、`.aa4c-part` 4 MiB 续传、`send.done` 半关闭收尾、显式取消与拒绝冷却 | 进程内测试覆盖自动接收、确认、拒绝、冷却、断线续传、取消清理 |
| **S6 引擎异步编排与局域网互传** | `aa4c-engine` + `apps/aa4c`：异步运行时与统一关停、打通纵向切片 `nearby.list` → `send.files` → `inbox.accept` → `transfer.done`；补齐 `xtask commands/docs/skills` | 两台真机经 `aa4c` 局域网互传文件、文件夹与文字；多设备测试台全绿 |
| **S7 我的设备、联系人与 MCP** | `aa4c-engine` + `apps/aa4c`：加入我的设备（普通设备 / 主设备）、当面加联系人、多主设备二次验证命令、`aa4c mcp`、跨设备 `devices.run`（[ADR 0018](../../docs/adr/0018-agents-act-directly-across-my-devices.md)）| AI agent 经 MCP 把文件发到我的另一台设备并在对端触发处理；越权目标、越界路径、超字节预算与 trust 越权全被拒 |

## 阶段二：跨网连接、远程访问与桌面版（S8–S10，已完成 · `v0.0.1`）

> 桌面版 UI 框架已由 [ADR 0023](../../docs/adr/0023-egui-for-desktop-shell.md) 定案为 `egui` / `eframe`。阶段一与阶段二成果共同构成首个早期预览版 **`v0.0.1`**（72 项自动化测试、43 条命令、`aa4c` 84/130 外部 crate 预算，详见 [CHANGELOG.md](../../CHANGELOG.md)）。

| 步骤 | 模块与内容 | 可见结果与完成标准 |
|---|---|---|
| **S8 跨网连接阶梯与 UDP 中转站** | 公网 IPv6 / IPv4、假后端 UPnP、打洞、自建中转站（UDP 汇合与 circuit 转发、社交中转、链接担保）、邀请链接、一次性发送链接、`netsim` 模拟台 | `netsim` 下「家 / 单位 / 手机」与「双方对称 NAT」场景全绿；真机跨网互传成功；离线/过期/不可达全部给出真实原因 |
| **S9 远程访问（服务转发）** | `services.publish`、`tunnel.open`、`aa4c connect`（`ssh ProxyCommand`）、`aa4c ssh-config`（[ADR 0017](../../docs/adr/0017-remote-access-by-service-forwarding.md)）| 跨网 `ssh nas` 与 SubnetDesk 本地端口转发在直连/打洞/中转档位跑通；被吊销设备立即断连 |
| **S10 桌面版外壳** | `apps/aa4c-desktop`：开工前完成 egui vs Slint 最小原型对比定案（[open-questions.md #14](open-questions.md)）；交付四页主界面、托盘、拖放、系统通知 | 三平台桌面版真机可日常使用；离屏截图走查通过；界面动作 100% 映射到 `aa4c commands` |

## 阶段三：免安装、TCP 回退、移动端与高复杂度扩展（S11–S16）

以下每一项均边界独立，按需推进，不拖慢核心可用版本。

| 步骤 | 内容 | 开工前验证与完成标准 |
|---|---|---|
| **S11 扫码收发页（Web drop）**（已完成）| 局域网临时零 JS 纯 HTML 网页收发（256 位随机口令、10 分钟超时、强 CSP、413 限额与人工确认入收件箱）| 零新增外部依赖；命令注册表与端到端下载/上传/超限/确认测试全绿（iOS Safari、Android Chrome、微信内置浏览器纯 HTML 兼容）|
| **S12 中转站 TLS/TCP 回退**（已完成）| 仅为中转站增加极窄的 TLS 1.3 over TCP 回退通道（[ADR 0022](../../docs/adr/0022-narrow-tcp-fallback-for-relay-only.md)）| 零新增外部依赖；`netsim` 屏蔽全部 UDP 时经 TLS/TCP 回退完成端到端 QUIC 文件传输与 SSH 转发，中转站抓包零明文，64 帧有界队列丢包测试全绿 |
| **S13 Android 与近场交付**（已完成内核、UniFFI 与薄壳）| 已产出五平台近场能力矩阵与假适配器全场景测试（[proximity.md](network/proximity.md)）；补齐 `proximity.routes`/`proximity.send`/`proximity.handoff` 命令与窄平台接缝；交付 `ffi/aa4c-mobile` UniFFI 0.29 统一绑定（已实测 Android NDK 27 `aarch64-linux-android` 交叉编译 `libaa4c_mobile.so` 与自动生成 Kotlin 绑定）及 `apps/aa4c-android`（Kotlin + Jetpack Compose 四页薄壳、系统分享菜单、Photo Picker、`MulticastLock` 前台服务、Wi-Fi Direct 建链、系统直传与 `WorkManager` 相册备份）| 假平台适配器全场景测试与 `aa4c-mobile` FFI 集成测试全绿；Android ARM64 `.so` 实编译与 Kotlin 绑定生成通过（后续真机互传联调纳入真机验收清单）|
| **S14 共享空间与常开设备备份**（已完成）| 已完成 `redb` 百万级 `folder_index` 压测（5.64s 写入 100 万条、`compact()` 1.58s 回收 87.4%，[ADR 0006](../../docs/adr/0006-redb-not-sqlite.md) 全部条件通过）并结项 #11/#12；交付单所有者空间成员签名链、共享文件夹 `full`/`on_demand` 同步、30 天回收站、冲突保留两份、只读拦截、相册自动上传、远程管理 NAS 与桌面空间页接入 | 零新增外部依赖；「一家三口 + 常开 NAS」全流程端到端测试（含 `devices.run` 远程管理、按需取回、冲突副本、回收站、只读保护与移除成员拒绝）及桌面动作映射全绿 |
| **S15 iOS 版**（已完成内核、Swift 绑定实测与薄壳）| 结项 #15（零推送服务器：引擎新增 `send.queue` / `send.queue.list` / `send.queue.flush` / `send.queue.cancel` 与上线自动重投；iOS 引擎显式关闭远程服务发布 `remote_target_enabled = false`，切入后台自动关闭临时本地转发端口并发出诚实生命周期事件）；`ffi/aa4c-mobile` 新增 `MobileEngine::start_ios`、`enter_background`/`enter_foreground`；交付 `apps/aa4c-ios`（Swift 6 + SwiftUI 四页薄壳、`ShareExtension`、`IosProximityBridge`（`Network.framework` 实时探测 + `UIActivityViewController` / AirDrop）、`PHPicker`、`BGProcessingTask` 相册补传、相机扫码与前台远程访问发起端）及 `scripts/build-ios-ffi.sh` | 引擎端到端测试（离线排队→iPhone 上线自动送达、iOS 拒绝 `services.publish`、前台 `tunnel.open` 与切后台断隧道）、UniFFI 自动生成 `aa4c_mobile.swift`、Swift 6 实编译与 Swift→UniFFI→Rust 端到端冒烟测试全绿（后续真机互传联调纳入真机验收清单）|
| **S16 Wasm 插件与容器化交付**（核心已完成）| `aa4c-plugins`（`wasmi 2.0.6` `portable-dispatch` 零导入沙箱、ABI v1、归档规则示例与 8 类恶意插件回归）、`plugin.list/install/remove` 与动态命令注册、`skills/aa4c` 完整校验、`Dockerfile` / `docker-compose.relay.yml` 一键常开中转站、`website/` 纯静态 `aa4c.com` 落地页（应用商店上架待 S13/S15 移动端与 #17 备案调研后补齐）| 恶意插件（宿主导入/死循环/吃内存/深递归/除零与畸形 Wasm/乱码越界/通用意图/路径穿越）与越权意图全被拒；`aa4c` 外部依赖 `91 / 130`；NAS 一个容器跑起中转站 |

每个步骤开工前，[待细化的问题](open-questions.md)里期限是它的条目必须已有结论（改了对应章节或写了 ADR）。

## 第一代的状态

第一代停在 v0.8.x，不再开发新功能，安装包仍可下载；第二代不与它互通（[ADR 0014](../../docs/adr/0014-clean-break-from-v1.md)）。
