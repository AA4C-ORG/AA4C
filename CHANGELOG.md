# 更新日志（Changelog）

本文件记录 AA4C 的重要版本变更。版本号遵循语义化版本（SemVer）；`v0.0.x` 系列为早期开发者预览版。

## [v0.0.8] - 2026-12-31（预览版）

围绕国内网络环境下载可靠性与 AI Agent / 终端免 GitHub 一句话安装体验，正式上线**独立 CLI 轻量化发布包**、**OpenSSH Ed25519 零第三方依赖发布签名**与 **`https://dl.aa4c.com`（Cloudflare R2）+ GitHub Releases 双源同步分发**；无界面版外部依赖保持 **`91 / 130`**（零新增 crate），内置命令维持 **81 条**。

### 新增与增强

- **同一批次独立 CLI 包与桌面组合包双轨打包**
  - `.github/workflows/release.yml` 复用同一批 Release 编译产物，为 macOS Apple Silicon、Linux x86_64 GNU、Windows x86_64 各额外产出独立 CLI 包（`aa4c-cli-<tag>-<target>`，不含桌面程序，体积缩减约 60%–66%），并强制断言包内 `aa4c` 与桌面组合包逐字节 SHA-256 完全一致。
- **OpenSSH Ed25519 发布签名与防降级清单**
  - 新增公开验签公钥 [keys/release-signing.pub](keys/release-signing.pub)（指纹 `SHA256:oZUgoLvLvHXnNmoFOg1l/rp/jv0eoaMfEcVVwxlXw3M`）与 `scripts/release/build_manifest.py`，生成含 180 天有效期与双源地址的确定性 `manifest.json` 及其独立签名 `manifest.json.sig`、通道指针 `channels/<channel>.json(.sig)`，终端用户无需安装 GPG/cosign 等第三方工具即可使用系统内置 `ssh-keygen -Y verify` 验签。
- **Cloudflare R2（`dl.aa4c.com`）公开回读硬门禁与不可变同步**
  - 新增纯 Python 标准库 AWS SigV4 同步脚本 `scripts/release/publish_r2.py`：在 GitHub Release 校验 14 件资产原子公开后，同步全部 14 件资产至 `https://dl.aa4c.com/releases/<tag>/`（已发布标签拒绝覆写），逐件从公开 CDN 回读核对字节数、SHA-256 并重新验签，全部通过后才原子切换 `channels/<channel>.json(.sig)`。
  - 新增自动化发布流水线测试 `scripts/release/test_release_pipeline.py` 并纳入 CI，补齐 [docs/release-signing.md](docs/release-signing.md) 与设计书相关章节。
- **配套官方验签安装器（官网仓 `aa4c.com`）**
  - 上线零第三方依赖的 `https://aa4c.com/install.sh`（POSIX `sh`/`awk`）与 `https://aa4c.com/install.ps1`（Windows PowerShell），支持 `dl.aa4c.com` → GitHub 自动回退、HTTP 206 断点续传与 `Content-Range` 核对、离线本地包提取（`--offline`）、`--json` 结构化输出与 `--upgrade` 失败自动回滚。
- **版本号统一升级**
  - 同步桌面/CLI/Android/iOS 版本号与构建号为 `0.0.8`（`8`）。

---

## [v0.0.7] - 2026-12-31（预览版）

集中完成 `v0.0.5 + PR #17` 深度复核全部 4 项核心可靠性 P0、桌面与移动端交互一致性 P1，以及面向人和 AI Agent 的无副作用 CLI 契约与不可变发布摘要加固；无界面版外部依赖保持 **`91 / 130`**（零新增 crate），内置命令维持 **81 条**，全工作区自动化测试增至 **131 passed, 0 failed**。

### 修复与增强

- **身份迁移安全与入组/恢复原子提交（3.1 P0）**
  - 全量只读扫描全部早期默认路径（`aa4c-home` / `aa4c-desktop-home` / `aa4c-data`），并将探测前移至任何建目录或打开 `state.redb` 之前；默认目录尚未建库但发现旧身份时拒绝静默创建陌生新身份（显式 `--home` 与 `--fresh-identity` 均受尊重）。
  - 新增暂存校验迁移 `migrate_legacy_data_staged()` 与 `aa4c migrate --from <旧目录> [--to <新目录>] [--copy-inbox] [--json]`：检查活跃 IPC 防热拷贝、暂存库打开验证指纹一致、切换后完整保留原目录备份。
  - 新增单笔 redb 强持久化事务 `StateStore::commit_identity_transition()`，重构 `device_join` 与 `me.recovery.restore` 为「先事务落盘并可回滚原根秘密 → 成功后切换内存 → 最后删除旧根」顺序，彻底杜绝故障时内存、私钥与磁盘分裂。
- **一次性发送链接重启隔离（3.2 P0）**
  - 重构 `handle_inbound_share_redeem` 使用存储层白名单单事务 `try_reserve_share()`（仅认 `Available`），并在启动打开数据库时自动执行 `reconcile_shares_on_startup()`，将任何崩溃或核销写盘失败遗留的 `Reserved` 隔离为 `DeliveredPendingFinalize`（「结果未知，需核对」），绝不在重启后重复交付；修复 `list_shares()` 将隔离态误报为 `Redeemed` 的展示问题。
- **独立发送机仅 TCP 回退中转担保与 QUIC 关闭原因透传（3.3 P0）**
  - `aa4c-net` 新增 `register_voucher_with_relay_via_tcp()`，使 `share.create`、`contacts.invite.create`、`devices.join.code` 在发送机仅可通过 TLS/TCP 联络独立中转站时自动经 TCP 回退完成担保登记并回报 `voucher_transport`；无直连且无担保时直接返回 `Unreachable`，杜绝生成死链接。
  - 修复 `aa4c-net` 中 `write_frame` / `read_frame` 在 `quinn` `ConnectionLost` 时丢失底层 `ApplicationClosed` 关闭原因（如 `auth rejected`）的跨平台竞态。
- **发送中文件改写队列状态同步（3.4 P0）**
  - `SourceChanged` 分支同步将队列标记为 `needs_reconfirm`、持久化并发布事件，且全部分支严守不覆盖用户已取消（`cancelled`）终态。
- **桌面与移动端目标及预览一致性（3.6 P1）**
  - 桌面端「我的设备」列表选中接收人与 SSH/远程桌面快捷按钮（及 `aa4c ssh-config`）全程透传稳定 `my:<device_hex>`，解决同名设备点击第二台无法发送的问题；手动输入歧义名仍保持拦截。
  - Android（Compose）与 iOS（SwiftUI）在外部链接到达或输入变更时立即作废旧预览、按递增请求序号丢弃过期异步返回，并在确认前双重校验 `preview.link == 当前输入`。
- **无副作用 CLI 契约、引擎层强制只读 MCP 与发布流加固（3.5 P1）**
  - 新增零副作用 `aa4c --help` / `help [subcmd]` / `--version` / `version --json`（编译期注入 `git commit`、`target`、`channel`、`command_count`、`registry_blake3`）、离线 `aa4c doctor --json`（区分 `not_running` / `resident_loopback_only` / `resident_external_listener`、PATH 冲突与旧目录探测）、`aa4c commands --id <id> --json`；统一 `--json` 参数错误输出与退出码；`aa4c send` 新增 `--no-wait` 与 `--timeout-secs`（超时返回任务 ID、实际状态与安全轮询命令，不引导自动重投）。
  - 新增引擎层强制执行的 `aa4c mcp --read-only`（`CallerContext` 强锁 `max_tier = Tier::Read`）、只打印不改外部配置的 `aa4c mcp config --client <codex|claude>`，并在 `aa4c://session` 补充宿主引擎回环/对外监听模式与切换提示。
  - 加固 `.github/workflows/release.yml`（注入 `AA4C_GIT_COMMIT`；GitHub API 缺失 `digest` 时自动下载资产重算 SHA-256，绝不仅按体积放行）；对齐 `book/src/security.md` 插件内存上限为 `16 MiB` 并同步 `README.md` 与 `book/src/surfaces/cli.md`。
  - 同步桌面/CLI/Android/iOS 版本号与构建号为 `0.0.7`（`7`）。

### 工程与质量指标

- `aa4c` 无界面版运行时外部依赖：**91 / 130** 个唯一 crate（零新增外部依赖）
- 注册表命令：**81 条**内置命令 + 动态 `plugin.<id>.<name>` 命令，全量通过 `xtask` 五项门禁
- 自动化测试：**131 passed, 0 failed, 1 ignored**，三平台 CI（Linux / macOS / Windows）与 iOS Swift 6 冒烟/类型检查全绿

---

## [v0.0.6] - 2026-12-31（预览版）

集中收口全部纯代码侧 P1 评审项（**P1-01 / P1-03 / P1-04 / P1-05**），补齐三端「加入我的设备」完整向导、多主设备 2-of-N 联签与恢复码恢复、发现信标防伪装、相册同步分层到达确认、大目录按编码字节数分页与断点续传，以及人 / CLI / MCP 能力边界与送达证据统一；全仓内置命令由 73 条扩展至 **81 条**，零新增外部依赖（`91 / 130`）。

### 新增与增强

- **自有设备端到端入组、多主二次验证、发现加固与旧目录迁移保护（P1-01）**
  - 新增 8 条内置命令（73 → **81 条**）：`devices.join.code`、`devices.join.preview`、`devices.join.approve`、`devices.join.pending`、`devices.join.confirm`、`devices.primary.promote`、`devices.primary.cosign`、`me.recovery.restore`；线路协议新增 `device.join.offer`、`device.join.ack`、`identity.sync`。
  - 两台全新设备经 5 分钟单次 `aa4c://join#...` 加入码（内存仅存口令哈希）与双端对称 6 位核对码人工确认即可入组，主设备签发独立普通设备证书（不复制私钥），同意后原子切身份并擦除临时旧根。
  - 落地 [ADR 0021](docs/adr/0021-primary-devices-and-two-step-trust.md) 单主升主与 ≥ 2 台主设备时的 2-of-N 联签及离线恢复码整机恢复；吊销设备立即终止未发队列、断开活跃隧道并广播 `identity.sync`。
  - 加固局域网私密信标成员核验（未加入或已吊销设备绝不进入受信 `my_device` 列表）；`status.show` 显式上报 `legacy_data_migration`（`none` / `legacy_only` / `conflict_both_exist`），双边冲突绝不覆盖任一份身份。
  - 桌面（egui）、Android（Compose）、iOS（SwiftUI）同步补齐生成加入码、离线预览→异步批准与「收到的」页待确认入组卡片；移除主仓已被独立官网仓 `AA4C-ORG/aa4c.com` 取代的旧 `website/` 目录。
- **同步调用完成与文件安全到达分层报告（P1-03）**
  - `ingest_camera_uploads` 输出逐文件 `CameraUploadFailure` 诊断（空/损坏媒体、权限、非法文件名、符号链接），不阻断健康照片、保留原件且重试按 BLAKE3 去重零重复导入。
  - `folders.sync` 新增可选 `required_peers`（如指定家里常开 NAS），基于对端实际拉取并经 BLAKE3 校验后回传的 `holders` 精确计算 5 态 `delivery_status`（`idle` / `waiting_peer` / `partial` / `rejected` / `confirmed`），并持久化最近同步状态与 `last_confirmed_at` 于 `spaces.list`。
  - Android `CameraUploadWorker` 与 iOS `Aa4cEngineController.syncActiveSpacesDetailed` 严格遵循引擎 `delivery_status`，目标离线或部分未确认时退避重试，绝不把本地调度成功误报为备份完成。
- **大目录按实际编码字节数分页与断点继续（P1-04）**
  - 扩展 `SpaceIndex` 快照/分页/游标字段并新增 `SpaceIndexPageAck`（`space.index.page_ack`），经 `Hello` 协商 `space-sync-paged`。
  - 按真实编码字节预算（默认 512 KiB，严格 ≤ 1 MiB 控制帧上限）自动切页，并将每页对 `redb` 的全表扫描优化为精准点查；覆盖 9,999 / 10,000 / 10,001 条及远少于 10,000 条但超过 1 MiB 的中文长路径集合。
  - 持久化 `SpaceSyncCheckpoint` 支持中途断线后从断点跳过已落盘页续传；对不支持分页的旧节点在超限时明确返回 `unsupported`，严禁静默截断。
- **人 / CLI / MCP 能力清单、累计字节预算与送达证据统一（P1-05）**
  - MCP `tools/list` 同步按 `--allow-share`、`--allow-tunnel`、`--allow-trust` 精准过滤，为每个工具附带 `annotations`（`aa4c_tier` / `aa4c_human_step` / `aa4c_callable_directly`）及人工确认提示，新增只读资源 `aa4c://session` 展示当前会话能力边界与累计用量。
  - 强制执行跨调用累计 `--max-session-send-bytes`（新会话归零）；三平台（含 Windows）在 `GrantedRoot::open_read` 统一对目录返回明确 `unsupported`；受限根 `share.create` 明确告知仅支持纯文字链接；`send.files`/`send.text`/`send.queue` 返回 `delivered: false`，`transfers.show` 完成后才返回 `delivered: true` 与 `delivery_evidence`。
  - 同步 Android `build.gradle.kts` 与 iOS `App`/`ShareExtension` `Info.plist` 版本号为 `0.0.6`（构建号 `6`）。

### 工程与质量指标

- `aa4c` 无界面版运行时外部依赖：**91 / 130** 个唯一 crate（零新增外部依赖）
- 注册表命令：**81 条**内置命令 + 动态 `plugin.<id>.<name>` 命令，全量通过 `panic_hunt` 与 `xtask commands`
- 自动化测试：**121 passed, 0 failed**（60 个测试集），三平台 CI（Linux / macOS / Windows）与 iOS Swift 6 / Android 双 ABI FFI 编译全绿

### 已知待验项（预览版范围）

- 跨物理主机与运营商 NAT 下的公网 UDP/TCP 中转实测、物理手机/电脑双端真机互传联调、Android/iOS 正式签名包分发及国内应用商店合规调研（#17）仍待下一阶段现场验收。

---

## [v0.0.5] - 2026-12-30（预览版）

基于 `v0.0.4` 全项目回归评审，集中修复 7 项数据正确性、身份唯一性、客户端交互、中转跨主机与常驻生命周期 P0 问题，并加固不可变发布流程与移动端版本一致性。

### 修复与增强

- **跨进程本地路径规范化与常驻 IPC 生命周期（P0-01 / P0-06）**
  - 客户端在跨本地 IPC 提交命令前，仅对明确本机文件参数字段按调用方当前工作目录解析为绝对路径（不动 MCP `{root, path}` 与 `devices.run`），解析失败直接报错、严禁回退常驻进程目录；`aa4c mcp` 同样在客户端规范化相对 `--read-root`/`--write-root`。
  - `aa4c mcp` 在作为首个入口启动本地引擎时开放受本机 0600 令牌保护的回环 IPC（不扩大对外网络监听），避免反向启动时占库报错；无常驻进程时单次短命 `aa4c run` 拒绝执行依赖持续在线的 `share.create`/`webdrop.start`/`contacts.invite.create`/`tunnel.open`/`services.publish`。
- **发送队列与一次性取件内容版本锁（P0-02）**
  - 排队发送与创建一次性取件链接时记录并持久化文件版本指纹（字节数 + BLAKE3）；流式发送阶段二次复验摘要并检测文件变短/变长阻断 TOCTOU 改写；接收端 `share.accept` 严格校验入站 `SendOffer` 与预览清单一致。
  - 源文件变更或升级后旧版缺少指纹的文件队列自动标记为 `needs_reconfirm` 并停止发送，不静默交付未确认的新内容。
- **重名设备/联系人歧义拦截与唯一吊销（P0-03）**
  - `send.files`、`send.queue` 与 `devices.revoke` 统一严格唯一解析：保留 `my:` 作用域不越界回退，遇重名或联系人多设备直接返回歧义错误与候选指纹（零发送、零吊销）；桌面 UI 联系人目标改为稳定 `person_fingerprint`。
- **三端邀请双向审批、两步离线预览与异步联网（P0-04 / P1-02）**
  - 桌面（egui）、Android（Compose）、iOS（SwiftUI）全部补齐「待确认的联系人邀请」审批卡片（消费 `contact.request` + `contacts.invite.pending` 补查，展示核对码与同意/拒绝按钮），并将链接入口改为「离线预览 → 人工确认」两步，耗时的联网与等待移入后台线程防冻结 UI。
  - 同步 Android `build.gradle.kts` 与 iOS `App`/`ShareExtension` `Info.plist` 版本号为 `0.0.5`（构建号 `5`）。
- **一次性取件核销持久化状态机（P0-05）**
  - 为 `ShareRecord` 引入 `ShareRedemptionState`（`available`/`reserved`/`delivered_pending_finalize`/`redeemed`/`revoked`）与 `last_delivery_id`，传输后核销落盘失败时在内存持续锁定链接并发布 `share.finalize_failed`，防止静默回退为可重复取件。
- **自建中转站跨主机出站绑定、通告去通配与 TCP 回退合并（P0-07）**
  - `RelayClientBridge` 面向中转站的 `relay_sock` 按目标地址族与是否回环绑定 `0.0.0.0:0`/`[::]:0`；服务端与客户端严格分离监听地址与对外通告地址（不再对外发 `0.0.0.0`），`relay.status` 区分 `reachability_state = configured_unverified` 与 `externally_verified = false`。
  - 合并显式中转候选的 `tcp_fallback_addr`，链接支持携带可选 `relay_tcp_addr` 并为全新无历史记录接收端自动推导同端口 TCP 回退候选。
- **不可变发布流程与文档对齐（P1-06 / P1-07）**
  - `.github/workflows/release.yml` 改为「创建草稿 → 校验 6/6 资产名称、大小与 SHA-256 → 原子公开」，移除 `--clobber` 避免静默覆盖已公开版本（同摘要幂等退出、摘要不同报错）。
  - 修正 `README.md` zsh `--read-root "docs=$HOME/Documents"` 与预览表述，同步 `book/src/surfaces/cli.md` 区分快捷子命令与 `aa4c run`。

### 已知待验项（预览版范围）

- 跨物理主机与运营商 NAT 下的公网 UDP/TCP 中转实测、两台物理设备的真实安装与双向邀请演练、Android/iOS 正式签名包分发、大空间索引按字节分页及国内应用商店合规调研仍待下一阶段验收。

---

## [v0.0.4] - 2026-12-30（预览版）

集中闭环修复 6 项真机联调与生产可用性 P0 阻断问题（局域网真实自动发现、自建中转站与 Docker 端口、本地 IPC 多入口共用常驻引擎、双向邀请确认与传输后核销一次性链接、移动端 Kotlin/Swift 编译与主流程、设备与离线队列跨重启持久化），并上线独立静态官网仓 `AA4C-ORG/aa4c.com`。

### 修复与增强

- **真实局域网组播信标发现与跨平台持久化目录（P0-1 / P1-3）**
  - 新增后台 UDP 组播信标发收与 15 秒离线清扫循环（[discovery.rs](crates/aa4c-engine/src/discovery.rs)），在 `EngineOptions::for_shell` 默认非回环监听（`0.0.0.0:0`）并自动开启局域网发现；支持「我的设备」确定性发现密钥、联系人私密信标与临时「所有人」公开签名卡片。
  - `detect_local_lan_ip()` 优先走 RFC 1918 私网路由并过滤 `198.18.0.0/15` 透明代理 TUN / Fake-IP 虚拟网卡段；`LanBeaconSocket` 增补仅限本机的 `127.0.0.1` 回环组播发送通道，兼顾 macOS 15+ 本地网络受限环境与局域网跨机发现；不再对外生成 `127.0.0.1` 假分享/扫码地址。
  - `aa4c` 与 `aa4c-desktop` 统一改用平台持久化默认数据目录 `default_data_dir()`（不再落入系统临时目录）。
- **自建中转站本地授权与 Docker 端口对齐（P0-2）**
  - 修复 `aa4c up --relay` 与 `aa4c relay enable/disable` 本地显式启停中转站返回退出码 5 的授权问题（MCP 仍严格禁止 `trust` 命令）；清理 `engine.ready` 日志中的原始设备公钥，仅输出指纹与地址。
  - 非回环显式绑定端口（如 `0.0.0.0:41234`）自动对齐控制面 `41234/udp`、UDP 数据面 `41235/udp`、TLS 1.3/TCP 回退面 `41234/tcp`（均可显式覆盖），重启同一数据目录自动恢复已开启的中转站与空间社交策略；对齐更新 `docker-compose.relay.yml`。
- **本地 IPC 多入口共用同一常驻引擎（P0-3）**
  - 新增经过 0600 权限一次性随机令牌（恒定时间校验）保护的本地 IPC 服务端与 `EngineClient`（Unix 优先 `engine.sock` 并在超长路径或 Windows 自动回退 `127.0.0.1:0` 回环 TCP）。
  - 同一数据目录上的 `aa4c-desktop`、`aa4c up`、`aa4c run`/`send`/`relay`/`connect`/`ssh-config`/`status`/`me`/`nearby`/`events` 与 `aa4c mcp` 全部共享同一常驻引擎、同一指纹与实时事件流，彻底消除 `redb` 文件锁冲突；客户端退出不打断常驻引擎与已创建的取件链接。
  - 连接握手阶段锁定不可变 `CallerContext`（MCP 预打开 `GrantedRoot` 句柄且 `human_present` 恒为 `false`），单次 RPC 请求无法提权或注入保留字；`aa4c mcp` 省略 `--home` 时默认连接或启动持久化数据目录。
- **邀请双向确认、一次性分享传输后核销与跨重启持久化（P0-4 / P0-6）**
  - 新增 4 条内置命令：`contacts.invite.preview`、`contacts.invite.pending`、`contacts.invite.approve`、`share.preview`（内置命令 69 → **73 条**）。
  - 邀请兑现改为向邀请方派发 `contact.request`（附双方一致核对码），邀请方调用 `contacts.invite.approve` 显式确认后才写库并核销口令；一次性发送链接改为排他预留并在文件传输校验完成后才标记 `used`，源文件缺失或断线时释放预留允许重试。
  - 在 `redb` 持久化已加入的「我的设备」列表（分离持久身份与临时 IP）及非受限待发送队列（受限 MCP 根不跨重启留存权限；重投前复核吊销与源文件存在）。
  - 将 `tokio::runtime::Runtime` 所有权提升至外层 `Engine`（`LiveRuntime` 仅持 `Handle`），彻底消除快速关停重启时的后台任务 drop 竞态与 `redb` 锁延迟释放。
- **移动端 UniFFI 与 Android/iOS 薄壳修复（P0-5）**
  - `MobileError` 字段由 `message` 重命名为 `detail`，彻底解决 UniFFI 生成 Kotlin `MobileException` 与 `Throwable.message` 的 `Conflicting declarations` 编译冲突；`build-android-ffi.sh` 对齐 `arm64-v8a` + `x86_64` 双 ABI；近场能力上报去重杜绝事件自触发死循环。
  - 修复 Android/iOS 后台线程执行、事件只读刷新、`aa4c_direct` 目标选择与收件箱页内接收/拒绝按钮、严格 `https://aa4c.com/i/#` 与 `/s/#` 链接校验、iOS 后台 `folders.sync` 与初始化错误恢复。
- **原子化三平台 Release 与独立静态官网**
  - `.github/workflows/release.yml` 升级为三平台只读构建上传 staging artifact，由单一 `publish` 任务统一校验全部 6 件资产与无 BOM UTF-8 LF `.sha256` 后原子发布。

### 工程与质量指标

- `aa4c` 无界面版运行时外部依赖：**91 / 130** 个唯一 crate（本次 6 项 P0 零新增外部依赖）
- 注册表命令：**73 条**内置命令 + 动态 `plugin.<id>.<name>` 命令，全量通过 `panic_hunt` 与 `xtask commands`
- 自动化测试：全量工作区测试与三平台 CI（Linux / macOS / Windows）全绿，新增局域网组播、中转端口对齐、邀请/分享闭环、跨重启持久化及本地 IPC 多进程并发端到端回归测试

### 已知限制（迈向 v1.0 剩余事项）

- 桌面联系人按稳定身份传参替代备注名、大空间索引分页增量同步、系统原生密钥链适配、移动端签名包分发与国内应用商店备案调研（[open-questions.md #17](book/src/open-questions.md)）待下一阶段推进。

---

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
