# 更新日志（Changelog）

本文件记录 AA4C 的重要版本变更。版本号遵循语义化版本（SemVer）；`v0.0.x` 系列为早期开发者预览版。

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
