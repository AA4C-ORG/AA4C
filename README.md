# AA4C

**把文件 AA 给身边和远方的人，让你的设备彼此连得上，也让 AI agent 能直接动手。**

AA4C（AA连接，AA for Connection）是一个开源的点对点文件互传与设备互联工具，为人和 AI agent 同时设计：
不需要账号，没有官方服务器。设备之间优先直连；直连不通时，只经你自己选择的中转站转发端到端加密的数据。
命令行与 MCP 覆盖核心收发与查询能力；Agent 只在当前会话显式授权的设备和目录范围内动手，所有信任变更（加联系人、入组/吊销设备、发布服务）始终由本人确认。

[![Release: v0.0.8 preview](https://img.shields.io/badge/release-v0.0.8--preview-blue)](CHANGELOG.md)
[![Engine: Rust](https://img.shields.io/badge/engine-Rust-b7410e)](book/src/architecture/overview.md)
[![Desktop: egui](https://img.shields.io/badge/desktop-egui-0ea5e9)](docs/adr/0023-egui-for-desktop-shell.md)
[![Agents: CLI + MCP](https://img.shields.io/badge/agents-CLI%20%2B%20MCP-6f42c1)](book/src/surfaces/agents.md)
[![Docs: design book](https://img.shields.io/badge/docs-design%20book-blue)](book/src/SUMMARY.md)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

> [!NOTE]
> **v0.0.8 开发者预览版（81 条内置命令）**：在 `v0.0.7` 全部可靠性与零副作用 CLI 能力基础上，正式上线**独立 CLI 轻量化发布包**（约 5 MiB，较桌面组合包体积减少约 60%–66%）、**OpenSSH Ed25519 零第三方依赖发布签名**（[keys/release-signing.pub](keys/release-signing.pub)）以及 **`https://dl.aa4c.com`（Cloudflare R2）与 GitHub Releases 双源同步分发**，支持国内用户与 AI Agent 脱离 GitHub 网络环境完成验签安装与 HTTP 206 断点续传。预览期间请使用可丢弃的测试文件并保留原件；跨主机公网中转、真机跨平台联调与移动端正式签名仍在推进中。Agent 只能在当前会话授权范围内操作（`trust` 级信任变更默认隐藏且仅允许人确认）。详见 [CHANGELOG.md](CHANGELOG.md)、[docs/release-signing.md](docs/release-signing.md) 与 [aa4c.com](https://aa4c.com)。

## 目录

- [适用场景](#适用场景)
- [快速开始（v0.0.8 预览版）](#快速开始v008-预览版)
- [功能](#功能)
- [为 AI agent 设计](#为-ai-agent-设计)
- [设计原则](#设计原则)
- [工作原理](#工作原理)
- [文档](#文档)
- [路线图](#路线图)
- [参与贡献](#参与贡献)
- [安全](#安全)
- [许可证](#许可证)
- [联系](#联系)

## 适用场景

- **身边的人**：聚会、办公室里把照片和文件发给旁边的人。对方装了 AA4C 就加密直连；没装也能扫码在浏览器里接收。
- **自己的手机和电脑**：照片、文件、一段文字或一个链接，随手互传，不用数据线，也不绕道聊天软件。
- **远方的家人朋友**：加一次联系人，以后不在同一个网络也能直接发送大文件。
- **一家人、一个小团队**：共享文件夹，全家手机相册自动汇到家里的电脑或 NAS。
- **自己的几台电脑和 NAS**：在单位或外面 SSH、远程桌面到家里的设备。
- **AI agent**：让 agent 把报告发到你的手机、从 NAS 取回资料，或把文件交给另一台设备上的 agent 接着处理。

## 快速开始（v0.0.8 预览版）

### 一句话交给有本机终端能力的 Agent 安装

> 请为当前用户安装 AA4C CLI `v0.0.8` 预览版：优先从 `https://dl.aa4c.com` 获取官方签名清单（主源不可用时再回退 GitHub Releases），自动匹配系统和处理器，先校验官方 OpenSSH Ed25519 签名与 SHA-256，已有版本或校验不符就停，安装后用 `aa4c version --json` 与 `aa4c doctor --json` 做无副作用验证并告诉我路径，不启动服务、不改我的 MCP 配置。

### 官方验签安装器、手动下载或 Cargo 安装

推荐使用 [aa4c.com/install](https://aa4c.com/install/) 提供的官方验签安装器（`/install.sh` / `/install.ps1`，先核对安装器 SHA-256 再运行；优先走 `dl.aa4c.com`，自动 206 续传与离线导入），或从 [aa4c.com/download](https://aa4c.com/download/) / [GitHub Releases](https://github.com/AA4C-ORG/AA4C/releases) 下载对应平台压缩包：

```bash
# 方式 A：通过 Cargo 安装固定标签的无界面版 CLI（需 Rust 1.88+，含 MCP 入口）
cargo install --git https://github.com/AA4C-ORG/AA4C.git --tag v0.0.8 --locked aa4c

# 无副作用安装自检（退出 0，不建库、不生成身份、不监听端口）
aa4c version --json
aa4c doctor --json
aa4c commands --json

# 只打印最小只读 MCP 接入命令（绝不自动修改客户端配置文件）
aa4c mcp config --client codex
aa4c mcp config --client claude
```

### 从源码运行与常用命令

```bash
# 查看全部已注册命令与完整参数 Schema（81 条命令）
cargo run -p aa4c -- commands
cargo run -p aa4c -- commands --json

# 启动无界面节点并一键开启 UDP + TLS/TCP 回退自建中转站
AA4C_DEVICE_NAME="家里 NAS" cargo run -p aa4c -- up --home ./my-node --bind 0.0.0.0:41234 --relay

# 或在 NAS / 服务器用 Docker 一个容器跑起常开中转站
docker compose -f docker-compose.relay.yml up -d

# 常用只读查询（通过通用命令入口调用任意已注册命令）
cargo run -p aa4c -- run inbox.list --params '{}' --json
cargo run -p aa4c -- run contacts.list --params '{}' --json
cargo run -p aa4c -- run devices.list --params '{}' --json

# 启动引擎层强制只读 MCP 服务（只暴露 read 级命令），或按需显式授权测试目录
cargo run -p aa4c -- mcp --home ./my-node --read-only
cargo run -p aa4c -- mcp --home ./my-node --read-root "docs=$HOME/Documents"

# 启动 egui 桌面版外壳（支持无窗口离屏导出四页 PNG：--screenshot <dir>）
cargo run -p aa4c-desktop -- --home ./my-desktop --name "我的电脑"

# 构建移动端 UniFFI 绑定（Android NDK / macOS Swift 6 冒烟与 iOS XCFramework）
./scripts/build-android-ffi.sh
./scripts/build-ios-ffi.sh --host-smoke
```

## 功能

v1.0 计划提供以下功能，范围以[核心功能与范围](book/src/product/features.md)为准：

| 功能 | 说明 |
|---|---|
| 附近互传 | 自动发现同一网络里的人和设备，发送文件、文件夹、文字与链接；陌生人发来的内容每次都要确认 |
| 免安装接收 | 对方没装 AA4C 时扫码在浏览器里收发；平台支持时也可交给系统分享（AirDrop、Quick Share 等）|
| 我的设备 | 手机、电脑、NAS 加入同一个「我」，彼此互传无需确认 |
| 联系人与跨网发送 | 加一次联系人即认得对方的所有设备；跨网络时优先直连，必要时经自建中转站 |
| 一次性发送链接 | 不加联系人也能跨网络发送一次；接收方需安装 AA4C，网站不保存任何文件 |
| 共享空间 | 家庭或小团队的共享文件夹，按角色（所有者、可编辑、只读）在成员设备之间同步 |
| 常开设备与中转站 | NAS、小主机无界面运行，一键成为中转站，可在手机或电脑上远程管理 |
| 远程访问 | 把自己设备上的 SSH、远程桌面等服务开放给自己的其他设备 |
| AI agent 直接可用 | `aa4c` 命令行与 MCP 覆盖全部功能；在你信任的设备之间 agent 直接收发与操作，越界操作需人授权 |
| 插件 | WebAssembly 沙箱插件，处理「收到文件之后怎么办」这类自动化 |

明确不做：下载器、AI 与知识库、聊天、云盘、账号体系、社区（[ADR 0009](docs/adr/0009-no-downloader-no-ai.md)）。

## 为 AI agent 设计

- **一切皆命令**：界面上的每个动作都是命令注册表里的一个命令；`aa4c commands --json` 给出全部命令的参数与结果 Schema、能力级别和副作用。
- **两种接入**：`aa4c` 命令行（`--json` 输出、固定退出码）与 MCP 服务（工具由命令注册表自动生成），外加事件流与稳定的错误码。
- **信任设备之间直接动手**：agent 默认可以把文件发到你的任何一台设备，也能在另一台设备上执行命令（例如让 NAS 把文件发到手机）；
  另一台设备上的 agent 收到文件后可以接着处理（[ADR 0018](docs/adr/0018-agents-act-directly-across-my-devices.md)）。
- **越界要人授权**：发给联系人、生成一次性链接、打开端口转发都要在启动 MCP 时显式授予；加入设备、添加联系人等改变信任关系的操作
  只能由人完成（[ADR 0011](docs/adr/0011-trust-changes-are-human-only.md)）。
- **有边界的沙箱**：MCP 会话只能读写授予的目录，并受字节预算约束；文件内容与工具描述都按不可信数据处理。

计划中的接入方式：

```bash
claude mcp add aa4c -- aa4c mcp --read-root "docs=$HOME/Documents" --write-root "inbox=$HOME/Downloads/AA4C"
```

之后对 agent 说「把这份报告发到我手机上」即可。详见 [MCP 与 AI agent](book/src/surfaces/agents.md)。

## 设计原则

- **数据属于用户**：没有中心存储；中转站只转发端到端密文，不保存文件内容。
- **不依赖服务商**：没有账号服务器，没有官方中转站；aa4c.com 只托管静态页面。
- **默认安全**：AA4C 设备之间的传输全程端到端加密；信任关系必须由人亲手建立；默认只接收联系人发来的东西。
- **轻量**：业务逻辑集中在一个 Rust 引擎里，依赖数量有预算，并在 CI 中检查。
- **Agent 友好**：人能做的，agent 经同一套命令也能做；信任边界由人划定，边界之内 agent 自己动手。
- **如实告知**：连不上时说清卡在哪一步、为什么、可以怎么办，不做超出能力的承诺。

## 工作原理

```text
桌面版 · 手机版 · aa4c（命令行 / MCP / 中转站）· 扫码收发页
                        │  命令 + 事件
                        ▼
  Rust 引擎：身份 · 发现 · 连接阶梯 · 传输 · 同步 · 插件宿主
                        │  QUIC：设备密钥双向认证，端到端加密
                        ▼
    本地直连 → 公网直连 → 端口映射 → 打洞 → 自建中转站
```

- **无账号的身份**：每个人有一把个人密钥，给自己的每台设备签发设备证书；添加联系人就是存下对方的公钥，从此认得他的所有设备
  （[身份模型](book/src/identity/model.md)）。
- **连接阶梯**：连接一台设备时并发尝试本地直连、公网 IPv6 / IPv4、路由器端口映射与打洞，都不通时才经中转站
  （[连接阶梯](book/src/network/ladder.md)）。
- **自建中转站**：任何一台常开设备都能一键成为中转站；它不终止两端的加密连接，只看得到密文
  （[中转站的数据边界](book/src/network/relay.md)）。
- **一切皆命令**：界面、命令行、MCP 与插件调用同一个命令注册表，测试也打在这一层（[命令与事件](book/src/architecture/commands.md)）。

## 文档

| 主题 | 位置 |
|---|---|
| 用户、场景与功能范围 | [book/src/product/](book/src/product/) |
| 身份模型：人、设备、联系人、空间 | [book/src/identity/](book/src/identity/) |
| 网络：发现、近场交付、连接阶梯、中转站、远程访问 | [book/src/network/](book/src/network/) |
| 架构：引擎、外壳、命令与存储 | [book/src/architecture/](book/src/architecture/) |
| 安全与威胁模型 | [book/src/security.md](book/src/security.md) |
| 待细化的问题 | [book/src/open-questions.md](book/src/open-questions.md) |
| 术语表 | [GLOSSARY.md](GLOSSARY.md) |
| 架构决定记录（ADR）| [docs/adr/](docs/adr/) |

完整目录见 [book/src/SUMMARY.md](book/src/SUMMARY.md)。设计书可以用 [mdBook](https://rust-lang.github.io/mdBook/) 在本地预览：

```bash
mdbook serve book
```

## 路线图

| 阶段 | 状态 | 内容 |
|---|---|---|
| S0 | 已完成 | 地基：工作区骨架、分层/依赖门禁、三平台 CI、命令注册表原型、原始公钥 QUIC 与隐私信标实验 |
| S1–S7 | 已完成（`v0.0.1`） | 纯 Rust 内核与无界面闭环：身份与主设备二次验证 → 线路协议 → 本地状态与 `cap-std` 文件根 → 发现与 QUIC 收口 → 文件传输 → 局域网互传 → 我的设备/联系人与 MCP |
| S8–S10 | 已完成（`v0.0.1`） | 跨网连接阶梯与 UDP 自建中转站、`netsim` 模拟台、邀请/一次性链接、远程访问（SSH / 远程桌面服务转发）、`egui` 桌面版外壳 |
| S11–S12 / S14 / S16 | 已完成（`v0.0.2`） | 扫码收发页（零 JS 纯 HTML）、中转站极窄 TLS/TCP 回退、共享空间签名成员链与常开设备备份（含 100 万条 `redb` 压测）、`wasmi` 零导入 Wasm 插件沙箱、Docker 中转站与静态站 |
| S13 / S15 | 已完成（`v0.0.3`） | 统一移动端 UniFFI FFI、五平台近场能力适配、离线发送排队自动重投、Android（Kotlin/Compose）与 iOS（Swift 6/SwiftUI + Share Extension）原生薄壳 |

每个里程碑以「真人在真设备上完成场景」加自动化测试为完成标准，详见[路线图](book/src/roadmap.md)。

## 参与贡献

欢迎试用 `v0.0.3` 预览版并提出反馈、问题或改进建议：

- 对设计有疑问或建议，请在 [Issues](https://github.com/AA4C-ORG/AA4C/issues) 中提出；[待细化的问题](book/src/open-questions.md)是很好的起点。
- 修改文档前，请先阅读 [AGENTS.md](AGENTS.md)（人与 AI agent 共用的协作约定）、[GLOSSARY.md](GLOSSARY.md) 与相关 [ADR](docs/adr/)。
- 提交信息使用英文 [Conventional Commits](https://www.conventionalcommits.org/)；行为变化同步修改设计书，难以回头的决定写成 ADR。

## 安全

请不要为安全漏洞公开提 issue。报告方式与响应承诺见 [SECURITY.md](SECURITY.md)。

## 许可证

本项目以 [Apache License 2.0](LICENSE) 授权（[ADR 0019](docs/adr/0019-apache-2-license.md)）。

## 联系

- 用户支持：support@aa4c.com
- 开发与安全：dev@aa4c.com
