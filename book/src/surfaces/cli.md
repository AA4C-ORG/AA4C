# 无界面版 aa4c（命令行）

一个程序 `aa4c`，四种用途：**常驻服务**（NAS、服务器上无界面运行）、**命令行客户端**、**中转站**、**MCP 服务**。
单个静态二进制，另有独立 CLI 预编译包（`aa4c-cli-<tag>-<target>`，较桌面组合包体积减少约 60%~66%，同时分发于 `https://dl.aa4c.com` 与 GitHub Releases 并附 OpenSSH Ed25519 签名清单，详见 `docs/release-signing.md`）与 Docker 镜像（`FROM scratch`）。

## 当前已实现的快捷子命令与通用入口

所有 81 条引擎命令都可以通过通用入口 `aa4c run <命令 id> --params '{…}' --json` 直接调用（这也是给脚本与 AI agent 的唯一稳定真相来源）。
常用只读查询示例（均可直接运行）：

```sh
aa4c run inbox.list --params '{}' --json
aa4c run contacts.list --params '{}' --json
aa4c run devices.list --params '{}' --json
```

当前版本已实现的顶层快捷子命令：

```text
aa4c --help | help [子命令]                                        查看帮助（退出 0，零磁盘/网络副作用）
aa4c --version | version [--json]                                  输出版本、git commit、目标架构、通道与命令表 BLAKE3（零副作用）
aa4c doctor [--home <目录>] [--json]                               离线零副作用安装与运行态检查（区分未运行 / 仅回环 / 对外常驻，含旧目录探测）
aa4c migrate --from <旧目录> [--to <新目录>] [--copy-inbox] [--json] 通过暂存目录与指纹校验安全迁移旧身份，保留源备份绝不覆盖
aa4c commands [--json] [--id <命令 id>]                            列出全部命令 Schema 或查看单条命令契约与验收证据（零副作用）
aa4c up [--home <目录>] [--bind <地址>] [--relay]                  启动常驻引擎（开放本地 0600 令牌 IPC）
aa4c status [--json]                                               本机状态
aa4c me [--json]                                                   我的名字与指纹
aa4c send --to <目标> (--file <路径>... | --text "…") [--no-wait | --timeout-secs <秒>]  快捷发送（相对路径按调用方工作目录解析）
aa4c relay [status|enable|disable]                                 本机中转站状态与开关
aa4c run <命令 id> --params '{…}' [--home <目录>] [--json]         通用入口：任意已注册命令（含插件命令）
aa4c mcp config --client <codex|claude> [--json]                   仅打印最小只读 MCP 接入命令（绝不修改外部客户端配置）
aa4c mcp [--read-only] [--read-root <名=目录>] [--write-root <名=目录>] [--allow-to <联系人>] [--no-my-devices] [--max-send-bytes <数>] [--max-session-send-bytes <数>] [--allow-share] [--allow-tunnel] [--allow-trust]
```

> 注：在 zsh 等 shell 下，`--read-root docs=~/Documents` 中的 `~` 不会在 `=` 后自动展开，请写作 `--read-root "docs=$HOME/Documents"`。

### 规划中的更多快捷子命令别名（当前请用 `aa4c run <命令 id>`）

```text
aa4c nearby                          -> aa4c run nearby.list --params '{}' --json
aa4c proximity [routes|send|handoff] -> aa4c run proximity.routes / proximity.send / proximity.handoff
aa4c inbox [list|accept|reject]      -> aa4c run inbox.list / inbox.accept / inbox.reject
aa4c contacts [list|invite|remove]   -> aa4c run contacts.list / contacts.invite.create / contacts.remove
aa4c devices [list|join|revoke]      -> aa4c run devices.list / devices.join.code / devices.revoke
aa4c spaces [list|create|members]    -> aa4c run spaces.list / spaces.create
aa4c folders [list|browse|fetch]     -> aa4c run folders.list / folders.browse / folders.fetch
aa4c share [create|list|revoke|accept] -> aa4c run share.create / share.list / share.revoke / share.accept
aa4c webdrop [start|stop]            -> aa4c run webdrop.start / webdrop.stop
aa4c services [list|publish|unpublish] -> aa4c run services.list / services.publish / services.unpublish
aa4c tunnel / connect / ssh-config   -> aa4c run tunnel.open / tunnel.close / services.list
aa4c config [get|set]                -> aa4c run config.get / config.set
aa4c events                          -> aa4c run events.tail（或本地 IPC 订阅）
aa4c plugin [list|install|remove]    -> aa4c run plugin.list / plugin.install / plugin.remove
```

每个子命令都是一个命令 id 的薄映射；`aa4c run` 可以调用任何命令。`connect` 是 `tunnel.open` 接到标准输入输出的形式，
`ssh-config` 是 `services.list` 的另一种输出格式。`--help` 是可执行的真相来源，man page 与 shell 补全由代码生成。

`proximity send` 复用普通发送或扫码收发；`proximity handoff` 会打开系统分享面板，需要人在场，无界面设备结构化返回
`unsupported`，不会猜一个无线方式或静默降级。

给 agent 使用时以 `aa4c commands --json` 为运行时真相，不要让 skill 或文档复制完整参数表。需要限制文件范围或处理不可信内容时使用
`aa4c mcp --read-root … --write-root …`；直接 CLI 与当前系统用户权限相同，不提供额外沙箱。

## 输出与退出码约定

- 默认输出给人看的文本；`--json` 输出单个 JSON 对象。长任务加 `--wait` 时逐行输出进度事件（NDJSON），最后一行是结果。
- 错误同样结构化：`{"error":{"code":"unreachable","message":"…","hint":"…"}}`。
- 退出码固定：

| 码 | 含义 |
|---|---|
| 0 | 成功 |
| 1 | 运行错误 |
| 2 | 用法错误（参数错、缺参数、互斥参数同时出现）|
| 3 | 找不到（人、设备、文件、命令）|
| 4 | 连不上 |
| 5 | 需要人确认，或权限不足 |

- 标准输出不是终端时**从不交互提问**；破坏性操作支持 `--dry-run`。
- 环境变量：`AA4C_HOME`（数据目录）、`AA4C_DEVICE_NAME`（首次启动时的设备名）。

## 需要人的步骤

加入设备、当面加联系人要比对核对码。命令行里的做法：`aa4c devices join` 打印加入码（文本形式的二维码内容 + 6 位数字）与核对码，
等待用户在另一台设备上确认；命令本身不能替人确认。

## 无界面设备的首次设置

`aa4c up` 第一次运行时生成身份，并在标准输出打印加入码（不写入 `logs/`，5 分钟过期，过期后用 `aa4c devices join` 重新生成）。在手机或电脑上「加入我的设备」输入它，之后这台机器就是「我的设备」，
后续管理都在手机或电脑上完成（[关键流程](../identity/flows.md)第 8 条）。
