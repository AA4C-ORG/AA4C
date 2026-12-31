# AA4C 发布签名与双轨分发说明

从 `v0.0.8` 起，AA4C 所有官方预编译发布产物均在同一批次构建后同时发布至两处官方源，并附带基于系统原生 OpenSSH Ed25519 的独立签名清单：

- **主下载源（国内直连优先）**：`https://dl.aa4c.com/releases/<tag>/`（Cloudflare R2 公开存储桶）
- **归档源**：`https://github.com/AA4C-ORG/AA4C/releases/download/<tag>/`

两处来源存放**完全逐字节一致**的 14 件资产（3 份桌面组合包、3 份独立 CLI 包、6 份 `.sha256`、`manifest.json`、`manifest.json.sig`），镜像过程只复制不重打包。

## 发布验签公钥

公开 `allowed_signers` 文件位于仓库 [keys/release-signing.pub](../keys/release-signing.pub)（同步发布于 `https://aa4c.com/keys/release-signing.pub` 与 `https://dl.aa4c.com/keys/release-signing.pub`）：

- **Signer Identity (`-I`)**：`release@aa4c.com`
- **算法**：`ssh-ed25519`（RFC 8032 确定性签名）
- **SHA-256 指纹**：`SHA256:oZUgoLvLvHXnNmoFOg1l/rp/jv0eoaMfEcVVwxlXw3M`
- **隔离命名空间 (`-n`)**：
  - `aa4c-release-manifest`：版本全平台清单 `releases/<tag>/manifest.json`
  - `aa4c-release-channel`：通道指针 `channels/preview.json` / `channels/stable.json`
  - `aa4c-installer`：官方安装脚本（预留）

手动验签示例（macOS / Linux / Windows 10+ 系统内置 OpenSSH 即可，无需安装 GPG 或其他第三方工具）：

```sh
ssh-keygen -Y verify \
  -f keys/release-signing.pub \
  -I release@aa4c.com \
  -n aa4c-release-manifest \
  -s manifest.json.sig < manifest.json
```

## 防篡改、有效期与防降级策略

1. **逐字节一致性校验**：CI 打包阶段强制断言独立 CLI 包（`aa4c-cli-<tag>-<target>`）中的 `aa4c` 可执行文件与同平台桌面组合包（`aa4c-<tag>-<target>`）中的 `aa4c` 逐字节 SHA-256 完全一致，同时拒绝路径穿越与非普通文件条目。
2. **不可变发布与回读门禁**：
   - GitHub Releases 先创建草稿、逐件核对全部 14 件资产大小与 SHA-256 后原子公开；已公开标签拒绝覆写。
   - Cloudflare R2 先检查 `releases/<tag>/` 不可变冲突，上传 14 件资产后，从公开地址 `https://dl.aa4c.com/releases/<tag>/...` 逐件回读核对字节数、SHA-256 并重新验签 `manifest.json.sig`；**全部通过后**才原子切换 `channels/<channel>.json` 与 `.sig`。任一环节失败时旧通道指针保持不动。
3. **元数据有效期**：每份 `manifest.json` 与 `channels/<channel>.json` 均带有 180 天有效期（`expires_at` / `expires_epoch`），防止攻击者长期重放过期清单（冻死攻击）。安装器默认拒绝已过期清单。
4. **防静默降级与错误隔离**：签名校验失败、摘要不匹配或清单过期时，安装器必须立即停止并返回专用非零退出码，绝不静默切换其他版本或绕过校验。

## 密钥轮换与撤销流程

- **正常轮换**：
  1. 在离线可信环境生成新的 Ed25519 密钥对，将新公钥以 `valid-after` / `valid-before` 过渡窗口追加进 `keys/release-signing.pub` 与官网 `static/keys/release-signing.pub`；
  2. 先发布新版安装器内置新旧双公钥，完成过渡后再更新 GitHub Actions Secret `RELEASE_SIGNING_KEY`；
  3. 过渡期结束后从 `keys/release-signing.pub` 移除旧密钥（或保留仅覆盖旧历史时间的 `valid-before` 区间）。
- **紧急撤销（疑似私钥泄露）**：
  1. 立即撤销并替换 GitHub Actions Secret `RELEASE_SIGNING_KEY`；
  2. 立刻在主仓与官网移除泄露公钥（并发布安全通告与新公钥指纹），必要时附带 OpenSSH KRL 吊销列表；
  3. 重新核对最近发布的 `releases/<tag>/` 资产与提交哈希，如发现异常立刻撤下受影响通道指针并重新用新密钥签发新补丁版本（永不覆写旧标签）。
