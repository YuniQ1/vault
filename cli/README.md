# linkee-vault-cli

Linkee Vault 的桌面 CLI 与常驻守护进程（Rust）。

- 契约：`specs/028-linkee-vault/`
- 当前开发版本：`0.4.0`（macOS universal；Linux/Windows 产物已构建，仅 macOS 走公开一键安装）
- Windows 自启：优先建计划任务 `LinkeeVaultDaemon`；**非管理员会被系统拒绝（Access is denied）**，此时自动回退到 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 用户启动项，并立刻后台拉起一次 daemon。`lkv install` 在「当前 exe 已在 PATH 上」时不再复制第二份到 `%LOCALAPPDATA%`。
- Windows 差异：`login` 用 `ShellExecuteW` 打开浏览器（早期版本走 `cmd /c start`，URL 里的 `&` 会被 cmd 截断，导致授权页报 `client_id/redirect_uri 必填`）；输出前把控制台代码页临时切到 UTF-8，退出时还原，cmd 里不再乱码；用户目录优先 `USERPROFILE`（Windows 默认没有 `HOME`，Git Bash 的 `HOME` 还是 `/c/...` 形式，原生 exe 用不了）。
- 已实现：`init/connect/login/join/add/set/ls/show/copy/reveal/rm/exec/conflicts/resolve/update/check/sync/devices/export/import/doctor/setup/request/mcp`、launchd/systemd/Windows Service 骨架

```bash
cargo build
cargo run -- --help
cargo run -- doctor
```

安全纪律：默认不打印密码/密钥；`lkv exec` 只注入子进程；`lkv copy` 只写剪贴板不打印；
`lkv reveal` 仅限人工终端 + 输入 `yes` 二次确认；`lkv show` 不展示用户名/密码。
同步时仅主 key 和字段名用于云端分页/模糊检索；Secret 值、备注、env 与密钥材料仍只存密文。

## 一键安装（macOS 通用二进制，私有测试）

```bash
curl -fsSL https://linkee.top/vault/install.sh | bash
```

- `scripts/build-release.sh`：构建 arm64+x86_64 通用二进制 + sha256（产物 `dist/` 不入库）。
- 仅本机：`lkv init --offline` → `lkv keychain-set`；不需要微信或云端。
- 在线：只需 `lkv login` 并输入主密码，自动初始化/云加入/同步/启动后台；恢复码/旧设备批准为可选增强，不需要 connect/sync/install。主密码只在本机解包校验，忘记后无法找回。
- **登录态不过期**：登录后以本机设备私钥签名作为长期凭证，不会因为令牌到期掉线；只有两种方式失效——在管理页撤销该设备，或执行 `lkv logout`（会一并撤销本机设备并清除登录态，本地加密库保留）。
- 后台每 6 小时验签自动更新：仅更高版本，下载校验、备份、原子替换并重启；失败保留旧版。

## MCP：AI 的第一入口（0.4.0）

```bash
# 一条命令写入 pi / Cursor 的 MCP 配置（Claude Code 会打印 claude mcp add 命令）
lkv setup --agent pi --write

# 手动查看配置 / 启动 stdio MCP 服务
lkv setup --agent pi --print-config
lkv mcp
```

MCP 工具面**只有**：

| 工具 | 作用 |
|---|---|
| `vault_status` | 本地库是否存在、是否解锁、模式、条目数 |
| `vault_list` | 条目名、类型、标签、字段名与环境变量绑定（无 Secret） |
| `vault_exec` | Secret 注入子进程执行命令；返回前按本次 Secret 值脱敏 |
| `vault_generate` | 本地生成随机 Secret 并直接写入，不回显值 |
| `vault_request` | 打开本机安全输入，让人类输入后直接写入，AI 只收到「已保存」 |

**没有** reveal / copy / export。每次调用写本地审计；在线模式上报云端审计（program=`mcp:<client>`）。

## 多 Secret 与 AI 只写

```bash
# Secret 经 stdin 或工具内部生成进入，不能放 argv；输出不回显值
lkv set aliyun-aksk ak --env ALIBABA_CLOUD_ACCESS_KEY_ID --value-stdin
lkv set aliyun-aksk sk --env ALIBABA_CLOUD_ACCESS_KEY_SECRET --value-stdin
lkv set example token --generate

# 一次注入整组字段；测试命令只检查变量，不要打印
lkv exec aliyun-aksk -- your-command

# 人类本机输入（AI 不接触值）
lkv request aliyun-aksk sk --env ALIBABA_CLOUD_ACCESS_KEY_SECRET
```

新建条目默认 `allowed`；`needs_approval` / `prohibited` 的显式设置仍会被 set/exec 拒绝。
`lkv conflicts` 不显示候选值，`lkv resolve <主key> <字段> --keep local|remote` 后再同步。
不同字段自动 merge，同字段双边不同修改必须人工裁决。

## 更新与签名清单

- `lkv update --check`：验签检查最新版本，只读。
- `lkv update`：确认后下载、校验 SHA-256、替换当前二进制并备份；`--yes` 供脚本使用。
- `lkv daemon --update-check-interval 21600`：后台每 6 小时验签检查，写 `~/.linkee-vault/update.json`；`0` 关闭。
- 清单签名：P-256 ECDSA-SHA256；发布机私钥 `~/.linkee-vault-release/update-signing-key.pem`（0600，不入库）。
- 签发：`scripts/sign-update-manifest.sh --key ... --version ... --sha256 ... --download-url ... --out ...`
- 测试可用 `LKV_UPDATE_PUBKEY` 覆盖公钥；生产使用内置公钥。
