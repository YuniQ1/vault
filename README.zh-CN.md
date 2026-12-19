# Linkee Vault（AI 时代零明文密码库）

**让 AI 编程助手（Claude Code / Cursor / Windsurf / Codex / pi 等）安全调用凭据，但永远看不到密码明文。**

[English](README.md) · [安全边界与漏洞报告](SECURITY.md) · [发布下载](https://github.com/YuniQ1/vault/releases) · [在线管理中心](https://linkee.top/vault/) · [安全中心](https://linkee.top/vault/security)

---

## 为什么做 Linkee Vault？

在日常使用 AI 编程助手时，开发者经常陷入两难：
- 把 API Key / 数据库密码放进 `.env` 或聊天框 → **密钥进入大模型上下文、日志或误提交到仓库**。
- 每次手动执行命令 → **AI 自动化工作流频繁被打断**。

**Linkee Vault（`lkv`）** 将「持有凭据」与「调用凭据」彻底隔离：

- **1 步交互上手（`lkv init`）**：一次引导完成纯离线初始化、保存系统钥匙串，并自动探测本机 Claude Code / Cursor / Windsurf / Codex / pi 完成 MCP 接入。
- **一键导入 `.env`（`lkv import-env`）**：10 秒把项目里的 `.env` 整体导入加密凭据组，可选自动生成去值的 `.env.example`，全程绝不回显明文。
- **原生 MCP 服务（`lkv mcp`）**：只向 AI 暴露 `vault_list`、`vault_status`、`vault_exec`、`vault_generate`、`vault_request` 五个工具，**彻底不提供 reveal / copy / export 接口**；命令输出自动对本次注入密钥（原文、URL 编码、Base64）脱敏。
- **条目级 AI 权限控制**：每条凭据可独立设为「允许 AI（`allowed`）」「需确认（`needs_approval`）」「禁止 AI（`prohibited`）」。
- **可选端到端加密云同步**：Argon2id + HKDF-SHA256 + AES-256-GCM 客户端加密，支持多设备同步、字段级三方合并、设备远程撤销与取用审计。
- **全栈双协议开源（`MIT OR Apache-2.0`）**：加密核心、CLI/MCP、WASM 解密模块、Go 同步后端、Web 工作台在一个仓库内开箱编译验证。

---

## 60 秒快速上手

### 1. 安装 `lkv`

**Homebrew（macOS / Linux）：**
```bash
brew install yuniq1/tap/lkv
```

**一键脚本（macOS / Linux，强制校验 SHA-256）：**
```bash
curl -fsSL https://linkee.top/vault/install.sh | sh
# 如国内直连 GitHub 较慢，可切换镜像源：
LKV_SOURCE=cos curl -fsSL https://linkee.top/vault/install.sh | sh
```

也可直接从 [GitHub Releases](https://github.com/YuniQ1/vault/releases) 下载 macOS / Linux（x86_64、aarch64）/ Windows 预编译包，或源码编译（Rust >= 1.85）：
```bash
git clone https://github.com/YuniQ1/vault.git
cd vault
cargo build --release -p linkee-vault-cli
```

### 2. 1 步初始化并接入 AI 工具

```bash
# 交互向导：离线模式 -> 主密码 -> 记住钥匙串 -> 自动探测本机 AI 工具接入
lkv init

# 也可随时探测或配置任意 AI 客户端
lkv setup --detect
lkv setup --agent cursor --write
lkv setup --agent windsurf --write
lkv setup --agent claude --print-config
lkv setup --agent codex --print-config
```

### 3. 一键导入 `.env` 并零明文执行

```bash
# 把项目 .env 整体导入凭据组，并自动生成去值的 .env.example
lkv import-env .env --as my-app --create-example

# 仅预览将导入的变量名（绝不打印值，不改库）
lkv import-env .env --as my-app --dry-run

# 仅注入子进程环境变量执行命令（不打印明文，自动记审计）
lkv exec my-app -- your-command
```

---

## 仓库目录结构

```text
vault/
├── core/       # Rust 加密核心（Argon2id、HKDF、AES-256-GCM、CBOR 桶填充、字段级三方合并、审计哈希链）
├── cli/        # Rust 命令行工具、守护进程、系统钥匙串、`.env` 导入器与 `lkv mcp` stdio 服务
├── wasm/       # Rust -> WASM 浏览器端本地解密模块
├── service/    # Go 零知识密文同步服务端（PostgreSQL、OIDC/设备签名鉴权、增量同步、审计）
├── web/        # Go 内嵌单屏 Web 管理中心与公开安全中心（/vault/security）
├── packaging/  # Homebrew 安装配方模板
└── docs/       # 安全审计报告与参考资料
```

### 本地编译与测试

```bash
cargo test --workspace
(cd service && go test ./...)
(cd web && go test ./...)
```

---

## 安全边界声明

- 详细威胁模型与防护边界见 [`SECURITY.md`](SECURITY.md)。
- 2026-12-11 AI 辅助安全审计报告见 [`docs/SECURITY-AUDIT-20261211.md`](docs/SECURITY-AUDIT-20261211.md)（非独立第三方人工审计）。

## 开源许可

双许可协议（任选其一）：[MIT License](LICENSE-MIT) 或 [Apache License 2.0](LICENSE-APACHE)。
