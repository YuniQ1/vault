# Linkee Vault（AI 时代零明文密码库）

**让 AI 编程助手（Claude Code / Cursor / pi 等）安全调用凭据，但永远看不到密码明文。**

[English](README.md) · [安全边界与漏洞报告](SECURITY.md) · [在线管理中心](https://linkee.top/vault/) · [安全中心](https://linkee.top/vault/security)

---

## 为什么做 Linkee Vault？

在日常使用 AI Coding Agent 时，开发者经常面对两难：
- 把 API Key / 数据库密码放进 `.env` 或聊天框 → **密钥进入大模型上下文、日志或误提交到仓库**。
- 每次手动执行命令 → **AI 自动化工作流频繁被打断**。

**Linkee Vault（`lkv`）** 将「持有凭据」与「调用凭据」彻底隔离：

- **离线即用、零账号门槛**：执行 `lkv init --offline` 只需设一个主密码，1 分钟即可在本机加密使用，无需注册云账号。
- **原生 MCP 服务（`lkv mcp`）**：只向 AI 暴露 `vault_list`、`vault_status`、`vault_exec`、`vault_generate`、`vault_request` 五个工具，**彻底不提供 reveal / copy / export 接口**；命令输出自动对本次注入密钥（原文、URL 编码、Base64）脱敏。
- **多 Secret 凭据组**：一个主 key（如 `aliyun-aksk`）可同时管理多个字段（`ak` / `sk`）并绑定环境变量名，一次 `lkv exec` 整组注入子进程。
- **条目级 AI 权限控制**：每条凭据可独立设为「允许 AI（`allowed`）」「需确认（`needs_approval`）」「禁止 AI（`prohibited`）」。
- **可选端到端加密云同步**：Argon2id + HKDF-SHA256 + AES-256-GCM 客户端加密，支持多设备同步、字段级三方合并、设备远程撤销与取用审计。
- **全栈双协议开源（`MIT OR Apache-2.0`）**：加密核心、CLI/MCP、WebAssembly 解密模块、Go 同步后端、Web 工作台全部在一个仓库内，开箱即可本地编译与审计。

---

## 1 分钟快速上手（纯离线模式）

### 1. 安装 `lkv`

**macOS 一键安装：**
```bash
curl -fsSL https://linkee.top/vault/install.sh | bash
```

**源码编译（macOS / Linux / Windows，需 Rust >= 1.85）：**
```bash
git clone https://github.com/YuniQ1/vault.git
cd vault
cargo build --release -p linkee-vault-cli
# 编译产物位于 ./target/release/lkv
```

### 2. 初始化并录入凭据

```bash
# 初始化纯本地加密库（不需要联网或账号）
lkv init --offline

# 将解锁凭据保存到系统钥匙串（仅需一次）
lkv keychain-set

# 通过标准输入或安全弹窗录入密钥（不经过命令行参数和 AI 上下文）
lkv set aliyun-aksk ak --env ALIBABA_CLOUD_ACCESS_KEY_ID --value-stdin
lkv set aliyun-aksk sk --env ALIBABA_CLOUD_ACCESS_KEY_SECRET --value-stdin
lkv request github token --env GITHUB_TOKEN

# 注入子进程环境变量执行命令（不打印明文，自动记录审计）
lkv exec aliyun-aksk -- your-command
```

### 3. 接入 AI 编程工具（MCP）

```bash
# 输出或写入 Claude Code / Cursor / pi 的 MCP 配置
lkv setup --agent claude --print-config
lkv setup --agent cursor --print-config
lkv setup --agent pi --write
```

---

## 仓库目录结构

```text
vault/
├── core/      # Rust 加密核心（Argon2id、HKDF、AES-256-GCM、CBOR 桶填充、字段级三方合并、审计哈希链）
├── cli/       # Rust 命令行工具、常驻守护进程、系统钥匙串适配与 `lkv mcp` stdio 服务
├── wasm/      # Rust -> WASM 浏览器端本地解密模块
├── service/   # Go 零知识密文同步服务端（PostgreSQL、OIDC/设备签名鉴权、增量同步、审计）
├── web/       # Go 内嵌单屏 Web 管理中心与公开安全中心（/vault/security）
└── docs/      # 安全审计报告与参考资料
```

### 本地编译与测试

```bash
# 运行全部 Rust 测试（core + cli + wasm）
cargo test --workspace

# 运行 Go 服务端测试
(cd service && go test ./...)

# 运行 Web 管理中心测试
(cd web && go test ./...)
```

---

## 安全边界声明

我们坚持诚实披露安全边界，不宣称「绝对安全」：
- 详细威胁模型与防护边界见 [`SECURITY.md`](SECURITY.md)。
- 2026-12-11 AI 辅助安全审计报告见 [`docs/SECURITY-AUDIT-20261211.md`](docs/SECURITY-AUDIT-20261211.md)（非独立第三方人工审计）。

## 开源许可

本项目采用双许可协议（任选其一）：
- [MIT License](LICENSE-MIT)
- [Apache License 2.0](LICENSE-APACHE)
