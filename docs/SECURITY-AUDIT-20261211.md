# Linkee Vault 开源前 AI 安全审计报告

**日期**：2026-12-11
**审计方式**：AI 自动化扫描 + 人工代码审查（非独立第三方审计）
**审计对象**：`linkee-vault-core`、`linkee-vault-cli`、`linkee-vault-service`、`linkee-vault-web`
**关联任务**：`tasks/20261211-01-vault-ai-trust/`

## 一、结论

**PASS（允许将 CLI / 服务端 / Web 三个仓设为公开）。**

- 全历史密钥扫描：四个仓均 **0 条真实凭据命中**；Web 的 Prism 生成清单为 SHA-256 哈希，原 6 条 `generic-api-key` 为误报，已用 `gitleaks.toml` 白名单排除。
- 用本机 `cred` 中 20 条真实凭据逐条比对四个仓的全历史：**0 命中**。
- 代码中未发现：真实主密码、数据库口令、云厂商密钥、私钥、URL 内嵌凭据、集群节点 IP。
- 依赖扫描：Go 侧 `govulncheck`（Go 1.27.5）零漏洞；Rust 侧 `cargo audit` 无已知可利用漏洞（仅 `chrono` unmaintained 提示）。
- 发现并已修复 2 个卫生问题（见 F-01/F-02）；保留 2 个已记录的低/中风险项（F-03/F-04）。

## 二、审计范围与版本

| 仓库 | 审计时 HEAD | 扫描提交数 |
|---|---|---|
| `linkee-vault-core` | `5db680a` | 10 |
| `linkee-vault-cli` | `c408a0e` | 74 |
| `linkee-vault-service` | `6b498c0` | 47 |
| `linkee-vault-web` | `40f5e74` | 72 |

## 三、密钥与敏感信息扫描

### 3.1 Gitleaks 全历史扫描

工具：gitleaks `8.30.1`，`gitleaks git --all`，扫描所有 refs 的完整历史。

| 仓库 | 结果 | 证据 |
|---|---|---|
| core | 0 findings | `verification/security-audit/linkee-vault-core.json` |
| cli | 0 findings | `verification/security-audit/linkee-vault-cli.json` |
| service | 0 findings | `verification/security-audit/linkee-vault-service.json` |
| web | 0 findings（含白名单） | `verification/security-audit/linkee-vault-web.json` |

Web 白名单只排除 `static/prism-generated/manifest.json`：该文件记录的是 `tokens.css` / `tokens.json` 等生成物的 SHA-256，不是 API Key；见 `code/frontend/linkee-vault-web/gitleaks.toml`。

### 3.2 真实凭据精确比对

从本机 `cred` 读取 20 条已录入凭据（Gitee、腾讯云 COS、阿里云 ACR、微信、DeepSeek、Anthropic、Kimi、GitHub、Grove、Vault 告警等），对四个仓的 `git log -p --all` 做逐值比对。脚本只输出变量名与命中次数，不输出值。

**结果：0 命中。** 未参与比对的 9 条（`mcp-gateway/dsh-static-token` cred 格式异常、`wechat/open-platform-console`、`grove/qa-test-account`、`feishu/linkee-agent`、`feishu/linkee-agent-app`、`deepseek/eval-judge`、`linkee/db-file-service`、`linkee/db-auth-service`、`linkee/auth-signing-key`）当前未录入或格式异常；这些没有可泄漏的值，补录后建议再跑一次。

### 3.3 模式扫描

| 模式 | 结果 |
|---|---|
| `BEGIN RSA/EC/OPENSSH PRIVATE KEY` | 0 |
| AWS `AKIA...` / 阿里云 `LTAI...` / GitHub `ghp_...` / Gitee token / Slack token | 0 |
| `postgres://` / `mysql://` / `redis://` 带口令 URL | 修复后 0（历史中曾有本地演练固定口令 `devonly`，见 F-01） |
| 生产节点 IP `<production-node-ip>`、私网 IP、`.svc.cluster.local` | 当前树 0（历史中曾有 Web 默认集群 DNS，见 F-02） |
| `LKV_WEB_BFF_SECRET=...` 硬编码 | 0 |

## 四、代码审查要点

### 4.1 服务端（linkee-vault-service）

- 数据表设计：`vault_item` 只有 `meta_ct` / `secret_ct` / rev / size；`vault_item_index` 仅有条目名/字段名（049 明确允许，用于网页检索），没有密码/用户名/备注明文字段。
- 认证：OIDC 验签 + 设备 P-256 签名；BFF 使用 HMAC 签名与 `vault_sid` HttpOnly Cookie；`LKV_DEV_AUTH` 仅在显式环境变量下启用，生产 GitOps 未设置。
- 授权：BFF 白名单限制 Web 只能访问审计/设备/索引/设备管理接口，`/keys`、`/sync`、条目密文接口对 BFF 拒绝。
- SQL：未发现字符串拼接 SQL 或用户输入直接进入查询；全部使用 pgx 参数化。
- 日志：未发现记录密码/Secret 明文；错误响应不带内部堆栈。

### 4.2 Web（linkee-vault-web）

- 严格 CSP（`script-src 'self' 'unsafe-eval'` 仅因 WASM）、`frame-ancestors 'none'`、`nosniff`、HSTS。
- `app.js` 不使用 `localStorage` / `sessionStorage` / `document.cookie` 保存密钥或明文；主密码只存在于页面内存，锁定/隐藏即清除。
- 所有动态 HTML 均经 `esc()` 或 `textContent`；未发现直接拼接未转义用户输入的 XSS 路径。
- **重要边界**：Web 解锁时会从服务端取 `master_wrap` 与 `secret_ct`，在浏览器内解密——因此网页本身能显示/复制密码；**服务器仍无法解密**，但恶意服务端下发篡改 JS 或浏览器 XSS 会破坏客户端。安全中心已将此列入「零知识不能防住」。
- 默认 `LKV_VAULT_API` 已从集群内 DNS 改为 `http://127.0.0.1:8080`，生产通过环境变量注入。

### 4.3 CLI / MCP（linkee-vault-cli）

- `lkv mcp` 工具面仅 5 个：`vault_list` / `vault_status` / `vault_exec` / `vault_generate` / `vault_request`，**无 reveal/copy/export**。
- `vault_exec` 输出对原值、URL 编码、标准/URL-safe base64 做脱敏，并限制 64KB；每次调用写本地/云端审计，program 为 `mcp:<client>`。
- `vault_request` 走本机隐藏输入（macOS `osascript`，其他平台 TTY），值不进入 MCP 响应。
- 本地库 `vault.bin` 0600；设备私钥 0600；`lkv reveal/copy` 仍要求 TTY，MCP 不暴露。
- P-256 依赖已从 `crypto-bigint 0.5.5`（RUSTSEC-2026-0387）升级到 `0.7.12`；`cargo audit` 仅剩 `chrono` unmaintained 提示。

### 4.4 加密核心（linkee-vault-core）

- Argon2id（m=65536,t=3,p=4）、HKDF-SHA256 域分离、AES-256-GCM；服务端代码无解密路径。
- 测试覆盖 KAT/错误密码/恢复码/审计链；无网络与文件 IO。

## 五、发现清单

| 编号 | 严重性 | 发现 | 处置 |
|---|---|---|---|
| F-01 | 中（已修复） | `linkee-vault-service/scripts/backup-restore-drill.sh` 使用本地演练固定口令 `devonly` | 改为每次随机生成临时口令（commit `8499147`）；该字符串仍在历史提交中，但只是本地临时测试口令，不是生产凭据 |
| F-02 | 低（已修复） | `linkee-vault-web/auth.go` 默认值含集群内 DNS `vault-service.vault-service.svc.cluster.local` | 改默认 `http://127.0.0.1:8080`，生产由 GitOps 注入（commit `c817b6b`）；历史仍含该字符串，非密码 |
| F-03 | 中（接受并记录） | Web BFF 的设备撤销/全端锁定/账户删除没有 step-up 二次认证（契约原要求） | 已有 same-origin CSRF + HttpOnly + 二次确认；XSS 场景下不额外防护。建议后续 064 增加 step-up，不阻塞本次开源 |
| F-04 | 低（记录） | `chrono` crate 标记 unmaintained（无已知可利用 CVE） | 保留，后续替换为 `time` 或移除；不阻塞开源 |
| F-05 | 信息 | 开发机 Go 1.27.4 标准库有 4 条已修复漏洞；生产 Dockerfile 使用 `golang:1.25-alpine` | 使用 Go 1.27.5 复跑 `govulncheck` 零漏洞；发布前重建镜像时使用最新 1.25 patch 基础镜像 |

## 六、依赖与测试结果

- `govulncheck`（Go 1.27.5）：service / web **No vulnerabilities found**。
- `cargo audit`：CLI 0 个已知可利用漏洞（`chrono` unmaintained 警告）；core 仅 yanked 警告。
- `go test ./...`：service 31 passed，web 16 passed。
- `cargo test --locked`：CLI 全部测试通过（13/22/5/5/3/4/6/2）。
- `cargo clippy`：无 error；仅有既有 warning。
- `check-secrets.sh`：四仓全部 `OK`。

## 七、审计边界

本报告是 **AI 安全审计**，不是独立第三方审计，不能替代外部安全审计；审计范围不含 197 集群、数据库备份、网络配置、移动端 App 与第三方依赖自身漏洞。公开后仍需按 `docs/security/AUDIT-SCOPE.md` 安排独立审计。

## 八、开源准入判定

满足以下条件后允许公开：`F-01`、`F-02` 已修复；`F-03` 作为已知风险记录；未发现真实凭据或私钥。**结论：PASS，可公开 CLI / 服务端 / Web 三仓。**

## 九、发布结果（2026-12-11）

审计通过后已执行：

- `activeclub/linkee-vault-cli`：`private=false`，公开，仅 `master` 分支；
- `activeclub/linkee-vault-service`：`private=false`，公开，仅 `master` 分支；
- `activeclub/linkee-vault-web`：`private=false`，公开，仅 `master` 分支；
- `activeclub/linkee-vault-core`：原本已公开，仅 `master` 分支。

四仓远程与本地分支均只剩 `master`；被删除的旧本地分支备份在
`~/linkee-repo-backups/20261211-vault-open-source/`。
