# 安全策略（Security Policy）— linkee-vault-service

## 报告渠道

- 邮箱：`support@linkee.top`（标题请加 `[linkee-vault-service]`）
- 请勿在公开 issue / PR 中提交漏洞细节或真实凭据。

## 支持范围

本仓的 Go 服务端：

- 服务端是否可能接触/存储密码明文（必须只存密文与包装密钥）；
- 设备签名、BFF 签名、OIDC 验签与权限边界；
- 审计事件是否包含明文或可反推的敏感索引；
- SQL 注入、路径穿越、限流与 DoS 防护；
- 迁移脚本是否引入明文字段。

## 安全边界

1. **服务端零知识**：服务端只存密文、包装密钥与最小元数据；没有主密码/ARK/item_key，数据库与备份无法解密。
2. 本仓开源 ≠ 已通过安全审计。
3. 服务端仍可拒绝服务、回滚或选择性遗漏审计事件；零知识不承诺抗主动作恶。
4. 部署环境、集群、数据库运维与备份策略不属于本仓代码审查范围。

## 工程约束

- 不得存储 password/username/notes/Secret 明文；条目名/字段名只允许进入最小检索索引，且不得含值。
- 日志、错误消息、审计导出不得包含 Secret 或密文以外的敏感值。
- 构建固定 `-trimpath -buildvcs=false`；发布镜像需可追溯到 Git 提交。
- 提交前运行 `scripts/check-secrets.sh`、`go test ./...`。
