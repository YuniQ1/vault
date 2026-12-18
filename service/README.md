# linkee-vault-service

Linkee Vault 的 Go 同步服务（specs/028）：只存密码密文、包装密钥与最小元数据（条目名/字段名检索索引），不实现解密。

- 规格：`specs/028-linkee-vault/`
- 当前阶段：M6 生产（OIDC/BFF、设备签名、同步、审计、索引；只存密文）
- 端口：`LKV_LISTEN`，默认 `:8080`

```bash
go vet ./...
go test ./...
go run ./cmd/vault-service
curl -sS localhost:8080/vault/healthz
```

安全纪律：不记录明文/令牌；数据库连接串只经环境变量注入（A 层 Secret），禁止写入仓库。

## 零知识与开源

- 安全模型与可验证说明：`OPEN-SOURCE-READY.md`、`SECURITY.md`；产品侧见 https://linkee.top/vault/security
- 服务端只存 `meta_ct` / `secret_ct` 与包装密钥；`vault_item_index` 仅有条目名/字段名用于检索。没有主密码、ARK、item_key，无法解密。
- 本仓源码已于 2026-12-11 公开（master 分支，MIT OR Apache-2.0）；AI 安全审计见 [`SECURITY-AUDIT-20261211.md`](https://gitee.com/activeclub/linkee-vault-core/blob/master/SECURITY-AUDIT-20261211.md)，独立第三方审计尚未执行。
