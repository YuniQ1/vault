# 开源准备清单 — linkee-vault-service（063）

> 状态：**已开源（2026-12-11，Gitee `activeclub/linkee-vault-service`，master 分支）。**

| 项 | 状态 | 证据 / 命令 |
|---|---|---|
| 许可证（MIT OR Apache-2.0） | ✅ | `LICENSE-MIT`、`LICENSE-APACHE` |
| 安全策略 | ✅ | `SECURITY.md` |
| 密钥扫描 | ✅ | `scripts/check-secrets.sh` → `check-secrets: OK` |
| 构建确定性 | ✅ | Dockerfile `-trimpath -buildvcs=false`；Go 1.25 固定 |
| 单元/契约测试 | ✅ | `go test ./...` |
| 独立安全审计 | ⏳ 待外部执行 | 预算/审计方需使用者拍板 |
| Gitee 仓库公开 | ✅ | `activeclub/linkee-vault-service` 已公开，默认分支 master |

## 零知识可验证点

1. `vault_item` 只有 `*_ct` 密文、包装密钥与版本号；`vault_item_index` 只有条目名/字段名用于检索，没有 `password/username/notes` 明文字段。
2. 服务端不解密：代码中没有主密码、ARK、item_key 的输入路径。
3. 审计事件只存动作、结果、设备与加密标签；不含 Secret 值。

## 构建与验证

```bash
go test ./...
docker build -t linkee/vault-service .
```

## 部署凭据

本仓不包含部署凭据；生产 Secret 在 外部私有密钥管理系统，不在本仓。
