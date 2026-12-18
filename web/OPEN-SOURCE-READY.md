# 开源准备清单 — linkee-vault-web（063）

> 状态：**已开源（2026-12-11，Gitee `activeclub/linkee-vault-web`，master 分支）。**

| 项 | 状态 | 证据 / 命令 |
|---|---|---|
| 许可证（MIT OR Apache-2.0） | ✅ | `LICENSE-MIT`、`LICENSE-APACHE` |
| 安全策略 | ✅ | `SECURITY.md` |
| 密钥扫描 | ✅ | `scripts/check-secrets.sh` → `check-secrets: OK` |
| 单元/页面测试 | ✅ | `go test ./...` |
| 公开安全中心 | ✅ | `GET /vault/security` → `static/security.html` |
| 独立安全审计 | ⏳ 待外部执行 | 预算/审计方需使用者拍板 |
| Gitee 仓库公开 | ✅ | `activeclub/linkee-vault-web` 已公开，默认分支 master |

## 构建与验证

```bash
go test ./...
go build -o /tmp/linkee-vault-web .
```

## 静态资源边界

- 页面不引用第三方脚本、样式、字体 CDN；只用本仓 `prism-generated/tokens.css` 与 `style.css`。
- 页面不把主密码或明文写入 `localStorage` / `sessionStorage` / Cookie。
- 安全中心页面公开可访问，不包含任何真实用户数据。
