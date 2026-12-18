# 开源准备清单 — linkee-vault-core（063）

> 状态：**已开源**（MIT OR Apache-2.0）。本清单记录可验证性证据。

| 项 | 状态 | 证据 |
|---|---|---|
| 许可证 | ✅ | `LICENSE-MIT`、`LICENSE-APACHE` |
| 安全策略 | ✅ | `SECURITY.md` |
| 加密契约对应 | ✅ | `README.md` 模块地图 |
| 测试向量 | ✅ | `cargo test` |
| 独立安全审计 | ⏳ 待外部执行 | `docs/security/AUDIT-SCOPE.md` |

## 说明

- 本仓是第一个信任锚点：只含客户端加密原语与密钥派生，不含服务端/账户数据/生产密钥。
- 服务端零知识不依赖本仓的公开，但本仓公开让第三方能独立审查加密实现。
