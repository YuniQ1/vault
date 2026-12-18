# 开源准备清单 — linkee-vault-cli（063）

> 状态：**已开源（2026-12-11，Gitee `activeclub/linkee-vault-cli`，master 分支）。**

| 项 | 状态 | 证据 / 命令 |
|---|---|---|
| 许可证（MIT OR Apache-2.0） | ✅ | `LICENSE-MIT`、`LICENSE-APACHE` |
| 安全策略 | ✅ | `SECURITY.md` |
| 密钥扫描 | ✅ | `scripts/check-secrets.sh` → `check-secrets: OK` |
| MCP 工具面验证 | ✅ | `scripts/verify-mcp.sh` → 无 reveal/copy/export、输出已脱敏 |
| 发布产物校验 | ✅ | `scripts/verify-release.sh`（需先构建 dist） |
| 可复现构建 | ✅ 基础 | `scripts/build-release.sh`：`--locked`、`SOURCE_DATE_EPOCH`、`CARGO_INCREMENTAL=0`、`-C debuginfo=0`；产物生成 `SHA256SUMS` |
| 独立安全审计 | ⏳ 待外部执行 | 预算/审计方需使用者拍板 |
| Gitee 仓库公开 | ✅ | `activeclub/linkee-vault-cli` 已公开，默认分支 master |

## 构建

```bash
cargo build --locked --release
./scripts/build-release.sh
./scripts/verify-release.sh
```

## 验证 MCP 安全属性

```bash
./scripts/verify-mcp.sh
```

## 历史与已知风险

- 仓库历史可能包含早期开发提交与构建产物；公开前建议由使用者确认是否需要保留完整历史。
- 本仓不包含服务端密钥、生产数据库或部署凭据；`scripts/check-secrets.sh` 已扫描当前树。
