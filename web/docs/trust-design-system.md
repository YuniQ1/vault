# Vault 信任设计系统（开发者速查）

完整版在 harness：
- `specs/065-vault-trust-design-system/spec.md`
- `tasks/20261212-01-vault-trust-design-system/TRUST-DESIGN-SYSTEM.md`
- `tasks/20261212-01-vault-trust-design-system/INTERACTION-SPEC.md`

## 四条铁律

1. **承诺 → 机制 → 证据 → 复跑**：每个安全承诺都要一次点击内接上证据。
2. **公开页有表现力，后台有效率**：登录/安全中心用大字与证据卡；登录后用状态条与数据表。
3. **不伪造**：AI 权限无数据时显示「未接入」；发布校验无产物时写「待发布」。
4. **只使用 060 棱镜令牌**：不新增主题色、外部字体、图片库或 UI 框架。

## 可复用组件

| 组件 | CSS | 用途 |
|---|---|---|
| 信任证据条 | `.trust-row` / `.trust-chip` | 登录页、安全中心 |
| 证据卡 | `.proof-card` | 安全中心首屏 |
| 边界两栏 | `.visibility-grid` | 服务器可见/不可见 |
| 安全状态条 | `.status-slab` | 概览首屏 |
| 数据表 | `.data-table` / `.data-head` | 密码条目、访问记录 |
| 设备行 | `.device-card` / `.device-details` | 设备列表 |
| 变更分组 | `.change-day` / `.change-row` | 变更历史 |
| 空/加载/错 | `.empty-state` / `.skeleton-card` / `.inline-error` | 全站状态 |

## 页面模板

- 公开信任页：品牌条 → H1 → 一句机制 → 4 证据 → 1 主 CTA → 证据卡 → 01–05 章节。
- 安全控制台：H1 → 状态条 → 指标带 → 最近访问 + AI 摘要 + 最近变更。
- 高密度数据页：H1 → 锁定提示 → 搜索 → 数据表 → 分页 → 帮助。

## 安全文案

以 `specs/063-vault-ai-trust/spec.md` 为准：不写「绝对安全」；AI 审计写「AI 辅助安全审计报告（非第三方）」；明确零知识不能防住的四类风险。
