# Vault UX 质量门（开发者速查）

完整版：`tasks/20261212-01-vault-trust-design-system/UX-QUALITY-GATE.md`

## 一键自动门

```bash
cd code/frontend/linkee-vault-web
./scripts/vault-ux-gate.sh <BASE_URL> <OUT_DIR>
# 本机示例：./scripts/vault-ux-gate.sh http://127.0.0.1:28081 /tmp/vault-gate
```

产出：8 路由 × 2 视口截图、a11y 树、`metrics.json`、`REPORT.md`。

## 发布红线

- 每页 H1 = 1；首屏主按钮 ≤ 1
- 390px 无横向滚动
- 所有可见触控目标 ≥ 44×44
- 普通文字对比度 ≥ 4.5:1
- axe serious/critical = 0
- Lighthouse accessibility ≥ 90（目标 ≥95）
- 060 检查表全绿

## axe / Lighthouse

- axe：注入 `axe-core` 后运行 `axe.run()`；`region` 若是浏览器扩展 overlay 可忽略，其余必须修。
- Lighthouse：`npx lighthouse <URL> --only-categories=accessibility,best-practices,performance`。
- 真人理解测试：5 名未使用过 Vault 的真实用户，30 秒理解 ≥80%、4 任务成功率 ≥90%、平均用时下降 ≥30%、SUS ≥80。未执行时报告必须写「未验证」，不能用模拟用户替代。
