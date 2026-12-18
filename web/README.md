# linkee-vault-web

Linkee Vault 的 Web 管理中心（M4 原型）。

- **MVP（当前）**：`static/` 无构建静态页（HTML/JS/CSS），Go 直接内嵌服务；功能：审计日志分页/筛选、设备撤销/锁定、变更记录、AI 接入页与公开安全中心。
- **公开页面**：`/vault/`（登录/管理）与 `/vault/security`（安全中心，无需登录）。
- **后续**：React 19 + Vite 版骨架保留（`src/`），待 npm registry 可用后平替；API 契约不变。
- 部署路径：`https://linkee.top/vault/`；API 同源 `/vault/api/`。
- 视角：Web **只展示元数据/审计，不展示密码明文**（spec D-8）。

```bash
# 本地预览静态页
python3 -m http.server 18081 --directory static
# 容器构建（待 local-ci/GitOps 接入）
docker build -t linkee/vault-web .
