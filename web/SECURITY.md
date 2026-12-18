# 安全策略（Security Policy）— linkee-vault-web

## 报告渠道

- 邮箱：`support@linkee.top`（标题请加 `[linkee-vault-web]`）
- 请勿在公开 issue / PR 中提交漏洞细节或真实凭据。

## 支持范围

本仓的 Vault 管理中心静态页面与 Go BFF：

- 页面是否可能展示/持久化密码明文（网页只应解元数据）；
- CSP、Cookie、CSRF、BFF 代理边界是否可绕过；
- 安全中心与 AI 接入页是否存在误导性安全承诺；
- 静态资源是否引入第三方供应链。

## 安全边界

1. 网页**不展示密码明文**；主密码只在浏览器内存用于解密元数据，不上传服务器、不写本地存储。
2. 本仓开源 ≠ 已通过安全审计。
3. 恶意服务端仍可篡改下发的网页/客户端，这是零知识存储无法防住的边界，已在安全中心写明。
4. 本机被完全控制、浏览器扩展/恶意脚本窃取输入不在防护范围内。

## 工程约束

- 禁止内联脚本/样式；CSP 保持严格模式。
- 不得新增 `localStorage` / `sessionStorage` / `document.cookie` 保存任何密钥或明文。
- 提交前运行 `scripts/check-secrets.sh`、`go test ./...`。
