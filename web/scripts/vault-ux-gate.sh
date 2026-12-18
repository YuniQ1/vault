#!/usr/bin/env bash
# Vault UX 质量门：用 ego-browser 量测 8 路由 × 2 视口，产出截图/JSON/a11y。
# 用法：./scripts/vault-ux-gate.sh <BASE_URL> [OUT_DIR]
set -euo pipefail
BASE="${1:-http://127.0.0.1:28081}"
OUT="${2:-$(cd "$(dirname "$0")/.." && pwd)/verification/ux-gate-$(date +%Y%m%d-%H%M%S)}"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
sed -e "s#__BASE__#${BASE}#g" -e "s#__OUT__#${OUT}#g" "$(dirname "$0")/vault-ux-gate.mjs" > "$TMP"
mkdir -p "$OUT"
ego-browser nodejs < "$TMP"
