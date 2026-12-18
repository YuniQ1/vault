#!/usr/bin/env bash
# 开源前密钥扫描：扫描 git 跟踪的文本文件，发现常见凭据格式/私钥/硬编码口令即失败。
# 只读；不会修改文件。测试夹具（*_test.go、tests/、testdata/）中的假数据不计入。
set -euo pipefail
cd "$(dirname "$0")/.."

EXCLUDES=(
  ':(exclude)*_test.go'
  ':(exclude)tests/**'
  ':(exclude)testdata/**'
  ':(exclude)*.lock'
  ':(exclude)go.sum'
  ':(exclude)package-lock.json'
  ':(exclude)pnpm-lock.yaml'
  ':(exclude)*.sha256'
  ':(exclude)dist/**'
  ':(exclude)target/**'
  ':(exclude)node_modules/**'
)
PATTERNS=(
  '-----BEGIN (RSA|EC|OPENSSH|DSA) PRIVATE KEY-----'
  'AKIA[0-9A-Z]{16}'
  'LTAI[0-9A-Za-z]{12,}'
  'ghp_[0-9A-Za-z]{36}'
  'github_pat_[0-9A-Za-z_]{20,}'
  'gitee_[0-9a-f]{32}'
  'xox[baprs]-[0-9A-Za-z-]{10,}'
  'sk-[A-Za-z0-9]{20,}'
  'LKV_WEB_BFF_SECRET[=:][[:space:]]*[^[:space:]{$][^[:space:]]{8,}'
)
fail=0
for pattern in "${PATTERNS[@]}"; do
  if out="$(git grep -I -n -E "$pattern" -- . "${EXCLUDES[@]}" 2>/dev/null)"; then
    [ -n "$out" ] || continue
    echo "疑似凭据命中：$pattern" >&2
    echo "$out" >&2
    fail=1
  fi
done
if git ls-files | grep -E '(^|/)\.env($|\.)' >/tmp/lkv-env-files.$$ 2>/dev/null; then
  echo "禁止提交 .env 文件：" >&2
  cat /tmp/lkv-env-files.$$ >&2
  fail=1
fi
rm -f /tmp/lkv-env-files.$$
if git ls-files | grep -E '\.(pem|key|p12|pfx)$' >/tmp/lkv-key-files.$$ 2>/dev/null; then
  echo "禁止提交私钥/证书文件：" >&2
  cat /tmp/lkv-key-files.$$ >&2
  fail=1
fi
rm -f /tmp/lkv-key-files.$$
if [ "$fail" -ne 0 ]; then
  echo "check-secrets: FAILED" >&2
  exit 1
fi
echo "check-secrets: OK（未发现私钥/常见凭据/硬编码口令）"
