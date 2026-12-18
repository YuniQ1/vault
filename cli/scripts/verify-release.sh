#!/usr/bin/env bash
# 校验 dist/ 下发布产物的 SHA-256：有 .sha256 逐个核对，并核对汇总 SHA256SUMS。
set -euo pipefail
cd "$(dirname "$0")/.."
if [ ! -d dist ]; then
  echo "dist/ 不存在；先运行 scripts/build-release.sh" >&2
  exit 2
fi
cd dist
fail=0
for f in lkv-darwin-universal lkv-linux-x86_64 lkv-windows-x86_64.exe; do
  if [ ! -f "$f" ]; then
    echo "缺少产物：$f" >&2
    fail=1
    continue
  fi
  if [ -f "$f.sha256" ]; then
    shasum -a 256 -c "$f.sha256" || fail=1
  else
    echo "缺少校验文件：$f.sha256" >&2
    fail=1
  fi
done
if [ -f SHA256SUMS ]; then
  shasum -a 256 -c SHA256SUMS || fail=1
else
  echo "缺少 SHA256SUMS" >&2
  fail=1
fi
if [ "$fail" -ne 0 ]; then
  echo "verify-release: FAILED" >&2
  exit 1
fi
echo "verify-release: OK（所有产物哈希与清单一致）"
