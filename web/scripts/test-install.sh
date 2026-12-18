#!/bin/sh
# 回归：install.sh 在 UTF-8 locale 下，变量紧邻中文标点不能被 bash 当成变量名的一部分。
# 现象（已修）：`$ARCH（` 在 en_US.UTF-8 下报 `ARCH\uFFFD: unbound variable`。
set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
script="$root/static/install.sh"
out="$(mktemp "${TMPDIR:-/tmp}/lkv-install-test.XXXXXX")"
trap 'rm -f "$out"' EXIT HUP INT TERM

if ! LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 bash "$script" --dry-run >"$out" 2>&1; then
  echo "FAIL: install.sh --dry-run 在 UTF-8 locale 下退出非 0" >&2
  cat "$out" >&2
  exit 1
fi

if grep -q 'unbound variable' "$out"; then
  echo "FAIL: 仍存在未绑定变量（变量名被中文标点污染）" >&2
  cat "$out" >&2
  exit 1
fi

grep -q 'Linkee Vault CLI 安装' "$out"
grep -q '平台：' "$out"
grep -q 'dry-run' "$out"
echo "PASS: install.sh UTF-8 locale 回归"
