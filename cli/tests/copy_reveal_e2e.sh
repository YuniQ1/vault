#!/bin/sh
# copy/reveal 的 pty 回归：需要 expect；没有 expect 时跳过。
# 不访问真实 ~/.linkee-vault；临时 LKV_HOME + 假 pbcopy。
set -eu

BIN="${LKV_BIN:-$(pwd)/target/release/linkee-vault-cli}"
[ -x "$BIN" ] || { echo "缺少二进制：$BIN（先 cargo build --release）" >&2; exit 1; }
command -v expect >/dev/null 2>&1 || { echo "SKIP: 未安装 expect"; exit 0; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM
export LKV_HOME="$TMP/home"
export LKV_MASTER_PASSWORD="test-master-123"
mkdir -p "$TMP/bin"
cat > "$TMP/bin/pbcopy" <<'SH'
#!/bin/sh
cat > "$LKV_CB_CAPTURE"
SH
chmod 755 "$TMP/bin/pbcopy"
export LKV_CB_CAPTURE="$TMP/clip.txt"
export PATH="$TMP/bin:/usr/bin:/bin:/usr/sbin:/sbin"

SECRET="dummy-secret-xyz"
"$BIN" init >/dev/null
printf '%s\n' "$SECRET" | "$BIN" add demo --username alice --value-stdin >/dev/null

fail() { echo "FAIL: $*" >&2; exit 1; }

# 1) 非 TTY 拒绝
if "$BIN" copy demo </dev/null >/dev/null 2>"$TMP/e1"; then fail "copy 非 TTY 未拒绝"; fi
grep -q '仅限人工终端' "$TMP/e1" || fail "copy 非 TTY 错误文案不对"
if printf 'yes\n' | "$BIN" reveal demo >/dev/null 2>"$TMP/e2"; then fail "reveal 非 TTY 未拒绝"; fi
grep -q '仅限人工终端' "$TMP/e2" || fail "reveal 非 TTY 错误文案不对"

# 2) copy 在 pty 下写入假剪贴板，stdout 不出现密码
rm -f "$TMP/clip.txt"
expect -c "
set timeout 10
log_user 1
spawn env LKV_HOME=$LKV_HOME LKV_MASTER_PASSWORD=$LKV_MASTER_PASSWORD PATH=$PATH LKV_CB_CAPTURE=$LKV_CB_CAPTURE $BIN copy demo
expect eof
catch wait result
exit [lindex \$result 3]
" >"$TMP/copy.out" 2>&1 || fail "copy pty 失败"
[ "$(cat "$TMP/clip.txt")" = "$SECRET" ] || fail "剪贴板内容不对"
grep -Fq "$SECRET" "$TMP/copy.out" && fail "copy 输出泄露密码"
grep -q '"action":"copy"' "$LKV_HOME/audit.jsonl" || fail "缺 copy 审计"

# 3) reveal 取消：不输出明文
expect -c "
set timeout 10
log_user 1
spawn env LKV_HOME=$LKV_HOME LKV_MASTER_PASSWORD=$LKV_MASTER_PASSWORD $BIN reveal demo
expect \"输入 yes\"
send \"no\\r\"
expect eof
catch wait result
exit [lindex \$result 3]
" >"$TMP/reveal-no.out" 2>&1 || true
grep -Fq "$SECRET" "$TMP/reveal-no.out" && fail "reveal 取消仍输出密码"

# 4) reveal 确认：输出明文 + read 审计
expect -c "
set timeout 10
log_user 1
spawn env LKV_HOME=$LKV_HOME LKV_MASTER_PASSWORD=$LKV_MASTER_PASSWORD $BIN reveal demo
expect \"输入 yes\"
send \"yes\\r\"
expect eof
catch wait result
exit [lindex \$result 3]
" >"$TMP/reveal-yes.out" 2>&1 || fail "reveal pty 失败"
grep -Fq "$SECRET" "$TMP/reveal-yes.out" || fail "reveal 未输出明文"
grep -q '"action":"read"' "$LKV_HOME/audit.jsonl" || fail "缺 read 审计"

echo "PASS: copy/reveal pty 回归"
