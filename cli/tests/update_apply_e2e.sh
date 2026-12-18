#!/bin/sh
# 签名清单 + lkv update 自动替换回归（本地 HTTP / 测试 EC 密钥）。
set -eu

BIN="${LKV_BIN:-$(pwd)/target/release/linkee-vault-cli}"
[ -x "$BIN" ] || { echo "缺少二进制：$BIN" >&2; exit 1; }
for c in openssl python3 xxd shasum curl; do
  command -v "$c" >/dev/null 2>&1 || { echo "SKIP: 缺少 $c"; exit 0; }
done

TMP="$(mktemp -d)"; PID=""
cleanup(){ [ -n "$PID" ] && kill "$PID" 2>/dev/null || true; rm -rf "$TMP"; }
trap cleanup EXIT INT TERM
mkdir -p "$TMP/target" "$TMP/home"
cp "$BIN" "$TMP/target/lkv"; chmod 755 "$TMP/target/lkv"
cp "$BIN" "$TMP/new-lkv"; printf '\n# test new binary\n' >> "$TMP/new-lkv"; chmod 755 "$TMP/new-lkv"
OLD_SHA="$(shasum -a 256 "$TMP/target/lkv" | cut -d' ' -f1)"
NEW_SHA="$(shasum -a 256 "$TMP/new-lkv" | cut -d' ' -f1)"

openssl ecparam -name prime256v1 -genkey -noout -out "$TMP/key.pem" 2>/dev/null
openssl ec -in "$TMP/key.pem" -pubout -conv_form uncompressed -outform DER -out "$TMP/pub.der" 2>/dev/null
PUB="$(tail -c 65 "$TMP/pub.der" | xxd -p -c 200)"
PORT="$(python3 - <<'PY'
import socket
s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1]); s.close()
PY
)"
BASE="http://127.0.0.1:$PORT"
printf '%s\n' \
  "linkee-vault-update/v1" \
  "version=0.2.7" \
  "released_at=2026-10-21T20:00:00+08:00" \
  "min_supported=0.2.0" \
  "download_url=$BASE/new-lkv" \
  "sha256=$NEW_SHA" \
  "notes_url=https://linkee.top/vault/" > "$TMP/canonical.txt"
openssl dgst -sha256 -sign "$TMP/key.pem" -out "$TMP/sig.der" "$TMP/canonical.txt"
SIG="$(base64 < "$TMP/sig.der" | tr -d '\n')"
python3 - "$TMP/latest.json" "$NEW_SHA" "$BASE" "$SIG" <<'PY'
import json,sys
p,sha,base,sig=sys.argv[1:]
json.dump({"version":"0.2.7","released_at":"2026-10-21T20:00:00+08:00","min_supported":"0.2.0","download_url":base+"/new-lkv","sha256":sha,"notes_url":"https://linkee.top/vault/","key_id":"vault-update-2026","signature":sig},open(p,'w'),ensure_ascii=False)
PY
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$TMP" >/dev/null 2>&1 & PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
  code="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/latest.json" || true)"
  [ "$code" = 200 ] && break; sleep 0.2
done
fail(){ echo "FAIL: $*" >&2; exit 1; }
run(){ env HOME="$TMP/home" LKV_HOME="$TMP/home/.linkee-vault" LKV_UPDATE_PUBKEY="$PUB" "$TMP/target/lkv" "$@"; }

# 1) 验签 check
run update --check --manifest "$BASE/latest.json" >"$TMP/check.out" 2>&1 || fail "check 失败"
grep -q '可更新' "$TMP/check.out" || fail "check 未提示可更新"
grep -q '签名：已验证' "$TMP/check.out" || fail "check 未显示验签"
run doctor >"$TMP/doctor.out" 2>&1 || fail "doctor 失败"
grep -q 'update: 有新版本' "$TMP/doctor.out" || fail "doctor 未显示更新缓存"

# 2) 非交互无 --yes 必须拒绝
if run update --manifest "$BASE/latest.json" >/dev/null 2>&1; then fail "非交互未拒绝"; fi

# 3) --yes 自动替换
run update --yes --manifest "$BASE/latest.json" >"$TMP/apply.out" 2>&1 || { cat "$TMP/apply.out"; fail "apply 失败"; }
grep -q '升级完成' "$TMP/apply.out" || fail "apply 未输出完成"
GOT="$(shasum -a 256 "$TMP/target/lkv" | cut -d' ' -f1)"
[ "$GOT" = "$NEW_SHA" ] || fail "目标二进制未替换"
[ -f "$TMP/target/lkv.bak" ] || fail "没有备份"
BAK="$(shasum -a 256 "$TMP/target/lkv.bak" | cut -d' ' -f1)"
[ "$BAK" = "$OLD_SHA" ] || fail "备份内容不对"

# 4) 篡改签名必须拒绝
python3 - "$TMP/latest.json" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p)); d['signature']='AAAA'; json.dump(d,open(p,'w'))
PY
if run update --check --manifest "$BASE/latest.json" >/dev/null 2>&1; then fail "篡改签名未拒绝"; fi

echo "PASS: update 签名/替换回归"
