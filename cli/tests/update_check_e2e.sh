#!/bin/sh
# lkv update --check 的本地 HTTP 签名清单回归（不访问真实网络）。
set -eu

BIN="${LKV_BIN:-$(pwd)/target/release/linkee-vault-cli}"
[ -x "$BIN" ] || { echo "缺少二进制：$BIN（先 cargo build --release）" >&2; exit 1; }
for c in openssl python3 xxd curl; do command -v "$c" >/dev/null 2>&1 || { echo "SKIP: 缺少 $c"; exit 0; }; done

TMP="$(mktemp -d)"; PID=""
cleanup(){ [ -n "$PID" ] && kill "$PID" 2>/dev/null || true; rm -rf "$TMP"; }
trap cleanup EXIT INT TERM
mkdir -p "$TMP"
openssl ecparam -name prime256v1 -genkey -noout -out "$TMP/key.pem" 2>/dev/null
openssl ec -in "$TMP/key.pem" -pubout -conv_form uncompressed -outform DER -out "$TMP/pub.der" 2>/dev/null
PUB="$(tail -c 65 "$TMP/pub.der" | xxd -p -c 200)"
PORT="$(python3 - <<'PY'
import socket
s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1]); s.close()
PY
)"
BASE="http://127.0.0.1:$PORT"
sign(){ "$PWD/scripts/sign-update-manifest.sh" --key "$TMP/key.pem" --version "$1" --sha256 deadbeef --download-url "$BASE/lkv" --out "$TMP/latest.json" --released-at "2026-10-21T20:00:00+08:00" >/dev/null; }
sign 0.2.7
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$TMP" >/dev/null 2>&1 & PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
  code="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/latest.json" || true)"
  [ "$code" = 200 ] && break; sleep 0.2
done
fail(){ echo "FAIL: $*" >&2; exit 1; }
URL="$BASE/latest.json"
run(){ env LKV_UPDATE_PUBKEY="$PUB" "$BIN" "$@"; }

run update --check --manifest "$URL" >"$TMP/out" 2>&1 || fail "update --check 失败"
grep -q '当前版本：0.2.6' "$TMP/out" || fail "当前版本不对"
grep -q '最新版本：0.2.7' "$TMP/out" || fail "最新版本不对"
grep -q '签名：已验证' "$TMP/out" || fail "未显示验签"
grep -q '可更新' "$TMP/out" || fail "未提示可更新"

run update --check --json --manifest "$URL" >"$TMP/json" 2>&1 || fail "json 失败"
python3 - "$TMP/json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
assert d['current']=='0.2.6', d
assert d['latest']=='0.2.7', d
assert d['update_available'] is True, d
assert d['signature_verified'] is True, d
PY

# 相同版本 -> 已是最新
sign 0.2.6
run update --check --manifest "$URL" >"$TMP/out2" 2>&1 || fail "equal 失败"
grep -q '已是最新' "$TMP/out2" || fail "相等版本未提示最新"

# 非交互 apply 无 --yes 必须拒绝（清单 0.2.6 已最新，不会下载；先换成 0.2.7 再测）
sign 0.2.7
if run update --manifest "$URL" >/dev/null 2>&1; then fail "非交互 update 未拒绝"; fi

# 网络失败必须非 0
if run update --check --manifest "http://127.0.0.1:$PORT/missing.json" >/dev/null 2>&1; then fail "缺失清单未报错"; fi

# 篡改签名必须拒绝
python3 - "$TMP/latest.json" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p)); d['signature']='AAAA'; json.dump(d,open(p,'w'))
PY
if run update --check --manifest "$URL" >/dev/null 2>&1; then fail "篡改签名未拒绝"; fi

echo "PASS: update --check 签名回归"
