#!/bin/sh
# 签发 lkv 更新清单（P-256 ECDSA-SHA256）。私钥只在发布机，不入库。
# 用法：
#   ./scripts/sign-update-manifest.sh \
#     --key ~/.linkee-vault-release/update-signing-key.pem \
#     --version 0.2.6 --sha256 <sha> \
#     --download-url https://.../v0.2.6/lkv-darwin-universal \
#     --out /tmp/latest.json
set -eu
KEY=""; VERSION=""; SHA=""; URL=""; OUT=""; NOTES="https://linkee.top/vault/#updates"; MIN="0.2.0"; AT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --key) KEY="$2"; shift 2;;
    --version) VERSION="$2"; shift 2;;
    --sha256) SHA="$2"; shift 2;;
    --download-url) URL="$2"; shift 2;;
    --notes-url) NOTES="$2"; shift 2;;
    --min-supported) MIN="$2"; shift 2;;
    --released-at) AT="$2"; shift 2;;
    --out) OUT="$2"; shift 2;;
    *) echo "未知参数：$1" >&2; exit 2;;
  esac
done
[ -n "$KEY" ] && [ -n "$VERSION" ] && [ -n "$SHA" ] && [ -n "$URL" ] && [ -n "$OUT" ] || {
  echo "用法：$0 --key KEY --version V --sha256 SHA --download-url URL --out OUT" >&2; exit 2; }
[ -f "$KEY" ] || { echo "私钥不存在：$KEY" >&2; exit 1; }
[ -n "$AT" ] || AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT INT TERM
{
  printf 'linkee-vault-update/v1\n'
  printf 'version=%s\n' "$VERSION"
  printf 'released_at=%s\n' "$AT"
  printf 'min_supported=%s\n' "$MIN"
  printf 'download_url=%s\n' "$URL"
  printf 'sha256=%s\n' "$SHA"
  printf 'notes_url=%s\n' "$NOTES"
} > "$TMP/canonical.txt"
openssl dgst -sha256 -sign "$KEY" -out "$TMP/sig.der" "$TMP/canonical.txt"
SIG="$(base64 < "$TMP/sig.der" | tr -d '\n')"
python3 - "$OUT" "$VERSION" "$AT" "$MIN" "$URL" "$SHA" "$NOTES" "$SIG" <<'PY'
import json,sys
out,version,at,minv,url,sha,notes,sig=sys.argv[1:]
json.dump({"version":version,"released_at":at,"min_supported":minv,"download_url":url,"sha256":sha,"notes_url":notes,"key_id":"vault-update-2026","signature":sig},open(out,'w',encoding='utf-8'),ensure_ascii=False)
PY
echo "已签发：$OUT"
