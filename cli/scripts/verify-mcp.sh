#!/usr/bin/env bash
# 端到端验证 MCP 工具面与输出脱敏：
#   1) tools/list 只出现 vault_list / status / exec / generate / request，没有 reveal/copy/export；
#   2) vault_exec 子进程打印 Secret 时，MCP 返回已脱敏，不包含该值；
#   3) vault_generate 不回显生成的 Secret。
set -euo pipefail
cd "$(dirname "$0")/.."
BIN="${LKV_BIN:-}"
if [ -z "$BIN" ]; then
  if [ -x target/debug/linkee-vault-cli ]; then
    BIN="$PWD/target/debug/linkee-vault-cli"
  else
    cargo build --locked
    BIN="$PWD/target/debug/linkee-vault-cli"
  fi
fi
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export LKV_HOME="$TMP"
export LKV_MASTER_PASSWORD="verify-mcp-test-pass"
"$BIN" init --offline >/dev/null
printf 'verify-secret-value-123\n' | "$BIN" set verify-demo password --env VERIFY_PASS --value-stdin >/dev/null
REQ1='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"verify-script"}}}'
REQ2='{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
REQ3='{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vault_exec","arguments":{"item":"verify-demo","command":["sh","-c","echo $VERIFY_PASS"]}}}'
REQ4='{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"vault_generate","arguments":{"item":"verify-generated","field":"token","env":"VERIFY_TOKEN"}}}'
OUT="$(printf '%s\n' "$REQ1" "$REQ2" "$REQ3" "$REQ4" | "$BIN" mcp)"
python3 - "$OUT" <<'PY'
import json, sys
raw = sys.argv[1]
lines = [json.loads(line) for line in raw.splitlines() if line.strip()]
by_id = {item.get("id"): item for item in lines}
tools = [t["name"] for t in by_id[2]["result"]["tools"]]
allowed = ["vault_list", "vault_status", "vault_exec", "vault_generate", "vault_request"]
assert tools == allowed, f"工具面不正确: {tools}"
for bad in ("reveal", "copy", "export"):
    assert all(bad not in name for name in tools), f"出现了危险工具: {bad}"
exec_text = by_id[3]["result"]["content"][0]["text"]
assert "verify-secret-value-123" not in exec_text, "vault_exec 返回了 Secret 明文"
assert "[REDACTED]" in exec_text, "vault_exec 未脱敏"
gen_text = by_id[4]["result"]["content"][0]["text"]
assert "verify-secret-value-123" not in gen_text, "vault_generate 返回了 Secret"
print("verify-mcp: OK（工具面无 reveal/copy/export；exec 输出已脱敏；generate 不回显）")
PY
