#!/usr/bin/env bash
# 本地备份/恢复演练（有数据）：起 PG → 迁移 → 造数据 → dump → restore 到临时库 → 对比行数。
set -euo pipefail
CID=lkv-backup-drill
PORT=55433
# 每次演练随机生成本地临时库口令，避免仓库中出现任何固定口令。
DRILL_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
DBURL="postgres://postgres:${DRILL_PASS}@127.0.0.1:${PORT}/vault_service?sslmode=disable"
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/bin:$PATH"

docker rm -f "$CID" >/dev/null 2>&1 || true
docker run --rm -d --name "$CID" -e POSTGRES_PASSWORD="$DRILL_PASS" -e POSTGRES_DB=vault_service -p ${PORT}:5432 postgres:16 >/dev/null
trap 'docker rm -f "$CID" >/dev/null 2>&1 || true; rm -rf /tmp/lkv-drill' EXIT
for i in $(seq 1 30); do docker exec "$CID" pg_isready -U postgres -d vault_service >/dev/null 2>&1 && break; sleep 2; done
mkdir -p /tmp/lkv-drill
go build -o /tmp/lkv-drill/vault-service ./cmd/vault-service
LKV_LISTEN=127.0.0.1:18084 LKV_DATABASE_URL="$DBURL" LKV_DEV_AUTH=1 /tmp/lkv-drill/vault-service >/tmp/lkv-drill/svc.log 2>&1 &
SVC=$!; sleep 2
# 造一条账户/设备/审计数据
ACCT=dddddddd-eeee-ffff-0000-111122223333
python3 - <<PY > /tmp/lkv-drill/boot.json
import base64,json
b=lambda s: base64.b64encode(s.encode()).decode()
print(json.dumps({"kdf":{"alg":"argon2id","m":65536,"t":3,"p":4,"v":1},"salt":b("salt-salt-salt-s"),"master_wrap":b("mw"),"meta_wrap":b("meta"),"recovery_wrap":"","device":{"pubkey":b("pub"),"name_ct":b("name"),"platform":"macos","device_wrap":b("dw")}}))
PY
curl -s -X POST -H "Content-Type: application/json" -H "X-LKV-Account: $ACCT" -H "X-LKV-Device: 11112222333344445555666677778888" --data @/tmp/lkv-drill/boot.json -o /dev/null http://127.0.0.1:18084/vault/api/v1/keys/bootstrap
curl -s -X POST -H "Content-Type: application/json" -H "X-LKV-Account: $ACCT" -H "X-LKV-Device: 11112222333344445555666677778888" -d '{"events":[{"event_id":"22223333444455556666777788889999","client_id":"cli","action":"exec","item_id":"99998888777766665555444433332222","result":"ok","label_ct":"bGFiZWw=","context_ct":"Y3R4"}]}' -o /dev/null http://127.0.0.1:18084/vault/api/v1/audit/events
sleep 1
# 备份
docker exec "$CID" pg_dump -U postgres -Fc vault_service > /tmp/lkv-drill/backup.dump
# 恢复
docker exec "$CID" psql -U postgres -d postgres -c 'DROP DATABASE IF EXISTS vault_restore_drill;' -c 'CREATE DATABASE vault_restore_drill OWNER postgres;' >/dev/null
docker exec -i "$CID" pg_restore -U postgres -d vault_restore_drill --no-owner < /tmp/lkv-drill/backup.dump
Q="select (select count(*) from account_keys),(select count(*) from device),(select count(*) from audit_event);"
SRC=$(docker exec "$CID" psql -U postgres -d vault_service -tAc "$Q")
DST=$(docker exec "$CID" psql -U postgres -d vault_restore_drill -tAc "$Q")
echo "source=$SRC restored=$DST"
[ "$SRC" = "$DST" ] && echo "BACKUP_RESTORE_DRILL_OK"
kill "$SVC" 2>/dev/null || true
