# 备份与恢复（vault-service）

- **备份**：GitOps `vault-backup` CronJob（每日 03:00，PVC 5Gi，保留 14 天）。
  手动触发：`kubectl -n vault-service create job --from=cronjob/vault-backup manual-backup-<n>`。
- **备份内容**：`pg_dump -Fc` 的密文库（服务端本就只存密文/包装与最小元数据），产物 + `.sha256`。
- **恢复演练（已实测 2026-10-20）**：起 `postgres:16` Job 挂载 `vault-backup-pvc`，把 dump 还原到临时库并校验：
  ```sh
  url="${DATABASE_URL%/*}/vault_restore_test?sslmode=disable"
  pg_restore --no-owner -d "$url" /backups/vault-*.dump
  ```
- **正式恢复**：停 `vault-service` → 新建/清空目标库 → `pg_restore --no-owner` → 滚动重启 → `/vault/readyz` 200 → 抽样校验。
- **注意**：服务端无法解密备份；恢复后客户端用主密码解锁即可。
- **演练结果**：备份 Job Completed（23KB dump），临时库还原成功；生产库当前无真实数据，行数 0 属预期。
