//! 本地 base/dirty/outbox 驱动的 pull→merge→push 同步引擎。

use std::path::Path;

use anyhow::{Context, Result, bail};
use linkee_vault_core::merge::{MergeConflict, MergeConflictKind, merge_payloads};
use linkee_vault_core::payload::{self, MetaPayload, SecretPayload};
use linkee_vault_core::{crypto, keys};

use super::{Remote, SyncBase, b64, get_json, hex16, post_backfill, post_ops, save, unb64};
use crate::store::{self, ItemConflicts, StoredItem, VaultFile};

pub fn run(remote: &mut Remote, password: &[u8], path: &Path) -> Result<String> {
    let (mut file, mk, salt) = store::open_with_key(password, path).context("本地库解锁失败")?;
    migrate_clean_bases(remote, &file);
    let mut pushed = 0usize;
    let mut failed = 0usize;
    for _ in 0..3 {
        pull_changes(remote, &mut file)?;
        let outcome = push_dirty(remote, &mut file)?;
        pushed += outcome.pushed;
        failed = outcome.failed;
        if !outcome.retry {
            break;
        }
    }
    let conflicts = file.conflicts.len();
    let backfilled = backfill_clean(remote, &file).unwrap_or(0);

    // 同步后加密验证：随机验证一条条目
    if let Err(e) = verify_random_item(&file) {
        // 加密验证失败：上报异常并阻断后续写入
        eprintln!("\n⚠️  加密验证失败：{}", e);
        eprintln!("数据可能已损坏，已阻断写入。请联系技术支持。\n");
        bail!("加密验证失败，已阻断同步写入：{}", e);
    }

    store::save(&file, &mk, &salt, path)?;
    save(remote)?;
    let mut summary = format!(
        "同步完成：cursor={} pushed={pushed} conflicts={conflicts} indexed={backfilled}",
        remote.cursor
    );
    if failed > 0 {
        summary.push_str(&format!(
            " skipped={failed}（这些条目被服务端拒绝，详见 lkv doctor）"
        ));
    }
    Ok(summary)
}

/// 随机验证一条条目的加密正确性（检测静默数据损坏）
fn verify_random_item(file: &VaultFile) -> Result<()> {
    use rand::Rng;

    // 只验证有密文的条目（rev > 0 表示非删除）
    let valid_items: Vec<_> = file
        .items
        .iter()
        .filter(|item| item.rev > 0 && !item.secret_ct.is_empty())
        .collect();

    if valid_items.is_empty() {
        return Ok(()); // 无条目可验证，跳过
    }

    // 随机选择一条
    let mut rng = rand::thread_rng();
    let idx = rng.gen_range(0..valid_items.len());
    let item = valid_items[idx];

    // 使用与 decrypt_item 相同的逻辑解密验证
    let meta_aad = crypto::make_aad(store::ACCOUNT, "meta_payload", &item.id, item.rev, 1);
    let secret_aad = crypto::make_aad(store::ACCOUNT, "secret_payload", &item.id, item.rev, 1);

    // 使用 payload 模块的解密函数（包含 unpad 和 CBOR 解析）
    let _meta: MetaPayload = payload::decrypt_meta(&file.meta_key, &item.meta_ct, &meta_aad)
        .map_err(|e| anyhow::anyhow!("条目 {} meta 解密失败：{}", item.id, e))?;

    // secret 使用 derive_item_key 解密
    let item_key = keys::derive_item_key(&file.ark, item.id.as_bytes(), item.rev);
    let _secret: SecretPayload =
        payload::decrypt_secret(&item_key, &item.secret_ct, &secret_aad)
            .map_err(|e| anyhow::anyhow!("条目 {} secret 解密失败：{}", item.id, e))?;

    Ok(())
}

/// 服务端单条结果的归类。**任何取值都不能让整批失败**：
/// 一条条目的坏数据只跳过它自己（2026-12-04 加固）。
#[derive(Debug, PartialEq)]
enum OpOutcome {
    Ok,
    Conflict,
    Rejected(String),
    Unknown(String),
}

fn classify_op_status(status: &str, reason: Option<&str>) -> OpOutcome {
    match status {
        "ok" | "duplicate" => OpOutcome::Ok,
        "conflict" => OpOutcome::Conflict,
        "error" => OpOutcome::Rejected(reason.unwrap_or("unknown").to_string()),
        other => OpOutcome::Unknown(other.to_string()),
    }
}

struct PushOutcome {
    pushed: usize,
    /// 被服务端按「这一条数据不合法」拒绝的条目数（不阻塞其他条目）。
    failed: usize,
    retry: bool,
}

fn base_from_item(item: &StoredItem) -> SyncBase {
    SyncBase {
        rev: item.rev,
        meta_ct: item.meta_ct.clone(),
        secret_ct: item.secret_ct.clone(),
        deleted: false,
    }
}

fn migrate_clean_bases(remote: &mut Remote, file: &VaultFile) {
    for item in &file.items {
        if remote.bases.contains_key(&item.id) {
            continue;
        }
        if remote.pushed.get(&item.id) == Some(&item.rev) {
            remote.bases.insert(item.id.clone(), base_from_item(item));
        }
    }
}

fn dirty(remote: &Remote, item: &StoredItem) -> bool {
    match remote.bases.get(&item.id) {
        Some(base) => {
            item.rev != base.rev || item.meta_ct != base.meta_ct || item.secret_ct != base.secret_ct
        }
        None => remote
            .pushed
            .get(&item.id)
            .map(|rev| item.rev > *rev)
            .unwrap_or(true),
    }
}

fn pull_changes(remote: &mut Remote, file: &mut VaultFile) -> Result<()> {
    if remote.cursor == 0 {
        let mut cursor: Option<String> = None;
        loop {
            let path = match &cursor {
                Some(c) => format!("/vault/api/v1/sync/snapshot?limit=500&snapshot_cursor={c}"),
                None => "/vault/api/v1/sync/snapshot?limit=500".to_string(),
            };
            let value = get_json(remote, &path)?;
            if let Some(items) = value["items"].as_array() {
                for item in items {
                    merge_remote_json(remote, file, item)?;
                }
            }
            remote.cursor = value["snapshot_seq"].as_u64().unwrap_or(remote.cursor);
            if value["has_more"].as_bool().unwrap_or(false) {
                cursor = value["next_cursor"].as_str().map(str::to_string);
                if cursor.is_none() {
                    break;
                }
            } else {
                break;
            }
        }
    }
    loop {
        let path = format!("/vault/api/v1/sync?since={}&limit=500", remote.cursor);
        let value = get_json(remote, &path)?;
        let ops = value["ops"].as_array().cloned().unwrap_or_default();
        if ops.is_empty() {
            break;
        }
        for op in &ops {
            merge_remote_json(remote, file, op)?;
            remote.cursor = remote.cursor.max(op["seq"].as_u64().unwrap_or(0));
        }
        if !value["has_more"].as_bool().unwrap_or(false) {
            break;
        }
    }
    Ok(())
}

fn parse_remote(value: &serde_json::Value) -> Result<(String, SyncBase)> {
    let id = value["item_id"].as_str().context("远端条目缺 item_id")?;
    let rev = value["rev"].as_u64().context("远端条目缺 rev")?;
    let deleted = value["deleted"].as_bool().unwrap_or(false);
    let meta_ct = unb64(value["meta_ct"].as_str().unwrap_or(""))?;
    let secret_ct = unb64(value["secret_ct"].as_str().unwrap_or(""))?;
    Ok((
        id.to_string(),
        SyncBase {
            rev,
            meta_ct,
            secret_ct,
            deleted,
        },
    ))
}

fn merge_remote_json(
    remote: &mut Remote,
    file: &mut VaultFile,
    value: &serde_json::Value,
) -> Result<()> {
    let (id, incoming) = parse_remote(value)?;
    let local = file.items.iter().find(|item| item.id == id).cloned();
    if incoming.deleted {
        if let Some(local) = local {
            if dirty(remote, &local) {
                upsert_delete_conflict(file, &id, incoming.rev);
            } else {
                file.items.retain(|item| item.id != id);
                file.conflicts.retain(|c| c.item_id != id);
            }
        }
        remote.bases.insert(id.clone(), incoming.clone());
        remote.pushed.insert(id, incoming.rev);
        return Ok(());
    }

    let Some(local) = local else {
        if remote.pending_deletes.contains(&id) {
            let base_rev = remote.bases.get(&id).map(|b| b.rev).unwrap_or(0);
            if incoming.rev != base_rev {
                upsert_delete_conflict(file, &id, incoming.rev);
            }
        } else {
            let item = StoredItem {
                id: id.clone(),
                rev: incoming.rev,
                meta_ct: incoming.meta_ct.clone(),
                secret_ct: incoming.secret_ct.clone(),
            };
            file.items.push(item);
            file.conflicts.retain(|c| c.item_id != id);
        }
        remote.bases.insert(id.clone(), incoming.clone());
        remote.pushed.insert(id, incoming.rev);
        return Ok(());
    };

    if !dirty(remote, &local) {
        replace_item(
            file,
            StoredItem {
                id: id.clone(),
                rev: incoming.rev,
                meta_ct: incoming.meta_ct.clone(),
                secret_ct: incoming.secret_ct.clone(),
            },
        );
        file.conflicts.retain(|c| c.item_id != id);
        remote.bases.insert(id.clone(), incoming.clone());
        remote.pushed.insert(id, incoming.rev);
        return Ok(());
    }

    if remote.bases.get(&id).is_some_and(|base| {
        base.rev == incoming.rev
            && base.meta_ct == incoming.meta_ct
            && base.secret_ct == incoming.secret_ct
    }) {
        return Ok(());
    }

    let base = remote.bases.get(&id).cloned();
    let base_payload = match &base {
        Some(base) if !base.deleted => Some(decrypt_base(file, &id, base)?),
        _ => None,
    };
    let local_payload = decrypt_item(file, &local)?;
    let remote_item = StoredItem {
        id: id.clone(),
        rev: incoming.rev,
        meta_ct: incoming.meta_ct.clone(),
        secret_ct: incoming.secret_ct.clone(),
    };
    let remote_payload = decrypt_item(file, &remote_item)?;
    let merged = merge_payloads(
        base_payload.as_ref().map(|(m, s)| (m, s)),
        (&local_payload.0, &local_payload.1),
        (&remote_payload.0, &remote_payload.1),
    )?;
    remote.bases.insert(id.clone(), incoming.clone());
    remote.pushed.insert(id.clone(), incoming.rev);
    if merged.conflicts.is_empty() {
        let target_rev = incoming.rev + 1;
        let sealed = seal_payloads(file, &id, target_rev, &merged.meta, &merged.secret)?;
        replace_item(file, sealed);
        file.conflicts.retain(|c| c.item_id != id);
    } else {
        upsert_conflicts(file, &id, incoming.rev, merged.conflicts);
    }
    Ok(())
}

fn upsert_delete_conflict(file: &mut VaultFile, id: &str, remote_rev: u64) {
    let conflict = MergeConflict {
        selector: "@item".into(),
        kind: MergeConflictKind::DeleteEdit,
        base_text: None,
        local_text: None,
        remote_text: None,
        base_field: None,
        local_field: None,
        remote_field: None,
    };
    upsert_conflicts(file, id, remote_rev, vec![conflict]);
}

fn upsert_conflicts(
    file: &mut VaultFile,
    id: &str,
    remote_rev: u64,
    conflicts: Vec<MergeConflict>,
) {
    file.conflicts.retain(|c| c.item_id != id);
    file.conflicts.push(ItemConflicts {
        item_id: id.to_string(),
        remote_rev,
        conflicts,
    });
}

fn replace_item(file: &mut VaultFile, item: StoredItem) {
    file.items.retain(|existing| existing.id != item.id);
    file.items.push(item);
}

fn decrypt_base(
    file: &VaultFile,
    id: &str,
    base: &SyncBase,
) -> Result<(MetaPayload, SecretPayload)> {
    decrypt_item(
        file,
        &StoredItem {
            id: id.to_string(),
            rev: base.rev,
            meta_ct: base.meta_ct.clone(),
            secret_ct: base.secret_ct.clone(),
        },
    )
}

fn decrypt_item(file: &VaultFile, item: &StoredItem) -> Result<(MetaPayload, SecretPayload)> {
    let meta_aad = crypto::make_aad(store::ACCOUNT, "meta_payload", &item.id, item.rev, 1);
    let secret_aad = crypto::make_aad(store::ACCOUNT, "secret_payload", &item.id, item.rev, 1);
    let meta = payload::decrypt_meta(&file.meta_key, &item.meta_ct, &meta_aad)
        .map_err(|e| anyhow::anyhow!("解密 base/local/remote meta 失败: {e}"))?;
    let item_key = keys::derive_item_key(&file.ark, item.id.as_bytes(), item.rev);
    let secret = payload::decrypt_secret(&item_key, &item.secret_ct, &secret_aad)
        .map_err(|e| anyhow::anyhow!("解密 base/local/remote secret 失败: {e}"))?;
    Ok((meta, secret))
}

fn seal_payloads(
    file: &VaultFile,
    id: &str,
    rev: u64,
    meta: &MetaPayload,
    secret: &SecretPayload,
) -> Result<StoredItem> {
    let meta_aad = crypto::make_aad(store::ACCOUNT, "meta_payload", id, rev, 1);
    let secret_aad = crypto::make_aad(store::ACCOUNT, "secret_payload", id, rev, 1);
    let item_key = keys::derive_item_key(&file.ark, id.as_bytes(), rev);
    Ok(StoredItem {
        id: id.to_string(),
        rev,
        meta_ct: payload::encrypt_meta(&file.meta_key, meta, &meta_aad)
            .map_err(|e| anyhow::anyhow!("meta 加密失败: {e}"))?,
        secret_ct: payload::encrypt_secret(&item_key, secret, &secret_aad)
            .map_err(|e| anyhow::anyhow!("secret 加密失败: {e}"))?,
    })
}

fn push_dirty(remote: &mut Remote, file: &mut VaultFile) -> Result<PushOutcome> {
    let conflict_ids: Vec<String> = file.conflicts.iter().map(|c| c.item_id.clone()).collect();
    let mut ops = Vec::new();
    let mut kinds = Vec::new();
    for index in 0..file.items.len() {
        let id = file.items[index].id.clone();
        if conflict_ids.contains(&id) || !dirty(remote, &file.items[index]) {
            continue;
        }
        let base_rev = remote
            .bases
            .get(&id)
            .map(|b| b.rev)
            .or_else(|| remote.pushed.get(&id).copied())
            .unwrap_or(0);
        let target_rev = base_rev + 1;
        if file.items[index].rev != target_rev {
            let (meta, secret) = decrypt_item(file, &file.items[index].clone())?;
            let sealed = seal_payloads(file, &id, target_rev, &meta, &secret)?;
            file.items[index] = sealed;
        }
        let item = &file.items[index];
        let index = index_mutation(file, item)?;
        let op_id = remote.outbox.get(&id).cloned().unwrap_or_else(|| hex16());
        remote.outbox.insert(id.clone(), op_id.clone());
        ops.push(serde_json::json!({
            "op_id": op_id,
            "item_id": id,
            "base_rev": base_rev,
            "kind": "upsert",
            "meta_ct": b64(&item.meta_ct),
            "secret_ct": b64(&item.secret_ct),
            "index": index,
        }));
        kinds.push((id, "upsert"));
        if ops.len() == 50 {
            break;
        }
    }
    if ops.len() < 50 {
        for id in remote.pending_deletes.clone() {
            if conflict_ids.contains(&id) {
                continue;
            }
            let base_rev = remote
                .bases
                .get(&id)
                .map(|b| b.rev)
                .or_else(|| remote.pushed.get(&id).copied())
                .unwrap_or(0);
            let key = format!("delete:{id}");
            let op_id = remote.outbox.get(&key).cloned().unwrap_or_else(|| hex16());
            remote.outbox.insert(key.clone(), op_id.clone());
            ops.push(serde_json::json!({
                "op_id": op_id,
                "item_id": id,
                "base_rev": base_rev,
                "kind": "delete"
            }));
            kinds.push((id, "delete"));
            if ops.len() == 50 {
                break;
            }
        }
    }
    if ops.is_empty() {
        return Ok(PushOutcome {
            pushed: 0,
            failed: 0,
            retry: false,
        });
    }
    // outbox 必须在网络请求前持久化。
    save(remote)?;
    let value = post_ops(remote, serde_json::Value::Array(ops))?;
    let mut pushed = 0;
    let mut failed = 0;
    let mut retry = false;
    for result in value["results"].as_array().cloned().unwrap_or_default() {
        let id = result["item_id"].as_str().unwrap_or_default().to_string();
        let kind = kinds
            .iter()
            .find(|(item, _)| item == &id)
            .map(|(_, kind)| *kind)
            .unwrap_or("upsert");
        match classify_op_status(
            result["status"].as_str().unwrap_or(""),
            result["reason"].as_str(),
        ) {
            OpOutcome::Ok => {
                let rev = result["rev"].as_u64().unwrap_or(1);
                if kind == "delete" {
                    file.items.retain(|item| item.id != id);
                    remote.pending_deletes.retain(|item| item != &id);
                    remote.outbox.remove(&format!("delete:{id}"));
                    remote.bases.remove(&id);
                } else {
                    if let Some(item) = file.items.iter_mut().find(|item| item.id == id) {
                        item.rev = rev;
                        remote.bases.insert(id.clone(), base_from_item(item));
                    }
                    remote.outbox.remove(&id);
                }
                remote.failed.remove(&id);
                remote.pushed.insert(id, rev);
                pushed += 1;
            }
            OpOutcome::Conflict => {
                if !result["current"].is_null() {
                    merge_remote_json(remote, file, &result["current"])?;
                }
                retry = true;
            }
            OpOutcome::Rejected(reason) => {
                // 服务端只拒绝这一条（载荷不合法等），其余条目不陪葬；
                // outbox 保留同一个 op_id，下次同步自动幂等重试。
                remote.failed.insert(id.clone(), reason.clone());
                eprintln!(
                    "[sync] 条目 {id} 被服务端拒绝（{reason}），本轮跳过，其余继续；lkv doctor 可查看"
                );
                failed += 1;
            }
            OpOutcome::Unknown(status) => {
                // 老版本服务端可能返回未知状态：兼容为「跳过」，不再整批失败。
                remote
                    .failed
                    .insert(id.clone(), format!("unknown_status:{status}"));
                eprintln!("[sync] 条目 {id} 返回未知同步结果 {status}，本轮跳过");
                failed += 1;
            }
        }
    }
    Ok(PushOutcome {
        pushed,
        failed,
        retry,
    })
}

fn index_mutation(file: &VaultFile, item: &StoredItem) -> Result<serde_json::Value> {
    let (meta, secret) = decrypt_item(file, item)?;
    let mut raw: Vec<String> = Vec::new();
    for field in secret.fields {
        raw.push(field.key);
    }
    if secret.username.as_deref().is_some_and(|v| !v.is_empty()) {
        raw.push("username".into());
    }
    if secret.password.as_deref().is_some_and(|v| !v.is_empty()) {
        raw.push("password".into());
    }
    let keys = dedupe_field_keys(raw);
    Ok(serde_json::json!({"title": meta.title, "field_keys": keys}))
}

/// 字段名去重（大小写不敏感，保留首次写法与顺序）。
///
/// 2026-12-04 线上故障：旧版条目同时存在 legacy `password`/`username` 文本字段与同名
/// `fields[]`，此前直接把两者都塞进 `field_keys`，服务端认定「字段名重复」后
/// 整批 sync 回滚并返回 500。这里在源头收口，服务端同时做了宽容去重（双保险）。
fn dedupe_field_keys<I>(keys: I) -> Vec<String>
where
    I: IntoIterator<Item = String>,
{
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for key in keys {
        let trimmed = key.trim();
        if trimmed.is_empty() || !seen.insert(trimmed.to_lowercase()) {
            continue;
        }
        out.push(trimmed.to_string());
    }
    out
}

fn backfill_clean(remote: &Remote, file: &VaultFile) -> Result<usize> {
    let conflict_ids: Vec<String> = file.conflicts.iter().map(|c| c.item_id.clone()).collect();
    let mut items = Vec::new();
    for item in &file.items {
        if conflict_ids.contains(&item.id) || dirty(remote, item) {
            continue;
        }
        let mut mutation = index_mutation(file, item)?;
        mutation["item_id"] = item.id.clone().into();
        mutation["rev"] = item.rev.into();
        items.push(mutation);
    }
    if items.is_empty() {
        return Ok(0);
    }
    let response = post_backfill(remote, serde_json::Value::Array(items.clone()))?;
    let applied = response["results"]
        .as_array()
        .map(|results| {
            results
                .iter()
                .filter(|status| status.as_str() == Some("applied"))
                .count()
        })
        .unwrap_or(0);
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedupe_field_keys_is_case_insensitive_and_ordered() {
        // legacy password/username 与同名 fields[] 共存时的真实形态
        let keys = dedupe_field_keys(vec![
            "password".to_string(),
            "password".to_string(),
            "AK".to_string(),
            " ak ".to_string(),
            "sk".to_string(),
            "".to_string(),
            "   ".to_string(),
        ]);
        assert_eq!(keys, vec!["password", "AK", "sk"]);
    }

    #[test]
    fn classify_never_fails_whole_batch() {
        assert_eq!(classify_op_status("ok", None), OpOutcome::Ok);
        assert_eq!(classify_op_status("duplicate", None), OpOutcome::Ok);
        assert_eq!(classify_op_status("conflict", None), OpOutcome::Conflict);
        assert_eq!(
            classify_op_status("error", Some("payload_invalid")),
            OpOutcome::Rejected("payload_invalid".into())
        );
        // 未知/空状态必须当作「跳过」，而不是致命错误
        assert_eq!(
            classify_op_status("weird", None),
            OpOutcome::Unknown("weird".into())
        );
        assert_eq!(
            classify_op_status("", None),
            OpOutcome::Unknown(String::new())
        );
    }

    #[test]
    fn dedupe_field_keys_keeps_first_spelling() {
        let keys = dedupe_field_keys(vec!["Token".to_string(), "token".to_string()]);
        assert_eq!(keys, vec!["Token"]);
    }
}
