//! 离线库连接云端：云空库 bootstrap，云已有库重加密后 merge。

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use linkee_vault_core::payload::{self, MetaPayload, SecretPayload};
use linkee_vault_core::{crypto, keys};

use super::{
    RecoveryMaterial, Remote, cloud_init_with_auth, complete_device, decrypt_grant, enroll,
    fetch_grant, sync_with,
};
use crate::store::{self, StoredItem, VaultMode};

pub struct ConnectOutcome {
    pub remote: Remote,
    pub recovery_code: Option<String>,
    pub merged_existing: bool,
    pub message: String,
}

pub fn connect_with_auth(
    server: &str,
    account: &str,
    password: &[u8],
    recovery_code: Option<&str>,
) -> Result<ConnectOutcome> {
    let path = store::vault_path();
    let original_vault = std::fs::read(&path).context("读取离线库备份失败")?;
    let remote_path = super::remote_path();
    let original_remote = std::fs::read(&remote_path).ok();
    let recovery_path = store::recovery_path();
    let original_recovery = std::fs::read(&recovery_path).ok();
    let device_path = crate::devicekey::key_path();
    let original_device = std::fs::read(&device_path).ok();
    let backup = backup_path();
    std::fs::write(&backup, &original_vault).context("写入 connect 加密备份失败")?;

    let result = connect_inner(server, account, password, recovery_code);
    if result.is_err() {
        std::fs::write(&path, original_vault).context("connect 失败后恢复离线库失败")?;
        restore_local_file(&remote_path, original_remote)?;
        restore_local_file(&recovery_path, original_recovery)?;
        restore_local_file(&device_path, original_device)?;
    }
    result
}

fn restore_local_file(path: &Path, original: Option<Vec<u8>>) -> Result<()> {
    match original {
        Some(bytes) => std::fs::write(path, bytes).context("恢复 connect 前本机文件失败"),
        None => {
            let _ = std::fs::remove_file(path);
            Ok(())
        }
    }
}

fn connect_inner(
    server: &str,
    account: &str,
    password: &[u8],
    recovery_code: Option<&str>,
) -> Result<ConnectOutcome> {
    let path = store::vault_path();
    match cloud_init_with_auth(server, account, password) {
        Ok(mut remote) => {
            let message = sync_with(&mut remote, password, &path)?;
            Ok(ConnectOutcome {
                remote,
                recovery_code: None,
                merged_existing: false,
                message,
            })
        }
        Err(error) if format!("{error}").contains("409") => {
            if let Some(code) = recovery_code {
                let rk = keys::decode_recovery_code(code)
                    .map_err(|e| anyhow::anyhow!("恢复码无效：{e}"))?;
                let mut remote = enroll(server, account)?;
                let grant = wait_for_grant(&remote)?;
                let material = decrypt_grant(&grant, &rk)?;
                rekey_with_material(&mut remote, password, &path, &material, Some(&rk))?;
                complete_device(&remote)?;
                let message = sync_with(&mut remote, password, &path)?;
                Ok(ConnectOutcome {
                    remote,
                    recovery_code: None,
                    merged_existing: true,
                    message,
                })
            } else {
                let result = super::self_join::self_join(server, account, password)?;
                let mut remote = result.remote;
                rekey_with_material(&mut remote, password, &path, &result.material, None)?;
                if !result.already_active {
                    complete_device(&remote)?;
                }
                let message = sync_with(&mut remote, password, &path)?;
                Ok(ConnectOutcome {
                    remote,
                    recovery_code: None,
                    merged_existing: true,
                    message,
                })
            }
        }
        Err(error) => Err(error),
    }
}

fn wait_for_grant(remote: &Remote) -> Result<serde_json::Value> {
    let start = Instant::now();
    loop {
        if let Some(grant) = fetch_grant(remote)? {
            return Ok(grant);
        }
        if start.elapsed() >= Duration::from_secs(90) {
            bail!("等待旧设备批准超时（90 秒）");
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// 用云账户密钥重加密整个离线库；条目 id/rev 保留，首次 sync 决定新增或 merge。
pub fn rekey_with_material(
    remote: &mut Remote,
    password: &[u8],
    path: &Path,
    material: &RecoveryMaterial,
    recovery_key: Option<&[u8; 32]>,
) -> Result<()> {
    let (mut file, mk, salt) = store::open_with_key(password, path)?;
    let old_ark = file.ark;
    let old_meta = file.meta_key;
    let mut rekeyed = Vec::with_capacity(file.items.len());
    for item in &file.items {
        let (meta, secret) = decrypt_with(&old_ark, &old_meta, item)?;
        rekeyed.push(seal_with(
            &material.ark,
            &material.meta_key,
            &item.id,
            item.rev,
            &meta,
            &secret,
        )?);
    }
    file.items = rekeyed;
    file.ark = material.ark;
    file.meta_key = material.meta_key;
    file.recovery_key = recovery_key.copied();
    file.mode = VaultMode::Online;
    store::save(&file, &mk, &salt, path)?;
    if let Some(recovery_key) = recovery_key {
        store::write_recovery_for_current(&file, recovery_key)?;
    } else {
        let _ = std::fs::remove_file(store::recovery_path());
    }
    remote.cursor = 0;
    remote.pushed.clear();
    remote.bases.clear();
    remote.outbox.clear();
    super::save(remote)?;
    Ok(())
}

fn decrypt_with(
    ark: &[u8; 32],
    meta_key: &[u8; 32],
    item: &StoredItem,
) -> Result<(MetaPayload, SecretPayload)> {
    let meta_aad = crypto::make_aad(store::ACCOUNT, "meta_payload", &item.id, item.rev, 1);
    let secret_aad = crypto::make_aad(store::ACCOUNT, "secret_payload", &item.id, item.rev, 1);
    let meta = payload::decrypt_meta(meta_key, &item.meta_ct, &meta_aad)
        .map_err(|e| anyhow::anyhow!("离线 meta 解密失败: {e}"))?;
    let key = keys::derive_item_key(ark, item.id.as_bytes(), item.rev);
    let secret = payload::decrypt_secret(&key, &item.secret_ct, &secret_aad)
        .map_err(|e| anyhow::anyhow!("离线 secret 解密失败: {e}"))?;
    Ok((meta, secret))
}

fn seal_with(
    ark: &[u8; 32],
    meta_key: &[u8; 32],
    id: &str,
    rev: u64,
    meta: &MetaPayload,
    secret: &SecretPayload,
) -> Result<StoredItem> {
    let meta_aad = crypto::make_aad(store::ACCOUNT, "meta_payload", id, rev, 1);
    let secret_aad = crypto::make_aad(store::ACCOUNT, "secret_payload", id, rev, 1);
    let key = keys::derive_item_key(ark, id.as_bytes(), rev);
    Ok(StoredItem {
        id: id.to_string(),
        rev,
        meta_ct: payload::encrypt_meta(meta_key, meta, &meta_aad)
            .map_err(|e| anyhow::anyhow!("云端 meta 加密失败: {e}"))?,
        secret_ct: payload::encrypt_secret(&key, secret, &secret_aad)
            .map_err(|e| anyhow::anyhow!("云端 secret 加密失败: {e}"))?,
    })
}

fn backup_path() -> PathBuf {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    store::home_dir().join(format!("connect-backup-{ts}.bin"))
}
