//! 本地加密库（M1）：MK/KEK 解锁 + ARK 根密钥 + 恢复钥匙。
//!
//! 文件 `vault.bin`（0600）：
//!   `magic(4) | salt(16) | u32(wrapped_ark_len) | wrapped_ark | container`
//! - `wrapped_ark`：KEK 包装的 ARK（密码错误时 AEAD tag 失败）
//! - `container`：由 HKDF(ARK, salt, "vault-file") 加密的 CBOR `VaultFile`
//! 文件 `recovery.bin`（0600）：救援密钥包装的 `{ark, meta_key}`，用于换机/忘记主密码。

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use linkee_vault_core::crypto::{self, KEY_LEN, KdfParams};
use linkee_vault_core::error::{Error, Result};
use linkee_vault_core::keys;
use linkee_vault_core::merge::MergeConflict;
use linkee_vault_core::payload::{self, AgentScope, Field, MetaPayload, SecretPayload};

const MAGIC: &[u8; 4] = b"LKV2";
const RMAGIC: &[u8; 4] = b"LKVR";
const SALT_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VaultMode {
    Offline,
    Connecting,
    Online,
}

impl Default for VaultMode {
    fn default() -> Self {
        Self::Offline
    }
}

impl std::fmt::Display for VaultMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Offline => "offline",
            Self::Connecting => "connecting",
            Self::Online => "online",
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemConflicts {
    pub item_id: String,
    pub remote_rev: u64,
    pub conflicts: Vec<MergeConflict>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub ark: [u8; KEY_LEN],
    pub meta_key: [u8; KEY_LEN],
    pub items: Vec<StoredItem>,
    /// 恢复密钥（用于云恢复/设备批准；本地加密存储）
    #[serde(default)]
    pub recovery_key: Option<[u8; KEY_LEN]>,
    #[serde(default)]
    pub mode: VaultMode,
    /// 字段级冲突候选只保存在本地加密容器中。
    #[serde(default)]
    pub conflicts: Vec<ItemConflicts>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredItem {
    pub id: String,
    pub rev: u64,
    pub meta_ct: Vec<u8>,
    pub secret_ct: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecoveryMaterial {
    ark: [u8; KEY_LEN],
    meta_key: [u8; KEY_LEN],
}

/// 判断一个路径是否可作为「用户主目录」：必须是本平台的绝对路径。
/// Windows 上 `HOME` 可能缺失（cmd/PowerShell 默认不设），也可能被 Git Bash 设成
/// `/c/Users/x` 这种 MSYS 路径；原生 exe 用它会拼出错误位置。
#[cfg(windows)]
fn is_absolute_home(p: &str) -> bool {
    let b = p.as_bytes();
    let drive_abs = b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/');
    drive_abs || p.starts_with("\\\\")
}

#[cfg(not(windows))]
fn is_absolute_home(p: &str) -> bool {
    p.starts_with('/')
}

fn usable_home(p: &str) -> bool {
    if p.is_empty() {
        return false;
    }
    is_absolute_home(p)
}

/// 解锁失败计数文件路径
pub fn unlock_failure_path() -> PathBuf {
    home_dir().join("unlock_failure.json")
}

/// 记录解锁失败（返回当前连续失败次数）
pub fn record_unlock_failure() -> u32 {
    let path = unlock_failure_path();
    let mut count = load_failure_count(&path);
    count += 1;
    let _ = save_failure_count(&path, count);
    count
}

/// 清零失败计数器（解锁成功时调用）
pub fn clear_unlock_failures() {
    let path = unlock_failure_path();
    let _ = std::fs::remove_file(&path);
}

fn load_failure_count(path: &std::path::Path) -> u32 {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.get("count").and_then(|c| c.as_u64()))
        .map(|c| c as u32)
        .unwrap_or(0)
}

fn save_failure_count(path: &std::path::Path, count: u32) -> std::io::Result<()> {
    let data = serde_json::json!({"count": count, "last_at": chrono::Utc::now().to_rfc3339()});
    std::fs::write(path, serde_json::to_string(&data)?)
}

pub fn home_dir() -> PathBuf {
    if let Ok(h) = std::env::var("LKV_HOME") {
        return PathBuf::from(h);
    }
    // 顺序：可用 HOME（macOS/Linux 的常规来源）→ Windows 的 USERPROFILE → 当前目录。
    let base = std::env::var("HOME")
        .ok()
        .filter(|p| usable_home(p))
        .or_else(|| std::env::var("USERPROFILE").ok().filter(|p| usable_home(p)));
    let home = base.unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".linkee-vault")
}

pub fn vault_path() -> PathBuf {
    home_dir().join("vault.bin")
}

pub fn recovery_path() -> PathBuf {
    home_dir().join("recovery.bin")
}

pub fn audit_path() -> PathBuf {
    home_dir().join("audit.jsonl")
}

fn file_key(ark: &[u8; KEY_LEN], salt: &[u8]) -> [u8; KEY_LEN] {
    crypto::hkdf32(ark, salt, b"linkee-vault/vault-file/v2")
}

fn kek(mk: &[u8; KEY_LEN], salt: &[u8]) -> [u8; KEY_LEN] {
    crypto::hkdf32(mk, salt, b"linkee-vault/kek/v1")
}

fn ark_aad(salt: &[u8]) -> Vec<u8> {
    let mut a = b"linkee-vault/ark_wrap/v2|".to_vec();
    a.extend_from_slice(salt);
    a
}

/// 兼容既有 FFI：创建带恢复材料的本地库。
pub fn init(password: &[u8], path: &Path) -> Result<String> {
    init_with_options(password, path, VaultMode::Offline, true)
        .map(|code| code.expect("recovery enabled"))
}

/// 按模式初始化；离线模式可选择不生成恢复材料。
pub fn init_with_options(
    password: &[u8],
    path: &Path,
    mode: VaultMode,
    with_recovery: bool,
) -> Result<Option<String>> {
    let salt = crypto::random_bytes::<SALT_LEN>();
    let mk = crypto::derive_master_key(password, &salt, KdfParams::default())?;
    let rk = with_recovery.then(|| crypto::random_bytes::<KEY_LEN>());
    let file = VaultFile {
        ark: crypto::random_bytes::<KEY_LEN>(),
        meta_key: crypto::random_bytes::<KEY_LEN>(),
        items: Vec::new(),
        recovery_key: rk,
        mode,
        conflicts: Vec::new(),
    };
    save(&file, &mk, &salt, path)?;
    if let Some(rk) = rk {
        write_recovery(&file, &rk)?;
        Ok(Some(keys::encode_recovery_code(&rk)))
    } else {
        Ok(None)
    }
}

/// 用主密码打开（返回明文结构与 MK/salt，便于写回）。
pub fn open_with_key(password: &[u8], path: &Path) -> Result<(VaultFile, [u8; KEY_LEN], Vec<u8>)> {
    let raw = fs::read(path).map_err(|_| Error::InvalidEncoding)?;
    let (salt, wrapped, container) = parse(&raw)?;
    let mk = crypto::derive_master_key(password, &salt, KdfParams::default())?;
    let ark = keys::unwrap_key(&kek(&mk, &salt), wrapped, &ark_aad(&salt))?;
    let mut file = decrypt_container(&ark, &salt, container)?;
    if file.ark != ark {
        return Err(Error::InvalidEncoding);
    }
    infer_legacy_mode(&mut file);
    Ok((file, mk, salt))
}

/// 写入 vault.bin（0600）。
pub fn save(file: &VaultFile, mk: &[u8; KEY_LEN], salt: &[u8], path: &Path) -> Result<()> {
    let wrapped = keys::wrap_key(&kek(mk, salt), &file.ark, &ark_aad(salt))?;
    let fk = file_key(&file.ark, salt);
    let mut plain = Vec::new();
    ciborium::into_writer(file, &mut plain).map_err(|_| Error::InvalidEncoding)?;
    let container = crypto::encrypt(&fk, &plain, b"linkee-vault/container/v2")?;
    let mut out = Vec::with_capacity(4 + SALT_LEN + 4 + wrapped.len() + container.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(salt);
    out.extend_from_slice(&(wrapped.len() as u32).to_be_bytes());
    out.extend_from_slice(&wrapped);
    out.extend_from_slice(&container);
    write_0600(path, &out)
}

/// 解析文件（返回 salt、wrapped_ark、container）。
fn parse(raw: &[u8]) -> Result<(Vec<u8>, &[u8], &[u8])> {
    if raw.len() < 4 + SALT_LEN + 4 + 28 || &raw[..4] != MAGIC {
        return Err(Error::InvalidEncoding);
    }
    let salt = raw[4..4 + SALT_LEN].to_vec();
    let len_at = 4 + SALT_LEN;
    let wlen = u32::from_be_bytes([
        raw[len_at],
        raw[len_at + 1],
        raw[len_at + 2],
        raw[len_at + 3],
    ]) as usize;
    let wstart = len_at + 4;
    if wlen < 28 || wstart + wlen > raw.len() {
        return Err(Error::InvalidEncoding);
    }
    Ok((salt, &raw[wstart..wstart + wlen], &raw[wstart + wlen..]))
}

fn decrypt_container(ark: &[u8; KEY_LEN], salt: &[u8], container: &[u8]) -> Result<VaultFile> {
    let fk = file_key(ark, salt);
    let pt = crypto::decrypt(&fk, container, b"linkee-vault/container/v2")?;
    ciborium::from_reader(pt.as_slice()).map_err(|_| Error::InvalidEncoding)
}

fn infer_legacy_mode(file: &mut VaultFile) {
    if file.mode == VaultMode::Offline && home_dir().join("remote.json").exists() {
        file.mode = VaultMode::Online;
    }
}

fn write_recovery(file: &VaultFile, rk: &[u8; KEY_LEN]) -> Result<()> {
    let material = RecoveryMaterial {
        ark: file.ark,
        meta_key: file.meta_key,
    };
    let mut plain = Vec::new();
    ciborium::into_writer(&material, &mut plain).map_err(|_| Error::InvalidEncoding)?;
    let key = keys::derive_recovery_key(rk);
    let blob = crypto::encrypt(&key, &plain, b"linkee-vault/recovery/v1")?;
    let mut out = Vec::with_capacity(4 + blob.len());
    out.extend_from_slice(RMAGIC);
    out.extend_from_slice(&blob);
    write_0600(&recovery_path(), &out)
}

fn read_recovery(code: &str) -> Result<RecoveryMaterial> {
    let rk = keys::decode_recovery_code(code)?;
    let raw = fs::read(recovery_path()).map_err(|_| Error::InvalidRecoveryCode)?;
    if raw.len() < 4 + 28 || &raw[..4] != RMAGIC {
        return Err(Error::InvalidRecoveryCode);
    }
    let key = keys::derive_recovery_key(&rk);
    let pt = crypto::decrypt(&key, &raw[4..], b"linkee-vault/recovery/v1")?;
    ciborium::from_reader(pt.as_slice()).map_err(|_| Error::InvalidEncoding)
}

/// 重生成恢复码（导入后 ARK 变更时使用）。
pub fn reset_recovery(file: &VaultFile) -> Result<String> {
    let rk = crypto::random_bytes::<KEY_LEN>();
    write_recovery(file, &rk)?;
    Ok(keys::encode_recovery_code(&rk))
}

/// 云已有库重加密后，同步写入该云账户的恢复材料。
pub fn write_recovery_for_current(file: &VaultFile, recovery_key: &[u8; KEY_LEN]) -> Result<()> {
    write_recovery(file, recovery_key)
}

/// 离线升在线前补齐恢复材料，并把 recovery_key 写回加密库。
pub fn enable_recovery(file: &mut VaultFile) -> Result<String> {
    let rk = crypto::random_bytes::<KEY_LEN>();
    write_recovery(file, &rk)?;
    file.recovery_key = Some(rk);
    Ok(keys::encode_recovery_code(&rk))
}

/// 忘记主密码/换机恢复：用恢复码解出 ARK/meta_key → 重设主密码 → 轮换恢复码。
pub fn recover(code: &str, new_password: &[u8], path: &Path) -> Result<String> {
    let material = read_recovery(code)?;
    // 用 ARK 解密现有容器（不依赖旧主密码）。
    let raw = fs::read(path).map_err(|_| Error::InvalidEncoding)?;
    let (old_salt, _wrapped, container) = parse(&raw)?;
    let file = decrypt_container(&material.ark, &old_salt, container)?;
    if file.ark != material.ark || file.meta_key != material.meta_key {
        return Err(Error::InvalidEncoding);
    }
    let new_salt = crypto::random_bytes::<SALT_LEN>();
    let mk = crypto::derive_master_key(new_password, &new_salt, KdfParams::default())?;
    let new_rk = crypto::random_bytes::<KEY_LEN>();
    let mut file = file;
    file.recovery_key = Some(new_rk);
    save(&file, &mk, &new_salt, path)?;
    write_recovery(&file, &new_rk)?;
    Ok(keys::encode_recovery_code(&new_rk))
}

fn write_0600(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|_| Error::InvalidEncoding)?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|_| Error::InvalidEncoding)?;
    f.write_all(data).map_err(|_| Error::InvalidEncoding)?;
    f.sync_all().map_err(|_| Error::InvalidEncoding)?;
    Ok(())
}

/// 追加本地审计（JSONL，不含值）。
pub fn audit(action: &str, item_id: &str, result: &str, program: &str) {
    let path = audit_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let ev = serde_json::json!({
        "ts": ts,
        "action": action,
        "item_id": item_id,
        "result": result,
        "program": program,
    });
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{ev}");
    }
}

pub fn new_item_id() -> String {
    let b = crypto::random_bytes::<16>();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// MARK: - 条目增删改查（供 CLI 与移动端 FFI 复用，specs/044）

/// AAD 里的账户标识：本地库与云端同步均沿用固定 `"local"`（与 028 冻结口径一致）。
pub const ACCOUNT: &str = "local";

/// 条目明文（写入/读出）。
pub struct ItemDraft {
    pub item_type: String,
    pub title: String,
    pub tags: Vec<String>,
    pub urls: Vec<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub fields: Vec<Field>,
    pub notes: Option<String>,
    /// `allowed` / `needs_approval` / `prohibited`；`None` = 旧条目兼容（= allowed）。
    pub agent_scope: Option<String>,
}

/// 把明文条目加密写入内存中的库（不落盘）。
fn seal_item(file: &VaultFile, id: &str, rev: u64, draft: &ItemDraft) -> Result<StoredItem> {
    let meta = MetaPayload {
        item_type: draft.item_type.clone(),
        title: draft.title.clone(),
        tags: draft.tags.clone(),
        urls: draft.urls.clone(),
        note_hint: None,
        conflict_of: None,
        agent_scope: draft.agent_scope.clone(),
    };
    let legacy = SecretPayload {
        schema_version: 1,
        username: draft.username.clone(),
        password: draft.password.clone(),
        fields: draft.fields.clone(),
        notes: draft.notes.clone(),
        extra: BTreeMap::new(),
    };
    let secret = payload::migrate_secret_payload(&legacy)?;
    let meta_aad = crypto::make_aad(ACCOUNT, "meta_payload", id, rev, 1);
    let secret_aad = crypto::make_aad(ACCOUNT, "secret_payload", id, rev, 1);
    let item_key = keys::derive_item_key(&file.ark, id.as_bytes(), rev);
    let meta_ct = payload::encrypt_meta(&file.meta_key, &meta, &meta_aad)
        .map_err(|_| Error::InvalidEncoding)?;
    let secret_ct = payload::encrypt_secret(&item_key, &secret, &secret_aad)
        .map_err(|_| Error::InvalidEncoding)?;
    Ok(StoredItem {
        id: id.to_string(),
        rev,
        meta_ct,
        secret_ct,
    })
}

/// 新增条目（新 `item_id`，rev=1）。
pub fn add_item(path: &Path, password: &[u8], draft: &ItemDraft) -> Result<(String, String)> {
    let title = normalize_name(&draft.title)?;
    let (mut file, mk, salt) = open_with_key(password, path)?;
    let id = new_item_id();
    let item = seal_item(&file, &id, 1, draft)?;
    file.items.push(item);
    save(&file, &mk, &salt, path)?;
    Ok((id, title))
}

/// 编辑条目：rev+1 重新派生 item_key 并重加密（原地改密文会让同步端漏更新）。
pub fn update_item(path: &Path, password: &[u8], id: &str, draft: &ItemDraft) -> Result<u64> {
    let title = normalize_name(&draft.title)?;
    let (mut file, mk, salt) = open_with_key(password, path)?;
    let pos = file
        .items
        .iter()
        .position(|it| it.id == id)
        .ok_or(Error::InvalidParameter("item not found"))?;
    let rev = file.items[pos].rev + 1;
    let item = seal_item(&file, id, rev, draft)?;
    file.items[pos] = item;
    save(&file, &mk, &salt, path)?;
    let _ = title;
    Ok(rev)
}

/// 在已打开的库上一次性新建或更新条目（仅一次加密与一次落盘，供 `import-env` 批量写入）。
pub fn save_draft_in(
    file: &mut VaultFile,
    mk: &[u8; KEY_LEN],
    salt: &[u8],
    path: &Path,
    existing_id: Option<&str>,
    draft: &ItemDraft,
) -> Result<(String, u64)> {
    let _title = normalize_name(&draft.title)?;
    let (id, rev) = if let Some(id) = existing_id {
        let pos = file
            .items
            .iter()
            .position(|it| it.id == id)
            .ok_or(Error::InvalidParameter("item not found"))?;
        let rev = file.items[pos].rev + 1;
        let item = seal_item(file, id, rev, draft)?;
        file.items[pos] = item;
        (id.to_string(), rev)
    } else {
        let id = new_item_id();
        let item = seal_item(file, &id, 1, draft)?;
        file.items.push(item);
        (id, 1)
    };
    save(file, mk, salt, path)?;
    Ok((id, rev))
}

/// 删除条目：先从本地库移出；若该条目已同步过，登记 pending delete，下次 sync 推 tombstone。
///
/// 只删本地而不登记会让下次同步把它从云端**拉回来**（复活），所以这里必须一起处理。
pub fn delete_item(path: &Path, password: &[u8], id: &str) -> Result<()> {
    let (mut file, mk, salt) = open_with_key(password, path)?;
    let pos = file
        .items
        .iter()
        .position(|it| it.id == id)
        .ok_or(Error::InvalidParameter("item not found"))?;
    file.items.remove(pos);
    save(&file, &mk, &salt, path)?;
    // 同步层错误（如 remote.json 尚未建立）不影响本地删除
    let _ = crate::remote::mark_pending_delete(id);
    Ok(())
}

/// 用已派生的主密钥重新打开库（不做 argon2；供 daemon / 本机浏览器桥按请求读最新数据）。
pub fn open_with_mk(mk: &[u8; KEY_LEN], path: &Path) -> Result<VaultFile> {
    let raw = fs::read(path).map_err(|_| Error::InvalidEncoding)?;
    let (salt, wrapped, container) = parse(&raw)?;
    let ark = keys::unwrap_key(&kek(mk, &salt), wrapped, &ark_aad(&salt))?;
    let mut file = decrypt_container(&ark, &salt, container)?;
    infer_legacy_mode(&mut file);
    Ok(file)
}

/// 读取条目明文（本地解密；用于页面展示与 exec 取用）。
pub fn item_draft(path: &Path, password: &[u8], id: &str) -> Result<ItemDraft> {
    let (file, _mk, _salt) = open_with_key(password, path)?;
    item_draft_in(&file, id)
}

/// 在已打开的库上取条目明文。
pub fn item_draft_in(file: &VaultFile, id: &str) -> Result<ItemDraft> {
    let item = file
        .items
        .iter()
        .find(|it| it.id == id)
        .ok_or(Error::InvalidParameter("item not found"))?;
    let meta_aad = crypto::make_aad(ACCOUNT, "meta_payload", &item.id, item.rev, 1);
    let secret_aad = crypto::make_aad(ACCOUNT, "secret_payload", &item.id, item.rev, 1);
    let meta = payload::decrypt_meta(&file.meta_key, &item.meta_ct, &meta_aad)?;
    let item_key = keys::derive_item_key(&file.ark, item.id.as_bytes(), item.rev);
    let secret = payload::decrypt_secret(&item_key, &item.secret_ct, &secret_aad)?;
    Ok(ItemDraft {
        item_type: meta.item_type,
        title: meta.title,
        tags: meta.tags,
        urls: meta.urls,
        username: secret.username,
        password: secret.password,
        fields: secret.fields,
        notes: secret.notes,
        agent_scope: meta.agent_scope,
    })
}

/// 只改 AI agent 权限（同样 rev+1 重加密，保持同步语义）。
pub fn set_agent_scope(path: &Path, password: &[u8], id: &str, scope: &str) -> Result<u64> {
    let mut draft = item_draft(path, password, id)?;
    draft.agent_scope = Some(scope.to_string());
    update_item(path, password, id, &draft)
}

/// 该条目是否允许 AI agent 取用（旧条目 None → Allowed）。
pub fn item_agent_scope(path: &Path, password: &[u8], id: &str) -> Result<AgentScope> {
    let draft = item_draft(path, password, id)?;
    Ok(AgentScope::parse(draft.agent_scope.as_deref()))
}

pub fn normalize_name(name: &str) -> Result<String> {
    let n = name.trim();
    if n.is_empty() || n.len() > 128 || n.contains('\n') {
        return Err(Error::InvalidParameter("name"));
    }
    Ok(n.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lkv-test-{}", new_item_id()));
        std::fs::create_dir_all(&dir).unwrap();
        // 测试用：单测试串行设置进程级环境变量。
        unsafe { std::env::set_var("LKV_HOME", &dir) };
        dir
    }

    #[test]
    fn vault_roundtrip_wrong_password_and_recovery() {
        let home = temp_home();
        let path = home.join("vault.bin");
        let code = init(b"pw", &path).unwrap();
        let (f, _, _) = open_with_key(b"pw", &path).unwrap();
        assert!(f.items.is_empty());
        assert!(open_with_key(b"bad", &path).is_err());

        let new_code = recover(&code, b"new-pw", &path).unwrap();
        assert!(open_with_key(b"pw", &path).is_err());
        let (f2, _, _) = open_with_key(b"new-pw", &path).unwrap();
        assert_eq!(f2.ark, f.ark);
        assert_ne!(new_code, code);
        let _ = std::fs::remove_dir_all(&home);
    }
}

const EMAGIC: &[u8; 4] = b"LKVE";

/// 加密导出整个本地库（独立导出密码；格式 `LKVE|salt|nonce+ct(CBOR VaultFile)`）。
pub fn write_export(file: &VaultFile, path: &Path, password: &[u8]) -> Result<()> {
    save_export(file, path, password)
}

fn save_export(file: &VaultFile, path: &Path, password: &[u8]) -> Result<()> {
    let salt = crypto::random_bytes::<SALT_LEN>();
    let mk = crypto::derive_master_key(password, &salt, KdfParams::default())?;
    let key = crypto::hkdf32(&mk, &salt, b"linkee-vault/export/v1");
    let mut plain = Vec::new();
    ciborium::into_writer(file, &mut plain).map_err(|_| Error::InvalidEncoding)?;
    let blob = crypto::encrypt(&key, &plain, b"linkee-vault/export/v1")?;
    let mut out = Vec::with_capacity(4 + SALT_LEN + blob.len());
    out.extend_from_slice(EMAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&blob);
    write_0600(path, &out)
}

/// 从加密导出文件读取 VaultFile。
pub fn read_export(path: &Path, password: &[u8]) -> Result<VaultFile> {
    let raw = fs::read(path).map_err(|_| Error::InvalidEncoding)?;
    if raw.len() < 4 + SALT_LEN + 28 || &raw[..4] != EMAGIC {
        return Err(Error::InvalidEncoding);
    }
    let salt = &raw[4..4 + SALT_LEN];
    let key = crypto::hkdf32(
        &crypto::derive_master_key(password, salt, KdfParams::default())?,
        salt,
        b"linkee-vault/export/v1",
    );
    let pt = crypto::decrypt(&key, &raw[4 + SALT_LEN..], b"linkee-vault/export/v1")?;
    ciborium::from_reader(pt.as_slice()).map_err(|_| Error::InvalidEncoding)
}
