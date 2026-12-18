//! 服务端同步（M2 dev auth）：cloud-init + pull/push。
//!
//! 注意：M2 使用 `LKV_DEV_AUTH=1` + X-LKV-Account/Device 模拟身份；
//! 生产必须替换为 OIDC + 设备签名（M6），本模块不得直接用于公网。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::Engine;
use serde::{Deserialize, Serialize};

use linkee_vault_core::crypto;
use linkee_vault_core::keys;
use linkee_vault_core::payload::{self, MetaPayload, SecretPayload};

use crate::auth;
use crate::devicekey;

use crate::store::{self, VaultFile};

pub mod connect;
pub mod self_join;
mod sync_engine;

#[derive(serde::Serialize, serde::Deserialize)]
pub struct RecoveryMaterial {
    pub ark: [u8; 32],
    pub meta_key: [u8; 32],
}

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncBase {
    pub rev: u64,
    pub meta_ct: Vec<u8>,
    pub secret_ct: Vec<u8>,
    #[serde(default)]
    pub deleted: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Remote {
    pub server: String,
    pub account_id: String,
    pub device_id: String,
    #[serde(default)]
    pub cursor: u64,
    #[serde(default)]
    pub pushed: BTreeMap<String, u64>,
    #[serde(default)]
    pub pending_deletes: Vec<String>,
    /// 每条目最后与云端一致的密文快照（三方 merge 的 base）。
    #[serde(default)]
    pub bases: BTreeMap<String, SyncBase>,
    /// 已持久化的待发送幂等键。
    #[serde(default)]
    pub outbox: BTreeMap<String, String>,
    /// 服务端明确拒绝、但原因已知的条目（item_id → reason）。
    /// 用途：一条坏数据不再让整次同步失败，改为「跳过该条、其余照常」，
    /// 并在 `lkv doctor` 里可见（2026-12-04 加固）。
    #[serde(default)]
    pub failed: BTreeMap<String, String>,
    /// 主机名是否已补报服务端（0009 前的老设备为 false，下次 sync 自动补报）。
    #[serde(default)]
    pub hostname_reported: bool,
}

pub fn remote_path() -> PathBuf {
    store::home_dir().join("remote.json")
}

pub fn load() -> Result<Option<Remote>> {
    let p = remote_path();
    if !p.exists() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str(&std::fs::read_to_string(p)?)?))
}

pub fn save(r: &Remote) -> Result<()> {
    std::fs::create_dir_all(store::home_dir())?;
    std::fs::write(remote_path(), serde_json::to_string_pretty(r)?)?;
    Ok(())
}

fn with_auth(req: ureq::Request) -> ureq::Request {
    // 移动端 FFI 通过环境变量注入 access token（进程内单线程使用）
    if let Ok(t) = std::env::var("LKV_ACCESS_TOKEN") {
        if !t.is_empty() {
            return req.set("Authorization", &format!("Bearer {t}"));
        }
    }
    if let Some(a) = auth::refresh_if_needed().or_else(|| auth::load().ok().flatten()) {
        req.set("Authorization", &format!("Bearer {}", a.access_token))
    } else {
        req
    }
}

/// 给设备请求加签名头（crypto §5.5）。
fn signed(
    req: ureq::Request,
    remote: &Remote,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
) -> ureq::Request {
    let req = with_auth(req);
    let Ok(sk) = devicekey::load_or_create() else {
        return req;
    };
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".into());
    let nonce = devicekey::hex(&linkee_vault_core::crypto::random_bytes::<16>());
    let sig = devicekey::sign_request(
        &sk,
        method,
        path,
        query,
        body,
        &remote.device_id,
        &ts,
        &nonce,
    );
    req.set("X-LKV-Device", &remote.device_id)
        .set("X-LKV-Timestamp", &ts)
        .set("X-LKV-Nonce", &nonce)
        .set("X-LKV-Signature", &sig)
}

fn b64(b: &[u8]) -> String {
    B64.encode(b)
}

fn unb64(s: &str) -> Result<Vec<u8>> {
    Ok(B64.decode(s)?)
}

/// 首次把本地库的密钥包装上传服务端（dev auth；账户 UUID 由调用方给）。
pub fn cloud_init(server: &str, account_id: &str, password: &[u8]) -> Result<Remote> {
    do_bootstrap(server, account_id, password, false)
}

/// 登录后首次上传密钥包装（Bearer token + 设备头）。
pub fn cloud_init_with_auth(server: &str, account_id: &str, password: &[u8]) -> Result<Remote> {
    do_bootstrap(server, account_id, password, true)
}

fn do_bootstrap(server: &str, account_id: &str, password: &[u8], use_auth: bool) -> Result<Remote> {
    let path = store::vault_path();
    let (file, mk, salt) = store::open_with_key(password, &path).context("本地库解锁失败")?;
    let kek = keys::derive_kek(&mk, account_id);
    let master_aad = crypto::make_aad(account_id, "master_wrap", "", 0, 1);
    let meta_aad = crypto::make_aad(account_id, "meta_wrap", "", 0, 1);
    let master_wrap =
        keys::wrap_key(&kek, &file.ark, &master_aad).map_err(|e| anyhow::anyhow!("{e}"))?;
    let meta_wrap =
        keys::wrap_key(&kek, &file.meta_key, &meta_aad).map_err(|e| anyhow::anyhow!("{e}"))?;
    let device_id = hex16();
    let sk = devicekey::load_or_create().context("生成本机设备密钥失败")?;
    let pubkey = devicekey::public_sec1(&sk);
    let name_ct = crypto::random_bytes::<32>();
    let device_wrap = crypto::random_bytes::<64>();
    let mut rec_wrap = Vec::new();
    if let Some(rk) = file.recovery_key {
        let mat = RecoveryMaterial {
            ark: file.ark,
            meta_key: file.meta_key,
        };
        let mut plain = Vec::new();
        ciborium::into_writer(&mat, &mut plain)?;
        rec_wrap = crypto::encrypt(
            &keys::derive_recovery_key(&rk),
            &plain,
            b"linkee-vault/recovery_wrap/v1",
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    let body = serde_json::json!({
        "kdf": {"alg":"argon2id","m":65536,"t":3,"p":4,"v":1},
        "salt": b64(&salt),
        "master_wrap": b64(&master_wrap),
        "meta_wrap": b64(&meta_wrap),
        "recovery_wrap": b64(&rec_wrap),
        "device": {"pubkey": b64(&pubkey), "name_ct": b64(&name_ct), "platform": std::env::consts::OS, "device_wrap": b64(&device_wrap), "hostname": local_hostname()}
    });
    let url = format!("{server}/vault/api/v1/keys/bootstrap");
    let req = ureq::post(&url)
        .set("X-LKV-Account", account_id)
        .set("X-LKV-Device", &device_id);
    let req = if use_auth { with_auth(req) } else { req };
    let resp = req.send_json(body);
    match resp {
        Ok(_) => {}
        Err(ureq::Error::Status(code, r)) => {
            let msg = r.into_string().unwrap_or_default();
            bail!("cloud-init 失败（HTTP {code}）：{msg}");
        }
        Err(e) => bail!("cloud-init 请求失败：{e}"),
    }
    let remote = Remote {
        server: server.to_string(),
        account_id: account_id.to_string(),
        device_id,
        cursor: 0,
        pushed: BTreeMap::new(),
        pending_deletes: Vec::new(),
        bases: BTreeMap::new(),
        outbox: BTreeMap::new(),
        failed: BTreeMap::new(),
        hostname_reported: true,
    };
    save(&remote)?;
    let mut file = file;
    file.mode = store::VaultMode::Online;
    store::save(&file, &mk, &salt, &path)?;
    Ok(remote)
}

fn hex16() -> String {
    crypto::random_bytes::<16>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// 本机主机名（管理页可读展示；取不到时回退为 OS 名，绝不上报空串以外的敏感信息）。
pub fn local_hostname() -> String {
    hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| std::env::consts::OS.to_string())
}

fn get_json(remote: &Remote, path: &str) -> Result<serde_json::Value> {
    let url = format!("{}{}", remote.server, path);
    let (p, q) = devicekey::split_url(&url);
    let req = ureq::get(&url).set("X-LKV-Account", &remote.account_id);
    let resp = signed(req, remote, "GET", &p, &q, &[]).call();
    match resp {
        Ok(r) => Ok(r.into_json()?),
        Err(ureq::Error::Status(code, r)) => {
            let msg = r.into_string().unwrap_or_default();
            bail!("GET {path} 失败（HTTP {code}）：{msg}");
        }
        Err(e) => bail!("GET {path} 请求失败：{e}"),
    }
}

fn post_ops(remote: &Remote, ops: serde_json::Value) -> Result<serde_json::Value> {
    let url = format!("{}/vault/api/v1/sync/ops", remote.server);
    let body = serde_json::to_vec(&serde_json::json!({"ops": ops}))?;
    let (p, q) = devicekey::split_url(&url);
    let req = ureq::post(&url)
        .set("X-LKV-Account", &remote.account_id)
        .set("X-LKV-Client-Version", env!("CARGO_PKG_VERSION"));
    let resp = signed(req, remote, "POST", &p, &q, &body).send_bytes(&body);
    match resp {
        Ok(r) => Ok(r.into_json()?),
        Err(ureq::Error::Status(code, r)) => {
            let msg = r.into_string().unwrap_or_default();
            bail!("sync/ops 失败（HTTP {code}）：{msg}");
        }
        Err(e) => bail!("sync/ops 请求失败：{e}"),
    }
}

fn post_backfill(remote: &Remote, items: serde_json::Value) -> Result<serde_json::Value> {
    let url = format!("{}/vault/api/v1/index/backfill", remote.server);
    let body = serde_json::to_vec(&serde_json::json!({"items": items}))?;
    let (p, q) = devicekey::split_url(&url);
    let req = ureq::post(&url)
        .set("X-LKV-Account", &remote.account_id)
        .set("X-LKV-Client-Version", env!("CARGO_PKG_VERSION"));
    let resp = signed(req, remote, "POST", &p, &q, &body).send_bytes(&body);
    match resp {
        Ok(r) => Ok(r.into_json()?),
        Err(ureq::Error::Status(code, r)) => {
            let msg = r.into_string().unwrap_or_default();
            bail!("index/backfill 失败（HTTP {code}）：{msg}");
        }
        Err(e) => bail!("index/backfill 请求失败：{e}"),
    }
}

/// 同步：pull → push 新条目/删除 → 保存。
/// 登记待推送删除（本地已删；下次 sync 上报 tombstone，避免被云端拉回来）。
pub fn mark_pending_delete(id: &str) -> Result<()> {
    if let Some(mut r) = load()? {
        if r.pushed.contains_key(id) && !r.pending_deletes.iter().any(|x| x == id) {
            r.pending_deletes.push(id.to_string());
            save(&r)?;
        }
    }
    Ok(())
}

pub fn sync(password: &[u8]) -> Result<String> {
    let mut remote = load()?.context("尚未 cloud-init（缺少 remote.json）")?;
    sync_with(&mut remote, password, &store::vault_path())
}

/// 指定 remote/路径同步（移动端 FFI 用；调用方负责保存 remote 配置）。
pub fn sync_with(remote: &mut Remote, password: &[u8], path: &Path) -> Result<String> {
    report_hostname_if_needed(remote);
    sync_engine::run(remote, password, path)
}

/// 0009 前的老设备：注册时服务端没有主机名，下一次同步补报一次。
/// 失败不影响同步（展示名是增强信息，不是功能依赖）。
fn report_hostname_if_needed(remote: &mut Remote) {
    if remote.hostname_reported {
        return;
    }
    let url = format!(
        "{}/vault/api/v1/devices/{}/hostname",
        remote.server, remote.device_id
    );
    let body = serde_json::json!({"hostname": local_hostname()});
    let bytes = match serde_json::to_vec(&body) {
        Ok(b) => b,
        Err(_) => return,
    };
    let (p, q) = devicekey::split_url(&url);
    let req = ureq::post(&url).set("X-LKV-Account", &remote.account_id);
    match signed(req, remote, "POST", &p, &q, &bytes).send_bytes(&bytes) {
        Ok(_) => {
            remote.hostname_reported = true;
            let _ = save(remote);
        }
        Err(e) => eprintln!("[hostname] 补报主机名失败（不影响同步）：{e}"),
    }
}

/// 账户锁定世代（远程锁定检测）。
pub fn lock_epoch() -> Result<i64> {
    let remote = load()?.context("尚未 cloud-init")?;
    let v = get_json(&remote, "/vault/api/v1/account/state")?;
    Ok(v["lock_epoch"].as_i64().unwrap_or(1))
}

/// 常驻后台同步（M3 最小实现）：周期 sync + 检测远程锁定。
pub fn daemon(interval_secs: u64, password: &[u8]) -> Result<()> {
    let start_epoch = lock_epoch()?;
    println!("lkv daemon 启动：interval={interval_secs}s lock_epoch={start_epoch}");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(interval_secs));
        match sync(password) {
            Ok(msg) => println!("[sync] {msg}"),
            Err(e) => eprintln!("[sync] 失败：{e}"),
        }
        match lock_epoch() {
            Ok(e) if e > start_epoch => {
                bail!(
                    "账户已被远程锁定（lock_epoch {start_epoch} -> {e}），daemon 退出，请重新解锁"
                );
            }
            Ok(_) => {}
            Err(e) => eprintln!("[lock-check] 失败：{e}"),
        }
    }
}

/// exec 后上报审计（失败不阻塞取用）。
pub fn report_exec_audit(
    item_id: &str,
    meta_key: &[u8; 32],
    title: &str,
    program: &str,
    result: &str,
) -> Result<()> {
    report_audit("exec", item_id, meta_key, title, program, result)
}

/// 上报一条审计事件（action 由调用方决定：exec / copy / read / unlock / sync 等）。
pub fn report_audit(
    action: &str,
    item_id: &str,
    meta_key: &[u8; 32],
    title: &str,
    context: &str,
    result: &str,
) -> Result<()> {
    report_event(action, item_id, meta_key, title, context, result, "", "")
}

/// 上报一条带字段名的审计事件（copy/reveal/set 等针对单个字段的动作）。
pub fn report_audit_field(
    action: &str,
    item_id: &str,
    meta_key: &[u8; 32],
    title: &str,
    context: &str,
    result: &str,
    field: &str,
) -> Result<()> {
    report_event_with_field(action, item_id, meta_key, title, context, result, field)
}

/// 上报一条带原因与客户端时间戳的审计事件。
/// `item_id` 可为空（unlock/sync/device 等账户级事件）；失败不阻塞主流程，由调用方决定如何处理。
pub fn report_event(
    action: &str,
    item_id: &str,
    meta_key: &[u8; 32],
    title: &str,
    context: &str,
    result: &str,
    reason: &str,
    ts_client: &str,
) -> Result<()> {
    report_event_full(
        action, item_id, meta_key, title, context, result, reason, ts_client, "",
    )
}

/// 只带字段名的简写。
fn report_event_with_field(
    action: &str,
    item_id: &str,
    meta_key: &[u8; 32],
    title: &str,
    context: &str,
    result: &str,
    field: &str,
) -> Result<()> {
    report_event_full(
        action, item_id, meta_key, title, context, result, "", "", field,
    )
}

fn report_event_full(
    action: &str,
    item_id: &str,
    meta_key: &[u8; 32],
    title: &str,
    context: &str,
    result: &str,
    reason: &str,
    ts_client: &str,
    field: &str,
) -> Result<()> {
    let Some(remote) = load()? else { return Ok(()) };
    let aad_l = crypto::make_aad(&remote.account_id, "audit_label", item_id, 0, 1);
    let aad_c = crypto::make_aad(&remote.account_id, "audit_context", item_id, 0, 1);
    let label =
        crypto::encrypt(meta_key, title.as_bytes(), &aad_l).map_err(|e| anyhow::anyhow!("{e}"))?;
    let ctxct = crypto::encrypt(meta_key, context.as_bytes(), &aad_c)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut event = serde_json::json!({
        "event_id": hex16(), "device_id": remote.device_id, "client_id": "cli",
        "action": action, "item_id": item_id, "result": result,
        "label_ct": b64(&label), "context_ct": b64(&ctxct)
    });
    // 老服务端把缺省 ts_client 当 1970；新服务端允许省略。只有调用方提供有效时间才带。
    if !reason.is_empty() {
        event["reason_code"] = reason.into();
    }
    if !ts_client.is_empty() {
        event["ts_client"] = ts_client.into();
    }
    // 字段名与搜索索引同一可见性级别（主 key + 字段名本就是明文索引内容）
    if !field.is_empty() {
        event["field"] = field.into();
    }
    let body = serde_json::json!({"events":[event]});
    let url = format!("{}/vault/api/v1/audit/events", remote.server);
    let bytes = serde_json::to_vec(&body)?;
    let (p, q) = devicekey::split_url(&url);
    let req = ureq::post(&url).set("X-LKV-Account", &remote.account_id);
    let _ = signed(req, &remote, "POST", &p, &q, &bytes).send_bytes(&bytes);
    Ok(())
}

/// 上报解锁失败事件（无 meta_key，label_ct/context_ct 留空，符合零知识原则）。
/// 服务端只知道"某账户解锁失败"，不知道错误详情。
pub fn report_unlock_failure(result: &str) -> Result<()> {
    let Some(remote) = load()? else { return Ok(()) };
    let mut event = serde_json::json!({
        "event_id": hex16(), "device_id": remote.device_id, "client_id": "cli",
        "action": "unlock", "item_id": "", "result": result,
        "label_ct": "", "context_ct": ""
    });
    let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    event["ts_client"] = ts.into();
    let body = serde_json::json!({"events":[event]});
    let url = format!("{}/vault/api/v1/audit/events", remote.server);
    let bytes = serde_json::to_vec(&body)?;
    let (p, q) = devicekey::split_url(&url);
    let req = ureq::post(&url).set("X-LKV-Account", &remote.account_id);
    let _ = signed(req, &remote, "POST", &p, &q, &bytes).send_bytes(&bytes);
    Ok(())
}

/// 审计查询（最近 N 条）。
pub fn audit(limit: usize) -> Result<serde_json::Value> {
    audit_filter(limit, "", "", "")
}

/// 审计查询（带 action/device/until 过滤；参数需简单 ASCII）。
pub fn audit_filter(
    limit: usize,
    action: &str,
    device_hex: &str,
    until: &str,
) -> Result<serde_json::Value> {
    let remote = load()?.context("尚未 cloud-init")?;
    let mut path = format!("/vault/api/v1/audit?limit={limit}");
    if !action.is_empty() {
        path.push_str(&format!("&action={action}"));
    }
    if !device_hex.is_empty() {
        path.push_str(&format!("&device_id={device_hex}"));
    }
    if !until.is_empty() {
        path.push_str(&format!("&until={until}"));
    }
    get_json(&remote, &path)
}

/// 设备列表。
pub fn devices() -> Result<serde_json::Value> {
    let remote = load()?.context("尚未 cloud-init")?;
    get_json(&remote, "/vault/api/v1/devices")
}

/// 撤销设备。
pub fn revoke_device(device_hex: &str) -> Result<()> {
    let remote = load()?.context("尚未 cloud-init")?;
    let url = format!("{}/vault/api/v1/devices/{}", remote.server, device_hex);
    let (p, q) = devicekey::split_url(&url);
    let req = ureq::delete(&url)
        .set("X-LKV-Account", &remote.account_id)
        .set("X-LKV-Device", &remote.device_id);
    let resp = signed(req, &remote, "DELETE", &p, &q, &[]).call();
    match resp {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(code, r)) => bail!(
            "撤销失败（HTTP {code}）：{}",
            r.into_string().unwrap_or_default()
        ),
        Err(e) => bail!("撤销请求失败：{e}"),
    }
}

/// 退出登录：撤销本机设备（服务端立即失效）+ 清除本地登录态、同步配置与设备私钥。
/// 本地加密库保留；清掉设备私钥是为了让下次 `lkv login` 生成全新设备（否则
/// self-join 会按公钥复用已被撤销的旧记录，卡在未激活状态）。
pub fn logout() -> Result<()> {
    if let Ok(Some(remote)) = load() {
        // 尽力撤销：网络不可用时仍清本地登录态，避免卡住。
        if let Err(e) = revoke_device(&remote.device_id) {
            eprintln!(
                "提示：服务端撤销设备失败（{e}）；本机登录态仍会清除，建议稍后在管理页撤销该设备。"
            );
        }
    }
    let _ = std::fs::remove_file(auth::auth_path());
    let _ = std::fs::remove_file(remote_path());
    let _ = std::fs::remove_file(crate::devicekey::key_path());
    Ok(())
}

/// 远程锁定所有设备。
pub fn lock_all() -> Result<serde_json::Value> {
    let remote = load()?.context("尚未 cloud-init")?;
    let url = format!("{}/vault/api/v1/devices/lock-all", remote.server);
    let (p, q) = devicekey::split_url(&url);
    let req = ureq::post(&url)
        .set("X-LKV-Account", &remote.account_id)
        .set("X-LKV-Device", &remote.device_id);
    match signed(req, &remote, "POST", &p, &q, &[]).call() {
        Ok(r) => Ok(r.into_json()?),
        Err(ureq::Error::Status(code, r)) => bail!(
            "锁定失败（HTTP {code}）：{}",
            r.into_string().unwrap_or_default()
        ),
        Err(e) => bail!("锁定请求失败：{e}"),
    }
}

/// 供后续 `lkv add` 生成 payload 复用（保持 API 显式）。
pub fn build_payloads(
    item_key: &[u8; 32],
    meta_key: &[u8; 32],
    account: &str,
    item_id: &str,
    rev: u64,
    meta: &MetaPayload,
    secret: &SecretPayload,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let meta_aad = crypto::make_aad(account, "meta_payload", item_id, rev, 1);
    let secret_aad = crypto::make_aad(account, "secret_payload", item_id, rev, 1);
    let meta_ct =
        payload::encrypt_meta(meta_key, meta, &meta_aad).map_err(|e| anyhow::anyhow!("{e}"))?;
    let secret_ct = payload::encrypt_secret(item_key, secret, &secret_aad)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok((meta_ct, secret_ct))
}

/// 旧设备批准新设备：用 RK 包装 {ark, meta_key} 作为 grant。
pub fn approve_device(file: &VaultFile, new_device_id: &str) -> Result<()> {
    let remote = load()?.context("尚未 cloud-init")?;
    let rk = file
        .recovery_key
        .context("本地库缺少 recovery_key（请重建库或重新 init）")?;
    let v = devices()?;
    let dev = v["devices"]
        .as_array()
        .and_then(|a| a.iter().find(|d| d["id"].as_str() == Some(new_device_id)))
        .context("找不到待批准设备")?;
    let pubkey = unb64(dev["pubkey"].as_str().unwrap_or(""))?;
    let mat = RecoveryMaterial {
        ark: file.ark,
        meta_key: file.meta_key,
    };
    let mut plain = Vec::new();
    ciborium::into_writer(&mat, &mut plain)?;
    let nonce = crypto::random_bytes::<16>();
    let ct = crypto::encrypt(
        &keys::derive_recovery_key(&rk),
        &plain,
        b"linkee-vault/recovery_wrap/v1",
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let body = serde_json::json!({
        "device_id": new_device_id,
        "ephemeral_pub": b64(&pubkey),
        "grant_ct": b64(&ct),
        "nonce": b64(&nonce),
        "exp": "2099-01-01T00:00:00Z"
    });
    let url = format!("{}/vault/api/v1/devices/approve", remote.server);
    let (p, q) = devicekey::split_url(&url);
    let req = ureq::post(&url).set("X-LKV-Account", &remote.account_id);
    let bytes = serde_json::to_vec(&body)?;
    match signed(req, &remote, "POST", &p, &q, &bytes).send_bytes(&bytes) {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(code, r)) => bail!(
            "批准失败（HTTP {code}）：{}",
            r.into_string().unwrap_or_default()
        ),
        Err(e) => bail!("批准请求失败：{e}"),
    }
}

/// 新设备登记（pending），返回 remote 配置（尚无 grant）。
pub fn enroll(server: &str, account_id: &str) -> Result<Remote> {
    let sk = devicekey::load_or_create()?;
    let pubkey = devicekey::public_sec1(&sk);
    let device_id = hex16();
    let body = serde_json::json!({
        "pubkey": b64(&pubkey),
        "name_ct": b64(&crypto::random_bytes::<16>()),
        "platform": std::env::consts::OS,
        "hostname": local_hostname(),
    });
    let url = format!("{server}/vault/api/v1/devices/enroll");
    let req = ureq::post(&url)
        .set("X-LKV-Account", account_id)
        .set("X-LKV-Device", &device_id);
    let req = with_auth(req);
    let resp = req.send_json(body).map_err(|e| match e {
        ureq::Error::Status(code, r) => anyhow::anyhow!(
            "设备登记失败（HTTP {code}）：{}",
            r.into_string().unwrap_or_default()
        ),
        other => anyhow::anyhow!("设备登记请求失败：{other}"),
    })?;
    let v: serde_json::Value = resp.into_json()?;
    let new_id = v["device_id"]
        .as_str()
        .context("登记响应缺少 device_id")?
        .to_string();
    let remote = Remote {
        server: server.to_string(),
        account_id: account_id.to_string(),
        device_id: new_id,
        cursor: 0,
        pushed: BTreeMap::new(),
        pending_deletes: Vec::new(),
        bases: BTreeMap::new(),
        outbox: BTreeMap::new(),
        failed: BTreeMap::new(),
        hostname_reported: true,
    };
    save(&remote)?;
    Ok(remote)
}

/// 轮询/获取批准 grant（返回 b64 字段）。
pub fn fetch_grant(remote: &Remote) -> Result<Option<serde_json::Value>> {
    let path = format!("/vault/api/v1/devices/grants/{}", remote.device_id);
    match get_json(remote, &path) {
        Ok(v) => Ok(Some(v)),
        Err(e) if format!("{e}").contains("404") => Ok(None),
        Err(e) => Err(e),
    }
}

/// 完成设备激活（写 device_wrap）。
pub fn complete_device(remote: &Remote) -> Result<()> {
    let body = serde_json::json!({"device_wrap": b64(&crypto::random_bytes::<64>())});
    let url = format!(
        "{}/vault/api/v1/devices/{}/complete",
        remote.server, remote.device_id
    );
    let (p, q) = devicekey::split_url(&url);
    let req = ureq::post(&url).set("X-LKV-Account", &remote.account_id);
    let bytes = serde_json::to_vec(&body)?;
    match signed(req, remote, "POST", &p, &q, &bytes).send_bytes(&bytes) {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(code, r)) => bail!(
            "激活失败（HTTP {code}）：{}",
            r.into_string().unwrap_or_default()
        ),
        Err(e) => bail!("激活请求失败：{e}"),
    }
}

/// 解密 grant → 账户材料（RK 派生密钥 + AES-GCM）。
pub fn decrypt_grant(grant: &serde_json::Value, rk: &[u8; 32]) -> Result<RecoveryMaterial> {
    let ct = unb64(grant["grant_ct"].as_str().unwrap_or(""))?;
    let pt = crypto::decrypt(
        &keys::derive_recovery_key(rk),
        &ct,
        b"linkee-vault/recovery_wrap/v1",
    )
    .map_err(|e| anyhow::anyhow!("grant 解密失败：{e}"))?;
    ciborium::from_reader(pt.as_slice()).map_err(|e| anyhow::anyhow!("grant 格式错误：{e}"))
}

/// 删除账户（服务端级联删除全部数据）。
pub fn delete_account() -> Result<serde_json::Value> {
    let remote = load()?.context("尚未 cloud-init")?;
    let url = format!("{}/vault/api/v1/account", remote.server);
    let (p, q) = devicekey::split_url(&url);
    let req = ureq::delete(&url).set("X-LKV-Account", &remote.account_id);
    match signed(req, &remote, "DELETE", &p, &q, &[]).call() {
        Ok(r) => Ok(r.into_json()?),
        Err(ureq::Error::Status(code, r)) => bail!(
            "删除账户失败（HTTP {code}）：{}",
            r.into_string().unwrap_or_default()
        ),
        Err(e) => bail!("删除账户请求失败：{e}"),
    }
}
