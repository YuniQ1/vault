//! `lkv update`：签名清单、只读检查、人工确认后自动下载/替换、daemon 定时检查缓存。
//!
//! 清单是扁平 JSON，新增 key_id/signature 字段；签名原文由 `canonical()` 固定生成，
//! 所以旧版 v0.2.5 仍能忽略未知字段读取 version，新版强制验签。

use anyhow::{Context, Result, bail};
use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_MANIFEST: &str =
    "https://grove-1256686935.cos.ap-shanghai.myqcloud.com/release/vault/latest.json";
const SCHEMA: &str = "linkee-vault-update/v1";
const KEY_ID: &str = "vault-update-2026";
const MAX_BINARY: u64 = 50 * 1024 * 1024;
/// 发布机 `~/.linkee-vault-release/update-signing-key.pem` 对应的 P-256 公钥（SEC1 未压缩，hex）。
const PUBKEY_HEX: &str = "0410eff5bd2de3fdf19e3a78996752600c3b815c76038cf3750f75d6acc795f7da6460ef74113166c625ed3ab8112679ce5eddf4d0ae274c278e63ee4b39d99d31";

#[derive(Debug, Deserialize, Serialize, Clone)]
struct Manifest {
    version: String,
    #[serde(default)]
    released_at: Option<String>,
    #[serde(default)]
    min_supported: Option<String>,
    #[serde(default)]
    download_url: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    notes_url: Option<String>,
    #[serde(default)]
    key_id: Option<String>,
    #[serde(default)]
    signature: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct UpdateCache {
    checked_at: u64,
    current: String,
    latest: String,
    update_available: bool,
    manifest_url: String,
    download_url: Option<String>,
    sha256: Option<String>,
    error: Option<String>,
}

impl Manifest {
    fn canonical(&self) -> String {
        format!(
            "{SCHEMA}\nversion={}\nreleased_at={}\nmin_supported={}\ndownload_url={}\nsha256={}\nnotes_url={}\n",
            self.version,
            self.released_at.as_deref().unwrap_or(""),
            self.min_supported.as_deref().unwrap_or(""),
            self.download_url.as_deref().unwrap_or(""),
            self.sha256.as_deref().unwrap_or(""),
            self.notes_url.as_deref().unwrap_or(""),
        )
    }
}

fn hexdecode(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        bail!("公钥 hex 长度为奇数");
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16).context("公钥 hex 非法")? as u8;
        let lo = (b[i + 1] as char).to_digit(16).context("公钥 hex 非法")? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn public_key() -> Result<Vec<u8>> {
    if let Ok(v) = std::env::var("LKV_UPDATE_PUBKEY") {
        if !v.trim().is_empty() {
            return hexdecode(v.trim());
        }
    }
    hexdecode(PUBKEY_HEX)
}

fn verify_signature(m: &Manifest, pubkey: &[u8]) -> Result<()> {
    if let Some(k) = m.key_id.as_deref() {
        if k != KEY_ID {
            bail!("版本清单 key_id 未知：{k}");
        }
    } else {
        bail!("版本清单缺少 key_id");
    }
    let sig_b64 = m.signature.as_deref().context("版本清单未签名")?;
    let der = base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .context("版本清单签名 base64 非法")?;
    let sig = Signature::from_der(&der).context("版本清单签名 DER 非法")?;
    let vk = VerifyingKey::from_sec1_bytes(pubkey).context("内置更新公钥非法")?;
    vk.verify(m.canonical().as_bytes(), &sig)
        .context("版本清单签名验证失败（可能被篡改）")?;
    Ok(())
}

fn manifest_url(override_url: Option<&str>) -> String {
    override_url
        .map(str::to_owned)
        .or_else(|| std::env::var("LKV_UPDATE_URL").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_MANIFEST.to_string())
}

fn fetch_manifest(url: &str) -> Result<Manifest> {
    let resp = ureq::get(url)
        .timeout(Duration::from_secs(10))
        .call()
        .with_context(|| format!("拉取版本清单失败：{url}（可检查网络，或用 --manifest 指定）"))?;
    let m: Manifest = resp
        .into_json()
        .with_context(|| format!("版本清单 JSON 非法：{url}"))?;
    verify_signature(&m, &public_key()?)?;
    Ok(m)
}

fn parse_version(v: &str) -> Result<Vec<u64>> {
    let s = v.trim().trim_start_matches('v');
    if s.is_empty() {
        bail!("版本号为空");
    }
    let mut out = Vec::new();
    for p in s.split('.') {
        if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
            bail!("非法版本号：{v}");
        }
        out.push(p.parse::<u64>().context("版本号段溢出")?);
    }
    Ok(out)
}

fn is_newer(latest: &str, current: &str) -> Result<bool> {
    let l = parse_version(latest)?;
    let c = parse_version(current)?;
    let n = l.len().max(c.len());
    for i in 0..n {
        let a = l.get(i).copied().unwrap_or(0);
        let b = c.get(i).copied().unwrap_or(0);
        if a != b {
            return Ok(a > b);
        }
    }
    Ok(false)
}

fn now_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn cache_path() -> PathBuf {
    crate::store::home_dir().join("update.json")
}

fn write_cache(c: &UpdateCache) {
    let p = cache_path();
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = serde_json::to_string(c).ok().map(|s| fs::write(&p, s));
}

/// doctor 用：返回一行缓存摘要。
pub fn cache_status() -> Option<String> {
    let raw = fs::read_to_string(cache_path()).ok()?;
    let c: UpdateCache = serde_json::from_str(&raw).ok()?;
    if c.update_available {
        Some(format!(
            "有新版本 {}（当前 {}；运行 `lkv update` 升级）",
            c.latest, c.current
        ))
    } else if let Some(err) = c.error {
        Some(format!("上次检查失败：{err}"))
    } else {
        Some(format!("已是最新（{}）", c.latest))
    }
}

fn cache_from(
    m: &Manifest,
    current: &str,
    update: bool,
    url: &str,
    error: Option<String>,
) -> UpdateCache {
    UpdateCache {
        checked_at: now_ts(),
        current: current.to_string(),
        latest: m.version.trim().to_string(),
        update_available: update,
        manifest_url: url.to_string(),
        download_url: m.download_url.clone(),
        sha256: m.sha256.clone(),
        error,
    }
}

pub fn run(check_only: bool, manifest_override: Option<&str>, json: bool, yes: bool) -> Result<()> {
    if !check_only {
        return apply(manifest_override, yes);
    }
    let url = manifest_url(manifest_override);
    let m = fetch_manifest(&url).with_context(|| {
        let err = "验签/网络失败";
        let _ = write_cache(&UpdateCache {
            checked_at: now_ts(),
            current: env!("CARGO_PKG_VERSION").to_string(),
            latest: "".into(),
            update_available: false,
            manifest_url: url.clone(),
            download_url: None,
            sha256: None,
            error: Some(err.into()),
        });
        "检查更新失败"
    })?;
    let current = env!("CARGO_PKG_VERSION").to_string();
    let latest = m.version.trim().trim_start_matches('v').to_string();
    let update = is_newer(&latest, &current)?;
    write_cache(&cache_from(&m, &current, update, &url, None));

    if json {
        println!(
            "{}",
            serde_json::json!({
                "current": current,
                "latest": latest,
                "update_available": update,
                "signature_verified": true,
                "released_at": m.released_at,
                "min_supported": m.min_supported,
                "download_url": m.download_url,
                "sha256": m.sha256,
                "notes_url": m.notes_url,
                "manifest_url": url,
            })
        );
        return Ok(());
    }
    println!("当前版本：{current}");
    println!("最新版本：{latest}");
    println!("签名：已验证");
    if update {
        println!("状态：可更新");
        if let Some(u) = m.download_url.as_deref() {
            println!("下载：{u}");
        }
        if let Some(s) = m.sha256.as_deref() {
            println!("SHA-256：{s}");
        }
        if let Some(n) = m.notes_url.as_deref() {
            println!("更新说明：{n}");
        }
        println!("升级：lkv update（或 curl -fsSL https://linkee.top/vault/install.sh | bash）");
    } else {
        println!("状态：已是最新");
    }
    Ok(())
}

fn apply(manifest_override: Option<&str>, yes: bool) -> Result<()> {
    let url = manifest_url(manifest_override);
    let m = fetch_manifest(&url)?;
    let current = env!("CARGO_PKG_VERSION").to_string();
    let latest = m.version.trim().trim_start_matches('v').to_string();
    if !is_newer(&latest, &current)? {
        write_cache(&cache_from(&m, &current, false, &url, None));
        println!("当前版本：{current}");
        println!("最新版本：{latest}");
        println!("状态：已是最新，无需更新");
        return Ok(());
    }
    let download = m
        .download_url
        .as_deref()
        .context("版本清单缺少 download_url")?;
    let sha = m
        .sha256
        .as_deref()
        .context("版本清单缺少 sha256")?
        .to_ascii_lowercase();
    if !allowed_download_url(download) {
        bail!(
            "拒绝不安全的更新地址（只允许 https，测试允许 127.0.0.1/localhost http）：{download}"
        );
    }
    if !yes {
        if !std::io::stdin().is_terminal() {
            bail!("非交互更新需要显式 `lkv update --yes`");
        }
        eprintln!("将升级 {current} → {latest}；下载：{download}");
        print!("输入 yes 确认升级: ");
        std::io::stdout().flush().ok();
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if answer.trim() != "yes" {
            bail!("已取消升级");
        }
    }

    eprintln!("下载 {latest} …");
    let resp = ureq::get(download)
        .timeout(Duration::from_secs(60))
        .call()
        .with_context(|| format!("下载更新失败：{download}"))?;
    let mut bytes = Vec::new();
    resp.into_reader()
        .take(MAX_BINARY + 1)
        .read_to_end(&mut bytes)
        .context("读取更新包失败")?;
    if bytes.len() as u64 > MAX_BINARY {
        bail!("更新包超过 50MB 上限");
    }
    let got = hex_sha256(&bytes);
    if got != sha {
        bail!("更新包 SHA-256 不匹配：期望 {sha}，实际 {got}");
    }

    let exe = std::env::current_exe().context("无法定位当前 lkv 可执行文件")?;
    let parent = exe.parent().context("可执行文件没有父目录")?;
    let file_name = exe
        .file_name()
        .and_then(|s| s.to_str())
        .context("可执行文件名非法")?;
    let tmp = parent.join(format!(".{file_name}.update-{}", std::process::id()));
    let backup = parent.join(format!("{file_name}.bak"));
    let result = install_bytes(&tmp, &exe, &backup, &bytes);
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    write_cache(&cache_from(&m, &latest, false, &url, None));
    println!("升级完成：{current} → {latest}");
    println!("已保留旧版本备份：{}", backup.display());
    println!("如开了后台 daemon，执行 `lkv uninstall && lkv install` 重启到新版本。");
    maybe_restart_daemon(&exe);
    Ok(())
}

fn install_bytes(tmp: &Path, exe: &Path, backup: &Path, bytes: &[u8]) -> Result<()> {
    {
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(tmp)
            .with_context(|| format!("创建临时文件失败：{}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all().ok();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp, fs::Permissions::from_mode(0o755))?;
    }
    if exe.exists() {
        fs::copy(exe, backup).with_context(|| format!("备份旧版本失败：{}", backup.display()))?;
    }
    fs::rename(tmp, exe).with_context(|| format!("替换失败：{}", exe.display()))?;
    Ok(())
}

fn hex_sha256(bytes: &[u8]) -> String {
    let h = Sha256::digest(bytes);
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fn allowed_download_url(url: &str) -> bool {
    url.starts_with("https://")
        || url.starts_with("http://127.0.0.1:")
        || url.starts_with("http://localhost:")
}

#[cfg(target_os = "macos")]
fn maybe_restart_daemon(exe: &Path) {
    let Some(home) = std::env::var_os("HOME") else {
        return;
    };
    let plist = PathBuf::from(home).join("Library/LaunchAgents/top.linkee.vault.plist");
    if !plist.exists() {
        return;
    }
    let status = std::process::Command::new(exe).arg("install").status();
    if status.map(|s| !s.success()).unwrap_or(true) {
        eprintln!("lkv: 自动重启 daemon 失败，请手动 `lkv uninstall && lkv install`");
    }
}

#[cfg(not(target_os = "macos"))]
fn maybe_restart_daemon(_exe: &Path) {}

/// 后台自动更新：仅更高版本进入既有验签/SHA/备份/原子替换流程。
/// 任何失败都发生在替换前，旧版继续运行；替换成功后复用 daemon 重启逻辑。
pub fn check_silent() {
    let url = manifest_url(None);
    let current = env!("CARGO_PKG_VERSION").to_string();
    match fetch_manifest(&url) {
        Ok(m) => {
            let latest = m.version.trim().trim_start_matches('v').to_string();
            match is_newer(&latest, &current) {
                Ok(false) => {
                    write_cache(&cache_from(&m, &current, false, &url, None));
                }
                Ok(true) => {
                    eprintln!("[update] 发现新版本 {latest}（当前 {current}），开始自动更新");
                    if let Err(e) = apply(None, true) {
                        eprintln!("[update] 自动更新失败，保留旧版：{e}");
                    }
                }
                Err(e) => eprintln!("[update] 版本号非法：{e}"),
            }
        }
        Err(e) => eprintln!("[update] 检查失败：{e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;

    fn sample() -> Manifest {
        Manifest {
            version: "0.2.7".into(),
            released_at: Some("2026-10-21T19:30:00+08:00".into()),
            min_supported: Some("0.2.0".into()),
            download_url: Some("https://example.com/lkv".into()),
            sha256: Some("abc".into()),
            notes_url: Some("https://linkee.top/vault/".into()),
            key_id: Some(KEY_ID.into()),
            signature: None,
        }
    }

    #[test]
    fn canonical_is_stable() {
        let c = sample().canonical();
        assert!(c.starts_with("linkee-vault-update/v1\nversion=0.2.7\n"));
        assert!(c.ends_with("notes_url=https://linkee.top/vault/\n"));
    }

    #[test]
    fn version_compare_numeric() {
        assert!(is_newer("0.2.10", "0.2.8").unwrap());
        assert!(!is_newer("0.2.8", "0.2.10").unwrap());
        assert!(!is_newer("0.2.5", "0.2.5").unwrap());
        assert!(is_newer("v1.0.0", "0.9.9").unwrap());
    }

    #[test]
    fn signature_roundtrip_and_tamper() {
        let mut seed = [7u8; 32];
        getrandom::getrandom(&mut seed).unwrap();
        let sk = SigningKey::from_slice(&seed).unwrap();
        let vk = sk.verifying_key().to_sec1_point(false);
        let pubkey = vk.as_bytes().to_vec();
        let mut m = sample();
        let sig: Signature = sk.sign(m.canonical().as_bytes());
        m.signature =
            Some(base64::engine::general_purpose::STANDARD.encode(sig.to_der().as_bytes()));
        verify_signature(&m, &pubkey).unwrap();
        m.version = "9.9.9".into();
        assert!(verify_signature(&m, &pubkey).is_err());
    }

    #[test]
    fn version_parse_rejects_bad() {
        assert!(parse_version("").is_err());
        assert!(parse_version("0.2.x").is_err());
        assert!(parse_version("0..2").is_err());
    }
}
