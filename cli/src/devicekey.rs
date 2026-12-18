//! 设备 P-256 密钥（M6）：私钥存本地 0600 文件；请求签名用 ECDSA-SHA256。
//!
//! 注意：M3 先存本地文件；后续可迁移到 Secure Enclave/Keystore。

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use base64::Engine;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use p256::elliptic_curve::sec1::ToSec1Point;
use sha2::{Digest, Sha256};

pub fn key_path() -> PathBuf {
    crate::store::home_dir().join("device.key")
}

/// 加载或创建设备私钥（hex 32B，0600）。
pub fn load_or_create() -> Result<SigningKey> {
    let p = key_path();
    if p.exists() {
        let hex = std::fs::read_to_string(&p)?;
        let bytes = hexdecode(hex.trim()).context("device.key 格式错误")?;
        return SigningKey::from_slice(&bytes).context("device.key 非法");
    }
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).context("生成设备私钥随机数失败")?;
    let sk = SigningKey::from_slice(&seed).context("生成设备私钥失败")?;
    let hex: String = sk.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    std::fs::create_dir_all(crate::store::home_dir())?;
    std::fs::write(&p, hex)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
    }
    Ok(sk)
}

/// SEC1 uncompressed 公钥（65B，0x04 开头）。
pub fn public_sec1(sk: &SigningKey) -> Vec<u8> {
    sk.verifying_key().to_sec1_point(false).as_bytes().to_vec()
}

/// 设备请求签名（DER，base64 放入 X-LKV-Signature）。
pub fn sign_request(
    sk: &SigningKey,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    device_id: &str,
    timestamp: &str,
    nonce: &str,
) -> String {
    let body_hash = hex(&Sha256::digest(body));
    let canonical =
        format!("{method}\n{path}\n{query}\n{body_hash}\n{device_id}\n{timestamp}\n{nonce}");
    let sig: Signature = sk.sign(canonical.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(sig.to_der().as_bytes())
}

pub fn split_url(url: &str) -> (String, String) {
    // 返回 (path, query)，忽略 scheme/host。
    let after_scheme = url.splitn(2, "://").nth(1).unwrap_or(url);
    let path = after_scheme
        .find('/')
        .map(|i| &after_scheme[i..])
        .unwrap_or("/");
    match path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (path.to_string(), String::new()),
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hexdecode(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        bail!("奇数长度 hex");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16).context("bad hex")? as u8;
        let lo = (b[i + 1] as char).to_digit(16).context("bad hex")? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}
