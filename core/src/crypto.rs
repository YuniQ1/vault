//! 基础加密原语：Argon2id、HKDF-SHA256、AES-256-GCM、随机数。
//!
//! 约定见 `specs/028-linkee-vault/contracts/crypto.md` §2/§3。

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;

use crate::error::{Error, Result};

/// 对称密钥长度（AES-256）。
pub const KEY_LEN: usize = 32;
/// GCM nonce 长度（96-bit）。
pub const NONCE_LEN: usize = 12;
/// GCM tag 长度。
pub const TAG_LEN: usize = 16;
/// 当前契约主版本。
pub const CONTRACT_VERSION: u8 = 1;

/// Argon2id 参数（随账户存储、可升级；见 crypto §2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// 内存（KiB）。
    pub m_cost: u32,
    /// 迭代次数。
    pub t_cost: u32,
    /// 并行度。
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost: 64 * 1024,
            t_cost: 3,
            p_cost: 4,
        }
    }
}

impl KdfParams {
    /// 校验参数在下限与合理上界之间（防配置错误拖垮客户端）。
    pub fn validate(&self) -> Result<()> {
        if self.m_cost < 19 * 1024 || self.m_cost > 512 * 1024 {
            return Err(Error::InvalidParameter("m_cost"));
        }
        if self.t_cost == 0 || self.t_cost > 10 {
            return Err(Error::InvalidParameter("t_cost"));
        }
        if self.p_cost == 0 || self.p_cost > 16 {
            return Err(Error::InvalidParameter("p_cost"));
        }
        Ok(())
    }
}

/// 从主密码派生 32B 主密钥 MK。
pub fn derive_master_key(password: &[u8], salt: &[u8], params: KdfParams) -> Result<[u8; KEY_LEN]> {
    params.validate()?;
    if salt.len() < 16 {
        return Err(Error::InvalidParameter("salt"));
    }
    let p = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|_| Error::InvalidParameter("argon2 params"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut out = [0u8; KEY_LEN];
    argon
        .hash_password_into(password, salt, &mut out)
        .map_err(|_| Error::InvalidParameter("argon2 derive"))?;
    Ok(out)
}

/// HKDF-SHA256（32B 输出）。
pub fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; KEY_LEN] {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; KEY_LEN];
    hk.expand(info, &mut out)
        .expect("32B HKDF output is always valid");
    out
}

/// 生成密码学随机字节。
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

/// 构造 AAD（crypto §3）：`"linkee-vault/v1|account|purpose|item|rev|key_version"`。
pub fn make_aad(
    account_id: &str,
    purpose: &str,
    item_id: &str,
    rev: u64,
    key_version: u32,
) -> Vec<u8> {
    format!("linkee-vault/v{CONTRACT_VERSION}|{account_id}|{purpose}|{item_id}|{rev}|{key_version}")
        .into_bytes()
}

/// AES-256-GCM 加密；输出 `nonce || ciphertext || tag`。
pub fn encrypt(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::InvalidParameter("key"))?;
    let nonce_bytes = random_bytes::<NONCE_LEN>();
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::AuthFailed)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// AES-256-GCM 解密（输入格式同 [`encrypt`]）。
pub fn decrypt(key: &[u8; KEY_LEN], blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < NONCE_LEN + TAG_LEN {
        return Err(Error::InvalidEncoding);
    }
    let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::InvalidParameter("key"))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| Error::AuthFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_is_deterministic_and_context_separated() {
        let a = hkdf32(b"ikm", b"salt", b"info-a");
        let b = hkdf32(b"ikm", b"salt", b"info-a");
        let c = hkdf32(b"ikm", b"salt", b"info-b");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn aes_roundtrip_and_tamper_rejected() {
        let key = random_bytes::<KEY_LEN>();
        let aad = make_aad("acct", "secret_payload", "item", 1, 1);
        let blob = encrypt(&key, b"hello vault", &aad).unwrap();
        assert_eq!(decrypt(&key, &blob, &aad).unwrap(), b"hello vault");

        let mut bad = blob.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(decrypt(&key, &bad, &aad), Err(Error::AuthFailed));

        let other_aad = make_aad("acct", "secret_payload", "item", 2, 1);
        assert_eq!(decrypt(&key, &blob, &other_aad), Err(Error::AuthFailed));
    }

    #[test]
    fn kdf_default_params_work() {
        let salt = random_bytes::<16>();
        let mk = derive_master_key(b"correct horse battery staple", &salt, KdfParams::default())
            .unwrap();
        assert_eq!(mk.len(), KEY_LEN);
    }

    #[test]
    fn kdf_rejects_out_of_range_params() {
        let salt = random_bytes::<16>();
        let p = KdfParams {
            m_cost: 1024,
            t_cost: 1,
            p_cost: 1,
        };
        assert!(derive_master_key(b"x", &salt, p).is_err());
    }
}
