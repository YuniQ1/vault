//! 条目负载：meta/secret 结构、256B 桶填充与加解密（contracts/crypto.md §2.4/§4）。

use std::collections::{BTreeMap, BTreeSet};

use ciborium::value::Value;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::crypto::{self, KEY_LEN};
use crate::error::{Error, Result};

/// 256 字节桶（长度侧信道最小化）。
pub const PAD_BUCKET: usize = 256;

/// 元数据负载（可用 `meta_key` 解密；Web 可见）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaPayload {
    #[serde(rename = "type")]
    pub item_type: String,
    pub title: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub note_hint: Option<String>,
    #[serde(default)]
    pub conflict_of: Option<String>,
    /// 该条目给 AI agent 取用的权限（specs/044 FR-005）。
    /// 属于加密元数据：随 meta_ct 上云，服务端看不到。缺省（旧条目）= `allowed`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_scope: Option<String>,
}

/// AI agent 取用权限三档（specs/044 D-2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentScope {
    /// 允许 agent 直接取用。
    Allowed,
    /// 需人工确认（非交互环境直接拒绝）。
    NeedsApproval,
    /// 禁止 agent 取用。
    Prohibited,
}

impl AgentScope {
    pub const ALLOWED: &'static str = "allowed";
    pub const NEEDS_APPROVAL: &'static str = "needs_approval";
    pub const PROHIBITED: &'static str = "prohibited";

    /// 解析字符串：未知/空值回退 `Allowed`（兼容旧条目与旧客户端）。
    pub fn parse(value: Option<&str>) -> Self {
        match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("prohibited") => Self::Prohibited,
            Some("needs_approval") => Self::NeedsApproval,
            _ => Self::Allowed,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => Self::ALLOWED,
            Self::NeedsApproval => Self::NEEDS_APPROVAL,
            Self::Prohibited => Self::PROHIBITED,
        }
    }
}

impl std::fmt::Display for AgentScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

pub const SUPPORTED_SECRET_SCHEMA_VERSION: u16 = 2;
const LEGACY_SECRET_SCHEMA_VERSION: u16 = 1;

fn default_secret_schema_version() -> u16 {
    LEGACY_SECRET_SCHEMA_VERSION
}

/// 一个自定义 Secret 字段。field_id 用于跨版本合并，env 用于 exec 注入。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Field {
    /// v1 字段没有稳定 ID；首次编辑时由迁移逻辑补写一次。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_id: Option<String>,
    pub key: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    #[serde(default)]
    pub hidden: bool,
    /// 保留未来扩展，避免读写一次就丢字段。
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty", flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// 敏感负载（只能用 item_key 解密）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecretPayload {
    #[serde(default = "default_secret_schema_version")]
    pub schema_version: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty", flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// 将字段名转换为可预测的默认环境变量名。
pub fn default_env_name(key: &str) -> String {
    let mut out = String::new();
    let mut underscore = false;
    for ch in key.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            underscore = false;
        } else if !underscore {
            out.push('_');
            underscore = true;
        }
    }
    let out = out.trim_matches('_').to_string();
    if out.is_empty() {
        return "LKV_FIELD".into();
    }
    if out.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        format!("LKV_{out}")
    } else {
        out
    }
}

fn valid_field_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_env(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// 高版本 payload 可保留密文，但当前客户端不得编辑后写回。
pub fn ensure_supported_secret_payload(secret: &SecretPayload) -> Result<()> {
    if !(LEGACY_SECRET_SCHEMA_VERSION..=SUPPORTED_SECRET_SCHEMA_VERSION)
        .contains(&secret.schema_version)
    {
        return Err(Error::InvalidParameter("unsupported secret schema"));
    }
    Ok(())
}

/// 校验 v2 字段身份、名称与环境变量约束。
pub fn validate_secret_payload(secret: &SecretPayload) -> Result<()> {
    ensure_supported_secret_payload(secret)?;
    let mut ids = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut envs = BTreeSet::new();
    for field in &secret.fields {
        let id = field
            .field_id
            .as_deref()
            .filter(|v| valid_field_id(v))
            .ok_or(Error::InvalidParameter("field_id"))?;
        if !ids.insert(id) {
            return Err(Error::InvalidParameter("duplicate field_id"));
        }
        let key = field.key.as_str();
        let key_len = key.chars().count();
        if key.trim() != key
            || !(1..=64).contains(&key_len)
            || key.chars().any(char::is_control)
            || !keys.insert(key.to_lowercase())
        {
            return Err(Error::InvalidParameter("field key"));
        }
        let env = field
            .env
            .as_deref()
            .filter(|v| valid_env(v))
            .ok_or(Error::InvalidParameter("field env"))?;
        if matches!(env, "LKV_ITEM" | "LKV_USERNAME" | "LKV_PASSWORD") || !envs.insert(env) {
            return Err(Error::InvalidParameter("duplicate or reserved field env"));
        }
    }
    Ok(())
}

/// 将 v1 字段一次性迁移到 v2；已有 ID/env 保持不变。
pub fn migrate_secret_payload(secret: &SecretPayload) -> Result<SecretPayload> {
    ensure_supported_secret_payload(secret)?;
    let mut out = secret.clone();
    out.schema_version = SUPPORTED_SECRET_SCHEMA_VERSION;
    for field in &mut out.fields {
        if field.field_id.is_none() {
            let id = crypto::random_bytes::<16>()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            field.field_id = Some(id);
        }
        if field.env.is_none() {
            field.env = Some(default_env_name(&field.key));
        }
    }
    validate_secret_payload(&out)?;
    Ok(out)
}

/// 明文按 256B 桶填充：`u32_be(len) || plaintext || random_pad`。
pub fn pad(plaintext: &[u8]) -> Vec<u8> {
    let total = 4 + plaintext.len();
    let padded = total.div_ceil(PAD_BUCKET) * PAD_BUCKET;
    let mut out = Vec::with_capacity(padded);
    out.extend_from_slice(&(plaintext.len() as u32).to_be_bytes());
    out.extend_from_slice(plaintext);
    let pad_len = padded - out.len();
    let mut rnd = vec![0u8; pad_len];
    if pad_len > 0 {
        let bytes = crypto::random_bytes::<64>();
        for (i, b) in rnd.iter_mut().enumerate() {
            *b = bytes[i % bytes.len()];
        }
    }
    out.extend_from_slice(&rnd);
    out
}

/// 去填充（校验长度前缀与桶边界）。
pub fn unpad(padded: &[u8]) -> Result<Vec<u8>> {
    if padded.len() < 4 || padded.len() % PAD_BUCKET != 0 {
        return Err(Error::InvalidEncoding);
    }
    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if 4 + len > padded.len() {
        return Err(Error::InvalidEncoding);
    }
    Ok(padded[4..4 + len].to_vec())
}

fn to_cbor<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).map_err(|_| Error::InvalidEncoding)?;
    Ok(out)
}

fn from_cbor<T: DeserializeOwned>(data: &[u8]) -> Result<T> {
    ciborium::from_reader(data).map_err(|_| Error::InvalidEncoding)
}

/// 加密 meta_payload。
pub fn encrypt_meta(key: &[u8; KEY_LEN], meta: &MetaPayload, aad: &[u8]) -> Result<Vec<u8>> {
    let padded = pad(&to_cbor(meta)?);
    crypto::encrypt(key, &padded, aad)
}

/// 解密 meta_payload。
pub fn decrypt_meta(key: &[u8; KEY_LEN], blob: &[u8], aad: &[u8]) -> Result<MetaPayload> {
    let padded = crypto::decrypt(key, blob, aad)?;
    from_cbor(&unpad(&padded)?)
}

/// 加密 secret_payload。
pub fn encrypt_secret(key: &[u8; KEY_LEN], secret: &SecretPayload, aad: &[u8]) -> Result<Vec<u8>> {
    let padded = pad(&to_cbor(secret)?);
    crypto::encrypt(key, &padded, aad)
}

/// 解密 secret_payload。
pub fn decrypt_secret(key: &[u8; KEY_LEN], blob: &[u8], aad: &[u8]) -> Result<SecretPayload> {
    let padded = crypto::decrypt(key, blob, aad)?;
    from_cbor(&unpad(&padded)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> MetaPayload {
        MetaPayload {
            item_type: "login".into(),
            title: "示例登录".into(),
            tags: vec!["dev".into()],
            urls: vec!["https://example.com".into()],
            note_hint: None,
            conflict_of: None,
            agent_scope: None,
        }
    }

    fn secret() -> SecretPayload {
        SecretPayload {
            schema_version: SUPPORTED_SECRET_SCHEMA_VERSION,
            username: Some("alice".into()),
            password: Some("s3cret-value".into()),
            fields: vec![],
            notes: None,
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn pad_roundtrip_and_bucket_size() {
        for len in [0usize, 1, 251, 252, 253, 600] {
            let data = vec![9u8; len];
            let padded = pad(&data);
            assert_eq!(padded.len() % PAD_BUCKET, 0);
            assert_eq!(unpad(&padded).unwrap(), data);
        }
    }

    #[test]
    fn meta_and_secret_roundtrip() {
        let key = crypto::random_bytes::<KEY_LEN>();
        let aad = crypto::make_aad("acct", "meta_payload", "item", 1, 1);
        let blob = encrypt_meta(&key, &meta(), &aad).unwrap();
        assert_eq!(decrypt_meta(&key, &blob, &aad).unwrap(), meta());

        let sblob = encrypt_secret(&key, &secret(), &aad).unwrap();
        assert_eq!(decrypt_secret(&key, &sblob, &aad).unwrap(), secret());
    }

    #[test]
    fn ciphertext_has_no_plaintext() {
        let key = crypto::random_bytes::<KEY_LEN>();
        let aad = crypto::make_aad("acct", "meta_payload", "item", 1, 1);
        let blob = encrypt_meta(&key, &meta(), &aad).unwrap();
        let hay = String::from_utf8_lossy(&blob);
        assert!(!hay.contains("示例登录"));
        assert!(!String::from_utf8_lossy(&blob).contains("login"));
    }

    #[test]
    fn agent_scope_roundtrip_and_legacy_compat() {
        // 新条目：带权限值往返不丢
        let mut m = meta();
        m.agent_scope = Some(AgentScope::Prohibited.as_str().to_string());
        let ct = encrypt_meta(&[7u8; KEY_LEN], &m, b"aad").unwrap();
        let back = decrypt_meta(&[7u8; KEY_LEN], &ct, b"aad").unwrap();
        assert_eq!(back.agent_scope.as_deref(), Some("prohibited"));

        // 旧条目：序列化里没有该字段也必须能解（None）
        let mut legacy_bytes = Vec::new();
        ciborium::into_writer(&meta(), &mut legacy_bytes).unwrap();
        let old: MetaPayload = ciborium::from_reader(legacy_bytes.as_slice()).unwrap();
        assert!(old.agent_scope.is_none());
        assert_eq!(
            AgentScope::parse(old.agent_scope.as_deref()),
            AgentScope::Allowed
        );
    }

    #[test]
    fn agent_scope_parse_tolerates_unknown_values() {
        assert_eq!(AgentScope::parse(Some("allowed")), AgentScope::Allowed);
        assert_eq!(
            AgentScope::parse(Some(" Needs_Approval ")),
            AgentScope::NeedsApproval
        );
        assert_eq!(
            AgentScope::parse(Some("prohibited")),
            AgentScope::Prohibited
        );
        // 未知/空 → 兼容旧行为（允许），不误锁
        assert_eq!(AgentScope::parse(Some("weird")), AgentScope::Allowed);
        assert_eq!(AgentScope::parse(None), AgentScope::Allowed);
        assert_eq!(AgentScope::NeedsApproval.to_string(), "needs_approval");
    }
}
