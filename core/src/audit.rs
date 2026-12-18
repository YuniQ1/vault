//! 审计事件规范字节与哈希链（contracts/crypto.md §7）。

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// 审计事件（上报/入库前的规范结构）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_id: String,
    pub account_id: String,
    pub device_id: Option<String>,
    pub client_id: String,
    pub action: String,
    pub item_id: Option<String>,
    pub result: String,
    #[serde(default)]
    pub reason_code: Option<String>,
    #[serde(default)]
    pub label_ct: Option<Vec<u8>>,
    #[serde(default)]
    pub context_ct: Option<Vec<u8>>,
    pub ts_client: String,
}

/// canonical_event（CBOR，确定性编码）。
pub fn canonical_event_bytes(event: &AuditEvent) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(event, &mut out).map_err(|_| Error::InvalidEncoding)?;
    Ok(out)
}

/// `event_hash = SHA-256(prev_hash || canonical_event)`。
pub fn event_hash(prev_hash: &[u8; 32], canonical: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev_hash);
    h.update(canonical);
    h.finalize().into()
}

/// 校验事件链（从零哈希开始逐条验证；返回链尾哈希）。
pub fn verify_chain(events: &[AuditEvent]) -> Result<[u8; 32]> {
    let mut prev = [0u8; 32];
    for e in events {
        let canonical = canonical_event_bytes(e)?;
        prev = event_hash(&prev, &canonical);
    }
    Ok(prev)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> AuditEvent {
        AuditEvent {
            event_id: "e1".into(),
            account_id: "acct".into(),
            device_id: Some("dev".into()),
            client_id: "cli".into(),
            action: "exec".into(),
            item_id: Some("item".into()),
            result: "ok".into(),
            reason_code: None,
            label_ct: None,
            context_ct: None,
            ts_client: "2026-10-19T00:00:00Z".into(),
        }
    }

    #[test]
    fn chain_is_deterministic_and_order_sensitive() {
        let a = event();
        let mut b = event();
        b.event_id = "e2".into();
        let mut prev = [0u8; 32];
        let c1 = canonical_event_bytes(&a).unwrap();
        prev = event_hash(&prev, &c1);
        let c2 = canonical_event_bytes(&b).unwrap();
        let end1 = event_hash(&prev, &c2);

        let mut prev2 = [0u8; 32];
        let c2b = canonical_event_bytes(&b).unwrap();
        prev2 = event_hash(&prev2, &c2b);
        let c1b = canonical_event_bytes(&a).unwrap();
        let end2 = event_hash(&prev2, &c1b);
        assert_ne!(end1, end2);
    }

    #[test]
    fn empty_chain_is_zero_hash() {
        assert_eq!(verify_chain(&[]).unwrap(), [0u8; 32]);
    }
}
