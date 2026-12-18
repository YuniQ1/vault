//! 同步状态机基础类型（contracts/sync.md）。

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// 写侧操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OpKind {
    Upsert,
    Delete,
    Restore,
}

/// 写侧同步操作（客户端 → 服务端）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncOp {
    pub op_id: String,
    pub item_id: String,
    pub base_rev: u64,
    pub kind: OpKind,
    #[serde(default)]
    pub meta_ct: Option<Vec<u8>>,
    #[serde(default)]
    pub secret_ct: Option<Vec<u8>>,
    pub client_ts: String,
}

impl SyncOp {
    /// 结构校验：upsert/restore 必须带两个密文；delete 必须不带。
    pub fn validate(&self) -> Result<()> {
        match self.kind {
            OpKind::Upsert | OpKind::Restore => {
                if self.meta_ct.is_none() || self.secret_ct.is_none() {
                    return Err(Error::InvalidParameter("payload required"));
                }
            }
            OpKind::Delete => {
                if self.meta_ct.is_some() || self.secret_ct.is_some() {
                    return Err(Error::InvalidParameter("delete must not carry payload"));
                }
            }
        }
        Ok(())
    }
}

/// 读侧同步视图（服务端 → 客户端）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncOpView {
    pub seq: u64,
    pub op_id: String,
    pub item_id: String,
    pub rev: u64,
    pub kind: OpKind,
    #[serde(default)]
    pub meta_ct: Option<Vec<u8>>,
    #[serde(default)]
    pub secret_ct: Option<Vec<u8>>,
    pub deleted: bool,
    pub device_id: String,
    pub client_ts: String,
    pub server_ts: String,
}

/// 客户端游标。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Cursor {
    pub seq: u64,
}

impl Cursor {
    pub fn advance(&mut self, seq: u64) {
        self.seq = self.seq.max(seq);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn op_validation() {
        let mut op = SyncOp {
            op_id: "o".into(),
            item_id: "i".into(),
            base_rev: 0,
            kind: OpKind::Upsert,
            meta_ct: Some(vec![1]),
            secret_ct: Some(vec![2]),
            client_ts: "t".into(),
        };
        assert!(op.validate().is_ok());
        op.meta_ct = None;
        assert!(op.validate().is_err());
        let del = SyncOp {
            op_id: "o2".into(),
            item_id: "i".into(),
            base_rev: 0,
            kind: OpKind::Delete,
            meta_ct: None,
            secret_ct: None,
            client_ts: "t".into(),
        };
        assert!(del.validate().is_ok());
    }

    #[test]
    fn cursor_only_moves_forward() {
        let mut c = Cursor::default();
        c.advance(5);
        c.advance(3);
        assert_eq!(c.seq, 5);
    }
}
