//! Linkee Vault 共享核心（specs/028）。
//!
//! 目标：桌面 CLI/daemon、移动端（UniFFI）、Web（WASM）共用**一份**加密/密钥/同步逻辑。
//! 服务端不链接本 crate（服务端只做密文存储与验签）。
//!
//! 模块：
//! - [`crypto`]：Argon2id/HKDF/AES-256-GCM 与 AAD 约定
//! - [`keys`]：密钥层级（MK/KEK/ARK/meta_key/item_key/device_key/恢复码）
//! - [`payload`]：条目/元数据/审计负载的结构与 256B 桶填充
//! - [`sync`]：oplog 游标、CAS、冲突副本状态机
//! - [`audit`]：canonical event、哈希链
//! - [`error`]：错误码（与 contracts/crypto.md §8 对齐）

pub mod audit;
pub mod crypto;
pub mod error;
pub mod keys;
pub mod merge;
pub mod payload;
pub mod sync;

/// 契约版本（与 contracts/crypto.md `v=1` 对齐）。
pub const CONTRACT_VERSION: u8 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contract_version_is_v1() {
        assert_eq!(CONTRACT_VERSION, 1);
    }
}
