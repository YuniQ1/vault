//! 错误类型（与 contracts/crypto.md §8 对齐）。

/// Linkee Vault core 错误。
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("invalid encoding")]
    InvalidEncoding,
    #[error("authentication failed")]
    AuthFailed,
    #[error("invalid recovery code")]
    InvalidRecoveryCode,
    #[error("unsupported version or algorithm")]
    Unsupported,
    #[error("invalid parameter: {0}")]
    InvalidParameter(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;
