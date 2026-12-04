//! Version 1 vault cryptography. Persistence and platform integration are separate.
#![forbid(unsafe_code)]

mod crypto;
mod format;

pub use crypto::{LockedVault, UnlockedVault};
pub use format::{EncryptedRecord, Header, Inventory, KdfParams, Record};

/// Stable, secret-free failure categories. No underlying parser or crypto errors
/// are included: those can contain input data or distinguish envelope failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidFormat,
    UnsupportedFormat,
    ResourceLimit,
    UnlockFailed,
    IntegrityFailed,
    EntropyFailed,
    Busy,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidFormat => "invalid vault format",
            Self::UnsupportedFormat => "unsupported vault format",
            Self::ResourceLimit => "vault resource limit exceeded",
            Self::UnlockFailed => "unable to unlock vault",
            Self::IntegrityFailed => "vault integrity check failed",
            Self::EntropyFailed => "operating system randomness unavailable",
            Self::Busy => "vault cryptography unavailable",
        })
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
