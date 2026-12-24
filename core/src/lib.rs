//! Version 2 vault cryptography and transactional local SQLite storage.
#![forbid(unsafe_code)]

mod backup;
mod creation_policy;
mod crypto;
mod format;
mod password_generator;
mod password_health;
mod storage;
mod tracking;
mod vault;

pub use backup::{BackupWriteMode, PreparedRestore, PublishedTransfer, RecoveredVault};
pub use creation_policy::{creation_profile, CreationProfile};
pub use crypto::{LockedVault, UnlockedVault};
pub use format::{EncryptedRecord, Header, Inventory, KdfParams, PasswordDate, Record};
pub use password_generator::{
    generate_passphrase, generate_password, GeneratedPassword, PassphraseOptions, PasswordOptions,
};
pub use password_health::{WeakPasswordFinding, WeakPasswordReason};
pub use tracking::TrackingCheckpoint;
pub use vault::{
    ArchiveComparison, ArchiveSelection, ArchiveStatus, ArchiveVersion, CancellationToken,
    ConflictVersion, DisconnectedArchive, PasswordReuseEntry, StoredRecord, SyncStatus, Vault,
};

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
    ClockUnavailable,
    Busy,
    Io,
    Cancelled,
    Locked,
    NotFound,
    AlreadyExists,
    InvalidConfiguration,
    UnresolvedConflicts,
    ConflictChanged,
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
            Self::ClockUnavailable => "device clock unavailable or outside the supported range",
            Self::Busy => "vault operation is busy",
            Self::Io => "vault storage operation failed",
            Self::Cancelled => "vault operation cancelled",
            Self::Locked => "vault is locked",
            Self::NotFound => "record not found",
            Self::AlreadyExists => "vault already exists",
            Self::InvalidConfiguration => "invalid password generation configuration",
            Self::UnresolvedConflicts => "resolve vault conflicts before creating a backup",
            Self::ConflictChanged => "the conflict changed; review its current versions",
        })
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// Maximum size in bytes of an encrypted backup accepted by the core.
pub const MAX_BACKUP_BYTES: usize = format::MAX_BACKUP;
