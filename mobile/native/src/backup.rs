use crate::{MobileVault, RecordFailure};
use std::{io::ErrorKind, path::Path};
use vigipastore_core::{BackupWriteMode, Error, RecoveredVault, MAX_BACKUP_BYTES};
use zeroize::Zeroizing;

#[derive(Debug, uniffi::Error)]
pub enum BackupFailure {
    Locked,
    Busy,
    Interrupted,
    AlreadyExists,
    UnlockFailed,
    InvalidBackup,
    UnresolvedConflicts,
    UnsupportedFormat,
    LimitExceeded,
    Unavailable,
}

impl std::fmt::Display for BackupFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}
impl std::error::Error for BackupFailure {}

impl From<Error> for BackupFailure {
    fn from(error: Error) -> Self {
        match error {
            Error::UnresolvedConflicts => Self::UnresolvedConflicts,
            Error::Cancelled => Self::Interrupted,
            Error::AlreadyExists => Self::AlreadyExists,
            Error::UnlockFailed => Self::UnlockFailed,
            Error::IntegrityFailed | Error::InvalidFormat => Self::InvalidBackup,
            Error::UnsupportedFormat => Self::UnsupportedFormat,
            Error::ResourceLimit => Self::LimitExceeded,
            _ => Self::Unavailable,
        }
    }
}

#[uniffi::export]
pub fn backup_size_limit() -> i64 {
    MAX_BACKUP_BYTES as i64
}

#[uniffi::export]
impl MobileVault {
    pub fn export_backup(&self, path: String) -> Result<(), BackupFailure> {
        self.with_records(|vault| Ok(vault.export_backup(path, BackupWriteMode::CreateNew)))
            .map_err(|error| match error {
                RecordFailure::Locked => BackupFailure::Locked,
                RecordFailure::Busy => BackupFailure::Busy,
                RecordFailure::Interrupted => BackupFailure::Interrupted,
                _ => BackupFailure::Unavailable,
            })??;
        Ok(())
    }

    pub fn backup_generation(&self) -> u64 {
        self.session.lock().unwrap().generation
    }

    pub fn restore_backup(
        &self,
        source: String,
        password: String,
        generation: u64,
    ) -> Result<(), BackupFailure> {
        let password = Zeroizing::new(password);
        {
            let mut session = self.session.lock().unwrap();
            if session.generation != generation {
                return Err(BackupFailure::Interrupted);
            }
            if session.working {
                return Err(BackupFailure::Busy);
            }
            ensure_missing(&self.path)?;
            session.working = true;
        }

        let prepared = RecoveredVault::open(source, password.as_bytes())
            .and_then(|recovery| recovery.prepare_restore(&self.path));
        drop(password);
        let mut session = self.session.lock().unwrap();
        session.working = false;
        if session.generation != generation {
            return Err(BackupFailure::Interrupted);
        }
        prepared?.publish()?;
        Ok(())
    }
}

fn ensure_missing(path: &Path) -> Result<(), BackupFailure> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Err(BackupFailure::AlreadyExists),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(BackupFailure::Unavailable),
    }
}
