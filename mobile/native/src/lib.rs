use std::{io::ErrorKind, path::PathBuf, sync::Mutex};
use vigipastore_core::{creation_profile, CancellationToken, Error, Vault};

mod backup;
mod pairing;
mod records;
mod rejoin;
mod sync;
mod tracking;
mod transfer;
pub use backup::BackupFailure;
pub use records::{RecordDetails, RecordFailure, RecordInput, RecordSummary};
use tracking::{enable_local_edits, ProtectedCheckpoint};
use vigipastore_pairing::PhoneState;
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

#[derive(uniffi::Enum)]
pub enum Outcome {
    Missing,
    Locked,
    Unlocked,
    UnlockedDisconnected,
    UnlockedRemovalPending,
    Busy,
    Interrupted,
    AlreadyExists,
    PasswordMismatch,
    UnlockFailed,
    UnsupportedFormat,
    CreationUnavailable,
    Unavailable,
}

#[derive(Default)]
struct Session {
    generation: u64,
    working: bool,
    vault: Option<Vault>,
    active_vault_id: Option<[u8; 16]>,
    signed_disconnected_vault: Option<[u8; 16]>,
    removal_saved: bool,
    cancellation: Option<CancellationToken>,
}

#[derive(uniffi::Object)]
pub struct MobileVault {
    path: PathBuf,
    session: Mutex<Session>,
    records: Mutex<()>,
}

impl Session {
    fn is_disconnected(&self) -> bool {
        self.active_vault_id.is_some() && self.active_vault_id == self.signed_disconnected_vault
    }

    fn activate(&mut self, mut vault: Vault) {
        self.active_vault_id = vault
            .authenticated_envelope()
            .ok()
            .map(|envelope| envelope.header().vault_id());
        if self.is_disconnected() {
            vault.preserve_disconnected_vault();
        }
        self.vault = Some(vault);
    }
}

#[uniffi::export]
impl MobileVault {
    #[uniffi::constructor]
    pub fn new(directory: String) -> Self {
        Self {
            path: PathBuf::from(directory).join("vault.sqlite"),
            session: Mutex::new(Session::default()),
            records: Mutex::new(()),
        }
    }

    pub fn status(&self) -> Outcome {
        {
            let session = self.session.lock().unwrap();
            if session.is_disconnected() {
                return if session.removal_saved {
                    Outcome::UnlockedDisconnected
                } else {
                    Outcome::UnlockedRemovalPending
                };
            }
            if session.vault.is_some() {
                return Outcome::Unlocked;
            }
        }
        match std::fs::symlink_metadata(&self.path) {
            Ok(_) => Outcome::Locked,
            Err(err) if err.kind() == ErrorKind::NotFound => Outcome::Missing,
            Err(_) => Outcome::Unavailable,
        }
    }

    pub fn is_read_only(&self) -> bool {
        let session = self.session.lock().unwrap();
        session.is_disconnected() || session.vault.as_ref().is_some_and(Vault::is_read_only)
    }

    pub fn lock(&self) {
        let mut session = self.session.lock().unwrap();
        session.generation = session.generation.wrapping_add(1);
        session.vault = None;
        session.active_vault_id = None;
        if let Some(token) = &session.cancellation {
            token.cancel();
        }
    }

    pub fn create(&self, password: String, confirmation: String) -> Outcome {
        let password = Zeroizing::new(password);
        let confirmation = Zeroizing::new(confirmation);
        if *password != *confirmation {
            return Outcome::PasswordMismatch;
        }
        let Ok(Some(profile)) = creation_profile("android-arm64") else {
            return Outcome::CreationUnavailable;
        };
        self.run(|| Vault::create(&self.path, password.as_bytes(), profile.params))
    }

    pub fn unlock(
        &self,
        password: String,
        pairing: Option<Vec<u8>>,
        checkpoint: Box<dyn ProtectedCheckpoint>,
    ) -> Outcome {
        let password = Zeroizing::new(password);
        let pairing = pairing.map(Zeroizing::new);
        self.run(|| {
            let mut vault = Vault::open(&self.path)?;
            vault.unlock(password.as_bytes())?;
            let state = pairing
                .and_then(|bytes| PhoneState::decode_with_removal(&bytes).ok())
                .filter(|(state, _)| {
                    vault
                        .authenticated_envelope()
                        .is_ok_and(|envelope| envelope.header().vault_id() == state.group.vault)
                });
            match state {
                Some((state, Some(_))) => self.disconnect(state.group.vault, true),
                Some((state, None)) if self.seen_removal(state.group.vault).is_some() => {}
                Some((state, None)) => {
                    enable_local_edits(&mut vault, state, checkpoint);
                }
                None => {
                    tracking::guard_missing_identity(&mut vault, checkpoint);
                }
            }
            Ok(vault)
        })
    }

    pub fn confirm_saved_removal(&self, bytes: Vec<u8>) {
        let bytes = Zeroizing::new(bytes);
        if let Ok((state, Some(_))) = PhoneState::decode_with_removal(&bytes) {
            self.disconnect(state.group.vault, true);
        }
    }
}

impl MobileVault {
    fn disconnect(&self, id: [u8; 16], saved: bool) {
        // Finish the preceding record operation before freezing the session.
        let _records = self.records.lock().unwrap();
        let mut session = self.session.lock().unwrap();
        session.removal_saved =
            saved || (session.removal_saved && session.signed_disconnected_vault == Some(id));
        session.signed_disconnected_vault = Some(id);
        if session.is_disconnected() {
            if let Some(vault) = &mut session.vault {
                vault.preserve_disconnected_vault();
            }
        }
    }

    fn seen_removal(&self, id: [u8; 16]) -> Option<bool> {
        let session = self.session.lock().unwrap();
        (session.signed_disconnected_vault == Some(id)).then_some(session.removal_saved)
    }

    fn activate_import(&self, generation: u64, vault: Vault) {
        let mut session = self.session.lock().unwrap();
        if session.generation == generation && !session.working && session.vault.is_none() {
            session.activate(vault);
        }
    }

    fn run(&self, operation: impl FnOnce() -> vigipastore_core::Result<Vault>) -> Outcome {
        let generation = {
            let mut session = self.session.lock().unwrap();
            if session.working {
                return Outcome::Busy;
            }
            session.working = true;
            session.vault = None;
            session.active_vault_id = None;
            session.generation
        };
        let result = operation();
        let mut session = self.session.lock().unwrap();
        session.working = false;
        if generation != session.generation {
            return Outcome::Interrupted;
        }
        match result {
            Ok(vault) => {
                session.activate(vault);
                if session.is_disconnected() {
                    if session.removal_saved {
                        Outcome::UnlockedDisconnected
                    } else {
                        Outcome::UnlockedRemovalPending
                    }
                } else {
                    Outcome::Unlocked
                }
            }
            Err(Error::AlreadyExists) => Outcome::AlreadyExists,
            Err(Error::UnlockFailed) => Outcome::UnlockFailed,
            Err(Error::UnsupportedFormat) => Outcome::UnsupportedFormat,
            Err(_) => Outcome::Unavailable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tracking::CheckpointFailure;

    #[derive(Clone, Default)]
    pub(super) struct TestCheckpoint(std::sync::Arc<Mutex<Option<Vec<u8>>>>);

    impl ProtectedCheckpoint for TestCheckpoint {
        fn load(&self) -> std::result::Result<Option<Vec<u8>>, CheckpointFailure> {
            Ok(self.0.lock().unwrap().clone())
        }

        fn save(&self, bytes: Vec<u8>) -> bool {
            *self.0.lock().unwrap() = Some(bytes);
            true
        }
    }

    fn fixture() -> (tempfile::TempDir, MobileVault) {
        let dir = tempfile::tempdir().unwrap();
        let mobile = MobileVault::new(dir.path().to_str().unwrap().into());
        (dir, mobile)
    }

    #[test]
    fn an_import_session_cannot_unlock_after_the_app_locks() {
        let (_directory, mobile) = fixture();
        let admitted = mobile.session.lock().unwrap().generation;
        let vault = Vault::create(
            &mobile.path,
            b"test-only",
            vigipastore_core::KdfParams {
                memory_kib: 19456,
                iterations: 2,
                parallelism: 1,
            },
        )
        .unwrap();
        mobile.lock();
        mobile.activate_import(admitted, vault);
        assert!(matches!(mobile.status(), Outcome::Locked));
    }

    #[test]
    fn backup_round_trip_is_locked_and_never_replaces_a_vault() {
        use std::fs;
        let (source_dir, source) = fixture();
        let (_dest_dir, dest) = fixture();
        let password = "test-only backup password";
        let backup = source_dir.path().join("export.vpgbackup");
        assert!(matches!(
            source.run(|| Vault::create(
                &source.path,
                password.as_bytes(),
                vigipastore_core::KdfParams {
                    memory_kib: 65536,
                    iterations: 2,
                    parallelism: 1
                }
            )),
            Outcome::Unlocked
        ));
        let id = source
            .save_record(
                None,
                RecordInput {
                    title: "Backup test".into(),
                    login: "dummy".into(),
                    password: "dummy".into(),
                    website: "".into(),
                    notes: "".into(),
                    tags: vec!["sample".into()],
                },
            )
            .unwrap();
        let original = source.read_record(id.clone()).unwrap();
        source
            .export_backup(backup.to_str().unwrap().into())
            .unwrap();
        let bytes = fs::read(&backup).unwrap();
        let generation = dest.backup_generation();
        let restore = |value: &str, epoch| {
            dest.restore_backup(backup.to_str().unwrap().into(), value.into(), epoch)
        };
        assert!(matches!(
            restore("wrong", generation),
            Err(BackupFailure::UnlockFailed)
        ));
        assert!(!dest.path.exists());
        dest.lock();
        assert!(matches!(
            restore(password, generation),
            Err(BackupFailure::Interrupted)
        ));
        assert!(!dest.path.exists());
        restore(password, dest.backup_generation()).unwrap();
        assert!(matches!(dest.status(), Outcome::Locked));
        assert!(matches!(
            restore(password, dest.backup_generation()),
            Err(BackupFailure::AlreadyExists)
        ));
        assert!(matches!(
            dest.unlock(password.into(), None, Box::new(TestCheckpoint::default())),
            Outcome::Unlocked
        ));
        let recovered = dest.read_record(id).unwrap();
        assert_eq!(recovered.fields.title, original.fields.title);
        assert_eq!(recovered.created_at, original.created_at);
        assert_eq!(recovered.modified_at, original.modified_at);
        assert_eq!(fs::read(&backup).unwrap(), bytes);
    }

    #[test]
    fn record_operations_require_unlock_and_preserve_dates_on_unchanged_save() {
        let (_dir, mobile) = fixture();
        assert!(matches!(
            mobile.list_records(String::new()),
            Err(RecordFailure::Locked)
        ));
        assert!(matches!(
            mobile.run(|| Vault::create(
                &mobile.path,
                b"test-only master password",
                vigipastore_core::KdfParams {
                    memory_kib: 65536,
                    iterations: 2,
                    parallelism: 1
                }
            )),
            Outcome::Unlocked
        ));
        let input = || RecordInput {
            title: "Example".into(),
            login: "dummy".into(),
            password: "test-secret".into(),
            website: "".into(),
            notes: "".into(),
            tags: vec!["a,b".into()],
        };
        let id = mobile.save_record(None, input()).unwrap();
        assert_eq!(mobile.list_records("example".into()).unwrap()[0].id, id);
        assert!(mobile
            .list_records("test-secret".into())
            .unwrap()
            .is_empty());
        let original = mobile.read_record(id.clone()).unwrap();
        mobile.save_record(Some(id.clone()), input()).unwrap();
        let saved = mobile.read_record(id.clone()).unwrap();
        assert_eq!(original.created_at, saved.created_at);
        assert_eq!(original.modified_at, saved.modified_at);
        let interrupted = mobile.with_records(|vault| {
            mobile.lock();
            assert!(matches!(
                vault.delete_record([0; 16]),
                Err(Error::Cancelled)
            ));
            Ok(())
        });
        assert!(matches!(interrupted, Err(RecordFailure::Interrupted)));
        assert!(matches!(
            mobile.read_record(id.clone()),
            Err(RecordFailure::Locked)
        ));
        assert!(matches!(
            mobile.unlock(
                "test-only master password".into(),
                None,
                Box::new(TestCheckpoint::default())
            ),
            Outcome::Unlocked
        ));
        assert_eq!(mobile.read_record(id.clone()).unwrap().fields.tags, ["a,b"]);
        mobile.delete_record(id.clone()).unwrap();
        assert!(matches!(
            mobile.read_record(id),
            Err(RecordFailure::NotFound)
        ));
    }

    #[test]
    fn interrupted_operation_cannot_publish_a_session() {
        let (_dir, mobile) = fixture();
        let outcome = mobile.run(|| {
            mobile.lock();
            Vault::create(
                &mobile.path,
                b"test-only master password",
                vigipastore_core::KdfParams {
                    memory_kib: 65536,
                    iterations: 2,
                    parallelism: 1,
                },
            )
        });
        assert!(matches!(outcome, Outcome::Interrupted));
        assert!(matches!(mobile.status(), Outcome::Locked));
        assert!(matches!(
            mobile.unlock("wrong".into(), None, Box::new(TestCheckpoint::default())),
            Outcome::UnlockFailed
        ));
        assert!(matches!(mobile.status(), Outcome::Locked));
        assert!(matches!(
            mobile.unlock(
                "test-only master password".into(),
                None,
                Box::new(TestCheckpoint::default())
            ),
            Outcome::Unlocked
        ));
        mobile.lock();
        assert!(matches!(mobile.status(), Outcome::Locked));
    }

    #[test]
    fn failed_create_preserves_existing_vault_file() {
        let (_dir, mobile) = fixture();
        assert!(matches!(mobile.status(), Outcome::Missing));
        assert!(matches!(
            mobile.create("one".into(), "two".into()),
            Outcome::PasswordMismatch
        ));
        std::fs::write(&mobile.path, b"existing").unwrap();
        assert!(matches!(
            mobile.create("test-only password".into(), "test-only password".into()),
            Outcome::AlreadyExists
        ));
        assert_eq!(std::fs::read(&mobile.path).unwrap(), b"existing");
    }
}
