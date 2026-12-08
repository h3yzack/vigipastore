use std::{io::ErrorKind, path::PathBuf, sync::Mutex};
use vigipastore_core::{creation_profile, CancellationToken, Error, Vault};

mod records;
pub use records::{RecordDetails, RecordFailure, RecordInput, RecordSummary};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

#[derive(uniffi::Enum)]
pub enum Outcome {
    Missing,
    Locked,
    Unlocked,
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
    cancellation: Option<CancellationToken>,
}

#[derive(uniffi::Object)]
pub struct MobileVault {
    path: PathBuf,
    session: Mutex<Session>,
}

#[uniffi::export]
impl MobileVault {
    #[uniffi::constructor]
    pub fn new(directory: String) -> Self {
        Self {
            path: PathBuf::from(directory).join("vault.sqlite"),
            session: Mutex::new(Session::default()),
        }
    }

    pub fn status(&self) -> Outcome {
        if self.session.lock().unwrap().vault.is_some() {
            return Outcome::Unlocked;
        }
        match std::fs::symlink_metadata(&self.path) {
            Ok(_) => Outcome::Locked,
            Err(err) if err.kind() == ErrorKind::NotFound => Outcome::Missing,
            Err(_) => Outcome::Unavailable,
        }
    }

    pub fn lock(&self) {
        let mut session = self.session.lock().unwrap();
        session.generation = session.generation.wrapping_add(1);
        session.vault = None;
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

    pub fn unlock(&self, password: String) -> Outcome {
        let password = Zeroizing::new(password);
        self.run(|| {
            let mut vault = Vault::open(&self.path)?;
            vault.unlock(password.as_bytes())?;
            Ok(vault)
        })
    }
}

impl MobileVault {
    fn run(&self, operation: impl FnOnce() -> vigipastore_core::Result<Vault>) -> Outcome {
        let generation = {
            let mut session = self.session.lock().unwrap();
            if session.working {
                return Outcome::Busy;
            }
            session.working = true;
            session.vault = None;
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
                session.vault = Some(vault);
                Outcome::Unlocked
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

    fn fixture() -> (tempfile::TempDir, MobileVault) {
        let dir = tempfile::tempdir().unwrap();
        let mobile = MobileVault::new(dir.path().to_str().unwrap().into());
        (dir, mobile)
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
            mobile.unlock("test-only master password".into()),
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
            mobile.unlock("wrong".into()),
            Outcome::UnlockFailed
        ));
        assert!(matches!(mobile.status(), Outcome::Locked));
        assert!(matches!(
            mobile.unlock("test-only master password".into()),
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
