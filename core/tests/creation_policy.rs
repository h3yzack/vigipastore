use std::{fs, path::PathBuf};
use vigipastore_core::{
    creation_profile, BackupWriteMode, Error, KdfParams, RecoveredVault, Vault,
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!("vpg-profile-{:x?}", random));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn approved_arm64_profiles_match_and_other_platforms_are_not_enabled() {
    let profile = creation_profile("macos-arm64").unwrap().unwrap();
    assert_eq!(profile.id, "argon2id-v1-256m-t5-p1");
    assert_eq!(
        profile.params,
        KdfParams {
            memory_kib: 262144,
            iterations: 5,
            parallelism: 1
        }
    );
    assert_eq!(creation_profile("android-arm64").unwrap(), Some(profile));
    for target in ["windows-x64", "macos-x64", "unknown"] {
        assert!(creation_profile(target).unwrap().is_none());
    }
}

#[test]
fn measured_profile_survives_restart_and_backup_recovery_without_overwriting() {
    let f = Fixture::new();
    let path = f.0.join("vault");
    let profile = creation_profile("macos-arm64").unwrap().unwrap();
    let vault = Vault::create(&path, b"synthetic profile verification", profile.params).unwrap();
    assert!(vault.records().unwrap().is_empty());
    vault
        .export_backup(f.0.join("backup"), BackupWriteMode::CreateNew)
        .unwrap();
    drop(vault);
    let bytes = fs::read(f.0.join("backup")).unwrap();
    // The authenticated backup begins with its 12-byte backup prefix followed by the
    // canonical 96-byte vault header; inspect parameter bytes independently.
    assert_eq!(&bytes[60..64], &262144_u32.to_be_bytes());
    assert_eq!(&bytes[64..68], &5_u32.to_be_bytes());
    assert_eq!(&bytes[68..72], &1_u32.to_be_bytes());
    let mut reopened = Vault::open(&path).unwrap();
    assert!(matches!(
        reopened.unlock(b"wrong"),
        Err(Error::UnlockFailed)
    ));
    reopened.unlock(b"synthetic profile verification").unwrap();
    assert!(reopened.records().unwrap().is_empty());
    drop(reopened);
    let recovered =
        RecoveredVault::open(f.0.join("backup"), b"synthetic profile verification").unwrap();
    assert!(matches!(
        recovered.create_vault(&path),
        Err(Error::AlreadyExists)
    ));
    let mut restored = recovered.create_vault(f.0.join("restored")).unwrap();
    restored.unlock(b"synthetic profile verification").unwrap();
    restored
        .export_backup(f.0.join("restored-backup"), BackupWriteMode::CreateNew)
        .unwrap();
    let restored_bytes = fs::read(f.0.join("restored-backup")).unwrap();
    assert_eq!(&restored_bytes[60..72], &bytes[60..72]);
}
