use std::{fs, path::PathBuf};
use vigipastore_core::{
    BackupWriteMode, Error, KdfParams, PasswordDate, Record, RecoveredVault, Vault,
};
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).unwrap();
        let path = std::env::temp_dir().join(format!("vpg-backup-{:x?}", id));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn vault(&self, name: &str) -> Vault {
        Vault::create(
            self.path(name),
            b"test password",
            KdfParams {
                memory_kib: 19456,
                iterations: 2,
                parallelism: 1,
            },
        )
        .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn record(title: &str) -> Record {
    Record {
        created_at: 1700000000000,
        modified_at: 1700000000123,
        password_date: None,
        title: title.into(),
        login: "üser@example.test".into(),
        password: "backup-SECRET-sentinel-秘密".into(),
        notes: "private-notes-sentinel".into(),
        website: String::new(),
        tags: vec!["家".into()],
    }
}

#[test]
fn saved_password_date_survives_backup_restore_and_selected_import() {
    let f = Fixture::new();
    let mut source = f.vault("source");
    let mut entry = record("dated");
    let id = source.create_record(&entry).unwrap();
    entry.password = "dummy replacement".into();
    source.update_record(id, &entry).unwrap();
    let saved = source.record(id).unwrap().record;
    let date = Some(PasswordDate::Updated(saved.modified_at));
    assert_eq!(saved.password_date, date);
    let path = f.path("backup");
    source
        .export_backup(&path, BackupWriteMode::CreateNew)
        .unwrap();
    let recovery = RecoveredVault::open(path, b"test password").unwrap();
    assert_eq!(recovery.records().unwrap()[0].record.password_date, date);
    let mut restored = recovery.create_vault(f.path("restored")).unwrap();
    restored.unlock(b"test password").unwrap();
    assert_eq!(restored.record(id).unwrap().record.password_date, date);
    let mut other = f.vault("other");
    assert_eq!(other.import_records(&recovery, &[id]).unwrap().len(), 1);
    assert_eq!(other.records().unwrap()[0].record.password_date, date);
    assert_eq!(other.records().unwrap()[0].record.password, entry.password);
}

#[test]
fn changing_master_password_preserves_records_and_existing_backups() {
    let f = Fixture::new();
    let old = b"test password";
    let new = "new test password 秘密".as_bytes();
    let mut vault = f.vault("vault");
    let id = vault.create_record(&record("existing login")).unwrap();
    let original = vault.record(id).unwrap().record.canonical_bytes().unwrap();
    let mut other = Vault::open(f.path("vault")).unwrap();
    other.unlock(old).unwrap();
    let before = vault.authenticated_envelope().unwrap().header().clone();
    vault
        .export_backup(f.path("before"), BackupWriteMode::CreateNew)
        .unwrap();
    assert!(matches!(
        vault.change_master_password(b"incorrect test password", new),
        Err(Error::UnlockFailed)
    ));
    assert_eq!(
        vault
            .record(id)
            .unwrap()
            .record
            .canonical_bytes()
            .unwrap()
            .as_slice(),
        original.as_slice()
    );
    other
        .with_standalone_pairing_envelope(|_| {
            assert!(matches!(
                vault.change_master_password(old, new),
                Err(Error::Busy)
            ));
        })
        .unwrap();
    vault.change_master_password(old, new).unwrap();
    assert!(matches!(
        other.with_standalone_pairing_envelope(|_| panic!("stale pairing preparation")),
        Err(Error::IntegrityFailed)
    ));
    drop(other);
    drop(vault);
    let mut reopened = Vault::open(f.path("vault")).unwrap();
    assert!(matches!(reopened.unlock(old), Err(Error::UnlockFailed)));
    reopened.unlock(new).unwrap();
    assert_eq!(
        reopened
            .record(id)
            .unwrap()
            .record
            .canonical_bytes()
            .unwrap()
            .as_slice(),
        original.as_slice()
    );
    let after = reopened.authenticated_envelope().unwrap().header();
    assert_eq!(before.vault_id(), after.vault_id());
    assert_eq!(before.params(), after.params());
    assert_ne!(&before.as_bytes()[32..48], &after.as_bytes()[32..48]);
    assert_ne!(&before.as_bytes()[60..84], &after.as_bytes()[60..84]);
    reopened
        .export_backup(f.path("after"), BackupWriteMode::CreateNew)
        .unwrap();
    assert!(RecoveredVault::open(f.path("before"), old).is_ok());
    assert!(matches!(
        RecoveredVault::open(f.path("before"), new),
        Err(Error::UnlockFailed)
    ));
    assert!(RecoveredVault::open(f.path("after"), new).is_ok());
    assert!(matches!(
        RecoveredVault::open(f.path("after"), old),
        Err(Error::UnlockFailed)
    ));
}
#[test]
fn populated_backup_review_clean_restore_and_selected_import() {
    let f = Fixture::new();
    let mut source = f.vault("source");
    let id = source.create_record(&record("Unicode 家")).unwrap();
    source.create_record(&record("second")).unwrap();
    source
        .export_backup(f.path("backup"), BackupWriteMode::CreateNew)
        .unwrap();
    let first = fs::read(f.path("backup")).unwrap();
    for sentinel in [
        "backup-SECRET-sentinel-秘密",
        "private-notes-sentinel",
        "üser@example.test",
    ] {
        assert!(!first
            .windows(sentinel.len())
            .any(|w| w == sentinel.as_bytes()));
    }
    assert!(matches!(
        source.export_backup(f.path("backup"), BackupWriteMode::CreateNew),
        Err(Error::AlreadyExists)
    ));
    source
        .export_backup(f.path("backup"), BackupWriteMode::ReplaceExisting)
        .unwrap();
    assert_ne!(first, fs::read(f.path("backup")).unwrap());
    drop(source);
    fs::remove_file(f.path("source")).unwrap();
    let recovered = RecoveredVault::open(f.path("backup"), b"test password").unwrap();
    assert_eq!(recovered.records().unwrap().len(), 2);
    let mut restored = recovered.create_vault(f.path("restored")).unwrap();
    assert!(restored.is_locked());
    restored.unlock(b"test password").unwrap();
    assert_eq!(restored.record(id).unwrap().record.title, "Unicode 家");
    let mut target = f.vault("target");
    let original = target.create_record(&record("original")).unwrap();
    let pairs = target.import_records(&recovered, &[id]).unwrap();
    assert_eq!(pairs.len(), 1);
    assert_eq!(pairs[0].0, id);
    assert_ne!(pairs[0].1, id);
    assert_eq!(target.record(original).unwrap().record.title, "original");
    assert_eq!(
        target.record(pairs[0].1).unwrap().record.title,
        "Unicode 家"
    );
    let before = fs::read(f.path("target")).unwrap();
    assert!(matches!(
        recovered.create_vault(f.path("target")),
        Err(Error::AlreadyExists)
    ));
    assert_eq!(before, fs::read(f.path("target")).unwrap());
    assert!(target.import_records(&recovered, &[id, id]).is_err());
    assert!(target.import_records(&recovered, &[[0; 16]]).is_err());
    assert_eq!(target.records().unwrap().len(), 2);
}
#[test]
fn empty_backup_locked_operations_and_cancelled_export() {
    let f = Fixture::new();
    let mut v = f.vault("vault");
    v.export_backup(f.path("backup"), BackupWriteMode::CreateNew)
        .unwrap();
    assert_eq!(fs::metadata(f.path("backup")).unwrap().len(), 284);
    let recovered = RecoveredVault::open(f.path("backup"), b"test password").unwrap();
    assert!(recovered.records().unwrap().is_empty());
    let token = v.cancellation_token();
    token.cancel();
    let before = fs::read(f.path("backup")).unwrap();
    assert!(matches!(
        v.export_backup(f.path("backup"), BackupWriteMode::ReplaceExisting),
        Err(Error::Cancelled)
    ));
    assert_eq!(before, fs::read(f.path("backup")).unwrap());
    token.reset();
    v.lock();
    assert!(matches!(
        v.export_backup(f.path("new"), BackupWriteMode::CreateNew),
        Err(Error::Locked)
    ));
    assert!(matches!(
        v.import_records(&recovered, &[]),
        Err(Error::Locked)
    ));
}
fn fixture_bytes(name: &str) -> Vec<u8> {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../docs/vectors/v2-test-vector.json")).unwrap();
    let s = v[name].as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
#[test]
fn independent_fixture_and_hostile_backup_inputs() {
    let f = Fixture::new();
    let bytes = fixture_bytes("backup");
    let pw = fixture_bytes("password");
    fs::write(f.path("backup"), &bytes).unwrap();
    let r = RecoveredVault::open(f.path("backup"), &pw).unwrap();
    assert_eq!(r.records().unwrap().len(), 1);
    assert!(matches!(
        RecoveredVault::open(f.path("backup"), b"wrong"),
        Err(Error::UnlockFailed)
    ));
    for length in [0, 8, 12, 108, 160, 184, 191, 192, bytes.len() - 1] {
        fs::write(f.path("bad"), &bytes[..length]).unwrap();
        assert!(RecoveredVault::open(f.path("bad"), &pw).is_err());
    }
    for offset in [
        0,
        7,
        11,
        12,
        27,
        60,
        110,
        140,
        160,
        185,
        192,
        bytes.len() - 1,
    ] {
        let mut bad = bytes.clone();
        bad[offset] ^= 1;
        fs::write(f.path("bad"), bad).unwrap();
        assert!(
            RecoveredVault::open(f.path("bad"), &pw).is_err(),
            "offset {offset}"
        );
    }
    let mut bad = bytes.clone();
    bad.extend_from_slice(&[0]);
    fs::write(f.path("bad"), bad).unwrap();
    assert!(RecoveredVault::open(f.path("bad"), &pw).is_err());
    let mut bad = bytes;
    bad[184..192].copy_from_slice(&u64::MAX.to_be_bytes());
    fs::write(f.path("bad"), bad).unwrap();
    assert!(RecoveredVault::open(f.path("bad"), &pw).is_err());
}

#[test]
fn recovery_refuses_sidecars_and_export_never_replaces_a_vault() {
    let f = Fixture::new();
    let v = f.vault("vault");
    v.export_backup(f.path("backup"), BackupWriteMode::CreateNew)
        .unwrap();
    let r = RecoveredVault::open(f.path("backup"), b"test password").unwrap();
    let before = fs::read(f.path("vault")).unwrap();
    assert!(v
        .export_backup(f.path("vault"), BackupWriteMode::ReplaceExisting)
        .is_err());
    assert_eq!(before, fs::read(f.path("vault")).unwrap());
    for suffix in ["-wal", "-shm", "-journal"] {
        let path = f.path(&format!("recovery{suffix}"));
        fs::write(&path, b"preserve sidecar").unwrap();
        assert!(matches!(
            r.create_vault(f.path("recovery")),
            Err(Error::AlreadyExists)
        ));
        assert!(!f.path("recovery").exists());
        assert_eq!(fs::read(&path).unwrap(), b"preserve sidecar");
        fs::remove_file(path).unwrap();
    }
    assert_eq!(fs::read_dir(&f.0).unwrap().count(), 2);
}
#[test]
fn oversized_backup_file_and_kdf_request_are_rejected_before_password_work() {
    let f = Fixture::new();
    let path = f.path("oversized");
    let file = fs::File::create(&path).unwrap();
    file.set_len(268435457).unwrap();
    assert!(matches!(
        RecoveredVault::open(path, b"test password"),
        Err(Error::ResourceLimit)
    ));
    let mut bytes = fixture_bytes("backup");
    bytes[60..64].copy_from_slice(&u32::MAX.to_be_bytes());
    fs::write(f.path("bad"), bytes).unwrap();
    assert!(matches!(
        RecoveredVault::open(f.path("bad"), b"test password"),
        Err(Error::ResourceLimit)
    ));
}
#[cfg(unix)]
#[test]
fn backup_and_recovery_permissions_and_symlink_refusal() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let f = Fixture::new();
    let v = f.vault("vault");
    v.export_backup(f.path("backup"), BackupWriteMode::CreateNew)
        .unwrap();
    assert_eq!(
        fs::metadata(f.path("backup")).unwrap().permissions().mode() & 0o777,
        0o600
    );
    symlink(f.path("backup"), f.path("link")).unwrap();
    assert!(RecoveredVault::open(f.path("link"), b"test password").is_err());
    assert!(v
        .export_backup(f.path("link"), BackupWriteMode::ReplaceExisting)
        .is_err());
    let r = RecoveredVault::open(f.path("backup"), b"test password").unwrap();
    drop(r.create_vault(f.path("restored")).unwrap());
    assert_eq!(
        fs::metadata(f.path("restored"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn upgrade_backup_must_match_the_current_authenticated_snapshot() {
    let fixture = Fixture::new();
    let mut vault = fixture.vault("live");
    let id = vault.create_record(&record("original")).unwrap();
    let path = fixture.path("before-upgrade");
    vault
        .export_backup(&path, BackupWriteMode::CreateNew)
        .unwrap();
    let recovered = RecoveredVault::open(&path, b"test password").unwrap();
    assert!(vault.matches_upgrade_backup(&recovered).unwrap());

    vault.update_record(id, &record("edited")).unwrap();
    assert!(!vault.matches_upgrade_backup(&recovered).unwrap());
    assert!(!fixture
        .vault("other")
        .matches_upgrade_backup(&recovered)
        .unwrap());

    vault.lock();
    assert!(matches!(
        vault.matches_upgrade_backup(&recovered),
        Err(Error::Locked)
    ));
}

#[test]
fn upgrade_is_transactional_and_preserves_records_after_reopen() {
    use vigipastore_pairing::{envelope_hash, AdministratorState};
    let fixture = Fixture::new();
    let mut vault = fixture.vault("live");
    let id = vault.create_record(&record("original")).unwrap();
    let path = fixture.path("backup");
    vault
        .export_backup(&path, BackupWriteMode::CreateNew)
        .unwrap();
    let stale = RecoveredVault::open(&path, b"test password").unwrap();
    vault.update_record(id, &record("edited")).unwrap();
    let envelope = vault.authenticated_envelope().unwrap();
    let administrator = AdministratorState::create(
        envelope.header().vault_id(),
        envelope_hash(envelope.header().as_bytes(), envelope.wrapped_key()),
        "192.168.0.5:39012".parse().unwrap(),
    )
    .unwrap();
    assert!(vault.upgrade_for_transfer(&stale, &administrator).is_err());
    vault.update_record(id, &record("before upgrade")).unwrap();
    vault
        .export_backup(&path, BackupWriteMode::ReplaceExisting)
        .unwrap();
    let current = RecoveredVault::open(&path, b"test password").unwrap();
    let before = vault.record(id).unwrap().record;
    vault
        .upgrade_for_transfer(&current, &administrator)
        .unwrap();
    assert!(vault.update_record(id, &record("blocked")).is_err());
    drop(vault);
    let mut reopened = Vault::open(fixture.path("live")).unwrap();
    reopened.unlock(b"test password").unwrap();
    let after = reopened.record(id).unwrap().record;
    assert_eq!(before.title, after.title);
    assert_eq!(before.created_at, after.created_at);
    assert_eq!(before.modified_at, after.modified_at);

    let package = reopened.first_transfer_package().unwrap();
    let destination = fixture.path("phone");
    let group = administrator.membership().group();
    assert!(matches!(
        vigipastore_core::PreparedRestore::prepare_first_transfer(
            &destination,
            &package,
            group,
            b"wrong password"
        ),
        Err(Error::UnlockFailed)
    ));
    assert!(!destination.exists());
    assert!(matches!(
        vigipastore_core::PreparedRestore::prepare_first_transfer_checked(
            &destination,
            &package,
            group,
            b"test password",
            || Err(Error::Cancelled),
        ),
        Err(Error::Cancelled)
    ));
    assert!(!destination.exists());
    let (staged, tip) = vigipastore_core::PreparedRestore::prepare_first_transfer(
        &destination,
        &package,
        group,
        b"test password",
    )
    .unwrap();
    assert!(!destination.exists());
    assert_eq!(tip, administrator.membership().tip());
    let existing = fixture.path("existing-phone");
    let (would_replace, _) = vigipastore_core::PreparedRestore::prepare_first_transfer(
        &existing,
        &package,
        group,
        b"test password",
    )
    .unwrap();
    let mut existing_vault = fixture.vault("existing-phone");
    let existing_id = existing_vault.create_record(&record("kept")).unwrap();
    assert!(matches!(would_replace.publish(), Err(Error::AlreadyExists)));
    assert_eq!(
        existing_vault.record(existing_id).unwrap().record.title,
        "kept"
    );

    staged.publish().unwrap();
    let mut phone = Vault::open(&destination).unwrap();
    phone.unlock(b"test password").unwrap();
    assert_eq!(
        phone.record(id).unwrap().record.modified_at,
        before.modified_at
    );
    drop(phone);
    let database = rusqlite::Connection::open(&destination).unwrap();
    database
        .execute(
            "UPDATE vault_bootstrap SET payload = zeroblob(length(payload))",
            [],
        )
        .unwrap();
    drop(database);
    let mut damaged = Vault::open(&destination).unwrap();
    assert_eq!(
        damaged.unlock(b"test password"),
        Err(Error::IntegrityFailed)
    );
}

#[test]
fn automatically_creates_a_recoverable_backup_before_preparing_transfer() {
    use vigipastore_pairing::{envelope_hash, AdministratorState, DeviceKeys, Grant};
    let fixture = Fixture::new();
    let mut vault = fixture.vault("live");
    let id = vault.create_record(&record("original")).unwrap();
    let envelope = vault.authenticated_envelope().unwrap();
    let administrator = AdministratorState::create(
        envelope.header().vault_id(),
        envelope_hash(envelope.header().as_bytes(), envelope.wrapped_key()),
        "192.168.0.5:39012".parse().unwrap(),
    )
    .unwrap();
    let membership = administrator
        .membership()
        .propose_grant(
            Grant {
                peer: DeviceKeys::generate().unwrap().peer(),
                name: "Test device".into(),
                transcript_hash: [5; 32],
            },
            administrator.keys().signing(),
        )
        .unwrap();

    let occupied = fixture.path("occupied");
    fs::write(&occupied, b"existing").unwrap();
    assert_eq!(
        vault.backup_and_prepare_transfer(&occupied, &membership, administrator.keys(), || Ok(())),
        Err(Error::AlreadyExists)
    );
    assert_eq!(fs::read(&occupied).unwrap(), b"existing");
    assert!(!vault.is_read_only());
    vault.update_record(id, &record("edited")).unwrap();

    let damaged = fixture.path("invalid.vpgbackup");
    let mut damaged_once = false;
    assert_eq!(
        vault.backup_and_prepare_transfer(&damaged, &membership, administrator.keys(), || {
            if !damaged_once && damaged.is_file() {
                use std::io::{Seek, SeekFrom, Write};
                let mut file = fs::OpenOptions::new().write(true).open(&damaged).unwrap();
                file.seek(SeekFrom::Start(192)).unwrap();
                file.write_all(&[0; 32]).unwrap();
                damaged_once = true;
            }
            Ok(())
        }),
        Err(Error::IntegrityFailed),
    );
    assert!(damaged_once);
    assert!(!vault.is_read_only());

    let backup = fixture.path("automatic.vpgbackup");
    let package = vault
        .backup_and_prepare_transfer(&backup, &membership, administrator.keys(), || Ok(()))
        .unwrap();
    assert!(vault.is_read_only());
    let verified = vigipastore_pairing::decode_bootstrap(&package, membership.group()).unwrap();
    assert_eq!(verified.membership.tip(), membership.tip());
    assert_eq!(verified.rows[0].id, id);
    let recovered = RecoveredVault::open(&backup, b"test password").unwrap();
    assert_eq!(recovered.records().unwrap()[0].record.title, "edited");
}
