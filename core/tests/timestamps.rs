use std::{fs, path::PathBuf};
use vigipastore_core::{Error, Header, PasswordDate, Record, RecoveredVault, Vault};

fn dated_json() -> String {
    r#"{"created_at":1700000000000,"login":"","modified_at":1700000000123,"notes":"","password":"","tags":[],"title":"Example","website":""}"#.into()
}

#[test]
fn timestamp_record_encoding_is_canonical_and_strictly_bounded() {
    let good = dated_json();
    assert_eq!(
        Record::parse(good.as_bytes())
            .unwrap()
            .canonical_bytes()
            .unwrap()
            .as_slice(),
        good.as_bytes()
    );
    for value in [
        "-1",
        "1.0",
        "1e3",
        "true",
        "null",
        "\"1700000000000\"",
        "253402300800000",
        "18446744073709551615",
    ] {
        for field in ["created_at", "modified_at"] {
            let mut data: serde_json::Value = serde_json::from_str(&good).unwrap();
            data[field] = serde_json::from_str(value).unwrap();
            let bad = serde_json::to_vec(&data).unwrap();
            assert!(Record::parse(&bad).is_err(), "accepted {field}={value}");
        }
    }
    let duplicate = good.replace("\"created_at\":", "\"created_at\":1,\"created_at\":");
    assert!(Record::parse(duplicate.as_bytes()).is_err());
    assert!(Record::parse(good.replace("\"created_at\":1700000000000,", "").as_bytes()).is_err());
}

#[test]
fn password_date_extension_preserves_the_legacy_record_and_rejects_malformed_values() {
    let legacy = dated_json().replace(r#""password":"""#, r#""password":"demo""#);
    let parsed = Record::parse(legacy.as_bytes()).unwrap();
    assert_eq!(
        parsed.saved_password_date(),
        Some(PasswordDate::TrackedSince(1700000000000))
    );
    assert_eq!(
        parsed.canonical_bytes().unwrap().as_slice(),
        legacy.as_bytes()
    );
    let unknown = legacy.replace("1700000000000", "0");
    assert_eq!(
        Record::parse(unknown.as_bytes())
            .unwrap()
            .saved_password_date(),
        None
    );

    let with_date =
        |field: &str| legacy.replace(r#""tags":"#, &format!(r#""password_date":{field},"tags":"#));
    let extended = with_date("[1,1700000000123]");
    let parsed = Record::parse(extended.as_bytes()).unwrap();
    assert_eq!(
        parsed.saved_password_date(),
        Some(PasswordDate::Updated(1700000000123))
    );
    assert_eq!(
        parsed.canonical_bytes().unwrap().as_slice(),
        extended.as_bytes()
    );
    for malformed in [
        "null",
        "[2,10]",
        "[1,-1]",
        "[1,1.0]",
        "[1,253402300800000]",
        "[1]",
        "[1,1,2]",
    ] {
        assert!(Record::parse(with_date(malformed).as_bytes()).is_err());
    }
    assert!(Record::parse(
        extended
            .replace(r#""password":"demo""#, r#""password":"""#)
            .as_bytes()
    )
    .is_err());
}

struct Files(PathBuf);
impl Files {
    fn new() -> Self {
        let mut nonce = [0; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!("vpg-date-format-{:x?}", nonce));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn older_development_headers_backups_and_databases_are_rejected_unchanged() {
    let files = Files::new();
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../docs/vectors/v1-test-vector.json")).unwrap();
    let raw = |name: &str| {
        let text = v[name].as_str().unwrap();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    assert!(matches!(
        Header::parse(&raw("header")),
        Err(Error::UnsupportedFormat)
    ));
    let backup = files.0.join("old-backup");
    fs::write(&backup, raw("backup")).unwrap();
    let before = fs::read(&backup).unwrap();
    assert!(matches!(
        RecoveredVault::open(&backup, b"example master password"),
        Err(Error::UnsupportedFormat)
    ));
    assert_eq!(fs::read(&backup).unwrap(), before);
    let source = Vault::create(
        files.0.join("new.sqlite"),
        b"test password",
        vigipastore_core::KdfParams {
            memory_kib: 19456,
            iterations: 2,
            parallelism: 1,
        },
    )
    .unwrap();
    assert!(matches!(
        source.export_backup(&backup, vigipastore_core::BackupWriteMode::ReplaceExisting),
        Err(Error::UnsupportedFormat)
    ));
    assert_eq!(fs::read(&backup).unwrap(), before);
    let db_path = files.0.join("old.sqlite");
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute_batch("PRAGMA user_version=1; CREATE TABLE untouched(value TEXT);")
        .unwrap();
    drop(db);
    let before = fs::read(&db_path).unwrap();
    assert!(matches!(
        Vault::open(&db_path),
        Err(Error::UnsupportedFormat)
    ));
    assert_eq!(fs::read(&db_path).unwrap(), before);
    assert!(!files.0.join("old.sqlite-wal").exists());
    assert!(!files.0.join("old.sqlite-shm").exists());
}

#[test]
fn dates_survive_restart_backup_restore_and_selected_import_without_plaintext_storage() {
    use vigipastore_core::{BackupWriteMode, KdfParams};
    let f = Files::new();
    let params = KdfParams {
        memory_kib: 19456,
        iterations: 2,
        parallelism: 1,
    };
    let path = f.0.join("source.sqlite");
    let mut source = Vault::create(&path, b"test password", params).unwrap();
    let id = source
        .create_record(&Record::parse(dated_json().as_bytes()).unwrap())
        .unwrap();
    let original = source.record(id).unwrap().record;
    let expected = original.canonical_bytes().unwrap();
    assert_ne!(original.created_at, 1700000000000); // input metadata is not authoritative
    assert_eq!(original.created_at, original.modified_at);
    drop(source);
    let mut source = Vault::open(&path).unwrap();
    source.unlock(b"test password").unwrap();
    assert_eq!(
        source
            .record(id)
            .unwrap()
            .record
            .canonical_bytes()
            .unwrap()
            .as_slice(),
        expected.as_slice()
    );
    let backup = f.0.join("backup");
    source
        .export_backup(&backup, BackupWriteMode::CreateNew)
        .unwrap();
    for file in [&path, &backup] {
        let raw = fs::read(file).unwrap();
        let date = original.created_at.to_string();
        assert!(!raw.windows(date.len()).any(|part| part == date.as_bytes()));
    }
    let recovered = RecoveredVault::open(&backup, b"test password").unwrap();
    assert_eq!(
        recovered.records().unwrap()[0]
            .record
            .canonical_bytes()
            .unwrap()
            .as_slice(),
        expected.as_slice()
    );
    let mut restored = recovered.create_vault(f.0.join("restored.sqlite")).unwrap();
    restored.unlock(b"test password").unwrap();
    assert_eq!(
        restored
            .record(id)
            .unwrap()
            .record
            .canonical_bytes()
            .unwrap()
            .as_slice(),
        expected.as_slice()
    );
    let mut target = Vault::create(f.0.join("target.sqlite"), b"other password", params).unwrap();
    let mapping = target.import_records(&recovered, &[id]).unwrap();
    assert_ne!(mapping[0].1, id);
    assert_eq!(
        target
            .record(mapping[0].1)
            .unwrap()
            .record
            .canonical_bytes()
            .unwrap()
            .as_slice(),
        expected.as_slice()
    );
}
