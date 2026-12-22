use rusqlite::Connection;
use std::{
    fs,
    path::{Path, PathBuf},
};
use vigipastore_core::{Error, KdfParams, Record, Vault};

struct Sandbox(PathBuf);
impl Sandbox {
    fn new() -> Self {
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).unwrap();
        let name = random
            .iter()
            .map(|n| format!("{n:02x}"))
            .collect::<String>();
        let p = std::env::temp_dir().join(format!("vigipastore-storage-{name}"));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> PathBuf {
        self.0.join("vault.sqlite")
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn params() -> KdfParams {
    KdfParams {
        memory_kib: 19456,
        iterations: 2,
        parallelism: 1,
    }
}
fn record(title: &str) -> Record {
    Record {
        created_at: 1700000000000,
        modified_at: 1700000000123,
        password_date: None,
        title: title.into(),
        login: "SENTINEL-login-61c187".into(),
        password: "SENTINEL-password-8ad3b2".into(),
        notes: "SENTINEL-notes-78e44d".into(),
        website: "https://SENTINEL-website-d8ac.test".into(),
        tags: vec!["SENTINEL-tag-c383".into()],
    }
}

#[test]
fn durable_crud_search_and_lock_require_authentication_after_restart() {
    let dir = Sandbox::new();
    let path = dir.path();
    let mut vault = Vault::create(&path, b"test master", params()).unwrap();
    assert!(!vault.is_locked());
    assert!(vault.records().unwrap().is_empty());
    let id = vault.create_record(&record("雪 Mail")).unwrap();
    assert_eq!(vault.record(id).unwrap().record.title, "雪 Mail");
    assert_eq!(vault.search("mAiL").unwrap().len(), 1);
    assert_eq!(vault.search("雪").unwrap().len(), 1);
    assert_eq!(vault.search("SENTINEL-tag").unwrap().len(), 1);
    assert!(vault.search("SENTINEL-password-8ad3b2").unwrap().is_empty());
    vault.update_record(id, &record("Updated")).unwrap();
    assert_eq!(vault.records().unwrap()[0].id, id);
    vault.lock();
    assert!(vault.is_locked());
    assert!(matches!(vault.records(), Err(Error::Locked)));
    assert!(matches!(vault.record(id), Err(Error::Locked)));
    assert!(matches!(vault.search("mail"), Err(Error::Locked)));
    assert!(matches!(
        vault.create_record(&record("blocked")),
        Err(Error::Locked)
    ));
    assert!(matches!(
        vault.update_record(id, &record("blocked")),
        Err(Error::Locked)
    ));
    assert!(matches!(vault.delete_record(id), Err(Error::Locked)));
    assert!(matches!(vault.unlock(b"wrong"), Err(Error::UnlockFailed)));
    assert!(vault.is_locked());
    drop(vault);
    let mut vault = Vault::open(&path).unwrap();
    assert!(vault.is_locked());
    vault.unlock(b"test master").unwrap();
    assert_eq!(vault.record(id).unwrap().record.title, "Updated");
    vault.delete_record(id).unwrap();
    assert!(matches!(vault.record(id), Err(Error::NotFound)));
    drop(vault);
    let mut vault = Vault::open(&path).unwrap();
    vault.unlock(b"test master").unwrap();
    assert!(vault.records().unwrap().is_empty());
}

#[test]
fn validation_and_missing_record_errors_preserve_committed_data() {
    let dir = Sandbox::new();
    let path = dir.path();
    let mut v = Vault::create(&path, b"test master", params()).unwrap();
    let id = v.create_record(&record("original")).unwrap();
    assert!(matches!(
        v.create_record(&record("")),
        Err(Error::InvalidFormat)
    ));
    assert!(matches!(
        v.update_record(id, &record("")),
        Err(Error::InvalidFormat)
    ));
    assert!(matches!(
        v.update_record([0; 16], &record("missing")),
        Err(Error::NotFound)
    ));
    assert!(matches!(v.delete_record([0; 16]), Err(Error::NotFound)));
    assert_eq!(v.record(id).unwrap().record.title, "original");
    drop(v);
    let bytes = fs::read(&path).unwrap();
    assert!(matches!(
        Vault::create(&path, b"other master", params()),
        Err(Error::AlreadyExists)
    ));
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn newer_schemas_are_rejected_without_modifying_database() {
    let dir = Sandbox::new();
    let path = dir.path();
    drop(Vault::create(&path, b"test master", params()).unwrap());
    let db = Connection::open(&path).unwrap();
    db.pragma_update(None, "user_version", 3).unwrap();
    drop(db);
    let before = fs::read(&path).unwrap();
    assert!(matches!(Vault::open(&path), Err(Error::UnsupportedFormat)));
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn tampered_record_sets_never_return_partial_plaintext_or_repair_inventory() {
    for mutation in [
        "DELETE FROM vault_records WHERE record_id=(SELECT min(record_id) FROM vault_records)",
        "UPDATE vault_records SET ciphertext=zeroblob(length(ciphertext))",
        "UPDATE vault_inventory SET authentication_tag=zeroblob(32)",
        "DELETE FROM vault_inventory",
        "UPDATE vault_records SET record_id=randomblob(16)",
    ] {
        let dir = Sandbox::new();
        let path = dir.path();
        let mut v = Vault::create(&path, b"test master", params()).unwrap();
        v.create_record(&record("one")).unwrap();
        v.create_record(&record("two")).unwrap();
        drop(v);
        let db = Connection::open(&path).unwrap();
        db.execute_batch(mutation).unwrap();
        drop(db);
        let before = fs::read(&path).unwrap();
        if let Ok(mut v) = Vault::open(&path) {
            assert!(v.unlock(b"test master").is_err());
            assert!(v.is_locked());
            assert!(v.records().is_err());
            assert!(v.create_record(&record("repair")).is_err());
        }
        assert_eq!(fs::read(&path).unwrap(), before);
    }
}

#[test]
fn schema_extras_and_non_blob_rows_are_rejected() {
    for mutation in ["CREATE TABLE extra(x)", "CREATE VIEW unexpected AS SELECT * FROM vault_records",
        "CREATE TRIGGER unexpected AFTER DELETE ON vault_records BEGIN DELETE FROM vault_inventory; END",
        "CREATE INDEX unexpected ON vault_records(nonce)",
        "UPDATE vault_header SET header=CAST(header AS TEXT)",
        "UPDATE vault_inventory SET manifest=CAST(manifest AS TEXT)",
        "UPDATE vault_records SET ciphertext=CAST(ciphertext AS TEXT)",
        "UPDATE vault_records SET nonce='abcdefghijklmnopqrstuvwx'"] {
        let dir=Sandbox::new(); let path=dir.path(); let mut v=Vault::create(&path,b"test master",params()).unwrap();
        v.create_record(&record("existing")).unwrap(); drop(v);
        let db=Connection::open(&path).unwrap(); db.execute_batch(mutation).unwrap(); drop(db);
        assert!(Vault::open(&path).is_err(),"accepted {mutation}");
    }
}

#[test]
fn duplicate_record_ids_cannot_replace_a_committed_row() {
    let dir = Sandbox::new();
    let path = dir.path();
    let mut v = Vault::create(&path, b"test master", params()).unwrap();
    let id = v.create_record(&record("original")).unwrap();
    let db = Connection::open(&path).unwrap();
    assert!(db
        .execute_batch(
            "INSERT INTO vault_records SELECT record_id,nonce,ciphertext FROM vault_records"
        )
        .is_err());
    drop(db);
    assert_eq!(v.record(id).unwrap().record.title, "original");
}

#[test]
fn sqlite_statistics_allow_native_tables_and_reject_reserved_name_impostors() {
    let dir = Sandbox::new();
    let path = dir.path();
    drop(Vault::create(&path, b"test master", params()).unwrap());
    let db = Connection::open(&path).unwrap();
    db.execute_batch("ANALYZE").unwrap();
    drop(db);
    drop(Vault::open(&path).unwrap());
    let db = Connection::open(&path).unwrap();
    db.execute_batch("PRAGMA writable_schema=ON; UPDATE sqlite_schema SET sql='CREATE TABLE sqlite_stat1(tbl,idx,stat,hidden)' WHERE name='sqlite_stat1'; PRAGMA writable_schema=OFF;").unwrap();
    drop(db);
    assert!(matches!(Vault::open(&path), Err(Error::InvalidFormat)));
}

#[test]
fn concurrent_handles_do_not_lose_each_others_committed_updates() {
    let dir = Sandbox::new();
    let path = dir.path();
    let mut a = Vault::create(&path, b"test master", params()).unwrap();
    let mut b = Vault::open(&path).unwrap();
    b.unlock(b"test master").unwrap();
    let first = a.create_record(&record("first")).unwrap();
    let second = b.create_record(&record("second")).unwrap();
    a.update_record(first, &record("edited")).unwrap();
    b.delete_record(second).unwrap();
    assert_eq!(a.records().unwrap().len(), 1);
    assert_eq!(b.record(first).unwrap().record.title, "edited");
}

#[test]
fn locked_sqlite_writer_and_cancellation_preserve_data() {
    let dir = Sandbox::new();
    let path = dir.path();
    let mut v = Vault::create(&path, b"test master", params()).unwrap();
    let id = v.create_record(&record("original")).unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(matches!(
        v.update_record(id, &record("blocked")),
        Err(Error::Busy)
    ));
    db.execute_batch("ROLLBACK").unwrap();
    drop(db);
    let cancellation = v.cancellation_token();
    cancellation.cancel();
    assert!(matches!(
        v.update_record(id, &record("cancelled")),
        Err(Error::Cancelled)
    ));
    assert!(matches!(v.records(), Err(Error::Cancelled)));
    cancellation.reset();
    assert_eq!(v.record(id).unwrap().record.title, "original");
}

#[test]
fn database_and_retained_journal_contain_no_plaintext_test_sentinels() {
    let dir = Sandbox::new();
    let path = dir.path();
    let mut v = Vault::create(&path, b"SENTINEL-master-5738", params()).unwrap();
    let id = v.create_record(&record("SENTINEL-title-742a")).unwrap();
    // WAL mode persists across connections; inspect its retained encrypted
    // frames while the core connection is open, before checkpoint cleanup.
    drop(v);
    let db = Connection::open(&path).unwrap();
    db.pragma_update(None, "journal_mode", "WAL").unwrap();
    drop(db);
    let mut v = Vault::open(&path).unwrap();
    v.unlock(b"SENTINEL-master-5738").unwrap();
    v.update_record(id, &record("SENTINEL-title-edited-742a"))
        .unwrap();
    let files: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert!(files
        .iter()
        .any(|p| p.as_os_str().to_string_lossy().ends_with("-wal")));
    for path in files {
        let bytes = fs::read(&path).unwrap();
        for marker in [
            "SENTINEL-master-5738",
            "SENTINEL-title",
            "SENTINEL-login",
            "SENTINEL-password",
            "SENTINEL-notes",
            "SENTINEL-website",
            "SENTINEL-tag",
        ] {
            assert!(
                !bytes.windows(marker.len()).any(|w| w == marker.as_bytes()),
                "plaintext in {path:?}"
            );
        }
    }
}

#[test]
fn oversized_files_and_unsafe_file_types_are_rejected_before_sqlite_open() {
    let dir = Sandbox::new();
    let path = dir.path();
    let file = fs::File::create(&path).unwrap();
    file.set_len(536870913).unwrap();
    drop(file);
    assert!(matches!(Vault::open(&path), Err(Error::ResourceLimit)));
    assert!(Vault::open(&dir.0).is_err());
}

#[test]
fn creation_refuses_orphaned_sidecars_without_modifying_them() {
    let dir = Sandbox::new();
    let path = dir.path();
    let journal = PathBuf::from(format!("{}-journal", path.display()));
    fs::write(&journal, b"preserve unrelated recovery data").unwrap();
    assert!(matches!(
        Vault::create(&path, b"test master", params()),
        Err(Error::AlreadyExists)
    ));
    assert!(!path.exists());
    assert_eq!(
        fs::read(journal).unwrap(),
        b"preserve unrelated recovery data"
    );
}

#[cfg(unix)]
#[test]
fn symlink_database_and_sidecars_are_rejected_and_new_files_are_private() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = Sandbox::new();
    let path = dir.path();
    drop(Vault::create(&path, b"test master", params()).unwrap());
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let link = dir.0.join("link.sqlite");
    symlink(&path, &link).unwrap();
    assert!(Vault::open(&link).is_err());
    let journal = PathBuf::from(format!("{}-journal", path.display()));
    symlink(&path, &journal).unwrap();
    assert!(Vault::open(&path).is_err());
}

// This child performs a real SQLite transaction and exits without COMMIT or
// destructor cleanup. The parent waits for a ready file, then kills it.
#[test]
fn crash_writer_child() {
    let Some(path) = std::env::var_os("VIGIPASTORE_CRASH_DB") else {
        return;
    };
    let db = Connection::open(Path::new(&path)).unwrap();
    if std::env::var_os("VIGIPASTORE_NEWER_WAL").is_some() {
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA user_version=3;")
            .unwrap();
        fs::write(
            std::env::var_os("VIGIPASTORE_CRASH_READY").unwrap(),
            b"ready",
        )
        .unwrap();
        loop {
            std::thread::park();
        }
    }
    db.execute_batch("PRAGMA cache_size=1; BEGIN IMMEDIATE; UPDATE vault_records SET ciphertext=zeroblob(length(ciphertext)); UPDATE vault_inventory SET authentication_tag=zeroblob(32);").unwrap();
    fs::write(
        std::env::var_os("VIGIPASTORE_CRASH_READY").unwrap(),
        b"ready",
    )
    .unwrap();
    loop {
        std::thread::park();
    }
}

#[test]
fn killed_uncommitted_writer_recovers_the_last_complete_record_inventory_pair() {
    let dir = Sandbox::new();
    let path = dir.path();
    let mut v = Vault::create(&path, b"test master", params()).unwrap();
    let mut r = record("original");
    r.notes = "non-sensitive crash fixture ".repeat(5000);
    let id = v.create_record(&r).unwrap();
    drop(v);
    let ready = dir.0.join("ready");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_writer_child", "--nocapture"])
        .env("VIGIPASTORE_CRASH_DB", &path)
        .env("VIGIPASTORE_CRASH_READY", &ready)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !ready.exists() && std::time::Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            panic!("crash writer exited before ready");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let was_ready = ready.exists();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(was_ready);
    let journal = PathBuf::from(format!("{}-journal", path.display()));
    assert!(
        fs::metadata(&journal).unwrap().len() > 512,
        "child did not leave a recovery journal"
    );
    for file in [&path, &journal] {
        let bytes = fs::read(file).unwrap();
        assert!(!bytes.windows(b"SENTINEL-".len()).any(|w| w == b"SENTINEL-"));
    }
    let mut v = Vault::open(&path).unwrap();
    v.unlock(b"test master").unwrap();
    assert_eq!(v.record(id).unwrap().record.notes, r.notes);
    assert_eq!(v.records().unwrap().len(), 1);
}

#[test]
fn newer_schema_in_uncheckpointed_wal_is_rejected_without_checkpointing() {
    let dir = Sandbox::new();
    let path = dir.path();
    drop(Vault::create(&path, b"test master", params()).unwrap());
    let ready = dir.0.join("ready");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_writer_child", "--nocapture"])
        .env("VIGIPASTORE_CRASH_DB", &path)
        .env("VIGIPASTORE_CRASH_READY", &ready)
        .env("VIGIPASTORE_NEWER_WAL", "1")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !ready.exists() && std::time::Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            panic!("WAL writer exited before ready");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let was_ready = ready.exists();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(was_ready);
    let wal = PathBuf::from(format!("{}-wal", path.display()));
    let before = fs::read(&path).unwrap();
    let before_wal = fs::read(&wal).unwrap();
    assert!(matches!(Vault::open(&path), Err(Error::UnsupportedFormat)));
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(fs::read(&wal).unwrap(), before_wal);
}

#[test]
fn bulk_add_rolls_back_a_bad_record_or_cancelled_commit_and_survives_restart() {
    let dir = Sandbox::new();
    let path = dir.path();
    let mut vault = Vault::create(&path, b"test master", params()).unwrap();
    let existing = vault.create_record(&record("Existing")).unwrap();
    let original = vault
        .record(existing)
        .unwrap()
        .record
        .canonical_bytes()
        .unwrap();
    let first = record("First new record");
    let second = record("Second new record");
    let invalid = record("");

    assert_eq!(
        vault.add_records_with_commit_guard([&first, &invalid].into_iter(), || Ok(())),
        Err(Error::InvalidFormat)
    );
    assert_eq!(vault.records().unwrap().len(), 1);
    assert_eq!(
        vault.add_records_with_commit_guard([&first, &second].into_iter(), || Err::<(), _>(
            Error::Cancelled
        )),
        Err(Error::Cancelled)
    );
    assert_eq!(vault.records().unwrap().len(), 1);
    assert_eq!(
        vault.add_records_with_commit_guard([&first, &second].into_iter(), || Ok(())),
        Ok(2)
    );
    drop(vault);

    let mut reopened = Vault::open(path).unwrap();
    reopened.unlock(b"test master").unwrap();
    assert_eq!(reopened.records().unwrap().len(), 3);
    assert_eq!(
        reopened
            .record(existing)
            .unwrap()
            .record
            .canonical_bytes()
            .unwrap(),
        original
    );
    for source in [first, second] {
        let imported = reopened.search(&source.title).unwrap().remove(0);
        assert_ne!(imported.id, existing);
        assert_eq!(imported.record.password, source.password);
        assert_eq!(imported.record.created_at, imported.record.modified_at);
        assert_ne!(imported.record.created_at, source.created_at);
    }
}
