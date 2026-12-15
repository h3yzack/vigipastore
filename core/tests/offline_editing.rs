use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use vigipastore_core::{Error, KdfParams, Record, Result, TrackingCheckpoint, Vault};
use vigipastore_pairing::{
    decode_bootstrap, envelope_hash, AdministratorState, DeviceKeys, Grant, Group, Membership,
};

const PASSWORD: &[u8] = b"offline editing test password";

#[derive(Clone, Default)]
struct Checkpoint(Arc<Mutex<(Option<Vec<u8>>, bool)>>);

impl TrackingCheckpoint for Checkpoint {
    fn load(&self) -> Result<Option<Vec<u8>>> {
        Ok(self.0.lock().unwrap().0.clone())
    }

    fn save(&self, checkpoint: &[u8]) -> Result<()> {
        let mut saved = self.0.lock().unwrap();
        if saved.1 {
            Err(Error::Io)
        } else {
            saved.0 = Some(checkpoint.to_vec());
            Ok(())
        }
    }
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let mut id = [0; 16];
        getrandom::getrandom(&mut id).unwrap();
        let path = std::env::temp_dir().join(format!("vpg-offline-editing-{id:02x?}"));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    directory: TestDirectory,
    source: Vault,
    administrator: AdministratorState,
    membership: Membership,
    phone: DeviceKeys,
    record: [u8; 16],
    envelope_hash: [u8; 32],
}

impl Fixture {
    fn new() -> Self {
        let directory = TestDirectory::new();
        let source_path = directory.path().join("mac.sqlite");
        let mut source = Vault::create(
            source_path,
            PASSWORD,
            KdfParams {
                memory_kib: 19456,
                iterations: 2,
                parallelism: 1,
            },
        )
        .unwrap();
        let record = source.create_record(&example("initial")).unwrap();
        let envelope = source.authenticated_envelope().unwrap();
        let hash = envelope_hash(envelope.header().as_bytes(), envelope.wrapped_key());
        let administrator = AdministratorState::create(
            envelope.header().vault_id(),
            hash,
            "192.168.1.2:34567".parse().unwrap(),
        )
        .unwrap();
        let phone = DeviceKeys::generate().unwrap();
        let membership = administrator
            .membership()
            .propose_grant(
                Grant {
                    peer: phone.peer(),
                    name: "test phone".into(),
                    transcript_hash: [7; 32],
                },
                administrator.keys().signing(),
            )
            .unwrap();
        Self {
            directory,
            source,
            administrator,
            membership,
            phone,
            record,
            envelope_hash: hash,
        }
    }

    fn prepare(&mut self) -> Vec<u8> {
        self.source
            .backup_and_prepare_transfer(
                self.directory.path().join("recovery.vpgbackup"),
                &self.membership,
                self.administrator.keys(),
                || Ok(()),
            )
            .unwrap()
    }

    fn group(&self) -> &Group {
        self.membership.group()
    }

    fn admin_keys(&self) -> DeviceKeys {
        AdministratorState::decode(
            &self.administrator.encode().unwrap(),
            self.group().vault,
            self.envelope_hash,
        )
        .unwrap()
        .into_keys()
    }

    fn enable_mac(&mut self, checkpoint: Checkpoint) -> Result<()> {
        let group = self.group().clone();
        let keys = self.admin_keys();
        self.source
            .enable_local_tracking(&group, keys, Box::new(checkpoint))
    }
}

fn example(title: &str) -> Record {
    Record {
        title: title.into(),
        login: "user".into(),
        password: "sample".into(),
        website: String::new(),
        notes: String::new(),
        tags: Vec::new(),
        created_at: 0,
        modified_at: 0,
    }
}

#[test]
fn a_fresh_transfer_uses_the_current_mac_history_and_phone_can_edit_offline() {
    let mut fixture = Fixture::new();
    let initial = fixture.source.record(fixture.record).unwrap().record;
    fixture.prepare();
    fixture.enable_mac(Checkpoint::default()).unwrap();
    assert!(!fixture.source.is_read_only());
    let on_mac = fixture
        .source
        .create_record(&example("Mac addition"))
        .unwrap();
    let removed = fixture
        .source
        .create_record(&example("old record"))
        .unwrap();
    fixture.source.delete_record(removed).unwrap();
    fixture
        .source
        .update_record(fixture.record, &example("updated"))
        .unwrap();
    let package = fixture.source.first_transfer_package().unwrap();
    let group = fixture.group().clone();
    let revision = decode_bootstrap(&package, &group).unwrap();
    assert_eq!(revision.changes.len(), 5);
    assert_eq!(revision.rows.len(), 2);
    assert!(revision.rows.iter().all(|row| row.id != removed));

    let path = fixture.directory.path().join("phone.sqlite");
    let (stage, _) = vigipastore_core::PreparedRestore::prepare_first_transfer(
        &path, &package, &group, PASSWORD,
    )
    .unwrap();
    let mut phone = stage.publish_first_transfer().unwrap().open().unwrap();
    let current = phone.record(fixture.record).unwrap().record;
    assert_eq!(current.created_at, initial.created_at);
    assert!(current.modified_at >= initial.modified_at);
    assert_eq!(current.title, "updated");
    assert!(matches!(phone.record(removed), Err(Error::NotFound)));
    assert!(phone.is_read_only());

    let checkpoint = Checkpoint::default();
    phone
        .enable_local_tracking(&group, fixture.phone, Box::new(checkpoint.clone()))
        .unwrap();
    phone
        .update_record(fixture.record, &example("updated"))
        .unwrap();
    assert_eq!(
        phone.record(fixture.record).unwrap().record.modified_at,
        current.modified_at
    );
    phone
        .update_record(fixture.record, &example("Android edit"))
        .unwrap();
    phone.delete_record(on_mac).unwrap();
    let id = phone.create_record(&example("Android addition")).unwrap();
    assert_eq!(phone.record(id).unwrap().record.title, "Android addition");
    assert_eq!(
        phone.record(fixture.record).unwrap().record.created_at,
        initial.created_at
    );
    drop(phone);

    let db = rusqlite::Connection::open(&path).unwrap();
    let count: i64 = db
        .query_row("SELECT count(*) FROM vault_local_changes", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 3, "unchanged save must not author history");
    drop(db);
    let mut restarted = Vault::open(&path).unwrap();
    restarted.unlock(PASSWORD).unwrap();
    assert_eq!(
        restarted.record(id).unwrap().record.title,
        "Android addition"
    );
    assert!(matches!(restarted.record(on_mac), Err(Error::NotFound)));
    assert_eq!(
        fixture.source.record(fixture.record).unwrap().record.title,
        "updated"
    );
}

#[test]
fn a_committed_edit_can_repair_an_interrupted_checkpoint_and_detects_old_history() {
    let mut fixture = Fixture::new();
    fixture.prepare();
    let checkpoint = Checkpoint::default();
    fixture.enable_mac(checkpoint.clone()).unwrap();
    let stale = fixture.directory.path().join("before-edit.sqlite");

    let db = rusqlite::Connection::open(fixture.directory.path().join("mac.sqlite")).unwrap();
    db.execute("VACUUM INTO ?1", [stale.to_str().unwrap()])
        .unwrap();
    drop(db);

    checkpoint.0.lock().unwrap().1 = true;
    fixture
        .source
        .update_record(fixture.record, &example("committed"))
        .unwrap();
    assert!(fixture.source.tracking_blocked());
    assert!(fixture.source.is_read_only());
    assert_eq!(
        fixture.source.record(fixture.record).unwrap().record.title,
        "committed"
    );
    assert!(fixture
        .source
        .create_record(&example("blocked until checkpoint repair"))
        .is_err());
    assert!(fixture.source.first_transfer_package().is_err());

    checkpoint.0.lock().unwrap().1 = false;
    fixture.source.lock();
    fixture.source.unlock(PASSWORD).unwrap();
    fixture.enable_mac(checkpoint.clone()).unwrap();
    assert!(!fixture.source.is_read_only());
    let mut rolled_back = Vault::open(stale).unwrap();
    rolled_back.unlock(PASSWORD).unwrap();
    assert_eq!(
        rolled_back.enable_local_tracking(
            fixture.group(),
            fixture.admin_keys(),
            Box::new(checkpoint)
        ),
        Err(Error::IntegrityFailed)
    );
    assert!(rolled_back.is_read_only());
}

#[test]
fn unmatched_identity_or_corrupt_log_preserves_readable_records_and_blocks_editing() {
    let mut fixture = Fixture::new();
    fixture.prepare();
    let group = fixture.group().clone();
    let checkpoint = Checkpoint::default();
    let outsider = DeviceKeys::generate().unwrap();
    assert_eq!(
        fixture
            .source
            .enable_local_tracking(&group, outsider, Box::new(checkpoint.clone())),
        Err(Error::IntegrityFailed)
    );
    assert!(fixture.source.is_read_only());
    fixture.enable_mac(checkpoint.clone()).unwrap();
    fixture
        .source
        .update_record(fixture.record, &example("committed"))
        .unwrap();
    fixture.source.lock();
    let db = rusqlite::Connection::open(fixture.directory.path().join("mac.sqlite")).unwrap();
    db.execute(
        "UPDATE vault_local_changes SET entry=zeroblob(length(entry))",
        [],
    )
    .unwrap();
    drop(db);
    fixture.source.unlock(PASSWORD).unwrap();
    assert_eq!(fixture.enable_mac(checkpoint), Err(Error::IntegrityFailed));
    assert!(fixture.source.is_read_only());
    assert_eq!(
        fixture.source.record(fixture.record).unwrap().record.title,
        "committed"
    );
}

#[test]
fn a_matching_checkpoint_keeps_a_restored_v2_copy_read_only() {
    let mut fixture = Fixture::new();
    fixture.enable_mac(Checkpoint::default()).unwrap();
    assert!(
        !fixture.source.is_read_only(),
        "initial standalone vault must stay editable"
    );
    fixture.prepare();
    let checkpoint = Checkpoint::default();
    fixture.enable_mac(checkpoint.clone()).unwrap();
    let mut unrelated = Vault::create(
        fixture.directory.path().join("unrelated.sqlite"),
        PASSWORD,
        KdfParams {
            memory_kib: 19456,
            iterations: 2,
            parallelism: 1,
        },
    )
    .unwrap();
    unrelated
        .guard_missing_tracking_identity(&checkpoint)
        .unwrap();
    assert!(!unrelated.is_read_only());

    let backup = vigipastore_core::RecoveredVault::open(
        fixture.directory.path().join("recovery.vpgbackup"),
        PASSWORD,
    )
    .unwrap();
    let mut restored = backup
        .create_vault(fixture.directory.path().join("restored.sqlite"))
        .unwrap();
    restored.unlock(PASSWORD).unwrap();
    assert_eq!(
        restored.enable_local_tracking(
            fixture.group(),
            fixture.admin_keys(),
            Box::new(checkpoint.clone())
        ),
        Err(Error::IntegrityFailed)
    );
    let mut missing_identity = backup
        .create_vault(fixture.directory.path().join("no-key.sqlite"))
        .unwrap();
    missing_identity.unlock(PASSWORD).unwrap();
    assert_eq!(
        missing_identity.guard_missing_tracking_identity(&checkpoint),
        Err(Error::IntegrityFailed)
    );
    assert!(missing_identity.is_read_only());
    assert!(restored.is_read_only());
    assert!(restored
        .update_record(fixture.record, &example("refused"))
        .is_err());
    assert_eq!(
        restored.record(fixture.record).unwrap().record.title,
        "initial"
    );
}

#[test]
fn overlapping_writer_cannot_commit_or_advance_history_during_checkpoint_publication() {
    let mut fixture = Fixture::new();
    fixture.prepare();
    fixture.enable_mac(Checkpoint::default()).unwrap();
    let held = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fixture.directory.path().join("mac.sqlite.tracking-lock"))
        .unwrap();
    held.try_lock().unwrap();
    assert_eq!(
        fixture
            .source
            .update_record(fixture.record, &example("busy")),
        Err(Error::Busy)
    );
    assert_eq!(
        fixture.source.record(fixture.record).unwrap().record.title,
        "initial"
    );
    drop(held);
    fixture
        .source
        .update_record(fixture.record, &example("saved"))
        .unwrap();
    let package = fixture.source.first_transfer_package().unwrap();
    assert_eq!(
        decode_bootstrap(&package, fixture.group())
            .unwrap()
            .changes
            .len(),
        2
    );
}
