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

#[test]
fn concurrent_edits_survive_reopen_and_require_explicit_resolution() {
    let mut fixture = Fixture::new();
    let package = fixture.prepare();
    let checkpoint = Checkpoint::default();
    fixture.enable_mac(checkpoint.clone()).unwrap();
    let path = fixture.directory.path().join("sync-phone.sqlite");
    let (stage, _) = vigipastore_core::PreparedRestore::prepare_first_transfer(
        &path,
        &package,
        fixture.group(),
        PASSWORD,
    )
    .unwrap();
    let mut phone = stage.publish_first_transfer().unwrap().open().unwrap();
    let group = fixture.group().clone();
    let phone_origin = fixture.phone.peer().id;
    let admin_keys = fixture.admin_keys();
    phone
        .enable_local_tracking(&group, fixture.phone, Box::new(Checkpoint::default()))
        .unwrap();
    let admin = group.administrator.id;
    let id = fixture.record;
    fixture
        .source
        .update_record(id, &example("desktop version"))
        .unwrap();
    phone.update_record(id, &example("phone version")).unwrap();

    let mac_entry = fixture.source.sync_entry(admin, 2).unwrap();
    let phone_entry = phone.sync_entry(phone_origin, 1).unwrap();
    assert_eq!(phone.sync_receive(&[mac_entry]).unwrap(), 1);
    assert_eq!(
        fixture
            .source
            .sync_receive(std::slice::from_ref(&phone_entry))
            .unwrap(),
        1
    );
    assert_eq!(fixture.source.sync_receive(&[phone_entry]).unwrap(), 1);
    assert!(matches!(fixture.source.record(id), Err(Error::NotFound)));
    assert_eq!(
        fixture.source.export_backup(
            fixture.directory.path().join("conflict.vpgbackup"),
            vigipastore_core::BackupWriteMode::CreateNew,
        ),
        Err(Error::UnresolvedConflicts)
    );

    fixture.source.lock();
    fixture.source.unlock(PASSWORD).unwrap();
    fixture
        .source
        .enable_local_tracking(&group, admin_keys, Box::new(checkpoint))
        .unwrap();
    let conflict = fixture.source.sync_conflict(id).unwrap();
    assert_eq!(conflict.len(), 2);
    let heads: Vec<_> = conflict.iter().map(|version| version.change).collect();
    let selected = conflict
        .iter()
        .find(|version| version.change.0 == phone_origin)
        .unwrap();
    assert_eq!(selected.record.as_ref().unwrap().title, "phone version");
    assert_eq!(
        fixture
            .source
            .sync_resolve(id, &heads[..1], selected.change),
        Err(Error::ConflictChanged)
    );
    fixture
        .source
        .sync_resolve(id, &heads, selected.change)
        .unwrap();
    assert_eq!(
        fixture.source.record(id).unwrap().record.title,
        "phone version"
    );
    let resolution = fixture.source.sync_entry(admin, 3).unwrap();
    assert_eq!(phone.sync_receive(&[resolution]).unwrap(), 1);
    assert_eq!(phone.record(id).unwrap().record.title, "phone version");
}

#[test]
fn receive_retries_a_durable_commit_after_checkpoint_publication_failure() {
    let mut fixture = Fixture::new();
    let package = fixture.prepare();
    let checkpoint = Checkpoint::default();
    fixture.enable_mac(checkpoint.clone()).unwrap();
    let path = fixture.directory.path().join("retry-phone.sqlite");
    let group = fixture.group().clone();
    let (stage, _) = vigipastore_core::PreparedRestore::prepare_first_transfer(
        &path, &package, &group, PASSWORD,
    )
    .unwrap();
    let mut phone = stage.publish_first_transfer().unwrap().open().unwrap();
    let peer = fixture.phone.peer().id;
    phone
        .enable_local_tracking(&group, fixture.phone, Box::new(Checkpoint::default()))
        .unwrap();
    let id = phone.create_record(&example("created offline")).unwrap();
    let entry = phone.sync_entry(peer, 1).unwrap();

    assert_eq!(fixture.source.sync_cursors().unwrap().len(), 1);
    checkpoint.0.lock().unwrap().1 = true;
    assert_eq!(
        fixture.source.sync_receive(std::slice::from_ref(&entry)),
        Err(Error::Io)
    );
    assert!(matches!(fixture.source.sync_cursors(), Err(Error::Io)));
    // The record and its signed receipt were one database transaction.
    assert_eq!(
        fixture.source.record(id).unwrap().record.title,
        "created offline"
    );
    checkpoint.0.lock().unwrap().1 = false;
    assert_eq!(fixture.source.sync_receive(&[entry]).unwrap(), 1);
    let durable = fixture
        .source
        .sync_cursors()
        .unwrap()
        .into_iter()
        .find(|cursor| cursor.origin == peer)
        .unwrap();
    assert_eq!(durable.counter, 1);
    assert_eq!(phone.sync_status().unwrap().pending, 1);
    phone.sync_ack(group.administrator.id, durable).unwrap();
    phone.sync_ack(group.administrator.id, durable).unwrap();
    phone.sync_finished(group.administrator.id).unwrap();
    assert_eq!(phone.sync_status().unwrap().pending, 0);
    assert!(phone.sync_status().unwrap().last_success.is_some());
}

#[test]
fn a_new_phone_can_import_relayed_records_from_earlier_members() {
    let mut fixture = Fixture::new();
    let package = fixture.prepare();
    fixture.enable_mac(Checkpoint::default()).unwrap();
    let path = fixture.directory.path().join("first-phone.sqlite");
    let group = fixture.group().clone();
    let second = DeviceKeys::generate().unwrap();
    let updated = fixture
        .membership
        .propose_grant(
            Grant {
                peer: second.peer(),
                name: "second phone".into(),
                transcript_hash: [11; 32],
            },
            fixture.administrator.keys().signing(),
        )
        .unwrap();
    let (stage, _) = vigipastore_core::PreparedRestore::prepare_first_transfer(
        &path, &package, &group, PASSWORD,
    )
    .unwrap();
    let mut phone = stage.publish_first_transfer().unwrap().open().unwrap();
    let first = fixture.phone.peer().id;
    phone
        .enable_local_tracking(&group, fixture.phone, Box::new(Checkpoint::default()))
        .unwrap();

    phone.delete_record(fixture.record).unwrap();
    let id = phone
        .create_record(&example("authored on first phone"))
        .unwrap();
    let entries = phone.sync_read(first, 1, 2).unwrap();
    fixture.source.sync_membership(&updated).unwrap();
    assert_eq!(
        fixture.source.sync_membership(&fixture.membership),
        Err(Error::IntegrityFailed)
    );
    assert_eq!(fixture.source.sync_receive(&entries).unwrap(), 2);
    let fresh = fixture.source.first_transfer_package().unwrap();
    let verified = decode_bootstrap(&fresh, &group).unwrap();
    assert_eq!(verified.membership.tip(), updated.tip());
    assert_eq!(verified.history.tip(first).0, 2);

    let path = fixture.directory.path().join("second-phone.sqlite");
    let (stage, _) =
        vigipastore_core::PreparedRestore::prepare_first_transfer(&path, &fresh, &group, PASSWORD)
            .unwrap();
    let mut other = stage.publish_first_transfer().unwrap().open().unwrap();
    other
        .enable_local_tracking(&group, second, Box::new(Checkpoint::default()))
        .unwrap();
    assert!(matches!(other.record(fixture.record), Err(Error::NotFound)));
    assert_eq!(
        other.record(id).unwrap().record.title,
        "authored on first phone"
    );
}
