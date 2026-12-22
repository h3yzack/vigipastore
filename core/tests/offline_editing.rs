use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use vigipastore_core::{Error, KdfParams, PasswordDate, Record, Result, TrackingCheckpoint, Vault};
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
        password_date: None,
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
    let mut phone_edit = example("phone version");
    phone_edit.password = "dummy replacement from phone".into();
    phone.update_record(id, &phone_edit).unwrap();
    let local_phone_record = phone.record(id).unwrap().record;
    let phone_date = Some(PasswordDate::Updated(local_phone_record.modified_at));
    assert_eq!(local_phone_record.password_date, phone_date);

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
    assert_eq!(selected.record.as_ref().unwrap().password_date, phone_date);
    let desktop = conflict
        .iter()
        .find(|version| version.change.0 == admin)
        .unwrap();
    let desktop_record = desktop.record.as_ref().unwrap();
    assert_eq!(
        desktop_record.saved_password_date(),
        Some(PasswordDate::TrackedSince(desktop_record.created_at))
    );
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
    for vault in [&fixture.source, &phone] {
        let resolved = vault.record(id).unwrap().record;
        assert_eq!(resolved.password, phone_edit.password);
        assert_eq!(resolved.password_date, phone_date);
    }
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

#[test]
fn revoked_prefix_is_staged_until_the_signed_cutoff_is_proved() {
    let mut fixture = Fixture::new();
    let package = fixture.prepare();
    let checkpoint = Checkpoint::default();
    fixture.enable_mac(checkpoint.clone()).unwrap();
    let group = fixture.group().clone();
    let peer = fixture.phone.peer().id;
    let other_keys = vigipastore_pairing::DeviceKeys::generate().unwrap();
    let next = fixture
        .membership
        .propose_grant(
            Grant {
                peer: other_keys.peer(),
                name: "Second phone".into(),
                transcript_hash: [9; 32],
            },
            fixture.administrator.keys().signing(),
        )
        .unwrap();
    fixture.source.sync_membership(&next).unwrap();

    let path = fixture.directory.path().join("removed-phone.sqlite");
    let (stage, _) = vigipastore_core::PreparedRestore::prepare_first_transfer(
        &path, &package, &group, PASSWORD,
    )
    .unwrap();
    let mut removed = stage.publish_first_transfer().unwrap().open().unwrap();
    removed
        .enable_local_tracking(&group, fixture.phone, Box::new(Checkpoint::default()))
        .unwrap();
    let first_id = removed.create_record(&example("admitted first")).unwrap();
    let second_id = removed.create_record(&example("admitted second")).unwrap();
    let first = removed.sync_entry(peer, 1).unwrap();
    let second = removed.sync_entry(peer, 2).unwrap();
    fixture
        .source
        .sync_receive(&[first.clone(), second.clone()])
        .unwrap();

    let target = fixture.directory.path().join("remaining-phone.sqlite");
    let late_package = vigipastore_pairing::bootstrap_with_membership(&package, &next)
        .unwrap()
        .unwrap();
    let (stage, _) = vigipastore_core::PreparedRestore::prepare_first_transfer(
        &target,
        &late_package,
        &group,
        PASSWORD,
    )
    .unwrap();
    let mut other = stage.publish_first_transfer().unwrap().open().unwrap();
    other
        .enable_local_tracking(&group, other_keys, Box::new(Checkpoint::default()))
        .unwrap();
    let revocation = fixture.source.sync_revoke(&next, peer).unwrap();
    assert_eq!(revocation.revocation(peer).unwrap().cutoff_counter, 2);
    assert_eq!(
        fixture.source.sync_current_membership().unwrap().tip(),
        revocation.tip()
    );
    other.sync_membership(&revocation).unwrap();
    other
        .sync_stage_revoked(peer, 1, std::slice::from_ref(&first))
        .unwrap();
    assert_eq!(other.sync_revoked_offset(peer).unwrap(), 1);
    assert!(other.sync_receive(std::slice::from_ref(&first)).is_err());
    assert!(matches!(other.record(first_id), Err(Error::NotFound)));
    assert!(!other
        .sync_cursors()
        .unwrap()
        .iter()
        .any(|cursor| cursor.origin == peer));

    other
        .sync_stage_revoked(peer, 2, std::slice::from_ref(&second))
        .unwrap();
    assert_eq!(other.sync_receive(&[first, second]).unwrap(), 2);
    assert_eq!(
        other.record(first_id).unwrap().record.title,
        "admitted first"
    );
    assert_eq!(
        other.record(second_id).unwrap().record.title,
        "admitted second"
    );
    assert!(!other.sync_status().unwrap().recovery_required);

    let replacement = vigipastore_pairing::DeviceKeys::generate().unwrap();
    let repaired = revocation
        .propose_grant(
            Grant {
                peer: replacement.peer(),
                name: "Replacement phone".into(),
                transcript_hash: [12; 32],
            },
            fixture.administrator.keys().signing(),
        )
        .unwrap();
    fixture.source.sync_membership(&repaired).unwrap();
    let current = fixture.source.first_transfer_package().unwrap();
    let destination = fixture.directory.path().join("replacement.sqlite");
    let (stage, _) = vigipastore_core::PreparedRestore::prepare_first_transfer(
        &destination,
        &current,
        &group,
        PASSWORD,
    )
    .unwrap();
    let mut replacement_vault = stage.publish_first_transfer().unwrap().open().unwrap();
    replacement_vault
        .enable_local_tracking(&group, replacement, Box::new(Checkpoint::default()))
        .unwrap();
    assert_eq!(
        replacement_vault.record(second_id).unwrap().record.title,
        "admitted second"
    );

    let out_of_cutoff = removed
        .create_record(&example("kept on removed phone"))
        .unwrap();
    let forbidden = removed.sync_entry(peer, 3).unwrap();
    assert!(matches!(
        other.sync_receive(&[forbidden]),
        Err(Error::IntegrityFailed)
    ));
    removed.preserve_disconnected_vault();
    assert!(removed.create_record(&example("new edit")).is_err());
    assert_eq!(
        removed.record(out_of_cutoff).unwrap().record.title,
        "kept on removed phone"
    );
}

#[test]
fn a_remaining_device_preserves_excluded_history_across_reopen() {
    let mut fixture = Fixture::new();
    let package = fixture.prepare();
    fixture.enable_mac(Checkpoint::default()).unwrap();
    let group = fixture.group().clone();
    let removed_origin = fixture.phone.peer().id;
    let reader_key = vigipastore_pairing::DeviceKeys::generate().unwrap();
    let membership = fixture
        .membership
        .propose_grant(
            Grant {
                peer: reader_key.peer(),
                name: "Remaining device".into(),
                transcript_hash: [45; 32],
            },
            fixture.administrator.keys().signing(),
        )
        .unwrap();
    fixture.source.sync_membership(&membership).unwrap();

    let old_path = fixture
        .directory
        .path()
        .join("removed-before-cutoff.sqlite");
    let (stage, _) = vigipastore_core::PreparedRestore::prepare_first_transfer(
        &old_path, &package, &group, PASSWORD,
    )
    .unwrap();
    let mut removed = stage.publish_first_transfer().unwrap().open().unwrap();
    removed
        .enable_local_tracking(&group, fixture.phone, Box::new(Checkpoint::default()))
        .unwrap();
    let stale_id = removed
        .create_record(&example("retained in history"))
        .unwrap();
    let stale = removed.sync_entry(removed_origin, 1).unwrap();

    let package = fixture.source.first_transfer_package().unwrap();
    let path = fixture
        .directory
        .path()
        .join("remaining-after-cutoff.sqlite");
    let (stage, _) = vigipastore_core::PreparedRestore::prepare_first_transfer(
        &path, &package, &group, PASSWORD,
    )
    .unwrap();
    let mut reader = stage.publish_first_transfer().unwrap().open().unwrap();
    let checkpoint = Checkpoint::default();
    // DeviceKeys is intentionally non-Clone. Preserve the test identity using
    // the same transfer-state serialization used by the Android platform.
    let grant = membership
        .grants()
        .find(|grant| grant.peer == reader_key.peer())
        .unwrap();
    let phone = vigipastore_pairing::PhoneState {
        keys: reader_key,
        endpoint: "192.168.0.1:44555".parse().unwrap(),
        group: group.clone(),
        grant: grant.clone(),
        verified: true,
        tip: Some(membership.tip()),
    }
    .encode()
    .unwrap();
    let keys = || {
        vigipastore_pairing::PhoneState::decode(&phone)
            .unwrap()
            .keys
    };
    reader
        .enable_local_tracking(&group, keys(), Box::new(checkpoint.clone()))
        .unwrap();
    assert_eq!(
        reader.sync_receive(std::slice::from_ref(&stale)).unwrap(),
        1
    );
    let dependent = example("also excluded");
    reader.update_record(stale_id, &dependent).unwrap();
    let retained_id = reader.create_record(&example("unrelated edit")).unwrap();

    let revocation = fixture
        .source
        .sync_revoke(&membership, removed_origin)
        .unwrap();
    assert_eq!(
        revocation
            .revocation(removed_origin)
            .unwrap()
            .cutoff_counter,
        0
    );
    reader.sync_membership(&revocation).unwrap();
    assert!(matches!(reader.record(stale_id), Err(Error::NotFound)));
    assert!(reader.sync_status().unwrap().recovery_required);
    assert!(matches!(
        reader.export_backup(
            fixture.directory.path().join("needs-recovery.vpgbackup"),
            vigipastore_core::BackupWriteMode::CreateNew,
        ),
        Err(Error::UnresolvedConflicts)
    ));
    assert_eq!(
        reader.record(retained_id).unwrap().record.title,
        "unrelated edit"
    );

    reader.lock();
    reader.unlock(PASSWORD).unwrap();
    reader
        .enable_local_tracking(&group, keys(), Box::new(checkpoint))
        .unwrap();
    assert!(reader.sync_status().unwrap().recovery_required);
    assert!(matches!(reader.record(stale_id), Err(Error::NotFound)));
    let db = rusqlite::Connection::open(path).unwrap();
    let kept: i64 = db
        .query_row(
            "SELECT count(*) FROM vault_local_changes WHERE entry=?1",
            [&stale],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(kept, 1);
}

#[test]
fn disconnected_archive_retains_history_and_import_checks_staleness_and_retries() {
    use vigipastore_core::{ArchiveSelection, ArchiveStatus, DisconnectedArchive};

    let mut fixture = Fixture::new();
    let package = fixture.prepare();
    let group = fixture.group().clone();
    fixture.enable_mac(Checkpoint::default()).unwrap();
    let source_id = fixture.record;
    let origin = fixture.phone.peer();
    let checkpoint = Checkpoint::default();
    let old = fixture.directory.path().join("old.sqlite");
    let (stage, _) =
        vigipastore_core::PreparedRestore::prepare_first_transfer(&old, &package, &group, PASSWORD)
            .unwrap();
    let mut removed = stage.publish_first_transfer().unwrap().open().unwrap();
    removed
        .enable_local_tracking(&group, fixture.phone, Box::new(checkpoint.clone()))
        .unwrap();
    let wal = rusqlite::Connection::open(&old).unwrap();
    let mode: String = wal
        .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    removed
        .update_record(source_id, &example("retired phone edit"))
        .unwrap();
    let earlier = checkpoint.load().unwrap().unwrap();
    let deleted = removed.create_record(&example("retired deletion")).unwrap();
    removed.delete_record(deleted).unwrap();
    removed.preserve_disconnected_vault();
    assert!(
        fixture
            .directory
            .path()
            .join("old.sqlite-wal")
            .metadata()
            .unwrap()
            .len()
            > 32
    );

    let archive_path = fixture.directory.path().join("archive.sqlite");
    let frozen = removed
        .create_disconnected_archive(&archive_path, &group, origin, &checkpoint)
        .unwrap();
    removed
        .verify_disconnected_archive(&archive_path, &group, origin, &frozen)
        .unwrap();
    let mut wrong = frozen.clone();
    *wrong.last_mut().unwrap() ^= 1;
    assert!(matches!(
        removed.verify_disconnected_archive(&archive_path, &group, origin, &wrong),
        Err(Error::IntegrityFailed)
    ));
    assert!(matches!(
        DisconnectedArchive::open(&archive_path, PASSWORD, &group, origin, &wrong),
        Err(Error::IntegrityFailed)
    ));
    assert!(matches!(
        DisconnectedArchive::open(&archive_path, PASSWORD, &group, origin, &earlier),
        Err(Error::IntegrityFailed)
    ));
    let wrong_identity = vigipastore_pairing::PeerIdentity {
        tls_spki: [0; 32],
        ..origin
    };
    assert!(matches!(
        DisconnectedArchive::open(&archive_path, PASSWORD, &group, wrong_identity, &frozen),
        Err(Error::IntegrityFailed)
    ));
    let archive =
        DisconnectedArchive::open(&archive_path, PASSWORD, &group, origin, &frozen).unwrap();
    fixture
        .source
        .sync_revoke(&fixture.membership, origin.id)
        .unwrap();
    let comparison = fixture
        .source
        .compare_disconnected_archive(&archive)
        .unwrap();
    let archived = comparison.iter().find(|r| r.id == source_id).unwrap();
    assert_eq!(archived.status, ArchiveStatus::Different);
    assert_eq!(
        archive
            .version(source_id, archived.versions[0].change)
            .unwrap()
            .unwrap()
            .title,
        "retired phone edit"
    );
    let tombstone = comparison.iter().find(|r| r.id == deleted).unwrap();
    assert_eq!(tombstone.status, ArchiveStatus::OnlyInArchive);
    assert!(tombstone.versions[0].deleted);
    let mut selection = ArchiveSelection {
        id: source_id,
        change: archived.versions[0].change,
        token: archived.token,
    };
    fixture
        .source
        .update_record(source_id, &example("new active copy"))
        .unwrap();
    assert!(matches!(
        fixture
            .source
            .import_disconnected_versions(&archive, &[selection]),
        Err(Error::ConflictChanged)
    ));
    selection.token = fixture
        .source
        .compare_disconnected_archive(&archive)
        .unwrap()
        .iter()
        .find(|r| r.id == source_id)
        .unwrap()
        .token;
    let [copy] = fixture
        .source
        .import_disconnected_versions(&archive, &[selection])
        .unwrap()
        .try_into()
        .unwrap();
    assert_ne!(copy, source_id);
    assert_eq!(
        fixture.source.record(copy).unwrap().record.title,
        "retired phone edit"
    );
    assert_eq!(
        fixture
            .source
            .import_disconnected_versions(&archive, &[selection])
            .unwrap(),
        vec![copy]
    );
    fixture.source.delete_record(copy).unwrap();
    assert_eq!(
        fixture
            .source
            .import_disconnected_versions(&archive, &[selection])
            .unwrap(),
        vec![copy]
    );
    assert!(matches!(fixture.source.record(copy), Err(Error::NotFound)));
    archive.cancellation_token().cancel();
    assert!(matches!(
        archive.version(source_id, selection.change),
        Err(Error::Cancelled)
    ));
}

#[test]
fn recovery_keeps_conflict_heads_and_atomically_signs_selected_versions_on_the_new_peer() {
    use vigipastore_core::{ArchiveSelection, ArchiveStatus, DisconnectedArchive};
    use vigipastore_pairing::inspect_change;

    let mut fixture = Fixture::new();
    let match_id = fixture.source.create_record(&example("unchanged")).unwrap();
    let delete_id = fixture
        .source
        .create_record(&example("will be deleted"))
        .unwrap();
    let package = fixture.prepare();
    let group = fixture.group().clone();
    fixture.enable_mac(Checkpoint::default()).unwrap();
    let id = fixture.record;
    let old_origin = fixture.phone.peer();
    let admin = fixture.administrator.keys().peer().id;
    let old_checkpoint = Checkpoint::default();
    let (stage, _) = vigipastore_core::PreparedRestore::prepare_first_transfer(
        fixture.directory.path().join("removed.sqlite"),
        &package,
        &group,
        PASSWORD,
    )
    .unwrap();
    let mut removed = stage.publish_first_transfer().unwrap().open().unwrap();
    removed
        .enable_local_tracking(&group, fixture.phone, Box::new(old_checkpoint.clone()))
        .unwrap();
    removed
        .update_record(id, &example("old phone version"))
        .unwrap();
    fixture
        .source
        .update_record(id, &example("Mac version"))
        .unwrap();
    removed
        .sync_receive(&[fixture.source.sync_entry(admin, 4).unwrap()])
        .unwrap();
    fixture
        .source
        .sync_receive(&[removed.sync_entry(old_origin.id, 1).unwrap()])
        .unwrap();
    removed.preserve_disconnected_vault();
    let archive_path = fixture.directory.path().join("preserved.sqlite");
    let mark = removed
        .create_disconnected_archive(&archive_path, &group, old_origin, &old_checkpoint)
        .unwrap();
    let archive =
        DisconnectedArchive::open(archive_path, PASSWORD, &group, old_origin, &mark).unwrap();

    let revoke = fixture
        .source
        .sync_revoke(&fixture.membership, old_origin.id)
        .unwrap();
    let unresolved = fixture
        .source
        .compare_disconnected_archive(&archive)
        .unwrap();
    let entry = unresolved.iter().find(|row| row.id == id).unwrap();
    assert_eq!(entry.status, ArchiveStatus::CurrentUnresolved);
    let mut titles: Vec<_> = entry
        .versions
        .iter()
        .map(|version| version.title.as_deref().unwrap())
        .collect();
    titles.sort_unstable();
    assert_eq!(titles, ["Mac version", "old phone version"]);

    let heads: Vec<_> = fixture
        .source
        .sync_conflict(id)
        .unwrap()
        .iter()
        .map(|version| version.change)
        .collect();
    fixture.source.sync_resolve(id, &heads, (admin, 4)).unwrap();
    fixture.source.delete_record(delete_id).unwrap();
    let fresh = DeviceKeys::generate().unwrap();
    let new_origin = fresh.peer().id;
    let granted = revoke
        .propose_grant(
            Grant {
                peer: fresh.peer(),
                name: "rejoined phone".into(),
                transcript_hash: [13; 32],
            },
            fixture.administrator.keys().signing(),
        )
        .unwrap();
    fixture.source.sync_membership(&granted).unwrap();
    let package = fixture.source.first_transfer_package().unwrap();
    let (stage, _) = vigipastore_core::PreparedRestore::prepare_first_transfer(
        fixture.directory.path().join("fresh.sqlite"),
        &package,
        &group,
        PASSWORD,
    )
    .unwrap();
    let mut active = stage.publish_first_transfer().unwrap().open().unwrap();
    active
        .enable_local_tracking(&group, fresh, Box::new(Checkpoint::default()))
        .unwrap();
    let comparisons = active.compare_disconnected_archive(&archive).unwrap();
    assert_eq!(
        comparisons
            .iter()
            .find(|r| r.id == match_id)
            .unwrap()
            .status,
        ArchiveStatus::Matching
    );
    assert_eq!(
        comparisons
            .iter()
            .find(|r| r.id == delete_id)
            .unwrap()
            .status,
        ArchiveStatus::CurrentDeleted
    );
    let entry = comparisons.iter().find(|row| row.id == id).unwrap();
    assert_eq!(entry.status, ArchiveStatus::Different);
    let first = ArchiveSelection {
        id,
        change: entry.versions[0].change,
        token: entry.token,
    };
    let mut second = ArchiveSelection {
        id,
        change: entry.versions[1].change,
        token: [0; 32],
    };
    assert!(matches!(
        active.import_disconnected_versions(&archive, &[first, second]),
        Err(Error::ConflictChanged)
    ));
    assert_eq!(active.records().unwrap().len(), 2);
    assert_eq!(active.sync_status().unwrap().pending, 0);

    second.token = entry.token;
    let fresh_ids = active
        .import_disconnected_versions(&archive, &[first, second])
        .unwrap();
    assert_ne!(fresh_ids[0], id);
    assert_ne!(fresh_ids[1], id);
    assert_ne!(fresh_ids[0], fresh_ids[1]);
    for (index, &fresh_id) in fresh_ids.iter().enumerate() {
        let counter = index as u64 + 1;
        let bytes = active.sync_entry(new_origin, counter).unwrap();
        let signed = inspect_change(&bytes).unwrap();
        assert_eq!(signed.id, (new_origin, counter));
        assert_eq!(signed.record.id, fresh_id);
        assert!(signed.parents.is_empty());
        assert_eq!(
            active.record(fresh_id).unwrap().record.title,
            entry.versions[index].title.as_deref().unwrap()
        );
    }
    assert_eq!(active.record(id).unwrap().record.title, "Mac version");
}
