pub use crate::storage::CancellationToken;
use crate::{
    storage::{self, Snapshot, Storage, TABLES},
    Error, KdfParams, LockedVault, Record, Result, UnlockedVault,
};
use std::path::Path;

/// Owns an encrypted SQLite connection and, only while unlocked, derived keys.
/// No plaintext records or master password are retained by this object.
pub struct Vault {
    storage: Storage,
    session: Option<UnlockedVault>,
    envelope: Option<LockedVault>,
}

#[derive(Debug)]
pub struct StoredRecord {
    pub id: [u8; 16],
    pub record: Record,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Vault([REDACTED])")
    }
}

impl Vault {
    pub fn create(path: impl AsRef<Path>, password: &[u8], params: KdfParams) -> Result<Self> {
        // Validate password/KDF and generate secrets before creating any file.
        // create_new below remains the authority against concurrent creators.
        if std::fs::symlink_metadata(path.as_ref()).is_ok() {
            return Err(Error::AlreadyExists);
        }
        let (envelope, session) = LockedVault::create(password, params)?;
        let inventory = session.authenticate_records(&[])?;
        let path = Storage::reserve(path.as_ref())?;
        let storage = Storage::connect(&path, false)?;
        let op = storage.operation()?;
        let tx = storage.begin(&op, true)?;
        for sql in TABLES {
            tx.execute_batch(sql).map_err(|e| op.sql_error(e))?;
        }
        tx.pragma_update(None, "user_version", 2)
            .map_err(|e| op.sql_error(e))?;
        tx.execute(
            "INSERT INTO vault_header(singleton,header,wrapped_key) VALUES(1,?1,?2)",
            (
                envelope.header().as_bytes().as_slice(),
                envelope.wrapped_key().as_slice(),
            ),
        )
        .map_err(|e| op.sql_error(e))?;
        tx.execute(
            "INSERT INTO vault_inventory(singleton,manifest,authentication_tag) VALUES(1,?1,?2)",
            (inventory.manifest(), inventory.tag().as_slice()),
        )
        .map_err(|e| op.sql_error(e))?;
        tx.commit(&op)?;
        Ok(Self {
            storage,
            session: Some(session),
            envelope: Some(envelope),
        })
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let storage = Storage::connect(path.as_ref(), true)?;
        {
            let op = storage.operation()?;
            let tx = storage.begin(&op, false)?;
            storage::snapshot(&tx, &op)?;
        }
        Ok(Self {
            storage,
            session: None,
            envelope: None,
        })
    }

    /// Unlock authenticates the complete set; failure also locks an already
    /// unlocked object so stale keys cannot be used after a failed re-unlock.
    pub fn unlock(&mut self, password: &[u8]) -> Result<()> {
        self.lock();
        // Do not count password derivation in the five-second SQLite/record
        // validation deadline; the KDF has its own separately bounded policy.
        let snapshot = {
            let op = self.storage.operation()?;
            let tx = self.storage.begin(&op, false)?;
            storage::snapshot(&tx, &op)?
        };
        let session = snapshot.envelope.unlock(password)?;
        let op = self.storage.operation()?;
        // Re-read after KDF under a fresh transaction, to detect concurrent
        // changes and bind the session to the exact authenticated envelope.
        let tx = self.storage.begin(&op, false)?;
        let current = storage::snapshot(&tx, &op)?;
        check_envelope(&snapshot.envelope, &current.envelope)?;
        session.open_records_checked(&current.inventory, &current.rows, &mut || op.check())?;
        op.check()?;
        drop(tx);
        self.session = Some(session);
        self.envelope = Some(current.envelope);
        Ok(())
    }

    /// The authenticated encrypted envelope is available only while unlocked.
    pub fn authenticated_envelope(&self) -> Result<&LockedVault> {
        self.envelope.as_ref().ok_or(Error::Locked)
    }

    pub fn lock(&mut self) {
        self.session = None;
        self.envelope = None;
    }
    pub fn is_locked(&self) -> bool {
        self.session.is_none()
    }
    pub fn cancellation_token(&self) -> CancellationToken {
        self.storage.token()
    }

    pub fn records(&self) -> Result<Vec<StoredRecord>> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, false)?;
        let snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        let records =
            session
                .open_records_checked(&snapshot.inventory, &snapshot.rows, &mut || op.check())?;
        let mut output = Vec::new();
        output
            .try_reserve_exact(records.len())
            .map_err(|_| Error::ResourceLimit)?;
        for (row, record) in snapshot.rows.into_iter().zip(records) {
            output.push(StoredRecord { id: row.id, record });
        }
        op.check()?;
        Ok(output)
    }

    pub fn record(&self, id: [u8; 16]) -> Result<StoredRecord> {
        self.records()?
            .into_iter()
            .find(|r| r.id == id)
            .ok_or(Error::NotFound)
    }

    /// Case-insensitive substring search over title, login, website, notes and
    /// tags. Password values are deliberately excluded. An empty query lists all.
    pub fn search(&self, query: &str) -> Result<Vec<StoredRecord>> {
        if self.is_locked() {
            return Err(Error::Locked);
        }
        if query.len() > 1024 {
            return Err(Error::ResourceLimit);
        }
        let query = zeroize::Zeroizing::new(query.to_lowercase());
        let records = self.records()?;
        let op = self.storage.operation()?;
        let mut output = Vec::new();
        output
            .try_reserve_exact(records.len())
            .map_err(|_| Error::ResourceLimit)?;
        for r in records {
            op.check()?;
            if [
                &r.record.title,
                &r.record.login,
                &r.record.website,
                &r.record.notes,
            ]
            .into_iter()
            .chain(r.record.tags.iter())
            .any(|text| zeroize::Zeroizing::new(text.to_lowercase()).contains(query.as_str()))
            {
                output.push(r);
            }
        }
        op.check()?;
        Ok(output)
    }

    pub fn create_record(&mut self, record: &Record) -> Result<[u8; 16]> {
        self.change(Change::Create(record))?
            .ok_or(Error::InvalidFormat)
    }
    pub fn update_record(&mut self, id: [u8; 16], record: &Record) -> Result<()> {
        self.change(Change::Update(id, record)).map(|_| ())
    }
    pub fn delete_record(&mut self, id: [u8; 16]) -> Result<()> {
        self.change(Change::Delete(id)).map(|_| ())
    }

    /// Export a consistent, fully authenticated logical snapshot.
    pub fn export_backup(
        &self,
        path: impl AsRef<Path>,
        mode: crate::BackupWriteMode,
    ) -> Result<()> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, false)?;
        let snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        let bytes = crate::backup::encode(&snapshot, session, &mut || op.check())?;
        drop(tx);
        let stage = crate::backup::Stage::new(path.as_ref())?;
        stage.write(&bytes, &mut || op.check())?;
        op.check()?;
        stage.publish(mode)
    }

    /// Explicitly import selected recovery records as new records with fresh IDs
    /// and target-vault encryption. One transaction covers the whole selection.
    pub fn import_records(
        &mut self,
        recovered: &crate::RecoveredVault,
        selected: &[[u8; 16]],
    ) -> Result<Vec<([u8; 16], [u8; 16])>> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        if selected.len() > crate::format::MAX_RECORDS {
            return Err(Error::ResourceLimit);
        }
        let mut ids = Vec::new();
        ids.try_reserve_exact(selected.len())
            .map_err(|_| Error::ResourceLimit)?;
        ids.extend_from_slice(selected);
        ids.sort_unstable();
        if ids.windows(2).any(|p| p[0] == p[1]) {
            return Err(Error::InvalidFormat);
        }
        let records = recovered.records()?;
        for id in &ids {
            if records.binary_search_by_key(id, |r| r.id).is_err() {
                return Err(Error::NotFound);
            }
        }
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, true)?;
        let mut snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        session.open_records_checked(&snapshot.inventory, &snapshot.rows, &mut || op.check())?;
        if snapshot.rows.len() + ids.len() > crate::format::MAX_RECORDS {
            return Err(Error::ResourceLimit);
        }
        snapshot
            .rows
            .try_reserve_exact(ids.len())
            .map_err(|_| Error::ResourceLimit)?;
        let mut mappings = Vec::new();
        mappings
            .try_reserve_exact(ids.len())
            .map_err(|_| Error::ResourceLimit)?;
        for source in records {
            op.check()?;
            if ids.binary_search(&source.id).is_err() {
                continue;
            }
            let mut created = None;
            for _ in 0..8 {
                let row = session.encrypt_record(&source.record)?;
                if row.id != source.id {
                    if let Err(position) = snapshot.rows.binary_search_by_key(&row.id, |r| r.id) {
                        created = Some((position, row));
                        break;
                    }
                }
            }
            let (position, row) = created.ok_or(Error::EntropyFailed)?;
            tx.execute(
                "INSERT INTO vault_records(record_id,nonce,ciphertext) VALUES(?1,?2,?3)",
                (row.id.as_slice(), row.nonce.as_slice(), &row.ciphertext),
            )
            .map_err(|e| op.sql_error(e))?;
            mappings.push((source.id, row.id));
            snapshot.rows.insert(position, row);
        }
        let inventory = session.authenticate_records_checked(&snapshot.rows, &mut || op.check())?;
        storage::write_inventory(&tx, &op, &inventory)?;
        tx.commit(&op)?;
        Ok(mappings)
    }

    pub(crate) fn write_recovery(path: &Path, snapshot: &Snapshot) -> Result<()> {
        let path = Storage::reserve(path)?;
        let storage = Storage::connect(&path, false)?;
        let op = storage.operation()?;
        let tx = storage.begin(&op, true)?;
        for sql in TABLES {
            tx.execute_batch(sql).map_err(|e| op.sql_error(e))?;
        }
        tx.pragma_update(None, "user_version", 2)
            .map_err(|e| op.sql_error(e))?;
        tx.execute(
            "INSERT INTO vault_header(singleton,header,wrapped_key) VALUES(1,?1,?2)",
            (
                snapshot.envelope.header().as_bytes().as_slice(),
                snapshot.envelope.wrapped_key().as_slice(),
            ),
        )
        .map_err(|e| op.sql_error(e))?;
        for row in &snapshot.rows {
            op.check()?;
            tx.execute(
                "INSERT INTO vault_records(record_id,nonce,ciphertext) VALUES(?1,?2,?3)",
                (row.id.as_slice(), row.nonce.as_slice(), &row.ciphertext),
            )
            .map_err(|e| op.sql_error(e))?;
        }
        tx.execute(
            "INSERT INTO vault_inventory(singleton,manifest,authentication_tag) VALUES(1,?1,?2)",
            (
                snapshot.inventory.manifest(),
                snapshot.inventory.tag().as_slice(),
            ),
        )
        .map_err(|e| op.sql_error(e))?;
        tx.commit(&op)
    }

    fn check_snapshot(&self, snapshot: &Snapshot) -> Result<()> {
        check_envelope(
            self.envelope.as_ref().ok_or(Error::Locked)?,
            &snapshot.envelope,
        )
    }

    fn change(&mut self, change: Change<'_>) -> Result<Option<[u8; 16]>> {
        self.change_with_clock(change, || {
            let millis = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Error::ClockUnavailable)?
                .as_millis();
            u64::try_from(millis).map_err(|_| Error::ClockUnavailable)
        })
    }

    fn change_with_clock(
        &mut self,
        change: Change<'_>,
        clock: impl FnOnce() -> Result<u64>,
    ) -> Result<Option<[u8; 16]>> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, true)?;
        let mut snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        // Verify all old records before signing a replacement inventory. Never
        // bless an externally tampered row or regenerate a missing inventory.
        let existing =
            session
                .open_records_checked(&snapshot.inventory, &snapshot.rows, &mut || op.check())?;
        let id = match change {
            Change::Create(record) => {
                let mut record = record.clone();
                let now = clock()?;
                if now > crate::format::MAX_TIMESTAMP_MS {
                    return Err(Error::ClockUnavailable);
                }
                record.created_at = now;
                record.modified_at = now;
                let mut created = None;
                for _ in 0..8 {
                    op.check()?;
                    let row = session.encrypt_record(&record)?;
                    if let Err(position) = snapshot.rows.binary_search_by_key(&row.id, |r| r.id) {
                        created = Some((position, row));
                        break;
                    }
                }
                let (position, row) = created.ok_or(Error::EntropyFailed)?;
                let id = row.id;
                snapshot
                    .rows
                    .try_reserve(1)
                    .map_err(|_| Error::ResourceLimit)?;
                snapshot.rows.insert(position, row);
                id
            }
            Change::Update(id, record) => {
                let position = snapshot
                    .rows
                    .binary_search_by_key(&id, |r| r.id)
                    .map_err(|_| Error::NotFound)?;
                if existing[position].same_content(record) {
                    op.check()?;
                    return Ok(Some(id));
                }
                let mut record = record.clone();
                let now = clock()?;
                if now > crate::format::MAX_TIMESTAMP_MS {
                    return Err(Error::ClockUnavailable);
                }
                record.created_at = existing[position].created_at;
                record.modified_at = now;
                snapshot.rows[position] = session.encrypt_record_with_id(id, &record)?;
                id
            }
            Change::Delete(id) => {
                let position = snapshot
                    .rows
                    .binary_search_by_key(&id, |r| r.id)
                    .map_err(|_| Error::NotFound)?;
                snapshot.rows.remove(position);
                id
            }
        };
        op.check()?;
        let inventory = session.authenticate_records_checked(&snapshot.rows, &mut || op.check())?;
        op.check()?;
        match change {
            Change::Create(_) => {
                let row = &snapshot.rows[snapshot
                    .rows
                    .binary_search_by_key(&id, |r| r.id)
                    .expect("created row")];
                tx.execute(
                    "INSERT INTO vault_records(record_id,nonce,ciphertext) VALUES(?1,?2,?3)",
                    (row.id.as_slice(), row.nonce.as_slice(), &row.ciphertext),
                )
                .map_err(|e| op.sql_error(e))?;
            }
            Change::Update(_, _) => {
                let row = &snapshot.rows[snapshot
                    .rows
                    .binary_search_by_key(&id, |r| r.id)
                    .expect("updated row")];
                if tx
                    .execute(
                        "UPDATE vault_records SET nonce=?1,ciphertext=?2 WHERE record_id=?3",
                        (row.nonce.as_slice(), &row.ciphertext, row.id.as_slice()),
                    )
                    .map_err(|e| op.sql_error(e))?
                    != 1
                {
                    return Err(Error::InvalidFormat);
                }
            }
            Change::Delete(_) => {
                if tx
                    .execute(
                        "DELETE FROM vault_records WHERE record_id=?1",
                        [id.as_slice()],
                    )
                    .map_err(|e| op.sql_error(e))?
                    != 1
                {
                    return Err(Error::InvalidFormat);
                }
            }
        }
        storage::write_inventory(&tx, &op, &inventory)?;
        tx.commit(&op)?;
        Ok(Some(id))
    }
}

#[derive(Clone, Copy)]
enum Change<'a> {
    Create(&'a Record),
    Update([u8; 16], &'a Record),
    Delete([u8; 16]),
}
fn check_envelope(expected: &LockedVault, actual: &LockedVault) -> Result<()> {
    if expected.header().as_bytes() != actual.header().as_bytes()
        || expected.wrapped_key() != actual.wrapped_key()
    {
        return Err(Error::IntegrityFailed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            let mut bytes = [0u8; 16];
            getrandom::getrandom(&mut bytes).unwrap();
            let dir = std::env::temp_dir().join(format!("vigipastore-vault-unit-{:x?}", bytes));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
        fn vault(&self) -> Vault {
            Vault::create(
                self.0.join("vault.sqlite"),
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
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn record(title: &str) -> Record {
        Record {
            created_at: 1700000000000,
            modified_at: 1700000000123,
            login: String::new(),
            notes: String::new(),
            password: String::new(),
            tags: vec![],
            title: title.into(),
            website: String::new(),
        }
    }

    #[test]
    fn dates_are_assigned_by_core_and_only_changed_content_updates_modified() {
        let f = Fixture::new();
        let mut v = f.vault();
        let mut input = record("original");
        input.created_at = 1;
        input.modified_at = 2;
        let id = v
            .change_with_clock(Change::Create(&input), || Ok(1700000000000))
            .unwrap()
            .unwrap();
        let stored = v.record(id).unwrap().record;
        assert_eq!(
            (stored.created_at, stored.modified_at),
            (1700000000000, 1700000000000)
        );
        let before = std::fs::read(f.0.join("vault.sqlite")).unwrap();
        // Neither metadata supplied by a caller nor a no-op save can forge dates.
        input.created_at = u64::MAX;
        input.modified_at = u64::MAX;
        v.storage.db.commit_hook(Some(|| true)).unwrap();
        v.change_with_clock(Change::Update(id, &input), || {
            panic!("no-op requested the clock")
        })
        .unwrap();
        v.storage.db.commit_hook(None::<fn() -> bool>).unwrap();
        assert_eq!(std::fs::read(f.0.join("vault.sqlite")).unwrap(), before);
        input.title = "changed".into();
        v.change_with_clock(Change::Update(id, &input), || Ok(1700000000123))
            .unwrap();
        let stored = v.record(id).unwrap().record;
        assert_eq!(
            (stored.created_at, stored.modified_at),
            (1700000000000, 1700000000123)
        );
        v.lock();
        v.unlock(b"test password").unwrap();
        assert_eq!(v.record(id).unwrap().record.modified_at, 1700000000123);
    }

    #[test]
    fn failed_edits_and_unavailable_clock_preserve_record_and_dates() {
        let f = Fixture::new();
        let mut v = f.vault();
        let id = v
            .change_with_clock(Change::Create(&record("original")), || Ok(1700000000000))
            .unwrap()
            .unwrap();
        let before = std::fs::read(f.0.join("vault.sqlite")).unwrap();
        v.storage.db.commit_hook(Some(|| true)).unwrap();
        assert!(v
            .change_with_clock(Change::Update(id, &record("failed")), || Ok(1700000001000))
            .is_err());
        v.storage.db.commit_hook(None::<fn() -> bool>).unwrap();
        assert_eq!(std::fs::read(f.0.join("vault.sqlite")).unwrap(), before);
        assert!(matches!(
            v.change_with_clock(Change::Update(id, &record("failed")), || Err(
                Error::ClockUnavailable
            )),
            Err(Error::ClockUnavailable)
        ));
        assert!(matches!(
            v.change_with_clock(Change::Create(&record("failed")), || Ok(253402300800000)),
            Err(Error::ClockUnavailable)
        ));
        assert_eq!(std::fs::read(f.0.join("vault.sqlite")).unwrap(), before);
        assert_eq!(v.record(id).unwrap().record.modified_at, 1700000000000);
    }

    #[test]
    fn dates_reflect_device_clock_adjustments_without_becoming_sync_revisions() {
        let f = Fixture::new();
        let mut v = f.vault();
        let id = v
            .change_with_clock(Change::Create(&record("original")), || Ok(1700000001000))
            .unwrap()
            .unwrap();
        v.change_with_clock(Change::Update(id, &record("clock moved backwards")), || {
            Ok(1700000000000)
        })
        .unwrap();
        let stored = v.record(id).unwrap().record;
        assert_eq!(
            (stored.created_at, stored.modified_at),
            (1700000001000, 1700000000000)
        );
    }

    #[test]
    fn failure_between_record_write_and_inventory_write_rolls_back_both() {
        let fixture = Fixture::new();
        let mut v = fixture.vault();
        let id = v.create_record(&record("original")).unwrap();
        v.storage
            .db
            .authorizer(Some(|context: AuthContext<'_>| match context.action {
                AuthAction::Update {
                    table_name: "vault_inventory",
                    ..
                } => Authorization::Deny,
                _ => Authorization::Allow,
            }))
            .unwrap();
        assert!(v.update_record(id, &record("failed edit")).is_err());
        v.storage
            .db
            .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
            .unwrap();
        assert_eq!(v.record(id).unwrap().record.title, "original");
        v.update_record(id, &record("retry")).unwrap();
        assert_eq!(v.record(id).unwrap().record.title, "retry");
    }

    #[test]
    fn cancellation_after_sql_writes_rolls_back_and_allows_retry() {
        let fixture = Fixture::new();
        let mut v = fixture.vault();
        let id = v.create_record(&record("original")).unwrap();
        let token = v.cancellation_token();
        let cancel = token.clone();
        v.storage
            .db
            .authorizer(Some(move |context: AuthContext<'_>| {
                if matches!(
                    context.action,
                    AuthAction::Update {
                        table_name: "vault_inventory",
                        ..
                    }
                ) {
                    cancel.cancel();
                }
                Authorization::Allow
            }))
            .unwrap();
        assert!(matches!(
            v.update_record(id, &record("cancelled edit")),
            Err(Error::Cancelled)
        ));
        v.storage
            .db
            .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
            .unwrap();
        token.reset();
        assert_eq!(v.record(id).unwrap().record.title, "original");
        v.update_record(id, &record("retry")).unwrap();
    }

    #[test]
    fn failed_commit_preserves_previous_committed_record_inventory_pair() {
        let fixture = Fixture::new();
        let mut v = fixture.vault();
        let id = v.create_record(&record("original")).unwrap();
        v.storage.db.commit_hook(Some(|| true)).unwrap();
        assert!(v.update_record(id, &record("rejected commit")).is_err());
        v.storage.db.commit_hook(None::<fn() -> bool>).unwrap();
        assert_eq!(v.record(id).unwrap().record.title, "original");
    }

    #[test]
    fn selected_import_inventory_failure_and_commit_failure_roll_back_entire_batch() {
        let fixture = Fixture::new();
        let mut source = fixture.vault();
        let first = source.create_record(&record("one")).unwrap();
        let second = source.create_record(&record("two")).unwrap();
        let backup = fixture.0.join("backup");
        source
            .export_backup(&backup, crate::BackupWriteMode::CreateNew)
            .unwrap();
        let recovered = crate::RecoveredVault::open(&backup, b"test password").unwrap();
        let mut target = Vault::create(
            fixture.0.join("target"),
            b"other password",
            KdfParams {
                memory_kib: 19456,
                iterations: 2,
                parallelism: 1,
            },
        )
        .unwrap();
        let original = target.create_record(&record("original")).unwrap();
        target
            .storage
            .db
            .authorizer(Some(|context: AuthContext<'_>| match context.action {
                AuthAction::Update {
                    table_name: "vault_inventory",
                    ..
                } => Authorization::Deny,
                _ => Authorization::Allow,
            }))
            .unwrap();
        assert!(target.import_records(&recovered, &[first, second]).is_err());
        target
            .storage
            .db
            .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
            .unwrap();
        assert_eq!(target.records().unwrap().len(), 1);
        assert_eq!(target.record(original).unwrap().record.title, "original");
        target.storage.db.commit_hook(Some(|| true)).unwrap();
        assert!(target.import_records(&recovered, &[first, second]).is_err());
        target.storage.db.commit_hook(None::<fn() -> bool>).unwrap();
        assert_eq!(target.records().unwrap().len(), 1);
        let token = target.cancellation_token();
        let cancel = token.clone();
        target
            .storage
            .db
            .authorizer(Some(move |context: AuthContext<'_>| {
                if matches!(
                    context.action,
                    AuthAction::Update {
                        table_name: "vault_inventory",
                        ..
                    }
                ) {
                    cancel.cancel();
                }
                Authorization::Allow
            }))
            .unwrap();
        assert!(matches!(
            target.import_records(&recovered, &[first, second]),
            Err(Error::Cancelled)
        ));
        target
            .storage
            .db
            .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
            .unwrap();
        token.reset();
        assert_eq!(target.records().unwrap().len(), 1);
        assert_eq!(
            target
                .import_records(&recovered, &[first, second])
                .unwrap()
                .len(),
            2
        );
        assert_eq!(target.records().unwrap().len(), 3);
    }

    #[test]
    fn sqlite_page_cap_failure_preserves_the_previous_record_and_inventory() {
        let fixture = Fixture::new();
        let mut v = fixture.vault();
        let id = v.create_record(&record("original")).unwrap();
        let pages: i64 = v
            .storage
            .db
            .pragma_query_value(None, "page_count", |r| r.get(0))
            .unwrap();
        v.storage
            .db
            .pragma_update(None, "max_page_count", pages)
            .unwrap();
        let mut large = record("replacement");
        large.notes = "x".repeat(100_000);
        assert!(matches!(v.update_record(id, &large), Err(Error::Io)));
        assert_eq!(v.record(id).unwrap().record.title, "original");
    }
}
