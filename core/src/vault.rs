pub use crate::storage::CancellationToken;
use crate::{
    storage::{self, Snapshot, Storage, TABLES},
    tracking::{self, LocalTracking, VerifiedHistory},
    Error, KdfParams, LockedVault, PasswordDate, Record, Result, UnlockedVault,
    WeakPasswordFinding,
};
use std::path::Path;
use zeroize::Zeroizing;

#[path = "vault_sync.rs"]
mod sync;
pub use sync::{ConflictVersion, SyncStatus};

#[path = "disconnected_archive.rs"]
mod disconnected_archive;
pub use disconnected_archive::{
    ArchiveComparison, ArchiveSelection, ArchiveStatus, ArchiveVersion, DisconnectedArchive,
};

/// Owns an encrypted SQLite connection and, only while unlocked, derived keys.
/// No plaintext records or master password are retained by this object.
pub struct Vault {
    storage: Storage,
    session: Option<UnlockedVault>,
    envelope: Option<LockedVault>,
    read_only: bool,
    tracking: Option<LocalTracking>,
}

#[derive(Debug)]
pub struct StoredRecord {
    pub id: [u8; 16],
    pub record: Record,
}

/// Record metadata safe to return from a password reuse report.
pub struct PasswordReuseEntry {
    pub id: [u8; 16],
    pub title: String,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Vault([REDACTED])")
    }
}

fn record_time() -> Result<u64> {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::ClockUnavailable)?
        .as_millis();
    u64::try_from(millis)
        .ok()
        .filter(|millis| *millis <= crate::format::MAX_TIMESTAMP_MS)
        .ok_or(Error::ClockUnavailable)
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
            read_only: false,
            tracking: None,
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
            read_only: false,
            tracking: None,
        })
    }

    /// Read the stored vault identity without unlocking. Treat it as unauthenticated.
    pub fn inspect_vault_id(path: impl AsRef<Path>) -> Result<[u8; 16]> {
        let storage = Storage::connect_read_only(path.as_ref())?;
        let op = storage.operation()?;
        let tx = storage.begin(&op, false)?;
        Ok(storage::snapshot(&tx, &op)?.envelope.header().vault_id())
    }

    /// Read the identity and password-envelope binding for a local unlock lookup.
    /// Both values are untrusted until an authenticated unlock completes.
    pub fn inspect_device_unlock(path: impl AsRef<Path>) -> Result<([u8; 16], [u8; 32])> {
        let storage = Storage::connect_read_only(path.as_ref())?;
        let op = storage.operation()?;
        let tx = storage.begin(&op, false)?;
        let envelope = storage::snapshot(&tx, &op)?.envelope;
        Ok((
            envelope.header().vault_id(),
            envelope.device_unlock_binding(),
        ))
    }

    pub(crate) fn open_authenticated_transfer(
        path: &Path,
        session: UnlockedVault,
        expected_envelope: &LockedVault,
        expected_bootstrap_tag: &[u8; 32],
    ) -> Result<Self> {
        let storage = Storage::connect(path, true)?;
        let envelope = {
            let op = storage.operation()?;
            let tx = storage.begin(&op, false)?;
            let snapshot = storage::snapshot(&tx, &op)?;
            check_envelope(expected_envelope, &snapshot.envelope)?;
            if !snapshot
                .bootstrap
                .is_some_and(|(_, tag)| &tag == expected_bootstrap_tag)
            {
                return Err(Error::IntegrityFailed);
            }
            session.verify_bootstrap(&snapshot)?;
            session
                .verify_records_checked(&snapshot.inventory, &snapshot.rows, &mut || op.check())?;
            snapshot.envelope
        };
        Ok(Self {
            storage,
            session: Some(session),
            envelope: Some(envelope),
            read_only: true,
            tracking: None,
        })
    }

    /// Unlock authenticates the complete set; failure also locks an already
    /// unlocked object so stale keys cannot be used after a failed re-unlock.
    pub fn unlock(&mut self, password: &[u8]) -> Result<()> {
        self.unlock_from_envelope(|envelope| envelope.unlock(password))
    }

    /// Derive an envelope-scoped credential after verifying the current password.
    /// Callers must hold it only in protected local storage or zeroizing memory.
    pub fn device_unlock_credential(
        &self,
        password: &[u8],
    ) -> Result<([u8; 32], Zeroizing<[u8; 32]>)> {
        let envelope = self.authenticated_envelope()?;
        Ok((
            envelope.device_unlock_binding(),
            envelope.verify_device_unlock_credential(password)?,
        ))
    }

    /// Authenticate the stored envelope and verify the same snapshot as password unlock.
    pub fn unlock_with_device_credential(
        &mut self,
        binding: &[u8; 32],
        credential: &[u8; 32],
    ) -> Result<()> {
        self.unlock_from_envelope(|envelope| {
            envelope.unlock_with_device_credential(binding, credential)
        })
    }

    fn unlock_from_envelope(
        &mut self,
        authenticate: impl FnOnce(&LockedVault) -> Result<UnlockedVault>,
    ) -> Result<()> {
        self.lock();
        // Do not count password derivation in the five-second SQLite/record
        // validation deadline; the KDF has its own separately bounded policy.
        let snapshot = {
            let op = self.storage.operation()?;
            let tx = self.storage.begin(&op, false)?;
            storage::snapshot(&tx, &op)?
        };
        let session = authenticate(&snapshot.envelope)?;
        let op = self.storage.operation()?;
        // Re-read after KDF under a fresh transaction, to detect concurrent
        // changes and bind the session to the exact authenticated envelope.
        let tx = self.storage.begin(&op, false)?;
        let current = storage::snapshot(&tx, &op)?;
        check_envelope(&snapshot.envelope, &current.envelope)?;
        session.verify_bootstrap(&current)?;
        session.verify_records_checked(&current.inventory, &current.rows, &mut || op.check())?;
        op.check()?;
        drop(tx);
        self.session = Some(session);
        self.read_only = current.bootstrap.is_some();
        self.envelope = Some(current.envelope);
        Ok(())
    }

    /// The authenticated encrypted envelope is available only while unlocked.
    pub fn authenticated_envelope(&self) -> Result<&LockedVault> {
        self.envelope.as_ref().ok_or(Error::Locked)
    }

    /// Replace the password envelope of an unlocked standalone vault.
    /// The record key, ciphertext, and vault format stay the same.
    pub fn change_master_password(&mut self, current: &[u8], new: &[u8]) -> Result<()> {
        self.change_master_password_with_commit_guard(current, new, |_| Ok(()))
    }

    /// Obtain a platform transaction guard after verifying the current vault.
    /// The guard is returned after commit so the caller can publish its session
    /// state under the same guard. The callback must not re-enter this vault.
    pub fn change_master_password_with_commit_guard<G>(
        &mut self,
        current: &[u8],
        new: &[u8],
        guard_commit: impl FnOnce(&LockedVault) -> Result<G>,
    ) -> Result<G> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        if self.has_transfer_history() {
            return Err(Error::UnsupportedFormat);
        }
        // Derive the new envelope outside the transaction and SQLite deadline.
        // Recheck the snapshot under the write lock before replacing it.
        let replacement = self.authenticated_envelope()?.rewrap(current, new)?;
        let _tracking = self.storage.lock_tracking()?;
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, true)?;
        let snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        if snapshot.bootstrap.is_some() {
            return Err(Error::UnsupportedFormat);
        }
        session.verify_records_checked(&snapshot.inventory, &snapshot.rows, &mut || op.check())?;
        tx.execute(
            "UPDATE vault_header SET header=?1,wrapped_key=?2 WHERE singleton=1",
            (
                replacement.header().as_bytes().as_slice(),
                replacement.wrapped_key().as_slice(),
            ),
        )
        .map_err(|e| op.sql_error(e))?;
        let guard = guard_commit(&snapshot.envelope)?;
        tx.commit(&op)?;
        self.envelope = Some(replacement);
        Ok(guard)
    }

    /// Use the current standalone envelope while excluding a concurrent
    /// password change or another first-time pairing setup.
    pub fn with_standalone_pairing_envelope<T>(
        &self,
        action: impl FnOnce(&LockedVault) -> T,
    ) -> Result<T> {
        if self.has_transfer_history() {
            return Err(Error::UnsupportedFormat);
        }
        let _tracking = self.storage.lock_tracking()?;
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, false)?;
        let snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        if snapshot.bootstrap.is_some() {
            return Err(Error::UnsupportedFormat);
        }
        drop(tx);
        Ok(action(&snapshot.envelope))
    }

    pub fn lock(&mut self) {
        self.session = None;
        self.envelope = None;
        self.read_only = false;
        self.tracking = None;
    }
    /// Freeze the current local copy after the platform verifies and records
    /// removal. No encrypted rows or pending history are discarded.
    pub fn preserve_disconnected_vault(&mut self) {
        self.read_only = true;
    }

    pub fn is_locked(&self) -> bool {
        self.session.is_none()
    }
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }
    /// Whether the unlocked vault has the shared history from a first transfer.
    pub fn has_transfer_history(&self) -> bool {
        self.read_only || self.tracking.is_some()
    }

    pub fn tracking_blocked(&self) -> bool {
        self.tracking.is_some() && self.read_only
    }

    /// Detect an old standalone copy when protected history survived but the
    /// device identity is unavailable. A checkpoint for a different vault
    /// does not affect a standalone vault.
    pub fn guard_missing_tracking_identity(
        &mut self,
        checkpoint: &dyn crate::TrackingCheckpoint,
    ) -> Result<()> {
        let vault_id = self.authenticated_envelope()?.header().vault_id();
        self.read_only = true;
        let _tracking_lock = self.storage.lock_tracking()?;
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, false)?;
        let snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        if snapshot.bootstrap.is_some() || tracking::checkpoint_matches_vault(checkpoint, vault_id)?
        {
            return Err(Error::IntegrityFailed);
        }
        self.read_only = false;
        Ok(())
    }

    /// Verify the paired device and history before allowing this session to edit.
    pub fn enable_local_tracking(
        &mut self,
        group: &vigipastore_pairing::Group,
        keys: vigipastore_pairing::DeviceKeys,
        checkpoint: Box<dyn crate::TrackingCheckpoint>,
    ) -> Result<()> {
        if self.authenticated_envelope()?.header().vault_id() != group.vault {
            return Err(Error::IntegrityFailed);
        }
        let had_transfer = self.has_transfer_history();
        self.read_only = true;
        let tracking = LocalTracking::new(group, keys, checkpoint);
        let _tracking_lock = self.storage.lock_tracking()?;
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, true)?;
        let mut snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        if snapshot.bootstrap.is_none() {
            // A matched device-local checkpoint rules out an older standalone
            // copy of this vault. A v2 vault without one may still be paired.
            if had_transfer || tracking.has_checkpoint()? {
                return Err(Error::IntegrityFailed);
            }
            self.read_only = false;
            return Ok(());
        }
        self.session
            .as_ref()
            .ok_or(Error::Locked)?
            .verify_inventory(&snapshot.inventory, &snapshot.rows, &mut || op.check())?;
        snapshot.rows.clear();
        let package = storage::read_bootstrap(&tx, &op)?;
        let verified = tracking.verify(&tx, &op, &snapshot, &package)?;
        if !snapshot.tracking {
            tx.execute_batch(storage::LOCAL_CHANGES)
                .map_err(|error| op.sql_error(error))?;
        }
        if !snapshot.sync {
            tx.execute_batch(storage::SYNC_RECEIPTS)
                .map_err(|error| op.sql_error(error))?;
        }
        if !snapshot.revocation_stage {
            tx.execute_batch(storage::REVOCATION_STAGE)
                .map_err(|error| op.sql_error(error))?;
        }
        tx.commit(&op)?;
        if verified.needs_checkpoint {
            tracking.save(&verified)?;
        }
        self.tracking = Some(tracking);
        self.read_only = false;
        Ok(())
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

    pub fn reused_password_groups(&self) -> Result<Vec<Vec<PasswordReuseEntry>>> {
        let mut records = self.records()?;
        let operation = self.storage.operation()?;
        records.retain(|row| !row.record.password.is_empty());
        records.sort_unstable_by(|left, right| left.record.password.cmp(&right.record.password));

        let mut groups = Vec::new();
        for matching in
            records.chunk_by(|left, right| left.record.password == right.record.password)
        {
            operation.check()?;
            if matching.len() < 2 {
                continue;
            }
            let mut group: Vec<_> = matching
                .iter()
                .map(|row| PasswordReuseEntry {
                    id: row.id,
                    title: row.record.title.clone(),
                })
                .collect();
            group.sort_unstable_by(|left, right| {
                (&left.title, left.id).cmp(&(&right.title, right.id))
            });
            groups.push(group);
        }
        // Never expose the internal order of the compared password values.
        groups.sort_unstable_by(|left, right| {
            (&left[0].title, left[0].id).cmp(&(&right[0].title, right[0].id))
        });
        operation.check()?;
        Ok(groups)
    }

    /// Inspect the current unlocked vault and return only findings and record metadata.
    pub fn weak_password_findings(&self) -> Result<Vec<WeakPasswordFinding>> {
        let records = self.records()?;
        let operation = self.storage.operation()?;
        let mut findings = Vec::new();
        for row in records {
            operation.check()?;
            let reasons: Vec<_> = crate::password_health::reasons(&row.record.password).collect();
            if !reasons.is_empty() {
                findings.push(WeakPasswordFinding {
                    id: row.id,
                    title: row.record.title.clone(),
                    reasons,
                });
            }
        }
        findings
            .sort_unstable_by(|left, right| (&left.title, left.id).cmp(&(&right.title, right.id)));
        operation.check()?;
        Ok(findings)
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
        self.export_backup_with_durability(path, mode).map(|_| ())
    }

    /// Export a backup and report whether publication durability was confirmed.
    /// A false result means the backup was published but durability was uncertain.
    pub fn export_backup_with_durability(
        &self,
        path: impl AsRef<Path>,
        mode: crate::BackupWriteMode,
    ) -> Result<bool> {
        self.export_backup_checked(path.as_ref(), mode, &mut || Ok(()))
    }

    fn export_backup_checked(
        &self,
        path: &Path,
        mode: crate::BackupWriteMode,
        check: &mut impl FnMut() -> Result<()>,
    ) -> Result<bool> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        let _tracking_lock = self
            .tracking
            .as_ref()
            .map(|_| self.storage.lock_tracking())
            .transpose()?;
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, false)?;
        let snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        if snapshot.tracking {
            let tracking = self.tracking.as_ref().ok_or(Error::IntegrityFailed)?;
            session.verify_inventory(&snapshot.inventory, &snapshot.rows, &mut || op.check())?;
            let package = storage::read_bootstrap(&tx, &op)?;
            let history = tracking.verify(&tx, &op, &snapshot, &package)?;
            if history.conflicts().next().is_some() || history.history.has_quarantine() {
                return Err(Error::UnresolvedConflicts);
            }
        }
        let mut check = || {
            op.check()?;
            check()
        };
        let bytes = crate::backup::encode(&snapshot, session, &mut check)?;
        drop(snapshot);
        drop(tx);
        let stage = crate::backup::Stage::new(path)?;
        stage.write(&bytes, &mut check)?;
        check()?;
        stage.publish_with_durability(mode)
    }

    /// Check a fully recovered backup against the current vault snapshot.
    /// An upgrade must repeat this check inside its write transaction.
    pub fn matches_upgrade_backup(&self, backup: &crate::RecoveredVault) -> Result<bool> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, false)?;
        let snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        session.verify_records_checked(&snapshot.inventory, &snapshot.rows, &mut || op.check())?;
        op.check()?;
        Ok(same_backup(&snapshot, &backup.snapshot))
    }

    /// Upgrade a backed-up vault and its signed first-transfer history together.
    /// Until signed editing is available, upgraded vaults permit reads and backup.
    pub fn upgrade_for_transfer(
        &mut self,
        backup: &crate::RecoveredVault,
        administrator: &vigipastore_pairing::AdministratorState,
    ) -> Result<()> {
        self.prepare_transfer_from_verified_backup(
            &backup.snapshot.envelope,
            &backup.snapshot.inventory,
            administrator.membership(),
            administrator.keys(),
            &mut || Ok(()),
        )
        .map(|_| ())
    }

    /// Create, reopen and verify a new portable backup using the unlocked session,
    /// then upgrade only if the verified backup still matches the live vault.
    pub fn backup_and_prepare_transfer(
        &mut self,
        path: impl AsRef<Path>,
        membership: &vigipastore_pairing::Membership,
        keys: &vigipastore_pairing::DeviceKeys,
        mut check: impl FnMut() -> Result<()>,
    ) -> Result<Vec<u8>> {
        if self.read_only {
            return Err(Error::UnsupportedFormat);
        }
        let envelope = self.authenticated_envelope()?;
        if membership.grants().next().is_none()
            || membership.group().administrator != keys.peer()
            || membership.group().vault != envelope.header().vault_id()
            || membership.envelope_hash()
                != vigipastore_pairing::envelope_hash(
                    envelope.header().as_bytes(),
                    envelope.wrapped_key(),
                )
        {
            return Err(Error::IntegrityFailed);
        }
        let path = path.as_ref();
        if !self.export_backup_checked(path, crate::BackupWriteMode::CreateNew, &mut check)? {
            return Err(Error::Io);
        }
        let verified = crate::backup::verify_backup_with_session(
            path,
            self.authenticated_envelope()?,
            self.session.as_ref().ok_or(Error::Locked)?,
            &mut check,
        )?;
        let Snapshot {
            envelope,
            inventory,
            ..
        } = verified;
        self.prepare_transfer_from_verified_backup(
            &envelope, &inventory, membership, keys, &mut check,
        )
    }

    fn prepare_transfer_from_verified_backup(
        &mut self,
        backup_envelope: &LockedVault,
        backup_inventory: &crate::Inventory,
        membership: &vigipastore_pairing::Membership,
        keys: &vigipastore_pairing::DeviceKeys,
        check: &mut impl FnMut() -> Result<()>,
    ) -> Result<Vec<u8>> {
        if self.read_only {
            return Err(Error::UnsupportedFormat);
        }
        use vigipastore_pairing::{encode_bootstrap, SeedChain, SeedRow};
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        let op = self.storage.operation()?;
        let tx = self
            .storage
            .begin_with(&op, rusqlite::TransactionBehavior::Exclusive)?;
        let snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        if snapshot.bootstrap.is_some() {
            return Err(Error::UnsupportedFormat);
        }
        check_envelope(backup_envelope, &snapshot.envelope)?;
        if snapshot.inventory.manifest() != backup_inventory.manifest()
            || snapshot.inventory.tag() != backup_inventory.tag()
        {
            return Err(Error::IntegrityFailed);
        }
        let mut check = || {
            op.check()?;
            check()
        };
        session.verify_records_checked(&snapshot.inventory, &snapshot.rows, &mut check)?;
        let header = snapshot.envelope.header();
        if membership.group().vault != header.vault_id() {
            return Err(Error::IntegrityFailed);
        }
        let mut chain = SeedChain::new(membership.group());
        let changes = snapshot
            .rows
            .iter()
            .map(|row| {
                check()?;
                chain
                    .sign(
                        SeedRow {
                            id: row.id,
                            nonce: row.nonce,
                            ciphertext: &row.ciphertext,
                        },
                        keys.signing(),
                    )
                    .map_err(|_| Error::ResourceLimit)
            })
            .collect::<Result<Vec<_>>>()?;
        let package = encode_bootstrap(
            membership,
            header.as_bytes(),
            snapshot.envelope.wrapped_key(),
            &changes,
        )
        .map_err(|_| Error::ResourceLimit)?;
        write_bootstrap(&tx, &op, session, &snapshot.inventory, &package, &mut check)?;
        check()?;
        tx.commit(&op)?;
        self.read_only = true;
        Ok(package)
    }

    /// Read the immutable package from an unlocked, authenticated upgraded vault.
    pub fn first_transfer_package(&self) -> Result<Vec<u8>> {
        let _tracking_lock = self
            .tracking
            .as_ref()
            .map(|_| self.storage.lock_tracking())
            .transpose()?;
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, false)?;
        let mut snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        if snapshot.bootstrap.is_none() {
            return Err(Error::UnsupportedFormat);
        }
        self.session
            .as_ref()
            .ok_or(Error::Locked)?
            .verify_inventory(&snapshot.inventory, &snapshot.rows, &mut || op.check())?;
        snapshot.rows.clear();
        let package = storage::read_bootstrap(&tx, &op)?;
        if !snapshot.tracking {
            if self.tracking.is_some() {
                return Err(Error::IntegrityFailed);
            }
            return Ok(package);
        }
        let tracking = self
            .tracking
            .as_ref()
            .filter(|tracking| !self.read_only && tracking.is_administrator())
            .ok_or(Error::Locked)?;
        let verified = tracking.verify(&tx, &op, &snapshot, &package)?;
        if verified.needs_checkpoint {
            tracking.save(&verified)?;
        }
        let bootstrap = vigipastore_pairing::decode_bootstrap(&package, &tracking.group)
            .map_err(|_| Error::IntegrityFailed)?;
        if verified.conflicts().next().is_some() || verified.history.has_quarantine() {
            return Err(Error::UnresolvedConflicts);
        }
        let mut appended = Vec::new();
        storage::visit_local_changes(&tx, &op, |_, entry| {
            if entry[0] == tracking::MEMBERSHIP_EXTENSION {
                return Ok(());
            }
            appended.try_reserve(1).map_err(|_| Error::ResourceLimit)?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(entry.len())
                .map_err(|_| Error::ResourceLimit)?;
            bytes.extend_from_slice(entry);
            appended.push(bytes);
            Ok(())
        })?;
        let mut entries = bootstrap.changes;
        entries
            .try_reserve_exact(appended.len())
            .map_err(|_| Error::ResourceLimit)?;
        entries.extend(appended.iter().map(Vec::as_slice));
        vigipastore_pairing::encode_bootstrap(
            verified.history.membership(),
            &bootstrap.header,
            &bootstrap.wrapped_key,
            &entries,
        )
        .map_err(|_| Error::ResourceLimit)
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
        let _tracking_lock = self
            .tracking
            .as_ref()
            .map(|_| self.storage.lock_tracking())
            .transpose()?;
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, true)?;
        let mut snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        let mut history = self.history_for_write(&tx, &op, &mut snapshot)?;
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
                if row.id != source.id
                    && !history.as_ref().is_some_and(|log| log.contains(&row.id))
                    && snapshot
                        .rows
                        .binary_search_by_key(&row.id, |r| r.id)
                        .is_err()
                {
                    created = Some(row);
                    break;
                }
            }
            let row = created.ok_or(Error::EntropyFailed)?;
            mappings.push((source.id, row.id));
            self.write_imported_record(&tx, &op, &mut snapshot.rows, history.as_mut(), row)?;
        }
        self.seal_import(&tx, &op, &snapshot)?;
        tx.commit(&op)?;
        self.checkpoint_after_commit(history);
        Ok(mappings)
    }

    /// Add new records to a standalone vault in one transaction.
    /// The commit guard can reject an expired desktop session before publication.
    pub fn add_records_with_commit_guard<'a, G>(
        &mut self,
        records: impl ExactSizeIterator<Item = &'a Record>,
        guard_commit: impl FnOnce() -> Result<G>,
    ) -> Result<usize> {
        let count = records.len();
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        if self.has_transfer_history() {
            return Err(Error::UnsupportedFormat);
        }
        if count == 0 || count > crate::format::MAX_RECORDS {
            return Err(Error::ResourceLimit);
        }

        let _tracking = self.storage.lock_tracking()?;
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, true)?;
        let mut snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        if snapshot.tracking || snapshot.bootstrap.is_some() {
            return Err(Error::UnsupportedFormat);
        }
        if snapshot.rows.len() + count > crate::format::MAX_RECORDS {
            return Err(Error::ResourceLimit);
        }
        session.verify_records_checked(&snapshot.inventory, &snapshot.rows, &mut || op.check())?;
        snapshot
            .rows
            .try_reserve(count)
            .map_err(|_| Error::ResourceLimit)?;

        let timestamp = record_time()?;
        for record in records {
            let mut record = record.clone();
            record.created_at = timestamp;
            record.modified_at = timestamp;
            record.password_date = None;
            let mut created = None;
            for _ in 0..8 {
                op.check()?;
                let row = session.encrypt_record(&record)?;
                if snapshot
                    .rows
                    .binary_search_by_key(&row.id, |existing| existing.id)
                    .is_err()
                {
                    created = Some(row);
                    break;
                }
            }
            let row = created.ok_or(Error::EntropyFailed)?;
            self.write_imported_record(&tx, &op, &mut snapshot.rows, None, row)?;
        }
        self.seal_import(&tx, &op, &snapshot)?;
        let _guard = guard_commit()?;
        tx.commit(&op)?;
        Ok(count)
    }

    fn write_imported_record(
        &self,
        db: &rusqlite::Connection,
        op: &storage::Operation,
        rows: &mut Vec<crate::EncryptedRecord>,
        history: Option<&mut VerifiedHistory>,
        row: crate::EncryptedRecord,
    ) -> Result<()> {
        let position = rows
            .binary_search_by_key(&row.id, |existing| existing.id)
            .err()
            .ok_or(Error::IntegrityFailed)?;
        rows.try_reserve(1).map_err(|_| Error::ResourceLimit)?;
        db.execute(
            "INSERT INTO vault_records(record_id,nonce,ciphertext) VALUES(?1,?2,?3)",
            (row.id.as_slice(), row.nonce.as_slice(), &row.ciphertext),
        )
        .map_err(|e| op.sql_error(e))?;
        if let Some(log) = history {
            self.tracking
                .as_ref()
                .expect("verified history")
                .write_change(db, op, log, row.id, Some(&row))?;
        }
        rows.insert(position, row);
        Ok(())
    }

    fn seal_import(
        &self,
        db: &rusqlite::Connection,
        op: &storage::Operation,
        snapshot: &Snapshot,
    ) -> Result<()> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        let inventory = session.authenticate_records_checked(&snapshot.rows, &mut || op.check())?;
        storage::write_inventory(db, op, &inventory)?;
        if let Some((base, _)) = snapshot.bootstrap {
            tracking::reseal_bootstrap(db, op, session, &base, &inventory)?;
        }
        Ok(())
    }

    pub(crate) fn write_recovery(path: &Path, snapshot: &Snapshot) -> Result<()> {
        Self::write_recovery_rows(
            path,
            &snapshot.envelope,
            &snapshot.inventory,
            snapshot.rows.iter().map(crate::EncryptedRecord::as_row),
            &mut || Ok(()),
        )
    }

    pub(crate) fn write_recovery_rows<'a>(
        path: &Path,
        envelope: &LockedVault,
        inventory: &crate::Inventory,
        rows: impl Iterator<Item = crate::format::EncryptedRow<'a>>,
        check: &mut impl FnMut() -> Result<()>,
    ) -> Result<()> {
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
                envelope.header().as_bytes().as_slice(),
                envelope.wrapped_key().as_slice(),
            ),
        )
        .map_err(|e| op.sql_error(e))?;
        for (id, nonce, ciphertext) in rows {
            op.check()?;
            check()?;
            tx.execute(
                "INSERT INTO vault_records(record_id,nonce,ciphertext) VALUES(?1,?2,?3)",
                (id.as_slice(), nonce.as_slice(), ciphertext),
            )
            .map_err(|e| op.sql_error(e))?;
        }
        tx.execute(
            "INSERT INTO vault_inventory(singleton,manifest,authentication_tag) VALUES(1,?1,?2)",
            (inventory.manifest(), inventory.tag().as_slice()),
        )
        .map_err(|e| op.sql_error(e))?;
        tx.commit(&op)
    }

    fn check_snapshot(&self, snapshot: &Snapshot) -> Result<()> {
        check_envelope(
            self.envelope.as_ref().ok_or(Error::Locked)?,
            &snapshot.envelope,
        )?;
        self.session
            .as_ref()
            .ok_or(Error::Locked)?
            .verify_bootstrap(snapshot)
    }

    fn history_for_write(
        &self,
        db: &rusqlite::Connection,
        op: &storage::Operation,
        snapshot: &mut Snapshot,
    ) -> Result<Option<VerifiedHistory>> {
        if self.read_only {
            return Err(Error::UnsupportedFormat);
        }
        if snapshot.bootstrap.is_none() {
            return if self.tracking.is_none() {
                Ok(None)
            } else {
                Err(Error::IntegrityFailed)
            };
        }
        let tracking = self
            .tracking
            .as_ref()
            .filter(|_| !self.read_only && snapshot.tracking)
            .ok_or(Error::UnsupportedFormat)?;
        self.session
            .as_ref()
            .ok_or(Error::Locked)?
            .verify_inventory(&snapshot.inventory, &snapshot.rows, &mut || op.check())?;
        snapshot.rows.clear();
        let package = storage::read_bootstrap(db, op)?;
        let verified = tracking.verify(db, op, snapshot, &package)?;
        drop(package);
        if verified.needs_checkpoint {
            tracking.save(&verified)?;
        }
        snapshot.rows = storage::read_records(db, op)?;
        Ok(Some(verified))
    }

    fn checkpoint_after_commit(&mut self, history: Option<VerifiedHistory>) {
        if let Some(history) = history {
            if self
                .tracking
                .as_ref()
                .expect("verified history")
                .save(&history)
                .is_err()
            {
                // The transaction already committed. Preserve that success and
                // suspend further edits until the protected prefix is repaired.
                self.read_only = true;
            }
        }
    }

    fn change(&mut self, change: Change<'_>) -> Result<Option<[u8; 16]>> {
        self.change_with_clock(change, record_time)
    }

    fn change_with_clock(
        &mut self,
        change: Change<'_>,
        clock: impl FnOnce() -> Result<u64>,
    ) -> Result<Option<[u8; 16]>> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        let _tracking_lock = self
            .tracking
            .as_ref()
            .map(|_| self.storage.lock_tracking())
            .transpose()?;
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, true)?;
        let mut snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        let mut history = self.history_for_write(&tx, &op, &mut snapshot)?;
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
                record.password_date = None;
                let mut created = None;
                for _ in 0..8 {
                    op.check()?;
                    let row = session.encrypt_record(&record)?;
                    if history.as_ref().is_some_and(|log| log.contains(&row.id)) {
                        continue;
                    }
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
                let previous = &existing[position];
                if previous.same_content(record) {
                    op.check()?;
                    return Ok(Some(id));
                }
                let mut record = record.clone();
                let now = clock()?;
                if now > crate::format::MAX_TIMESTAMP_MS {
                    return Err(Error::ClockUnavailable);
                }
                record.created_at = previous.created_at;
                record.modified_at = now;
                record.password_date = if record.password.is_empty() {
                    None
                } else if record.password == previous.password {
                    previous.password_date
                } else if previous.password.is_empty() {
                    Some(PasswordDate::TrackedSince(now))
                } else {
                    Some(PasswordDate::Updated(now))
                };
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
        if let Some(log) = &mut history {
            let row = snapshot
                .rows
                .binary_search_by_key(&id, |row| row.id)
                .ok()
                .map(|index| &snapshot.rows[index]);
            self.tracking
                .as_ref()
                .expect("verified history")
                .write_change(&tx, &op, log, id, row)?;
        }
        storage::write_inventory(&tx, &op, &inventory)?;
        if let Some((base, _)) = snapshot.bootstrap {
            tracking::reseal_bootstrap(&tx, &op, session, &base, &inventory)?;
        }
        tx.commit(&op)?;
        self.checkpoint_after_commit(history);
        Ok(Some(id))
    }
}

#[derive(Clone, Copy)]
enum Change<'a> {
    Create(&'a Record),
    Update([u8; 16], &'a Record),
    Delete([u8; 16]),
}
fn same_backup(snapshot: &Snapshot, backup: &Snapshot) -> bool {
    check_envelope(&backup.envelope, &snapshot.envelope).is_ok()
        && snapshot.inventory.manifest() == backup.inventory.manifest()
        && snapshot.inventory.tag() == backup.inventory.tag()
}

pub(crate) fn write_bootstrap(
    db: &rusqlite::Connection,
    op: &storage::Operation,
    session: &UnlockedVault,
    inventory: &crate::Inventory,
    package: &[u8],
    check: &mut impl FnMut() -> Result<()>,
) -> Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    for sql in storage::TRANSFER_TABLES {
        db.execute_batch(sql).map_err(|e| op.sql_error(e))?;
    }
    let mut insert = db
        .prepare("INSERT INTO vault_bootstrap VALUES(?1, ?2)")
        .map_err(|e| op.sql_error(e))?;
    for (index, chunk) in package.chunks(65536).enumerate() {
        op.check()?;
        check()?;
        insert
            .execute((index as i64, chunk))
            .map_err(|e| op.sql_error(e))?;
    }
    let digest = Sha256::digest(package).into();
    let tag = session.seal_bootstrap(inventory, &digest);
    db.execute(
        "INSERT INTO vault_bootstrap_auth VALUES(1, ?1)",
        [tag.as_slice()],
    )
    .map_err(|e| op.sql_error(e))?;
    db.pragma_update(None, "user_version", 3)
        .map_err(|e| op.sql_error(e))?;
    Ok(tag)
}

pub(crate) fn check_envelope(expected: &LockedVault, actual: &LockedVault) -> Result<()> {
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

    #[test]
    fn failed_password_change_commit_keeps_the_previous_envelope() {
        let fixture = Fixture::new();
        let mut vault = fixture.vault();
        let id = vault.create_record(&record("original")).unwrap();
        vault.storage.db.commit_hook(Some(|| true)).unwrap();
        assert!(vault
            .change_master_password(b"test password", b"replacement password")
            .is_err());
        vault.storage.db.commit_hook(None::<fn() -> bool>).unwrap();
        assert_eq!(vault.record(id).unwrap().record.title, "original");
        drop(vault);
        let mut reopened = Vault::open(fixture.0.join("vault.sqlite")).unwrap();
        assert!(matches!(
            reopened.unlock(b"replacement password"),
            Err(Error::UnlockFailed)
        ));
        reopened.unlock(b"test password").unwrap();
        assert_eq!(reopened.record(id).unwrap().record.title, "original");
    }

    #[test]
    fn cancelling_password_change_before_commit_rolls_back_the_header_write() {
        let fixture = Fixture::new();
        let mut vault = fixture.vault();
        assert!(matches!(
            vault.change_master_password_with_commit_guard(
                b"test password",
                b"new password",
                |_| Err::<(), _>(Error::Cancelled)
            ),
            Err(Error::Cancelled)
        ));
        vault.unlock(b"test password").unwrap();
        vault.preserve_disconnected_vault();
        assert!(matches!(
            vault.change_master_password(b"test password", b"new password"),
            Err(Error::UnsupportedFormat)
        ));
    }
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
            password_date: None,
            login: String::new(),
            notes: String::new(),
            password: String::new(),
            tags: vec![],
            title: title.into(),
            website: String::new(),
        }
    }

    #[test]
    fn password_reuse_groups_exact_nonempty_matches_and_reflects_edits() {
        let fixture = Fixture::new();
        let mut vault = fixture.vault();
        let mut add = |title: &str, password: &str| {
            let mut input = record(title);
            input.password = password.into();
            vault.create_record(&input).unwrap()
        };
        let second = add("Photo library", "demo-a");
        let first = add("Personal email", "demo-a");
        let third = add("Bookstore", "demo-z");
        let fourth = add("Travel rewards", "demo-z");
        add("Different case", "DEMO-A");
        add("Leading space", " demo-a");
        add("Trailing space", "demo-a ");
        add("Empty one", "");
        add("Empty two", "");

        let group_ids = |vault: &Vault| {
            vault
                .reused_password_groups()
                .unwrap()
                .into_iter()
                .map(|group| group.into_iter().map(|row| row.id).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            group_ids(&vault),
            vec![vec![third, fourth], vec![first, second]]
        );

        let mut edited = record("Personal email");
        edited.password = "replacement".into();
        vault.update_record(first, &edited).unwrap();
        assert_eq!(group_ids(&vault), vec![vec![third, fourth]]);

        vault.lock();
        assert!(matches!(vault.reused_password_groups(), Err(Error::Locked)));
    }

    #[test]
    fn password_dates_follow_exact_changes_and_clear_when_the_password_is_removed() {
        let fixture = Fixture::new();
        let mut vault = fixture.vault();
        let mut input = record("login with no password");
        input.password_date = Some(PasswordDate::Updated(9));
        let id = vault
            .change_with_clock(Change::Create(&input), || Ok(10))
            .unwrap()
            .unwrap();
        assert_eq!(vault.record(id).unwrap().record.saved_password_date(), None);
        input.password = "case sensitive".into();
        vault
            .change_with_clock(Change::Update(id, &input), || Ok(20))
            .unwrap();
        assert_eq!(
            vault.record(id).unwrap().record.password_date,
            Some(PasswordDate::TrackedSince(20))
        );
        input.title = "renamed".into();
        vault
            .change_with_clock(Change::Update(id, &input), || Ok(30))
            .unwrap();
        assert_eq!(
            vault.record(id).unwrap().record.password_date,
            Some(PasswordDate::TrackedSince(20))
        );
        vault
            .change_with_clock(Change::Update(id, &input), || {
                panic!("same content changed its date")
            })
            .unwrap();
        input.password = "Case sensitive".into();
        vault.storage.db.commit_hook(Some(|| true)).unwrap();
        assert!(vault
            .change_with_clock(Change::Update(id, &input), || Ok(39))
            .is_err());
        vault.storage.db.commit_hook(None::<fn() -> bool>).unwrap();
        let unchanged = vault.record(id).unwrap().record;
        assert_eq!(unchanged.password, "case sensitive");
        assert_eq!(
            unchanged.password_date,
            Some(PasswordDate::TrackedSince(20))
        );
        vault
            .change_with_clock(Change::Update(id, &input), || Ok(40))
            .unwrap();
        assert_eq!(
            vault.record(id).unwrap().record.password_date,
            Some(PasswordDate::Updated(40))
        );
        input.password.clear();
        vault
            .change_with_clock(Change::Update(id, &input), || Ok(50))
            .unwrap();
        assert_eq!(vault.record(id).unwrap().record.password_date, None);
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
