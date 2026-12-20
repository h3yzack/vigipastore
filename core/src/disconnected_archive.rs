use super::{check_envelope, storage, tracking, Snapshot, Vault, VerifiedHistory};
use crate::{
    backup::Stage, BackupWriteMode, CancellationToken, Error, LockedVault, Record, Result,
    TrackingCheckpoint, UnlockedVault,
};
use rusqlite::{
    backup::{Backup, StepResult},
    Connection,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs::OpenOptions, path::Path};
use vigipastore_pairing::{inspect_change, ChangeId, Group, PeerIdentity};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveStatus {
    Matching,
    Different,
    CurrentDeleted,
    CurrentUnresolved,
    OnlyInArchive,
}

pub struct ArchiveVersion {
    pub change: ChangeId,
    pub deleted: bool,
    pub title: Option<String>,
}

pub struct ArchiveComparison {
    pub id: [u8; 16],
    pub status: ArchiveStatus,
    pub token: [u8; 32],
    pub versions: Vec<ArchiveVersion>,
}

#[derive(Clone, Copy)]
pub struct ArchiveSelection {
    pub id: [u8; 16],
    pub change: ChangeId,
    pub token: [u8; 32],
}

/// A verified, read-only copy. The archive can decrypt its own records but
/// cannot sign changes or become an active sync endpoint.
pub struct DisconnectedArchive {
    storage: storage::Storage,
    session: UnlockedVault,
    envelope: LockedVault,
    group: Group,
    origin: PeerIdentity,
    checkpoint: Vec<u8>,
    identity: [u8; 32],
}

impl DisconnectedArchive {
    pub fn open(
        path: impl AsRef<Path>,
        password: &[u8],
        group: &Group,
        origin: PeerIdentity,
        checkpoint: &[u8],
    ) -> Result<Self> {
        let storage = storage::Storage::connect_read_only(path.as_ref())?;
        let envelope = {
            let op = storage.operation()?;
            let tx = storage.begin(&op, false)?;
            storage::snapshot(&tx, &op)?.envelope
        };
        let session = envelope.unlock(password)?;
        let mut identity = Sha256::new();
        identity.update(b"VigiPastore disconnected archive v1");
        identity.update(checkpoint);
        let archive = Self {
            storage,
            session,
            envelope,
            group: group.clone(),
            origin,
            checkpoint: checkpoint.to_vec(),
            identity: identity.finalize().into(),
        };
        archive.with_history(|_| Ok(()))?;
        Ok(archive)
    }

    pub fn cancellation_token(&self) -> CancellationToken {
        self.storage.token()
    }

    /// Load the explicitly selected version. A tombstone has no plaintext.
    pub fn version(&self, id: [u8; 16], change: ChangeId) -> Result<Option<Record>> {
        self.with_history(|archived| {
            if !archived.history.archive_heads(&id).contains(&change) {
                return Err(Error::NotFound);
            }
            archived.record(id, change)
        })
    }

    fn with_history<T>(
        &self,
        use_history: impl FnOnce(&ArchiveHistory<'_>) -> Result<T>,
    ) -> Result<T> {
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, false)?;
        let snapshot = storage::snapshot(&tx, &op)?;
        check_envelope(&self.envelope, &snapshot.envelope)?;
        let package = storage::read_bootstrap(&tx, &op)?;
        let history = archive_history(
            &tx,
            &op,
            &snapshot,
            &package,
            &self.session,
            &self.group,
            self.origin,
            &self.checkpoint,
        )?;
        if history.needs_checkpoint {
            return Err(Error::IntegrityFailed);
        }
        drop(snapshot);
        let result = use_history(&ArchiveHistory {
            db: &tx,
            op: &op,
            package: &package,
            session: &self.session,
            history,
        })?;
        op.check()?;
        Ok(result)
    }

    fn verify_target(&self, vault: &Vault, history: &VerifiedHistory) -> Result<[u8; 16]> {
        let tracking = vault.tracking.as_ref().ok_or(Error::UnsupportedFormat)?;
        let membership = history.history.membership();
        let origin = tracking.origin();
        if tracking.group != self.group
            || membership.revocation(self.origin.id).is_none()
            || membership.revocation(origin).is_some()
        {
            return Err(Error::IntegrityFailed);
        }
        Ok(origin)
    }

    fn comparison_token(
        &self,
        current: &VerifiedHistory,
        target: [u8; 16],
        id: [u8; 16],
    ) -> [u8; 32] {
        let mut token = Sha256::new();
        token.update(b"VigiPastore archive comparison v1");
        token.update(self.identity);
        token.update(target);
        token.update(id);
        for &(origin, counter) in current.history.heads(&id) {
            token.update(
                current
                    .history
                    .known_hash(origin, counter)
                    .expect("verified head"),
            );
        }
        token.finalize().into()
    }
}

struct ArchiveHistory<'a> {
    db: &'a Connection,
    op: &'a storage::Operation,
    package: &'a [u8],
    session: &'a UnlockedVault,
    history: VerifiedHistory,
}

impl ArchiveHistory<'_> {
    fn record(&self, id: [u8; 16], change: ChangeId) -> Result<Option<Record>> {
        let entry = self.history.entry(self.db, self.op, self.package, change)?;
        let record = inspect_change(&entry)
            .map_err(|_| Error::IntegrityFailed)?
            .record;
        if record.id != id {
            return Err(Error::IntegrityFailed);
        }
        record
            .payload
            .map(|(nonce, ciphertext)| self.session.open_row((&id, &nonce, ciphertext)))
            .transpose()
    }
}

impl Vault {
    /// Publish a separate SQLite snapshot only after verifying its encrypted
    /// projection and signed history against the protected source checkpoint.
    /// The caller must keep the returned exact checkpoint in protected storage.
    pub fn create_disconnected_archive(
        &self,
        path: impl AsRef<Path>,
        group: &Group,
        origin: PeerIdentity,
        checkpoint: &dyn TrackingCheckpoint,
    ) -> Result<Vec<u8>> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        if !self.read_only {
            return Err(Error::UnsupportedFormat);
        }

        let stage = Stage::new(path.as_ref())?;
        let _lock = self.storage.lock_tracking()?;
        let saved = checkpoint.load()?.ok_or(Error::IntegrityFailed)?;
        let exact = {
            let op = self.storage.operation()?;
            let tx = self.storage.begin(&op, false)?;
            let snapshot = storage::snapshot(&tx, &op)?;
            self.check_snapshot(&snapshot)?;
            let package = storage::read_bootstrap(&tx, &op)?;
            let verified = archive_history(
                &tx, &op, &snapshot, &package, session, group, origin, &saved,
            )?;
            let exact = verified.checkpoint();
            drop(verified);
            drop(package);
            drop(snapshot);
            let path = storage::Storage::reserve(&stage.file)?;
            let mut destination = storage::Storage::connect(&path, false)?;
            let backup =
                Backup::new(&tx, &mut destination.db).map_err(|error| op.sql_error(error))?;
            loop {
                op.check()?;
                match backup.step(256).map_err(|error| op.sql_error(error))? {
                    StepResult::Done => break,
                    StepResult::More => (),
                    _ => return Err(Error::Busy),
                }
            }
            drop(backup);
            let mode: String = destination
                .db
                .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
                .map_err(|error| op.sql_error(error))?;
            if mode != "delete" {
                return Err(Error::Io);
            }
            exact
        };
        self.verify_disconnected_archive(&stage.file, group, origin, &exact)?;
        // Windows requires a writable handle to flush the staged file.
        OpenOptions::new()
            .write(true)
            .open(&stage.file)
            .and_then(|file| file.sync_all())
            .map_err(|_| Error::Io)?;
        if !stage.publish_with_durability(BackupWriteMode::CreateNew)? {
            return Err(Error::Io);
        }
        Ok(exact)
    }

    /// Check a saved archive again before resuming an interrupted rejoin.
    pub fn verify_disconnected_archive(
        &self,
        path: impl AsRef<Path>,
        group: &Group,
        origin: PeerIdentity,
        exact: &[u8],
    ) -> Result<()> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        let archived = storage::Storage::connect_read_only(path.as_ref())?;
        let op = archived.operation()?;
        let tx = archived.begin(&op, false)?;
        let snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        let package = storage::read_bootstrap(&tx, &op)?;
        let verified =
            archive_history(&tx, &op, &snapshot, &package, session, group, origin, exact)?;
        if verified.needs_checkpoint {
            return Err(Error::IntegrityFailed);
        }
        Ok(())
    }

    pub fn compare_disconnected_archive(
        &self,
        archive: &DisconnectedArchive,
    ) -> Result<Vec<ArchiveComparison>> {
        archive.with_history(|archived| {
            self.with_sync(false, |_, op, _, _, live| {
                let target = archive.verify_target(self, live)?;
                let mut comparison = Vec::new();
                for id in archived.history.record_ids() {
                    op.check()?;
                    archived.op.check()?;
                    let heads = archived.history.archive_heads(&id);
                    let status = match live.history.heads(&id) {
                        [] => ArchiveStatus::OnlyInArchive,
                        [head] => match live.row_hash(*head) {
                            None => ArchiveStatus::CurrentDeleted,
                            Some(hash)
                                if heads.len() == 1
                                    && archived
                                        .history
                                        .row_hash(*heads.first().expect("one head"))
                                        == Some(hash) =>
                            {
                                ArchiveStatus::Matching
                            }
                            Some(_) => ArchiveStatus::Different,
                        },
                        _ => ArchiveStatus::CurrentUnresolved,
                    };
                    let mut versions = Vec::with_capacity(heads.len());
                    for change in heads {
                        let deleted = archived.history.row_hash(change).is_none();
                        // Listing shows only titles. A full record is returned
                        // only through an explicit version request.
                        let title = if deleted || status == ArchiveStatus::Matching {
                            None
                        } else {
                            archived
                                .record(id, change)?
                                .map(|mut record| std::mem::take(&mut record.title))
                        };
                        versions.push(ArchiveVersion {
                            change,
                            deleted,
                            title,
                        });
                    }
                    comparison.push(ArchiveComparison {
                        id,
                        status,
                        token: archive.comparison_token(live, target, id),
                        versions,
                    });
                }
                Ok((comparison, false))
            })
        })
    }

    /// Create new signed records atomically, in input order. Retrying a selected
    /// version returns its previous ID, including after that copy was deleted.
    pub fn import_disconnected_versions(
        &mut self,
        archive: &DisconnectedArchive,
        selected: &[ArchiveSelection],
    ) -> Result<Vec<[u8; 16]>> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        if selected.len() > crate::format::MAX_RECORDS {
            return Err(Error::ResourceLimit);
        }
        let _lock = self.storage.lock_tracking()?;
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, true)?;
        let mut snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        let mut live = self
            .history_for_write(&tx, &op, &mut snapshot)?
            .ok_or(Error::UnsupportedFormat)?;
        let target = archive.verify_target(self, &live)?;

        let (output, changed) = archive.with_history(|archived| {
            let mut seen = BTreeSet::new();
            let mut output = Vec::with_capacity(selected.len());
            let mut changed = false;
            for selection in selected {
                op.check()?;
                archived.op.check()?;
                if !seen.insert((selection.id, selection.change)) {
                    return Err(Error::InvalidFormat);
                }
                if selection.token != archive.comparison_token(&live, target, selection.id) {
                    return Err(Error::ConflictChanged);
                }
                if !archived
                    .history
                    .archive_heads(&selection.id)
                    .contains(&selection.change)
                    || archived.history.row_hash(selection.change).is_none()
                {
                    return Err(Error::NotFound);
                }
                let (origin, counter) = selection.change;
                let head = archived
                    .history
                    .history
                    .known_hash(origin, counter)
                    .ok_or(Error::IntegrityFailed)?;
                let id = session.archived_import_id(&archive.identity, &head);
                if archived.history.contains(&id) {
                    return Err(Error::EntropyFailed);
                }
                // The signed history reserves the derived ID even after the
                // imported record was edited or deleted, so the retry and
                // the mutation share one transaction without a side ledger.
                if !live.contains(&id) {
                    if snapshot.rows.len() >= crate::format::MAX_RECORDS {
                        return Err(Error::ResourceLimit);
                    }
                    let record = archived
                        .record(selection.id, selection.change)?
                        .ok_or(Error::NotFound)?;
                    let row = session.encrypt_record_with_id(id, &record)?;
                    self.write_imported_record(&tx, &op, &mut snapshot.rows, Some(&mut live), row)?;
                    changed = true;
                }
                output.push(id);
            }
            if changed {
                self.seal_import(&tx, &op, &snapshot)?;
            }
            Ok((output, changed))
        })?;
        tx.commit(&op)?;
        if changed {
            self.checkpoint_after_commit(Some(live));
        }
        Ok(output)
    }
}

#[allow(clippy::too_many_arguments)]
fn archive_history(
    db: &Connection,
    op: &storage::Operation,
    snapshot: &Snapshot,
    package: &[u8],
    session: &UnlockedVault,
    group: &Group,
    origin: PeerIdentity,
    checkpoint: &[u8],
) -> Result<VerifiedHistory> {
    if snapshot.envelope.header().vault_id() != group.vault || !snapshot.tracking {
        return Err(Error::IntegrityFailed);
    }
    session.verify_bootstrap(snapshot)?;
    session.verify_inventory(&snapshot.inventory, &snapshot.rows, &mut || op.check())?;
    tracking::verify_archived_history(db, op, snapshot, package, group, origin, checkpoint)
}
