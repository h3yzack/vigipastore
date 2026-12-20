#[path = "vault_sync/stage.rs"]
mod stage;

use super::{storage, tracking, Error, Result, Snapshot, Vault, VerifiedHistory};
use crate::{EncryptedRecord, Record};
use rusqlite::{Connection, OptionalExtension};
use std::collections::BTreeSet;
use vigipastore_pairing::{inspect_change, ChangeId, Cursor, Membership, PairingError, Revoke};

pub struct ConflictVersion {
    pub change: ChangeId,
    pub record: Option<Record>,
}

pub struct SyncStatus {
    pub pending: u64,
    pub conflicts: Vec<[u8; 16]>,
    pub last_success: Option<u64>,
    pub recovery_required: bool,
}

impl Vault {
    /// Read the authenticated, protected membership tip for listener startup.
    pub fn sync_current_membership(&self) -> Result<Membership> {
        self.with_sync(false, |_, _, _, _, history| {
            Ok((history.history.membership().clone(), false))
        })
    }

    /// Capture the last durable receipt and commit the signed removal under
    /// the same lock used to accept incoming changes.
    pub fn sync_revoke(&self, membership: &Membership, target: [u8; 16]) -> Result<Membership> {
        let tracking = self.tracking.as_ref().ok_or(Error::UnsupportedFormat)?;
        self.with_sync(true, |db, op, snapshot, package, log| {
            check_membership_extension(log.history.membership(), membership)?;
            let (cutoff_counter, cutoff_hash) = log.history.tip(target);
            let next = tracking.propose_revoke(
                membership,
                Revoke {
                    device: target,
                    cutoff_counter,
                    cutoff_hash,
                },
            )?;
            self.apply_membership(db, op, snapshot, package, log, &next)?;
            Ok((next, true))
        })
    }

    /// Journal the authenticated membership extension before exposing it for sync.
    pub fn sync_membership(&self, membership: &Membership) -> Result<()> {
        self.with_sync(true, |db, op, snapshot, package, history| {
            let current = history.history.membership();
            check_membership_extension(current, membership)?;
            if current.tip() != membership.tip() {
                self.apply_membership(db, op, snapshot, package, history, membership)?;
                return Ok(((), true));
            }
            Ok(((), false))
        })
    }

    fn apply_membership(
        &self,
        db: &Connection,
        op: &storage::Operation,
        snapshot: &mut Snapshot,
        package: &[u8],
        log: &mut VerifiedHistory,
        membership: &Membership,
    ) -> Result<()> {
        let changed =
            log.history.membership().revocations().count() != membership.revocations().count();
        log.write_membership(db, op, membership)?;
        if changed {
            refresh_projection(db, op, snapshot, package, log, log.record_ids())?;
            self.seal_projection(db, op, snapshot)?;
        }
        Ok(())
    }

    pub fn sync_cursors(&self) -> Result<Vec<Cursor>> {
        self.with_sync(false, |_, _, _, _, log| {
            let history = &log.history;
            let mut cursors = Vec::new();
            for origin in peers(history.membership()) {
                let (counter, hash) = history.admitted_tip(origin);
                if counter != 0 {
                    cursors.push(Cursor {
                        origin,
                        counter,
                        hash,
                    });
                }
            }
            cursors.sort_unstable_by_key(|cursor| cursor.origin);
            Ok((cursors, false))
        })
    }

    pub fn sync_hash(&self, origin: [u8; 16], counter: u64) -> Result<[u8; 32]> {
        self.with_sync(false, |_, _, _, _, log| {
            if counter > log.history.admitted_tip(origin).0 {
                return Err(Error::NotFound);
            }
            Ok((
                log.history
                    .known_hash(origin, counter)
                    .ok_or(Error::NotFound)?,
                false,
            ))
        })
    }

    pub fn sync_entry(&self, origin: [u8; 16], counter: u64) -> Result<Vec<u8>> {
        self.with_sync(false, |db, op, _, package, log| {
            if counter > log.history.admitted_tip(origin).0 {
                return Err(Error::NotFound);
            }
            Ok((log.entry(db, op, package, (origin, counter))?, false))
        })
    }

    pub fn sync_read(&self, origin: [u8; 16], first: u64, count: u8) -> Result<Vec<Vec<u8>>> {
        if first == 0 || !(1..=64).contains(&count) {
            return Err(Error::InvalidFormat);
        }
        self.with_sync(false, |db, op, _, package, log| {
            let last = std::cmp::min(
                first
                    .checked_add(u64::from(count) - 1)
                    .ok_or(Error::InvalidFormat)?,
                log.history.admitted_tip(origin).0,
            );
            let mut entries = Vec::new();
            let mut size = 0;
            for counter in first..=last {
                let entry = log.entry(db, op, package, (origin, counter))?;
                size += entry.len();
                if size > 2 * 1024 * 1024 {
                    break;
                }
                entries.push(entry);
            }
            Ok((entries, false))
        })
    }

    /// Commit the eligible contiguous prefix. A missing dependency leaves the
    /// remaining entries unacknowledged so the session can fetch their parents.
    pub fn sync_receive(&self, entries: &[Vec<u8>]) -> Result<usize> {
        check_batch(entries)?;
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        self.with_sync(true, |db, op, snapshot, package, log| {
            let mut touched = BTreeSet::new();
            let mut accepted = 0;
            let mut proven = BTreeSet::new();
            let mut reproject = false;
            for entry in entries {
                op.check()?;
                let info = inspect_change(entry).map_err(|_| Error::IntegrityFailed)?;
                let mut finishes_cutoff = false;
                if let Some(cutoff) = log.history.membership().revocation(info.id.0) {
                    if info.id.1 > cutoff.cutoff_counter {
                        return Err(Error::IntegrityFailed);
                    }
                    if log.history.admitted_tip(info.id.0).0 != cutoff.cutoff_counter {
                        proven.insert(info.id.0);
                        if !log.verified_stages.contains(&info.id.0) {
                            stage::check_cutoff_proof(db, op, &log.history, cutoff)?;
                            log.verified_stages.insert(info.id.0);
                        }
                        if stage::read_staged(db, op, info.id.0, info.id.1)?.as_deref()
                            != Some(entry)
                        {
                            return Err(Error::IntegrityFailed);
                        }
                        finishes_cutoff = info.id.1 == cutoff.cutoff_counter;
                    }
                }
                let before = log.history.len();
                match log.history.replay(entry) {
                    Ok(record) => {
                        if log.history.len() != before {
                            reproject |= finishes_cutoff;
                            if let Some((nonce, ciphertext)) = record.payload {
                                session.open_row((&record.id, &nonce, ciphertext))?;
                            }
                            log.append_change(db, op, entry)?;
                            touched.insert(record.id);
                        }
                        accepted += 1;
                    }
                    Err(PairingError::MissingDependency) => break,
                    Err(_) => return Err(Error::IntegrityFailed),
                }
            }
            if reproject {
                touched.extend(log.record_ids());
                for origin in proven {
                    if log.history.admitted_tip(origin).0 != 0 {
                        stage::clear_staged(db, op, origin)?;
                        log.verified_stages.remove(&origin);
                    }
                }
            }
            refresh_projection(db, op, snapshot, package, log, touched.iter().copied())?;
            if !touched.is_empty() {
                self.seal_projection(db, op, snapshot)?;
            }
            Ok((accepted, !touched.is_empty()))
        })
    }

    pub fn sync_conflict(&self, id: [u8; 16]) -> Result<Vec<ConflictVersion>> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        self.with_sync(false, |db, op, _, package, log| {
            let heads = log.history.heads(&id);
            if heads.len() < 2 {
                return Err(Error::ConflictChanged);
            }
            let mut versions = Vec::with_capacity(heads.len());
            for &change in heads {
                let bytes = log.entry(db, op, package, change)?;
                let info = inspect_change(&bytes).map_err(|_| Error::IntegrityFailed)?;
                let record = info
                    .record
                    .payload
                    .map(|(nonce, ciphertext)| session.open_row((&id, &nonce, ciphertext)))
                    .transpose()?;
                versions.push(ConflictVersion { change, record });
            }
            Ok((versions, false))
        })
    }

    pub fn sync_resolve(
        &self,
        id: [u8; 16],
        expected: &[ChangeId],
        selected: ChangeId,
    ) -> Result<()> {
        let tracking = self.tracking.as_ref().ok_or(Error::Locked)?;
        self.with_sync(true, |db, op, snapshot, package, log| {
            if expected.len() < 2
                || log.history.heads(&id) != expected
                || expected.binary_search(&selected).is_err()
            {
                return Err(Error::ConflictChanged);
            }
            let entry = log.entry(db, op, package, selected)?;
            let record = inspect_change(&entry)
                .map_err(|_| Error::IntegrityFailed)?
                .record;
            tracking.write_resolution(db, op, log, record, expected)?;
            rewrite_projection(db, op, snapshot, package, log, id)?;
            self.seal_projection(db, op, snapshot)?;
            Ok(((), true))
        })
    }

    pub fn sync_status(&self) -> Result<SyncStatus> {
        let origin = self
            .tracking
            .as_ref()
            .ok_or(Error::UnsupportedFormat)?
            .origin();
        self.with_sync(false, |db, op, _, _, log| {
            let (tip, _) = log.history.tip(origin);
            let mut acknowledged = 0;
            let mut last_success = 0;
            let membership = log.history.membership();
            for peer in peers(membership)
                .filter(|peer| *peer != origin && membership.revocation(*peer).is_none())
            {
                if let Some(receipt) = self.read_receipt(db, op, origin, peer, log)? {
                    acknowledged = acknowledged.max(receipt.counter);
                    last_success = last_success.max(receipt.last_success);
                }
            }
            Ok((
                SyncStatus {
                    pending: tip - acknowledged,
                    conflicts: log.conflicts().collect(),
                    last_success: (last_success != 0).then_some(last_success),
                    recovery_required: log.history.has_quarantine(),
                },
                false,
            ))
        })
    }

    pub fn sync_ack(&self, peer: [u8; 16], cursor: Cursor) -> Result<()> {
        // Pending counts include changes authored by this device. Relayed
        // entries need no durable peer receipt here.
        let origin = self.tracking.as_ref().ok_or(Error::Locked)?.origin();
        if cursor.origin != origin {
            return Ok(());
        }
        self.update_receipt(peer, Some(cursor), None)
    }

    pub fn sync_finished(&self, peer: [u8; 16]) -> Result<()> {
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::ClockUnavailable)?
            .as_millis();
        let millis = i64::try_from(millis).map_err(|_| Error::ClockUnavailable)?;
        self.update_receipt(peer, None, Some(millis as u64))
    }

    fn update_receipt(
        &self,
        peer: [u8; 16],
        cursor: Option<Cursor>,
        last_success: Option<u64>,
    ) -> Result<()> {
        let origin = self.tracking.as_ref().ok_or(Error::Locked)?.origin();
        self.with_sync(true, |db, op, _, _, log| {
            if peer == origin
                || log.history.membership().revocation(peer).is_some()
                || !peers(log.history.membership()).any(|candidate| candidate == peer)
            {
                return Err(Error::IntegrityFailed);
            }
            let mut receipt = self
                .read_receipt(db, op, origin, peer, log)?
                .unwrap_or_default();
            if let Some(cursor) = cursor {
                if log.history.known_hash(cursor.origin, cursor.counter) != Some(cursor.hash) {
                    return Err(Error::IntegrityFailed);
                }
                if cursor.origin != origin || cursor.counter <= receipt.counter {
                    return Ok(((), false));
                }
                receipt.counter = cursor.counter;
                receipt.hash = cursor.hash;
            }
            if let Some(last_success) = last_success {
                receipt.last_success = last_success;
            }
            let tag = self.receipt_tag(origin, peer, &receipt)?;
            db.execute(
                "INSERT INTO vault_sync_receipts VALUES (?1,?2,?3,?4,?5)
                 ON CONFLICT(peer) DO UPDATE SET counter=excluded.counter, hash=excluded.hash,
                   last_success=excluded.last_success, tag=excluded.tag",
                (
                    peer,
                    receipt.counter as i64,
                    receipt.hash,
                    receipt.last_success as i64,
                    tag,
                ),
            )
            .map_err(|error| op.sql_error(error))?;
            Ok(((), false))
        })
    }

    fn read_receipt(
        &self,
        db: &Connection,
        op: &storage::Operation,
        origin: [u8; 16],
        peer: [u8; 16],
        log: &VerifiedHistory,
    ) -> Result<Option<Receipt>> {
        let row = db
            .query_row(
                "SELECT counter,hash,last_success,tag FROM vault_sync_receipts WHERE peer=?1",
                [peer],
                |row| {
                    Ok((
                        Receipt {
                            counter: row.get::<_, i64>(0)? as u64,
                            hash: row.get(1)?,
                            last_success: row.get::<_, i64>(2)? as u64,
                        },
                        row.get::<_, [u8; 32]>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| op.sql_error(error))?;
        let Some((receipt, tag)) = row else {
            return Ok(None);
        };
        if self.receipt_tag(origin, peer, &receipt)? != tag
            || log.history.known_hash(origin, receipt.counter) != Some(receipt.hash)
        {
            return Err(Error::IntegrityFailed);
        }
        Ok(Some(receipt))
    }

    fn receipt_tag(&self, origin: [u8; 16], peer: [u8; 16], receipt: &Receipt) -> Result<[u8; 32]> {
        Ok(self.session.as_ref().ok_or(Error::Locked)?.seal_receipt(
            &origin,
            &peer,
            receipt.counter,
            &receipt.hash,
            receipt.last_success,
        ))
    }

    fn seal_projection(
        &self,
        db: &Connection,
        op: &storage::Operation,
        snapshot: &Snapshot,
    ) -> Result<()> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        let inventory = session.authenticate_records_checked(&snapshot.rows, &mut || op.check())?;
        storage::write_inventory(db, op, &inventory)?;
        let (base, _) = snapshot.bootstrap.ok_or(Error::IntegrityFailed)?;
        tracking::reseal_bootstrap(db, op, session, &base, &inventory)
    }

    pub(super) fn with_sync<T>(
        &self,
        write: bool,
        run: impl FnOnce(
            &Connection,
            &storage::Operation,
            &mut Snapshot,
            &[u8],
            &mut VerifiedHistory,
        ) -> Result<(T, bool)>,
    ) -> Result<T> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        let tracking = self.tracking.as_ref().ok_or(Error::UnsupportedFormat)?;
        if self.read_only {
            return Err(Error::IntegrityFailed);
        }
        let _lock = self.storage.lock_tracking()?;
        let op = self.storage.operation()?;
        let tx = self.storage.begin(&op, write)?;
        let version = tx
            .pragma_query_value(None, "data_version", |row| row.get(0))
            .map_err(|error| op.sql_error(error))?;
        let mut snapshot = storage::snapshot(&tx, &op)?;
        self.check_snapshot(&snapshot)?;
        if !snapshot.sync {
            return Err(Error::IntegrityFailed);
        }
        session.verify_inventory(&snapshot.inventory, &snapshot.rows, &mut || op.check())?;
        let package = storage::read_bootstrap(&tx, &op)?;
        let version_after_snapshot = tx
            .pragma_query_value(None, "data_version", |row| row.get::<_, i64>(0))
            .map_err(|error| op.sql_error(error))?;
        let mut history = if version == version_after_snapshot {
            tracking.load_for_sync(&tx, &op, &snapshot, &package, version)?
        } else {
            tracking.verify(&tx, &op, &snapshot, &package)?
        };
        // Repair checkpoint lag before serving any network-visible metadata.
        if history.needs_checkpoint {
            tracking.save(&history)?;
        }
        let (result, journal_changed) = run(&tx, &op, &mut snapshot, &package, &mut history)?;
        tx.commit(&op)?;
        if journal_changed {
            tracking.save(&history)?;
        }
        if version == version_after_snapshot {
            tracking.cache_sync(version, history);
        }
        Ok(result)
    }
}

#[derive(Default)]
struct Receipt {
    counter: u64,
    hash: [u8; 32],
    last_success: u64,
}

fn check_batch(entries: &[Vec<u8>]) -> Result<()> {
    if entries.is_empty()
        || entries.len() > 64
        || entries.iter().any(|entry| entry.len() > 2 * 1024 * 1024)
        || entries.iter().map(Vec::len).sum::<usize>() > 2 * 1024 * 1024
    {
        return Err(Error::ResourceLimit);
    }
    Ok(())
}

fn check_membership_extension(current: &Membership, membership: &Membership) -> Result<()> {
    if current.group() != membership.group() || !membership.contains_tip(current.tip()) {
        return Err(Error::IntegrityFailed);
    }
    Ok(())
}

fn peers(membership: &Membership) -> impl Iterator<Item = [u8; 16]> + '_ {
    std::iter::once(membership.group().administrator.id)
        .chain(membership.grants().map(|grant| grant.peer.id))
}

fn refresh_projection(
    db: &Connection,
    op: &storage::Operation,
    snapshot: &mut Snapshot,
    package: &[u8],
    log: &VerifiedHistory,
    ids: impl Iterator<Item = [u8; 16]>,
) -> Result<()> {
    let (live, removed): (Vec<_>, Vec<_>) = ids.partition(|id| log.live_record(id));
    for id in removed.into_iter().chain(live) {
        rewrite_projection(db, op, snapshot, package, log, id)?;
    }
    Ok(())
}

fn rewrite_projection(
    db: &Connection,
    op: &storage::Operation,
    snapshot: &mut Snapshot,
    package: &[u8],
    log: &VerifiedHistory,
    id: [u8; 16],
) -> Result<()> {
    let position = snapshot.rows.binary_search_by_key(&id, |row| row.id);
    if let [head] = log.history.heads(&id) {
        let bytes = log.entry(db, op, package, *head)?;
        let info = inspect_change(&bytes).map_err(|_| Error::IntegrityFailed)?;
        if let Some((nonce, ciphertext)) = info.record.payload {
            if position.is_ok_and(|index| {
                let row = &snapshot.rows[index];
                row.nonce == nonce && row.ciphertext == ciphertext
            }) {
                return Ok(());
            }
            let row = EncryptedRecord::parse(&id, &nonce, ciphertext)?;
            db.execute(
                "INSERT INTO vault_records VALUES (?1,?2,?3)
                 ON CONFLICT(record_id) DO UPDATE SET nonce=excluded.nonce, ciphertext=excluded.ciphertext",
                (id, nonce, ciphertext),
            ).map_err(|error| op.sql_error(error))?;
            match position {
                Ok(index) => snapshot.rows[index] = row,
                Err(index) => {
                    if snapshot.rows.len() >= crate::format::MAX_RECORDS {
                        return Err(Error::ResourceLimit);
                    }
                    snapshot.rows.insert(index, row);
                }
            }
            return Ok(());
        }
    }
    if let Ok(index) = position {
        db.execute("DELETE FROM vault_records WHERE record_id=?1", [id])
            .map_err(|error| op.sql_error(error))?;
        snapshot.rows.remove(index);
    }
    Ok(())
}
