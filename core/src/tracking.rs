use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};

use rusqlite::Connection;
use sha2::{Digest, Sha256};
use vigipastore_pairing::{
    decode_bootstrap_checked, inspect_change, ChangeId, ChangeInfo, DeviceKeys, Group, History,
    Membership, PeerIdentity,
};

use crate::{
    storage::{self, Operation, Snapshot},
    EncryptedRecord, Error, Inventory, Result, UnlockedVault,
};

/// Platform-protected storage for the verified local history prefix.
pub trait TrackingCheckpoint: Send {
    fn load(&self) -> Result<Option<Vec<u8>>>;
    fn save(&self, checkpoint: &[u8]) -> Result<()>;
}

const CHECKPOINT_LENGTH: usize = 121;
// A complete signed change starts with a CBOR array, so zero unambiguously
// identifies a membership extension in the local, checkpointed journal.
pub(crate) const MEMBERSHIP_EXTENSION: u8 = 0;

pub(crate) fn checkpoint_matches_vault(
    checkpoint: &dyn TrackingCheckpoint,
    vault: [u8; 16],
) -> Result<bool> {
    checkpoint
        .load()?
        .as_deref()
        .map(Mark::decode)
        .transpose()
        .map(|mark| mark.is_some_and(|mark| mark.vault == vault))
}

pub(crate) struct LocalTracking {
    pub(crate) group: Group,
    keys: DeviceKeys,
    checkpoint: Box<dyn TrackingCheckpoint>,
    sync_cache: RefCell<Option<CachedHistory>>,
}

impl LocalTracking {
    pub(crate) fn is_administrator(&self) -> bool {
        self.keys.peer() == self.group.administrator
    }

    pub(crate) fn new(
        group: &Group,
        keys: DeviceKeys,
        checkpoint: Box<dyn TrackingCheckpoint>,
    ) -> Self {
        Self {
            group: group.clone(),
            keys,
            checkpoint,
            sync_cache: RefCell::new(None),
        }
    }

    pub(crate) fn verify(
        &self,
        db: &Connection,
        op: &Operation,
        snapshot: &Snapshot,
        package: &[u8],
    ) -> Result<VerifiedHistory> {
        self.sync_cache.take();
        let saved = self.checkpoint.load()?;
        Self::verify_history(
            db,
            op,
            snapshot,
            package,
            &self.group,
            self.keys.peer(),
            saved.as_deref(),
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_history(
        db: &Connection,
        op: &Operation,
        snapshot: &Snapshot,
        package: &[u8],
        group: &Group,
        origin: PeerIdentity,
        saved: Option<&[u8]>,
        archived: bool,
    ) -> Result<VerifiedHistory> {
        let (base, _) = snapshot.bootstrap.ok_or(Error::InvalidFormat)?;
        let mark = Mark {
            vault: group.vault,
            group: group.id,
            origin: origin.id,
            base,
            count: 0,
            hash: base,
        };
        let expected = saved.map(Mark::decode).transpose()?;
        if let Some(expected) = expected.as_ref() {
            if !snapshot.tracking || !expected.matches_device(&mark) {
                return Err(Error::IntegrityFailed);
            }
        }
        let mut interrupted = None;
        let bootstrap = decode_bootstrap_checked(package, group, || {
            op.check().map_err(|error| {
                interrupted = Some(error);
                vigipastore_pairing::PairingError::Invalid
            })
        })
        .map_err(|_| interrupted.unwrap_or(Error::IntegrityFailed))?;
        if origin != group.administrator
            && !bootstrap
                .membership
                .grants()
                .any(|grant| grant.peer == origin)
        {
            return Err(Error::IntegrityFailed);
        }
        let mut verified = VerifiedHistory {
            history: bootstrap.history,
            indexed: BTreeMap::new(),
            archived_heads: archived.then(BTreeMap::new),
            records: BTreeSet::new(),
            verified_stages: BTreeSet::new(),
            needs_checkpoint: false,
            mark,
        };
        for entry in bootstrap.changes {
            op.check()?;
            let offset = entry.as_ptr() as usize - package.as_ptr() as usize;
            let info = inspect_change(entry).map_err(|_| Error::IntegrityFailed)?;
            verified.index(info, Location::Bootstrap(offset, entry.len()));
        }
        let mut valid_prefix = expected
            .as_ref()
            .is_none_or(|previous| previous == &verified.mark);
        if snapshot.tracking {
            storage::visit_local_changes(db, op, |sequence, entry| {
                if snapshot.sync && entry[0] == MEMBERSHIP_EXTENSION {
                    let membership = Membership::decode_chain(group, &entry[1..])
                        .map_err(|_| Error::IntegrityFailed)?;
                    if membership.tip() == verified.history.membership().tip() {
                        return Err(Error::IntegrityFailed);
                    }
                    verified
                        .history
                        .extend_membership(membership)
                        .map_err(|_| Error::IntegrityFailed)?;
                } else {
                    let info = inspect_change(entry).map_err(|_| Error::IntegrityFailed)?;
                    if !snapshot.sync && info.id.0 != origin.id {
                        return Err(Error::IntegrityFailed);
                    }
                    let previous = verified.history.len();
                    verified
                        .history
                        .replay(entry)
                        .map_err(|_| Error::IntegrityFailed)?;
                    if previous + 1 != verified.history.len() {
                        return Err(Error::IntegrityFailed);
                    }
                    verified.index(info, Location::Journal(sequence));
                }
                verified.mark.advance(entry);
                valid_prefix |= expected
                    .as_ref()
                    .is_some_and(|previous| previous == &verified.mark);
                Ok(())
            })?;
        }
        if !valid_prefix || (expected.is_none() && verified.mark.count != 0) {
            return Err(Error::IntegrityFailed);
        }
        // The inventory has already been authenticated against the rows. Its
        // projection must also match the sole live heads in the signed history.
        let entries = &snapshot.inventory.manifest()[28..];
        let mut active = verified.records.iter().filter_map(|id| {
            let [head] = verified.history.heads(id) else {
                return None;
            };
            verified.indexed[head]
                .row_hash
                .as_ref()
                .map(|hash| (id, hash))
        });
        for entry in entries.as_chunks::<48>().0 {
            if !active
                .next()
                .is_some_and(|(id, hash)| entry[..16] == *id && entry[16..] == *hash)
            {
                return Err(Error::IntegrityFailed);
            }
        }
        if active.next().is_some() {
            return Err(Error::IntegrityFailed);
        }
        verified.needs_checkpoint = expected.as_ref() != Some(&verified.mark);
        Ok(verified)
    }

    pub(crate) fn load_for_sync(
        &self,
        db: &Connection,
        op: &Operation,
        snapshot: &Snapshot,
        package: &[u8],
        version: i64,
    ) -> Result<VerifiedHistory> {
        if let Some(cached) = self.sync_cache.take() {
            // data_version is connection-local and changes after another
            // SQLite connection commits. Writes on our own connection either
            // replace the cache or invalidate it through verify().
            if cached.version == version
                && snapshot
                    .bootstrap
                    .is_some_and(|(digest, _)| digest == cached.history.mark.base)
                && self.checkpoint.load()?.as_deref() == Some(&cached.history.mark.encode())
            {
                return Ok(cached.history);
            }
        }
        self.verify(db, op, snapshot, package)
    }

    pub(crate) fn cache_sync(&self, version: i64, mut history: VerifiedHistory) {
        history.needs_checkpoint = false;
        self.sync_cache
            .replace(Some(CachedHistory { version, history }));
    }

    pub(crate) fn origin(&self) -> [u8; 16] {
        self.keys.peer().id
    }

    pub(crate) fn propose_revoke(
        &self,
        membership: &Membership,
        revoke: vigipastore_pairing::Revoke,
    ) -> Result<Membership> {
        membership
            .propose_revoke(revoke, self.keys.signing())
            .map_err(|_| Error::IntegrityFailed)
    }

    pub(crate) fn has_checkpoint(&self) -> Result<bool> {
        self.checkpoint.load().map(|mark| mark.is_some())
    }

    pub(crate) fn save(&self, verified: &VerifiedHistory) -> Result<()> {
        self.checkpoint.save(&verified.mark.encode())
    }

    pub(crate) fn write_change(
        &self,
        db: &Connection,
        op: &Operation,
        verified: &mut VerifiedHistory,
        record_id: [u8; 16],
        row: Option<&EncryptedRecord>,
    ) -> Result<()> {
        op.check()?;
        let entry = verified
            .history
            .sign(
                record_id,
                row.map(|row| (row.nonce, row.ciphertext.as_slice())),
                &self.keys,
            )
            .map_err(|error| match error {
                vigipastore_pairing::PairingError::Unauthorized => Error::IntegrityFailed,
                _ => Error::ResourceLimit,
            })?;
        verified.append_change(db, op, &entry)
    }

    pub(crate) fn write_resolution(
        &self,
        db: &Connection,
        op: &Operation,
        verified: &mut VerifiedHistory,
        record: vigipastore_pairing::ChangeRecord<'_>,
        expected: &[ChangeId],
    ) -> Result<()> {
        let signed = verified
            .history
            .sign_resolution(record.id, record.payload, expected, &self.keys)
            .map_err(|_| Error::ResourceLimit)?;
        verified.append_change(db, op, &signed)
    }
}

// Replay the journal using public device identity. Archive inspection never
// loads a retired signing or transport key.
pub(crate) fn verify_archived_history(
    db: &Connection,
    op: &Operation,
    snapshot: &Snapshot,
    package: &[u8],
    group: &Group,
    origin: PeerIdentity,
    checkpoint: &[u8],
) -> Result<VerifiedHistory> {
    LocalTracking::verify_history(
        db,
        op,
        snapshot,
        package,
        group,
        origin,
        Some(checkpoint),
        true,
    )
}

struct CachedHistory {
    version: i64,
    history: VerifiedHistory,
}

enum Location {
    Bootstrap(usize, usize),
    Journal(u64),
}

struct IndexedChange {
    location: Location,
    row_hash: Option<[u8; 32]>,
}

pub(crate) struct VerifiedHistory {
    pub(crate) history: History,
    indexed: BTreeMap<ChangeId, IndexedChange>,
    archived_heads: Option<BTreeMap<[u8; 16], BTreeSet<ChangeId>>>,
    records: BTreeSet<[u8; 16]>,
    pub(crate) verified_stages: BTreeSet<[u8; 16]>,
    pub(crate) needs_checkpoint: bool,
    mark: Mark,
}

impl VerifiedHistory {
    // Tombstoned IDs remain reserved.
    pub(crate) fn contains(&self, id: &[u8; 16]) -> bool {
        self.history.contains_record(id)
    }

    pub(crate) fn checkpoint(&self) -> Vec<u8> {
        self.mark.encode().to_vec()
    }

    pub(crate) fn row_hash(&self, change: ChangeId) -> Option<[u8; 32]> {
        self.indexed[&change].row_hash
    }

    pub(crate) fn archive_heads(&self, id: &[u8; 16]) -> BTreeSet<ChangeId> {
        let mut heads: BTreeSet<_> = self.history.heads(id).iter().copied().collect();
        if let Some(archived) = self.archived_heads.as_ref().and_then(|all| all.get(id)) {
            heads.extend(archived);
        }
        heads
    }

    pub(crate) fn live_record(&self, id: &[u8; 16]) -> bool {
        let [head] = self.history.heads(id) else {
            return false;
        };
        self.indexed[head].row_hash.is_some()
    }

    pub(crate) fn record_ids(&self) -> impl Iterator<Item = [u8; 16]> + '_ {
        self.records.iter().copied()
    }

    pub(crate) fn conflicts(&self) -> impl Iterator<Item = [u8; 16]> + '_ {
        self.records
            .iter()
            .copied()
            .filter(|id| self.history.heads(id).len() > 1)
    }

    pub(crate) fn entry(
        &self,
        db: &Connection,
        op: &Operation,
        package: &[u8],
        id: ChangeId,
    ) -> Result<Vec<u8>> {
        op.check()?;
        match self.indexed.get(&id).ok_or(Error::NotFound)?.location {
            Location::Bootstrap(offset, len) => Ok(package[offset..offset + len].to_vec()),
            Location::Journal(sequence) => db
                .query_row(
                    "SELECT entry FROM vault_local_changes WHERE sequence = ?1",
                    [sequence as i64],
                    |row| row.get(0),
                )
                .map_err(|error| op.sql_error(error)),
        }
    }

    pub(crate) fn write_membership(
        &mut self,
        db: &Connection,
        op: &Operation,
        membership: &Membership,
    ) -> Result<()> {
        let mut entry = vec![MEMBERSHIP_EXTENSION];
        entry.extend(membership.encode_chain());
        self.history
            .extend_membership(membership.clone())
            .map_err(|_| Error::IntegrityFailed)?;
        self.append(db, op, &entry)
    }

    pub(crate) fn append_change(
        &mut self,
        db: &Connection,
        op: &Operation,
        entry: &[u8],
    ) -> Result<()> {
        let info = inspect_change(entry).map_err(|_| Error::IntegrityFailed)?;
        self.append(db, op, entry)?;
        self.index(info, Location::Journal(self.mark.count));
        Ok(())
    }

    fn append(&mut self, db: &Connection, op: &Operation, entry: &[u8]) -> Result<()> {
        op.check()?;
        self.mark.advance(entry);
        db.execute(
            "INSERT INTO vault_local_changes(sequence,entry) VALUES(?1,?2)",
            (self.mark.count as i64, entry),
        )
        .map_err(|error| op.sql_error(error))?;
        Ok(())
    }

    fn index(&mut self, info: ChangeInfo<'_>, location: Location) {
        let record = info.record;
        self.records.insert(record.id);
        if let Some(all) = &mut self.archived_heads {
            let heads = all.entry(record.id).or_default();
            for parent in info.parents {
                heads.remove(&parent);
            }
            heads.insert(info.id);
        }
        self.indexed.insert(
            info.id,
            IndexedChange {
                location,
                row_hash: record
                    .payload
                    .map(|(nonce, ciphertext)| row_hash(&record.id, &nonce, ciphertext)),
            },
        );
    }
}

pub(crate) fn reseal_bootstrap(
    db: &Connection,
    op: &Operation,
    session: &UnlockedVault,
    base: &[u8; 32],
    inventory: &Inventory,
) -> Result<()> {
    let tag = session.seal_bootstrap(inventory, base);
    if db
        .execute(
            "UPDATE vault_bootstrap_auth SET authentication_tag=?1 WHERE singleton=1",
            [tag.as_slice()],
        )
        .map_err(|error| op.sql_error(error))?
        != 1
    {
        return Err(Error::IntegrityFailed);
    }
    Ok(())
}

fn row_hash(id: &[u8; 16], nonce: &[u8; 24], ciphertext: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(id);
    hash.update(nonce);
    hash.update((ciphertext.len() as u32).to_be_bytes());
    hash.update(ciphertext);
    hash.finalize().into()
}

#[derive(PartialEq, Eq)]
struct Mark {
    vault: [u8; 16],
    group: [u8; 16],
    origin: [u8; 16],
    base: [u8; 32],
    count: u64,
    hash: [u8; 32],
}

impl Mark {
    fn matches_device(&self, other: &Self) -> bool {
        self.vault == other.vault
            && self.group == other.group
            && self.origin == other.origin
            && self.base == other.base
    }

    fn advance(&mut self, entry: &[u8]) {
        let mut hash = Sha256::new();
        hash.update(b"VigiPastore local history checkpoint v1");
        hash.update(self.hash);
        hash.update(entry);
        self.hash = hash.finalize().into();
        self.count += 1;
    }

    fn encode(&self) -> [u8; CHECKPOINT_LENGTH] {
        let mut output = [0; CHECKPOINT_LENGTH];
        output[0] = 1;
        output[1..17].copy_from_slice(&self.vault);
        output[17..33].copy_from_slice(&self.group);
        output[33..49].copy_from_slice(&self.origin);
        output[49..81].copy_from_slice(&self.base);
        output[81..89].copy_from_slice(&self.count.to_be_bytes());
        output[89..].copy_from_slice(&self.hash);
        output
    }

    fn decode(input: &[u8]) -> Result<Self> {
        if input.len() != CHECKPOINT_LENGTH || input[0] != 1 {
            return Err(Error::IntegrityFailed);
        }
        let count = u64::from_be_bytes(input[81..89].try_into().unwrap());
        if count > 100_127 {
            return Err(Error::IntegrityFailed);
        }
        Ok(Self {
            vault: input[1..17].try_into().unwrap(),
            group: input[17..33].try_into().unwrap(),
            origin: input[33..49].try_into().unwrap(),
            base: input[49..81].try_into().unwrap(),
            count,
            hash: input[89..].try_into().unwrap(),
        })
    }
}
