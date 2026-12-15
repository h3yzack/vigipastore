use std::collections::BTreeMap;

use rusqlite::Connection;
use sha2::{Digest, Sha256};
use vigipastore_pairing::{decode_bootstrap_checked, ChangeRecord, DeviceKeys, Group, History};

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
        }
    }

    pub(crate) fn verify(
        &self,
        db: &Connection,
        op: &Operation,
        snapshot: &Snapshot,
        package: &[u8],
    ) -> Result<VerifiedHistory> {
        let (base, _) = snapshot.bootstrap.ok_or(Error::InvalidFormat)?;
        let saved = self.checkpoint.load()?;
        let origin = self.keys.peer();
        let mut mark = Mark {
            vault: self.group.vault,
            group: self.group.id,
            origin: origin.id,
            base,
            count: 0,
            hash: base,
        };
        let expected = saved.as_deref().map(Mark::decode).transpose()?;
        if let Some(expected) = expected.as_ref() {
            if !snapshot.tracking || !expected.matches_device(&mark) {
                return Err(Error::IntegrityFailed);
            }
        }
        let mut interrupted = None;
        let bootstrap = decode_bootstrap_checked(package, &self.group, || {
            op.check().map_err(|error| {
                interrupted = Some(error);
                vigipastore_pairing::PairingError::Invalid
            })
        })
        .map_err(|_| interrupted.unwrap_or(Error::IntegrityFailed))?;
        if origin != self.group.administrator
            && !bootstrap
                .membership
                .grants()
                .any(|grant| grant.peer == origin)
        {
            return Err(Error::IntegrityFailed);
        }
        let mut history = bootstrap.history;
        let mut projection = bootstrap
            .rows
            .iter()
            .map(|row| (row.id, Some(row_hash(&row.id, &row.nonce, row.ciphertext))))
            .collect::<BTreeMap<_, _>>();
        let mut valid_prefix = expected.as_ref().is_none_or(|previous| previous == &mark);
        if snapshot.tracking {
            storage::visit_local_changes(db, op, |entry| {
                let before = history.tip(origin.id).0;
                replay(op, &mut history, &mut projection, entry)?;
                if history.tip(origin.id).0 != before + 1 {
                    return Err(Error::IntegrityFailed);
                }
                mark.advance(entry);
                valid_prefix |= expected.as_ref().is_some_and(|previous| previous == &mark);
                Ok(())
            })?;
        }
        if !valid_prefix || (expected.is_none() && mark.count != 0) {
            return Err(Error::IntegrityFailed);
        }
        // The caller has verified the inventory against the database rows in
        // this transaction. Reconstruct its entries from the signed history.
        let entries = &snapshot.inventory.manifest()[28..];
        let mut active = projection
            .iter()
            .filter_map(|(id, payload)| payload.as_ref().map(|hash| (id, hash)));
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
        Ok(VerifiedHistory {
            history,
            needs_checkpoint: expected.as_ref() != Some(&mark),
            mark,
        })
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
        verified.mark.advance(&entry);
        db.execute(
            "INSERT INTO vault_local_changes(sequence,entry) VALUES(?1,?2)",
            (verified.mark.count as i64, entry),
        )
        .map_err(|error| op.sql_error(error))?;
        Ok(())
    }
}

pub(crate) struct VerifiedHistory {
    pub(crate) history: History,
    pub(crate) needs_checkpoint: bool,
    mark: Mark,
}

impl VerifiedHistory {
    // Tombstoned IDs remain reserved.
    pub(crate) fn contains(&self, id: &[u8; 16]) -> bool {
        self.history.contains_record(id)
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

fn replay(
    op: &Operation,
    history: &mut History,
    projection: &mut BTreeMap<[u8; 16], Option<[u8; 32]>>,
    entry: &[u8],
) -> Result<()> {
    op.check()?;
    let previous = history.len();
    let ChangeRecord { id, payload } = history.replay(entry).map_err(|_| Error::IntegrityFailed)?;
    if history.len() != previous + 1 {
        return Err(Error::IntegrityFailed);
    }
    projection.insert(
        id,
        payload.map(|(nonce, ciphertext)| row_hash(&id, &nonce, ciphertext)),
    );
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
        if count > 100_000 {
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
