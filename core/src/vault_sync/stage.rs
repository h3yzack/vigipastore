use rusqlite::{Connection, OptionalExtension};
use vigipastore_pairing::{History, Revoke};

use super::{storage, Error, Result, Vault};

const MAX_STAGE_BYTES: i64 = 248 * 1024 * 1024;

impl Vault {
    /// Offset of the signed prefix held separately from the receipt journal.
    pub fn sync_revoked_offset(&self, origin: [u8; 16]) -> Result<u64> {
        let offset = self.with_sync(true, |db, op, _, _, log| {
            let cutoff = log
                .history
                .membership()
                .revocation(origin)
                .ok_or(Error::NotFound)?;
            match staged_prefix(db, op, &log.history, cutoff) {
                Ok((counter, hash))
                    if counter != cutoff.cutoff_counter || hash == cutoff.cutoff_hash =>
                {
                    if counter == cutoff.cutoff_counter {
                        log.verified_stages.insert(origin);
                    }
                    Ok((Some(counter), false))
                }
                Err(error) if error != Error::IntegrityFailed => Err(error),
                _ => {
                    clear_staged(db, op, origin)?;
                    Ok((None, false))
                }
            }
        })?;
        offset.ok_or(Error::IntegrityFailed)
    }

    /// Stage signed proof without applying records or advancing receipt marks.
    pub fn sync_stage_revoked(
        &self,
        origin: [u8; 16],
        first: u64,
        entries: &[Vec<u8>],
    ) -> Result<()> {
        super::check_batch(entries)?;
        let valid = self.with_sync(true, |db, op, _, _, log| {
            let cutoff = log
                .history
                .membership()
                .revocation(origin)
                .ok_or(Error::NotFound)?;
            log.verified_stages.remove(&origin);
            let last = first
                .checked_add(entries.len() as u64 - 1)
                .ok_or(Error::InvalidFormat)?;
            if first == 0 || last > cutoff.cutoff_counter {
                return Err(Error::InvalidFormat);
            }
            let size: i64 = db
                .query_row(
                    "SELECT coalesce(sum(length(entry)),0) FROM vault_revocation_stage
                     WHERE origin != ?1 OR counter NOT BETWEEN ?2 AND ?3",
                    (origin, first as i64, last as i64),
                    |row| row.get(0),
                )
                .map_err(|error| op.sql_error(error))?;
            if size + entries.iter().map(Vec::len).sum::<usize>() as i64 > MAX_STAGE_BYTES {
                return Err(Error::ResourceLimit);
            }
            let mut previous = if first == 1 {
                [0; 32]
            } else {
                let entry =
                    read_staged(db, op, origin, first - 1)?.ok_or(Error::IntegrityFailed)?;
                vigipastore_pairing::inspect_change(&entry)
                    .map_err(|_| Error::IntegrityFailed)?
                    .hash
            };
            for (counter, entry) in (first..=last).zip(entries) {
                op.check()?;
                previous = match log
                    .history
                    .verify_prefix_link(entry, origin, counter, previous)
                {
                    Ok(hash) => hash,
                    Err(_) => {
                        clear_staged(db, op, origin)?;
                        return Ok((false, false));
                    }
                };
                if let Some(known) = log.history.known_hash(origin, counter) {
                    if known != previous {
                        clear_staged(db, op, origin)?;
                        return Ok((false, false));
                    }
                }
                db.execute(
                    "INSERT INTO vault_revocation_stage VALUES (?1,?2,?3)
                            ON CONFLICT(origin,counter) DO UPDATE SET entry=excluded.entry",
                    (origin, counter as i64, entry),
                )
                .map_err(|error| op.sql_error(error))?;
            }
            if last == cutoff.cutoff_counter {
                if staged_prefix(db, op, &log.history, cutoff).ok()
                    != Some((last, cutoff.cutoff_hash))
                {
                    op.check()?;
                    clear_staged(db, op, origin)?;
                    return Ok((false, false));
                }
                log.verified_stages.insert(origin);
            }
            Ok((true, false))
        })?;
        if !valid {
            return Err(Error::IntegrityFailed);
        }
        Ok(())
    }
}

pub(super) fn check_cutoff_proof(
    db: &Connection,
    op: &storage::Operation,
    history: &History,
    cutoff: &Revoke,
) -> Result<()> {
    if staged_prefix(db, op, history, cutoff)? != (cutoff.cutoff_counter, cutoff.cutoff_hash) {
        return Err(Error::IntegrityFailed);
    }
    Ok(())
}

fn staged_prefix(
    db: &Connection,
    op: &storage::Operation,
    history: &History,
    cutoff: &Revoke,
) -> Result<(u64, [u8; 32])> {
    let mut query = db
        .prepare(
            "SELECT counter,entry FROM vault_revocation_stage WHERE origin=?1 ORDER BY counter",
        )
        .map_err(|error| op.sql_error(error))?;
    let mut rows = query
        .query([cutoff.device])
        .map_err(|error| op.sql_error(error))?;
    let mut last = 0;
    let mut hash = [0; 32];
    let mut bytes = 0;
    while let Some(row) = rows.next().map_err(|error| op.sql_error(error))? {
        op.check()?;
        let counter = row.get::<_, i64>(0).map_err(|_| Error::IntegrityFailed)? as u64;
        let entry: &[u8] = row
            .get_ref(1)
            .map_err(|_| Error::IntegrityFailed)?
            .as_blob()
            .map_err(|_| Error::IntegrityFailed)?;
        bytes += entry.len() as i64;
        if counter != last + 1 || counter > cutoff.cutoff_counter || bytes > MAX_STAGE_BYTES {
            return Err(Error::IntegrityFailed);
        }
        hash = history
            .verify_prefix_link(entry, cutoff.device, counter, hash)
            .map_err(|_| Error::IntegrityFailed)?;
        if history
            .known_hash(cutoff.device, counter)
            .is_some_and(|known| known != hash)
        {
            return Err(Error::IntegrityFailed);
        }
        last = counter;
    }
    Ok((last, hash))
}

pub(super) fn read_staged(
    db: &Connection,
    op: &storage::Operation,
    origin: [u8; 16],
    counter: u64,
) -> Result<Option<Vec<u8>>> {
    db.query_row(
        "SELECT entry FROM vault_revocation_stage WHERE origin=?1 AND counter=?2",
        (origin, counter as i64),
        |row| row.get(0),
    )
    .optional()
    .map_err(|error| op.sql_error(error))
}

pub(super) fn clear_staged(
    db: &Connection,
    op: &storage::Operation,
    origin: [u8; 16],
) -> Result<()> {
    db.execute(
        "DELETE FROM vault_revocation_stage WHERE origin=?1",
        [origin],
    )
    .map_err(|error| op.sql_error(error))?;
    Ok(())
}
