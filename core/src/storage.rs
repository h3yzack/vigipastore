use crate::{EncryptedRecord, Error, Inventory, LockedVault, Result};
use rusqlite::{
    config::DbConfig, limits::Limit, types::ValueRef, Connection, OpenFlags, Transaction,
    TransactionBehavior,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub(crate) const TABLES: [&str;3] = [
    "CREATE TABLE vault_header (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), header BLOB NOT NULL, wrapped_key BLOB NOT NULL)",
    "CREATE TABLE vault_records (record_id BLOB PRIMARY KEY NOT NULL CHECK (length(record_id) = 16), nonce BLOB NOT NULL CHECK (length(nonce) = 24), ciphertext BLOB NOT NULL) WITHOUT ROWID",
    "CREATE TABLE vault_inventory (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), manifest BLOB NOT NULL, authentication_tag BLOB NOT NULL CHECK (length(authentication_tag) = 32))",
];

pub(crate) const TRANSFER_TABLES: [&str; 2] = [
    "CREATE TABLE vault_bootstrap (chunk_index INTEGER PRIMARY KEY CHECK (chunk_index >= 0), payload BLOB NOT NULL CHECK (length(payload) BETWEEN 1 AND 65536))",
    "CREATE TABLE vault_bootstrap_auth (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), authentication_tag BLOB NOT NULL CHECK (length(authentication_tag) = 32))",
];

pub(crate) const LOCAL_CHANGES: &str =
    "CREATE TABLE vault_local_changes (sequence INTEGER PRIMARY KEY CHECK (sequence > 0), entry BLOB NOT NULL CHECK (length(entry) BETWEEN 1 AND 2097152))";

pub(crate) const SYNC_RECEIPTS: &str =
    "CREATE TABLE vault_sync_receipts (peer BLOB PRIMARY KEY NOT NULL CHECK (length(peer) = 16), counter INTEGER NOT NULL CHECK (counter BETWEEN 0 AND 100000), hash BLOB NOT NULL CHECK (length(hash) = 32), last_success INTEGER NOT NULL CHECK (last_success >= 0), tag BLOB NOT NULL CHECK (length(tag) = 32)) WITHOUT ROWID";

pub(crate) const REVOCATION_STAGE: &str =
    "CREATE TABLE vault_revocation_stage (origin BLOB NOT NULL CHECK (length(origin) = 16), counter INTEGER NOT NULL CHECK (counter BETWEEN 1 AND 100000), entry BLOB NOT NULL CHECK (length(entry) BETWEEN 1 AND 2097152), PRIMARY KEY(origin,counter)) WITHOUT ROWID";

struct Layout {
    transfer: bool,
    tracking: bool,
    sync: bool,
    revocation_stage: bool,
}

/// Cooperative cancellation is sticky until explicitly reset by the owner.
#[derive(Clone, Default)]
pub struct CancellationToken(pub(crate) Arc<AtomicBool>);
impl CancellationToken {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
    pub fn reset(&self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

pub(crate) struct Operation {
    pub(crate) deadline: Instant,
    pub(crate) cancellation: CancellationToken,
}
impl Operation {
    pub(crate) fn check(&self) -> Result<()> {
        if self.cancellation.0.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::ResourceLimit);
        }
        Ok(())
    }
    pub(crate) fn sql_error(&self, error: rusqlite::Error) -> Error {
        if let Err(e) = self.check() {
            return e;
        }
        match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                Error::Busy
            }
            Some(
                rusqlite::ErrorCode::OutOfMemory
                | rusqlite::ErrorCode::TooBig
                | rusqlite::ErrorCode::OperationInterrupted,
            ) => Error::ResourceLimit,
            Some(
                rusqlite::ErrorCode::SystemIoFailure
                | rusqlite::ErrorCode::DiskFull
                | rusqlite::ErrorCode::ReadOnly
                | rusqlite::ErrorCode::CannotOpen
                | rusqlite::ErrorCode::PermissionDenied,
            ) => Error::Io,
            _ => Error::InvalidFormat,
        }
    }
}

pub(crate) struct Storage {
    pub(crate) db: Connection,
    path: PathBuf,
    cancellation: CancellationToken,
    deadline: Arc<Mutex<Instant>>,
    active: Arc<AtomicBool>,
}

pub(crate) struct Snapshot {
    pub(crate) envelope: LockedVault,
    pub(crate) inventory: Inventory,
    pub(crate) rows: Vec<EncryptedRecord>,
    pub(crate) bootstrap: Option<([u8; 32], [u8; 32])>,
    pub(crate) tracking: bool,
    pub(crate) sync: bool,
    pub(crate) revocation_stage: bool,
}

impl Storage {
    pub(crate) fn reserve(path: &Path) -> Result<PathBuf> {
        let path = absolute_path(path)?;
        // An absent main file is not permission to overwrite/recover unrelated
        // artifacts left at the same path by another vault or interrupted work.
        for suffix in ["-wal", "-journal", "-shm"] {
            let mut sidecar = path.as_os_str().to_owned();
            sidecar.push(suffix);
            match fs::symlink_metadata(Path::new(&sidecar)) {
                Ok(_) => return Err(Error::AlreadyExists),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(Error::Io),
            }
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                Error::AlreadyExists
            } else {
                Error::Io
            }
        })?;
        Ok(path)
    }

    pub(crate) fn connect(path: &Path, existing: bool) -> Result<Self> {
        Self::connect_with_access(path, existing, OpenFlags::SQLITE_OPEN_READ_WRITE)
    }

    pub(crate) fn connect_read_only(path: &Path) -> Result<Self> {
        Self::connect_with_access(path, true, OpenFlags::SQLITE_OPEN_READ_ONLY)
    }

    fn connect_with_access(path: &Path, existing: bool, access: OpenFlags) -> Result<Self> {
        let path = absolute_path(path)?;
        check_files(&path)?;
        if existing {
            let mut file = fs::File::open(&path).map_err(|_| Error::Io)?;
            let mut bytes = [0u8; 100];
            file.read_exact(&mut bytes)
                .map_err(|_| Error::InvalidFormat)?;
            if &bytes[..16] != b"SQLite format 3\0" {
                return Err(Error::InvalidFormat);
            }
            // Reject newer main-file versions before SQLite can recover journals
            // or touch shared-memory files. WAL-visible versions are checked in
            // the read transaction as well.
            let version = u32::from_be_bytes(bytes[60..64].try_into().expect("fixed field"));
            if !matches!(version, 2 | 3) {
                return Err(Error::UnsupportedFormat);
            }
        }
        let flags = access | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let mut db = Connection::open_with_flags(&path, flags).map_err(|_| Error::Io)?;
        configure(&db)?;
        let cancellation = CancellationToken::default();
        let deadline = Arc::new(Mutex::new(Instant::now()));
        let active = Arc::new(AtomicBool::new(false));
        let (token, clock, running) = (cancellation.clone(), deadline.clone(), active.clone());
        db.progress_handler(
            1000,
            Some(move || {
                running.load(Ordering::Relaxed)
                    && (token.0.load(Ordering::Relaxed)
                        || clock.lock().map_or(true, |end| Instant::now() >= *end))
            }),
        )
        .map_err(|_| Error::Io)?;
        Ok(Self {
            db,
            path,
            cancellation,
            deadline,
            active,
        })
    }

    pub(crate) fn token(&self) -> CancellationToken {
        self.cancellation.clone()
    }

    /// Serialize database commits and their subsequent protected checkpoints
    /// across application processes. SQLite alone releases its lock at commit.
    pub(crate) fn lock_tracking(&self) -> Result<fs::File> {
        let mut name = self.path.as_os_str().to_os_string();
        name.push(".tracking-lock");
        match fs::symlink_metadata(&name) {
            Ok(metadata) if !metadata.is_file() => return Err(Error::InvalidFormat),
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(Error::Io),
            _ => {}
        }
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&name).map_err(|_| Error::Io)?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => Err(Error::Busy),
            Err(std::fs::TryLockError::Error(_)) => Err(Error::Io),
        }
    }

    pub(crate) fn operation(&self) -> Result<Operation> {
        let op = Operation {
            deadline: Instant::now() + Duration::from_secs(5),
            cancellation: self.cancellation.clone(),
        };
        op.check()?;
        check_files(&self.path)?;
        *self.deadline.lock().map_err(|_| Error::ResourceLimit)? = op.deadline;
        Ok(op)
    }

    pub(crate) fn begin(&self, op: &Operation, write: bool) -> Result<ControlledTransaction<'_>> {
        self.begin_with(
            op,
            if write {
                TransactionBehavior::Immediate
            } else {
                TransactionBehavior::Deferred
            },
        )
    }

    pub(crate) fn begin_with(
        &self,
        op: &Operation,
        behavior: TransactionBehavior,
    ) -> Result<ControlledTransaction<'_>> {
        op.check()?;
        let transaction =
            Transaction::new_unchecked(&self.db, behavior).map_err(|e| op.sql_error(e))?;
        self.active.store(true, Ordering::Relaxed);
        Ok(ControlledTransaction {
            transaction: Some(transaction),
            active: self.active.clone(),
        })
    }
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
    let name = path.file_name().ok_or(Error::Io)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = fs::canonicalize(parent).map_err(|_| Error::Io)?;
    Ok(parent.join(name))
}

pub(crate) fn check_files(path: &Path) -> Result<()> {
    let mut total = 0u64;
    for suffix in ["", "-wal", "-journal", "-shm"] {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        match fs::symlink_metadata(Path::new(&file)) {
            Ok(metadata) => {
                if !metadata.is_file() || metadata.file_type().is_symlink() {
                    return Err(Error::Io);
                }
                if metadata.len() > 536_870_912 {
                    return Err(Error::ResourceLimit);
                }
                total = total
                    .checked_add(metadata.len())
                    .ok_or(Error::ResourceLimit)?;
                if total > 1_073_741_824 {
                    return Err(Error::ResourceLimit);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !suffix.is_empty() => {}
            Err(_) => return Err(Error::Io),
        }
    }
    Ok(())
}

fn configure(db: &Connection) -> Result<()> {
    // Opening an unrecognized WAL-backed database must not checkpoint it when
    // validation fails and the connection is dropped. Normal write commits keep
    // SQLite's default automatic checkpoint behavior.
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .map_err(|_| Error::InvalidFormat)?;
    for (limit, value) in [
        (Limit::SQLITE_LIMIT_LENGTH, 8 * 1024 * 1024),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 65536),
        (Limit::SQLITE_LIMIT_EXPR_DEPTH, 32),
        (Limit::SQLITE_LIMIT_COLUMN, 16),
        (Limit::SQLITE_LIMIT_VARIABLE_NUMBER, 32),
        (Limit::SQLITE_LIMIT_ATTACHED, 0),
        (Limit::SQLITE_LIMIT_SCHEMA, 32),
    ] {
        db.set_limit(limit, value)
            .map_err(|_| Error::InvalidFormat)?;
    }
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(|_| Error::InvalidFormat)?;
    db.busy_timeout(Duration::from_secs(1))
        .map_err(|_| Error::Io)?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA synchronous=FULL;",
    )
    .map_err(|_| Error::InvalidFormat)?;
    let page_size: i64 = db
        .pragma_query_value(None, "page_size", |r| r.get(0))
        .map_err(|_| Error::InvalidFormat)?;
    if !(512..=65536).contains(&page_size) {
        return Err(Error::InvalidFormat);
    }
    // A successful write must not grow the main database beyond the reader's
    // own size policy and make it impossible to reopen through this API.
    db.pragma_update(None, "max_page_count", 536_870_912i64 / page_size)
        .map_err(|_| Error::Io)?;
    Ok(())
}

fn compact(sql: &str) -> String {
    sql.chars()
        .filter(|c| !c.is_ascii_whitespace())
        .flat_map(char::to_uppercase)
        .collect()
}

fn validate_schema(db: &Connection, op: &Operation) -> Result<Layout> {
    op.check()?;
    let version: i64 = db
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|e| op.sql_error(e))?;
    if !matches!(version, 2 | 3) {
        return Err(Error::UnsupportedFormat);
    }
    let mut stmt = db
        .prepare("SELECT type,name,tbl_name,sql FROM sqlite_schema LIMIT 33")
        .map_err(|e| op.sql_error(e))?;
    let mut entries = stmt.query([]).map_err(|e| op.sql_error(e))?;
    let mut seen = [false; 8];
    while let Some(row) = entries.next().map_err(|e| op.sql_error(e))? {
        op.check()?;
        let typ: &str = row
            .get_ref(0)
            .map_err(|_| Error::InvalidFormat)?
            .as_str()
            .map_err(|_| Error::InvalidFormat)?;
        let name: &str = row
            .get_ref(1)
            .map_err(|_| Error::InvalidFormat)?
            .as_str()
            .map_err(|_| Error::InvalidFormat)?;
        let table: &str = row
            .get_ref(2)
            .map_err(|_| Error::InvalidFormat)?
            .as_str()
            .map_err(|_| Error::InvalidFormat)?;
        if typ == "table" && matches!(name, "sqlite_stat1" | "sqlite_stat4") {
            let expected = if name == "sqlite_stat1" {
                "CREATE TABLE sqlite_stat1(tbl,idx,stat)"
            } else {
                "CREATE TABLE sqlite_stat4(tbl,idx,neq,nlt,ndlt,sample)"
            };
            let sql = row
                .get_ref(3)
                .map_err(|_| Error::InvalidFormat)?
                .as_str()
                .map_err(|_| Error::InvalidFormat)?;
            if table != name || sql.len() > 65536 || compact(sql) != compact(expected) {
                return Err(Error::InvalidFormat);
            }
            continue;
        }
        if typ == "index"
            && name == "sqlite_autoindex_vault_records_1"
            && table == "vault_records"
            && matches!(row.get_ref(3), Ok(ValueRef::Null))
        {
            continue;
        }
        let index = match name {
            "vault_header" => 0,
            "vault_records" => 1,
            "vault_inventory" => 2,
            "vault_bootstrap" if version == 3 => 3,
            "vault_bootstrap_auth" if version == 3 => 4,
            "vault_local_changes" if version == 3 => 5,
            "vault_sync_receipts" if version == 3 => 6,
            "vault_revocation_stage" if version == 3 => 7,
            _ => return Err(Error::InvalidFormat),
        };
        let sql: &str = row
            .get_ref(3)
            .map_err(|_| Error::InvalidFormat)?
            .as_str()
            .map_err(|_| Error::InvalidFormat)?;
        if typ != "table"
            || table != name
            || seen[index]
            || sql.len() > 65536
            || compact(sql)
                != compact(if index < TABLES.len() {
                    TABLES[index]
                } else if index == 5 {
                    LOCAL_CHANGES
                } else if index == 6 {
                    SYNC_RECEIPTS
                } else if index == 7 {
                    REVOCATION_STAGE
                } else {
                    TRANSFER_TABLES[index - TABLES.len()]
                })
        {
            return Err(Error::InvalidFormat);
        }
        seen[index] = true;
    }
    if seen[..5] != [true, true, true, version == 3, version == 3] {
        return Err(if version == 3 {
            Error::UnsupportedFormat
        } else {
            Error::InvalidFormat
        });
    }
    if (seen[7] && !seen[6]) || (seen[6] && !seen[5]) {
        return Err(Error::InvalidFormat);
    }
    Ok(Layout {
        transfer: version == 3,
        tracking: seen[5],
        sync: seen[6],
        revocation_stage: seen[7],
    })
}

fn blob<'a>(row: &'a rusqlite::Row<'_>, index: usize) -> Result<&'a [u8]> {
    row.get_ref(index)
        .map_err(|_| Error::InvalidFormat)?
        .as_blob()
        .map_err(|_| Error::InvalidFormat)
}

pub(crate) fn snapshot(db: &Connection, op: &Operation) -> Result<Snapshot> {
    let layout = validate_schema(db, op)?;
    let envelope = {
        let mut stmt = db
            .prepare("SELECT singleton,header,wrapped_key FROM vault_header LIMIT 2")
            .map_err(|e| op.sql_error(e))?;
        let mut rows = stmt.query([]).map_err(|e| op.sql_error(e))?;
        let row = rows
            .next()
            .map_err(|e| op.sql_error(e))?
            .ok_or(Error::InvalidFormat)?;
        if row.get::<_, i64>(0).map_err(|_| Error::InvalidFormat)? != 1 {
            return Err(Error::InvalidFormat);
        }
        let result = LockedVault::parse(blob(row, 1)?, blob(row, 2)?)?;
        if rows.next().map_err(|e| op.sql_error(e))?.is_some() {
            return Err(Error::InvalidFormat);
        }
        result
    };
    let inventory = {
        let mut stmt = db
            .prepare("SELECT singleton,manifest,authentication_tag FROM vault_inventory LIMIT 2")
            .map_err(|e| op.sql_error(e))?;
        let mut rows = stmt.query([]).map_err(|e| op.sql_error(e))?;
        let row = rows
            .next()
            .map_err(|e| op.sql_error(e))?
            .ok_or(Error::InvalidFormat)?;
        if row.get::<_, i64>(0).map_err(|_| Error::InvalidFormat)? != 1 {
            return Err(Error::InvalidFormat);
        }
        let result = Inventory::parse(blob(row, 1)?, blob(row, 2)?)?;
        if rows.next().map_err(|e| op.sql_error(e))?.is_some() {
            return Err(Error::InvalidFormat);
        }
        result
    };
    Ok(Snapshot {
        envelope,
        inventory,
        rows: read_records(db, op)?,
        bootstrap: if layout.transfer {
            Some(bootstrap_proof(db, op)?)
        } else {
            None
        },
        tracking: layout.tracking,
        sync: layout.sync,
        revocation_stage: layout.revocation_stage,
    })
}
pub(crate) fn read_records(db: &Connection, op: &Operation) -> Result<Vec<EncryptedRecord>> {
    let count: i64 = db
        .query_row("SELECT count(*) FROM vault_records", [], |r| r.get(0))
        .map_err(|e| op.sql_error(e))?;
    if !(0..=100_000).contains(&count) {
        return Err(Error::ResourceLimit);
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(count as usize)
        .map_err(|_| Error::ResourceLimit)?;
    let mut stmt = db
        .prepare("SELECT record_id,nonce,ciphertext FROM vault_records ORDER BY record_id")
        .map_err(|e| op.sql_error(e))?;
    let mut rows = stmt.query([]).map_err(|e| op.sql_error(e))?;
    let mut size = 284usize;
    while let Some(row) = rows.next().map_err(|e| op.sql_error(e))? {
        op.check()?;
        let cipher = blob(row, 2)?;
        size = size
            .checked_add(92)
            .and_then(|n| n.checked_add(cipher.len()))
            .ok_or(Error::ResourceLimit)?;
        if size > 268_435_456 || output.len() >= count as usize {
            return Err(Error::ResourceLimit);
        }
        output.push(EncryptedRecord::parse(
            blob(row, 0)?,
            blob(row, 1)?,
            cipher,
        )?);
    }
    op.check()?;
    Ok(output)
}

pub(crate) fn read_bootstrap(db: &Connection, op: &Operation) -> Result<Vec<u8>> {
    let mut package = Vec::new();
    visit_bootstrap(db, op, |chunk| {
        package
            .try_reserve(chunk.len())
            .map_err(|_| Error::ResourceLimit)?;
        package.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(package)
}

pub(crate) fn visit_local_changes(
    db: &Connection,
    op: &Operation,
    mut visit: impl FnMut(u64, &[u8]) -> Result<()>,
) -> Result<()> {
    let mut statement = db
        .prepare("SELECT sequence,entry FROM vault_local_changes ORDER BY sequence LIMIT 100128")
        .map_err(|e| op.sql_error(e))?;
    let mut rows = statement.query([]).map_err(|e| op.sql_error(e))?;
    let mut sequence = 0i64;
    let mut total = 0usize;
    while let Some(row) = rows.next().map_err(|e| op.sql_error(e))? {
        op.check()?;
        sequence += 1;
        let entry = blob(row, 1)?;
        if row.get::<_, i64>(0).map_err(|_| Error::InvalidFormat)? != sequence {
            return Err(Error::IntegrityFailed);
        }
        total += entry.len();
        if sequence > 100_127
            || entry.is_empty()
            || entry.len() > 2 * 1024 * 1024
            || total > 252 * 1024 * 1024
        {
            return Err(Error::ResourceLimit);
        }
        visit(sequence as u64, entry)?;
    }
    Ok(())
}

fn bootstrap_proof(db: &Connection, op: &Operation) -> Result<([u8; 32], [u8; 32])> {
    let tag: Vec<u8> = db
        .query_row(
            "SELECT authentication_tag FROM vault_bootstrap_auth WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .map_err(|e| op.sql_error(e))?;
    let mut digest = Sha256::new();
    visit_bootstrap(db, op, |payload| {
        digest.update(payload);
        Ok(())
    })?;
    Ok((
        digest.finalize().into(),
        tag.try_into().map_err(|_| Error::InvalidFormat)?,
    ))
}

pub(crate) fn visit_bootstrap(
    db: &Connection,
    op: &Operation,
    mut visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut query = db
        .prepare("SELECT chunk_index,payload FROM vault_bootstrap ORDER BY chunk_index")
        .map_err(|e| op.sql_error(e))?;
    let mut rows = query.query([]).map_err(|e| op.sql_error(e))?;
    let mut index = 0i64;
    let mut total = 0usize;
    while let Some(row) = rows.next().map_err(|e| op.sql_error(e))? {
        op.check()?;
        let payload = blob(row, 1)?;
        if row.get::<_, i64>(0).map_err(|_| Error::InvalidFormat)? != index
            || !(1..=65536).contains(&payload.len())
            || total != index as usize * 65536
        {
            return Err(Error::InvalidFormat);
        }
        total += payload.len();
        if total > vigipastore_pairing::MAX_BOOTSTRAP_BYTES {
            return Err(Error::ResourceLimit);
        }
        visit(payload)?;
        index += 1;
    }
    if index == 0 {
        return Err(Error::InvalidFormat);
    }
    Ok(())
}

pub(crate) fn write_inventory(
    db: &Connection,
    op: &Operation,
    inventory: &Inventory,
) -> Result<()> {
    let count = db
        .execute(
            "UPDATE vault_inventory SET manifest=?1,authentication_tag=?2 WHERE singleton=1",
            (inventory.manifest(), inventory.tag().as_slice()),
        )
        .map_err(|e| op.sql_error(e))?;
    if count != 1 {
        return Err(Error::InvalidFormat);
    }
    Ok(())
}

// Disable cancellation/deadline callbacks before rollback cleanup, including
// failures after a row was written. Commit is one non-cancellable durability
// boundary after the final cooperative check; SQLite busy timeout still applies.
pub(crate) struct ControlledTransaction<'a> {
    transaction: Option<Transaction<'a>>,
    active: Arc<AtomicBool>,
}
impl std::ops::Deref for ControlledTransaction<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.transaction.as_ref().expect("active transaction")
    }
}
impl Drop for ControlledTransaction<'_> {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Relaxed);
    }
}
impl ControlledTransaction<'_> {
    pub(crate) fn commit(mut self, op: &Operation) -> Result<()> {
        op.check()?;
        self.active.store(false, Ordering::Relaxed);
        self.transaction
            .take()
            .expect("active transaction")
            .commit()
            .map_err(|e| op.sql_error(e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn progress_deadline_and_sqlite_blob_limits_stop_unbounded_queries() {
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).unwrap();
        let dir = std::env::temp_dir().join(format!("vigipastore-storage-unit-{:x?}", random));
        fs::create_dir(&dir).unwrap();
        let path = Storage::reserve(&dir.join("vault.sqlite")).unwrap();
        let storage = Storage::connect(&path, false).unwrap();
        let op = storage.operation().unwrap();
        let tx = storage.begin(&op, true).unwrap();
        let error = tx
            .query_row("SELECT zeroblob(8388609)", [], |r| r.get::<_, Vec<u8>>(0))
            .unwrap_err();
        assert_eq!(op.sql_error(error), Error::ResourceLimit);
        *storage.deadline.lock().unwrap() = Instant::now() - Duration::from_secs(1);
        let error=tx.query_row("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<1000000) SELECT sum(x) FROM n",[],|r|r.get::<_,i64>(0)).unwrap_err();
        assert_eq!(op.sql_error(error), Error::ResourceLimit);
        drop(tx);
        drop(storage);
        fs::remove_dir_all(dir).unwrap();
    }
}
