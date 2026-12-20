use crate::format::{MAX_BACKUP, MAX_CIPHERTEXT, MAX_RECORDS};
use crate::{
    storage::Snapshot, EncryptedRecord, Error, Inventory, LockedVault, Result, StoredRecord,
    UnlockedVault, Vault,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BackupWriteMode {
    #[default]
    CreateNew,
    /// Replace only an existing regular file with a v2 backup signature.
    /// Never use this option to replace a vault database.
    ReplaceExisting,
}

/// Validated recovery copy. Holds derived keys until dropped; no plaintext cache.
pub struct RecoveredVault {
    pub(crate) snapshot: Snapshot,
    session: UnlockedVault,
}
impl std::fmt::Debug for RecoveredVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveredVault([REDACTED])")
    }
}
impl RecoveredVault {
    /// Blocking password derivation and full authentication. Run off the UI thread.
    pub fn open(path: impl AsRef<Path>, password: &[u8]) -> Result<Self> {
        let (envelope, prefix, bytes) = read_encrypted_backup(path.as_ref(), &mut || Ok(()))?;
        let session = envelope.unlock(password)?;
        let snapshot = authenticate_backup(envelope, &prefix, bytes, &session, &mut || Ok(()))?;
        Ok(Self { snapshot, session })
    }
    /// IDs of the authenticated records in this recovery copy.
    pub fn record_ids(&self) -> impl Iterator<Item = [u8; 16]> + '_ {
        self.snapshot.rows.iter().map(|row| row.id)
    }

    pub fn records(&self) -> Result<Vec<StoredRecord>> {
        let records = self
            .session
            .open_records(&self.snapshot.inventory, &self.snapshot.rows)?;
        let mut result = Vec::new();
        result
            .try_reserve_exact(records.len())
            .map_err(|_| Error::ResourceLimit)?;
        for (row, record) in self.snapshot.rows.iter().zip(records) {
            result.push(StoredRecord { id: row.id, record });
        }
        Ok(result)
    }
    /// Publish a separate, locked SQLite vault at an unused destination.
    /// The original backup and any existing vault are never modified.
    pub fn create_vault(&self, path: impl AsRef<Path>) -> Result<Vault> {
        let stage = self.prepare_restore(path)?;
        let destination = stage.stage.destination.clone();
        stage.publish()?;
        Vault::open(destination)
    }

    /// Prepare an authenticated, encrypted database for later publication.
    /// Dropping the result discards the staged files without touching the destination.
    pub fn prepare_restore(&self, path: impl AsRef<Path>) -> Result<PreparedRestore> {
        self.session
            .open_records(&self.snapshot.inventory, &self.snapshot.rows)?;
        let stage = Stage::new(path.as_ref())?;
        destination_unused(&stage.destination)?;
        Vault::write_recovery(&stage.file, &self.snapshot)?;
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&stage.file)
            .map_err(|_| Error::Io)?
            .sync_all()
            .map_err(|_| Error::Io)?;
        Ok(PreparedRestore {
            stage,
            authentication: None,
        })
    }
}

/// Staged recovery database. Publication never replaces an existing vault.
pub struct PreparedRestore {
    stage: Stage,
    authentication: Option<TransferAuthentication>,
}

struct TransferAuthentication {
    session: UnlockedVault,
    envelope: LockedVault,
    bootstrap_tag: [u8; 32],
}

/// A published transfer with the keys that already authenticated its contents.
pub struct PublishedTransfer {
    path: PathBuf,
    authentication: TransferAuthentication,
    durable: bool,
}

impl PublishedTransfer {
    pub fn is_durable(&self) -> bool {
        self.durable
    }

    pub fn open(self) -> Result<Vault> {
        let TransferAuthentication {
            session,
            envelope,
            bootstrap_tag,
        } = self.authentication;
        Vault::open_authenticated_transfer(&self.path, session, &envelope, &bootstrap_tag)
    }
}

impl PreparedRestore {
    /// Verify and stage a first transfer without creating an active vault.
    /// Reconfirm authorization against the verified membership before publish.
    pub fn prepare_first_transfer(
        path: impl AsRef<Path>,
        package: &[u8],
        group: &vigipastore_pairing::Group,
        password: &[u8],
    ) -> Result<(Self, (u8, [u8; 32]))> {
        Self::prepare_first_transfer_checked(path, package, group, password, || Ok(()))
    }

    pub fn prepare_first_transfer_checked(
        path: impl AsRef<Path>,
        package: &[u8],
        group: &vigipastore_pairing::Group,
        password: &[u8],
        mut check: impl FnMut() -> Result<()>,
    ) -> Result<(Self, (u8, [u8; 32]))> {
        let verified = vigipastore_pairing::decode_bootstrap_checked(package, group, || {
            check().map_err(|_| vigipastore_pairing::PairingError::Transport)
        })
        .map_err(|error| match error {
            vigipastore_pairing::PairingError::Transport => Error::Cancelled,
            _ => Error::IntegrityFailed,
        })?;
        let envelope = LockedVault::parse(&verified.header, &verified.wrapped_key)?;
        if envelope.header().vault_id() != group.vault {
            return Err(Error::IntegrityFailed);
        }
        check()?;
        let session = envelope.unlock(password)?;
        check()?;
        let rows = || {
            verified
                .rows
                .iter()
                .map(|row| (&row.id, &row.nonce, row.ciphertext))
        };
        let inventory = session.authenticate_rows_checked(rows(), &mut check)?;
        for row in &verified.payloads {
            check()?;
            session.open_row((&row.id, &row.nonce, row.ciphertext))?;
        }
        let stage = Stage::first_transfer(path.as_ref())?;
        destination_unused(&stage.destination)?;
        Vault::write_recovery_rows(&stage.file, &envelope, &inventory, rows(), &mut check)?;
        let bootstrap_tag = {
            use crate::storage::Storage;
            let storage = Storage::connect(&stage.file, true)?;
            let op = storage.operation()?;
            let tx = storage.begin(&op, true)?;
            let tag =
                crate::vault::write_bootstrap(&tx, &op, &session, &inventory, package, &mut check)?;
            tx.commit(&op)?;
            tag
        };
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&stage.file)
            .map_err(|_| Error::Io)?
            .sync_all()
            .map_err(|_| Error::Io)?;
        let authentication = Some(TransferAuthentication {
            session,
            envelope,
            bootstrap_tag,
        });
        Ok((
            Self {
                stage,
                authentication,
            },
            verified.membership.tip(),
        ))
    }

    pub fn publish(self) -> Result<()> {
        self.publish_with_durability().map(|_| ())
    }

    /// The boolean reports directory durability after a successful publication.
    pub fn publish_with_durability(self) -> Result<bool> {
        destination_unused(&self.stage.destination)?;
        self.stage
            .publish_with_durability(BackupWriteMode::CreateNew)
    }

    /// Publish without overwriting a vault and retain the transfer's verified keys.
    pub fn publish_first_transfer(self) -> Result<PublishedTransfer> {
        let authentication = self.authentication.ok_or(Error::InvalidFormat)?;
        destination_unused(&self.stage.destination)?;
        let durable = self
            .stage
            .publish_with_durability(BackupWriteMode::CreateNew)?;
        Ok(PublishedTransfer {
            path: self.stage.destination.clone(),
            authentication,
            durable,
        })
    }

    pub fn clear_interrupted_first_transfer(path: impl AsRef<Path>) {
        if let Ok(directory) = Stage::first_transfer_directory(path.as_ref()) {
            let _ = fs::remove_dir_all(directory);
        }
    }
}

type EncryptedBackup = (LockedVault, [u8; 192], Zeroizing<Vec<u8>>);

fn read_encrypted_backup(
    path: &Path,
    check: &mut impl FnMut() -> Result<()>,
) -> Result<EncryptedBackup> {
    let meta = fs::symlink_metadata(path).map_err(|_| Error::Io)?;
    if !meta.is_file() {
        return Err(Error::InvalidFormat);
    }
    if meta.len() > MAX_BACKUP as u64 {
        return Err(Error::ResourceLimit);
    }
    let mut file = File::open(path).map_err(|_| Error::Io)?;
    let mut prefix = [0; 192];
    file.read_exact(&mut prefix)
        .map_err(|_| Error::InvalidFormat)?;
    let (envelope, length) = parse_prefix(&prefix)?;
    if meta.len() != 192 + length as u64 {
        return Err(Error::InvalidFormat);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(length)
        .map_err(|_| Error::ResourceLimit)?;
    bytes.resize(length, 0);
    for chunk in bytes.chunks_mut(65536) {
        check()?;
        file.read_exact(chunk).map_err(|_| Error::InvalidFormat)?;
    }
    if file.read(&mut [0]).map_err(|_| Error::Io)? != 0 {
        return Err(Error::InvalidFormat);
    }
    Ok((envelope, prefix, bytes))
}

pub(crate) fn verify_backup_with_session(
    path: &Path,
    expected: &LockedVault,
    session: &UnlockedVault,
    check: &mut impl FnMut() -> Result<()>,
) -> Result<Snapshot> {
    let (envelope, prefix, bytes) = read_encrypted_backup(path, check)?;
    crate::vault::check_envelope(expected, &envelope)?;
    authenticate_backup(envelope, &prefix, bytes, session, check)
}

fn authenticate_backup(
    envelope: LockedVault,
    prefix: &[u8; 192],
    mut bytes: Zeroizing<Vec<u8>>,
    session: &UnlockedVault,
    check: &mut impl FnMut() -> Result<()>,
) -> Result<Snapshot> {
    check()?;
    session.backup_cipher(prefix, &mut bytes, false)?;
    let snapshot = parse_snapshot(envelope, &bytes)?;
    drop(bytes);
    session.verify_records_checked(&snapshot.inventory, &snapshot.rows, check)?;
    Ok(snapshot)
}

fn parse_prefix(prefix: &[u8; 192]) -> Result<(LockedVault, usize)> {
    if &prefix[..8] != b"VPGBKP02" {
        return Err(Error::UnsupportedFormat);
    }
    if prefix[8..12] != 96u32.to_be_bytes() || prefix[108..112] != 48u32.to_be_bytes() {
        return Err(Error::InvalidFormat);
    }
    let length = u64::from_be_bytes(prefix[184..192].try_into().unwrap());
    if length > (MAX_BACKUP - 192) as u64 {
        return Err(Error::ResourceLimit);
    }
    if length < 92 {
        return Err(Error::InvalidFormat);
    }
    Ok((
        LockedVault::parse(&prefix[12..108], &prefix[112..160])?,
        length as usize,
    ))
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(Error::InvalidFormat);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as usize)
    }
}
fn parse_snapshot(envelope: LockedVault, bytes: &[u8]) -> Result<Snapshot> {
    let mut r = Reader(bytes);
    if r.take(8)? != b"VPGSNP02" {
        return Err(Error::UnsupportedFormat);
    }
    let n = r.u32()?;
    if n > 28 + 48 * MAX_RECORDS {
        return Err(Error::ResourceLimit);
    }
    let manifest = r.take(n)?;
    let tag = r.take(32)?;
    let inventory = Inventory::parse(manifest, tag)?;
    let count = r.u32()?;
    if count > MAX_RECORDS {
        return Err(Error::ResourceLimit);
    }
    if n != 28 + 48 * count {
        return Err(Error::InvalidFormat);
    }
    // Each entry needs at least 60 bytes, before allocating the row vector.
    if count > r.0.len() / 60 {
        return Err(Error::InvalidFormat);
    }
    let mut rows = Vec::new();
    rows.try_reserve_exact(count)
        .map_err(|_| Error::ResourceLimit)?;
    let mut previous = None;
    for _ in 0..count {
        let id: [u8; 16] = r.take(16)?.try_into().unwrap();
        if previous.is_some_and(|p| p >= id) {
            return Err(Error::InvalidFormat);
        }
        previous = Some(id);
        let nonce = r.take(24)?;
        let length = r.u32()?;
        if length > MAX_CIPHERTEXT {
            return Err(Error::ResourceLimit);
        }
        rows.push(EncryptedRecord::parse(&id, nonce, r.take(length)?)?);
    }
    if !r.0.is_empty() {
        return Err(Error::InvalidFormat);
    }
    Ok(Snapshot {
        envelope,
        inventory,
        rows,
        bootstrap: None,
        tracking: false,
        sync: false,
        revocation_stage: false,
    })
}

pub(crate) fn encode(
    snapshot: &Snapshot,
    session: &UnlockedVault,
    check: &mut impl FnMut() -> Result<()>,
) -> Result<Vec<u8>> {
    let mut nonce = [0; 24];
    getrandom::getrandom(&mut nonce).map_err(|_| Error::EntropyFailed)?;
    encode_with_nonce(snapshot, session, nonce, check)
}
fn encode_with_nonce(
    snapshot: &Snapshot,
    session: &UnlockedVault,
    nonce: [u8; 24],
    check: &mut impl FnMut() -> Result<()>,
) -> Result<Vec<u8>> {
    session.verify_records_checked(&snapshot.inventory, &snapshot.rows, check)?;
    let length = 284usize
        .checked_add(
            92usize
                .checked_mul(snapshot.rows.len())
                .ok_or(Error::ResourceLimit)?,
        )
        .ok_or(Error::ResourceLimit)?;
    let total = snapshot.rows.iter().try_fold(length, |n, r| {
        n.checked_add(r.ciphertext.len())
            .ok_or(Error::ResourceLimit)
    })?;
    if total > MAX_BACKUP {
        return Err(Error::ResourceLimit);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(total - 192)
        .map_err(|_| Error::ResourceLimit)?;
    bytes.extend_from_slice(b"VPGSNP02");
    bytes.extend_from_slice(&(snapshot.inventory.manifest().len() as u32).to_be_bytes());
    bytes.extend_from_slice(snapshot.inventory.manifest());
    bytes.extend_from_slice(snapshot.inventory.tag());
    bytes.extend_from_slice(&(snapshot.rows.len() as u32).to_be_bytes());
    for row in &snapshot.rows {
        check()?;
        bytes.extend_from_slice(&row.id);
        bytes.extend_from_slice(&row.nonce);
        bytes.extend_from_slice(&(row.ciphertext.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&row.ciphertext);
    }
    let mut prefix = [0; 192];
    prefix[..8].copy_from_slice(b"VPGBKP02");
    prefix[8..12].copy_from_slice(&96u32.to_be_bytes());
    prefix[12..108].copy_from_slice(snapshot.envelope.header().as_bytes());
    prefix[108..112].copy_from_slice(&48u32.to_be_bytes());
    prefix[112..160].copy_from_slice(snapshot.envelope.wrapped_key());
    prefix[160..184].copy_from_slice(&nonce);
    prefix[184..192].copy_from_slice(&((total - 192) as u64).to_be_bytes());
    session.backup_cipher(&prefix, &mut bytes, true)?;
    check()?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(total)
        .map_err(|_| Error::ResourceLimit)?;
    output.extend_from_slice(&prefix);
    output.extend_from_slice(&bytes);
    Ok(output)
}

/// Private same-directory staging. A killed process can leave encrypted remnants.
pub(crate) struct Stage {
    directory: PathBuf,
    pub(crate) file: PathBuf,
    destination: PathBuf,
}
impl Stage {
    pub(crate) fn new(destination: &Path) -> Result<Self> {
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = fs::canonicalize(parent).map_err(|_| Error::Io)?;
        let name = destination.file_name().ok_or(Error::InvalidFormat)?;
        let destination = parent.join(name);
        let mut random = [0; 16];
        getrandom::getrandom(&mut random).map_err(|_| Error::EntropyFailed)?;
        let directory = parent.join(format!(".vigipastore-stage-{:x?}", random));
        Self::create(directory, destination)
    }

    fn first_transfer_directory(destination: &Path) -> Result<PathBuf> {
        let name = destination.file_name().ok_or(Error::InvalidFormat)?;
        let mut staging = std::ffi::OsString::from(".vigipastore-transfer-");
        staging.push(name);
        Ok(destination.with_file_name(staging))
    }

    fn first_transfer(destination: &Path) -> Result<Self> {
        let directory = Self::first_transfer_directory(destination)?;
        Self::create(directory, destination.to_path_buf())
    }

    fn create(directory: PathBuf, destination: PathBuf) -> Result<Self> {
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder
        };
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        builder.create(&directory).map_err(|_| Error::Io)?;
        let file = directory.join("encrypted");
        Ok(Self {
            directory,
            file,
            destination,
        })
    }
    pub(crate) fn write(&self, bytes: &[u8], check: &mut impl FnMut() -> Result<()>) -> Result<()> {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&self.file).map_err(|_| Error::Io)?;
        for chunk in bytes.chunks(65536) {
            check()?;
            file.write_all(chunk).map_err(|_| Error::Io)?;
        }
        file.sync_all().map_err(|_| Error::Io)?;
        check()
    }
    #[cfg(test)]
    fn publish(&self, mode: BackupWriteMode) -> Result<()> {
        self.publish_with_durability(mode).map(|_| ())
    }

    pub(crate) fn publish_with_durability(&self, mode: BackupWriteMode) -> Result<bool> {
        match mode {
            BackupWriteMode::CreateNew => {
                publish_new_file(&self.file, &self.destination)?;
            }
            BackupWriteMode::ReplaceExisting => {
                // An explicit replacement still cannot target a database, directory,
                // symlink, or an arbitrary unrelated file.
                let meta = fs::symlink_metadata(&self.destination).map_err(|_| Error::Io)?;
                if !meta.is_file() {
                    return Err(Error::InvalidFormat);
                }
                let mut signature = [0; 8];
                File::open(&self.destination)
                    .map_err(|_| Error::Io)?
                    .read_exact(&mut signature)
                    .map_err(|_| Error::InvalidFormat)?;
                if &signature != b"VPGBKP02" {
                    return Err(if &signature[..6] == b"VPGBKP" {
                        Error::UnsupportedFormat
                    } else {
                        Error::InvalidFormat
                    });
                }
                fs::rename(&self.file, &self.destination).map_err(|_| Error::Io)?;
            }
        }
        // Publication already succeeded. Report directory sync separately so a
        // caller can withhold a network acknowledgement without losing the vault.
        #[cfg(unix)]
        return Ok(self.destination.parent().is_some_and(|parent| {
            File::open(parent)
                .and_then(|directory| directory.sync_all())
                .is_ok()
        }));
        #[cfg(not(unix))]
        Ok(true)
    }
}
fn publish_new_file(source: &Path, destination: &Path) -> Result<()> {
    // Android's app sandbox denies hard links even inside private storage.
    // RENAME_NOREPLACE publishes atomically and preserves an existing target.
    #[cfg(target_os = "android")]
    let result = rustix::fs::renameat_with(
        rustix::fs::CWD,
        source,
        rustix::fs::CWD,
        destination,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(std::io::Error::from);

    #[cfg(not(target_os = "android"))]
    let result = fs::hard_link(source, destination);

    result.map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            Error::AlreadyExists
        } else {
            Error::Io
        }
    })
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}
fn destination_unused(path: &Path) -> Result<()> {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        match fs::symlink_metadata(Path::new(&p)) {
            Ok(_) => return Err(Error::AlreadyExists),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::Io),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(name: &str) -> Vec<u8> {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../docs/vectors/v2-test-vector.json")).unwrap();
        let s = v[name].as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn fixture() -> (Snapshot, UnlockedVault) {
        let envelope = LockedVault::parse(&hex("header"), &hex("wrapped")).unwrap();
        let session = envelope.unlock(&hex("password")).unwrap();
        let snapshot = parse_snapshot(envelope, &hex("snapshot")).unwrap();
        (snapshot, session)
    }
    #[test]
    fn writer_exactly_matches_published_backup() {
        let (snapshot, session) = fixture();
        let bytes = encode_with_nonce(
            &snapshot,
            &session,
            hex("backup_nonce").try_into().unwrap(),
            &mut || Ok(()),
        )
        .unwrap();
        assert_eq!(bytes, hex("backup"));
    }
    #[test]
    fn snapshot_bounds_order_and_complete_authentication() {
        let (snapshot, session) = fixture();
        let original = hex("snapshot");
        for length in [0, 8, 12, 50, original.len() - 1] {
            assert!(parse_snapshot(snapshot.envelope.clone(), &original[..length]).is_err());
        }
        let manifest_len = snapshot.inventory.manifest().len();
        let count_offset = 12 + manifest_len + 32;
        for (offset, value) in [
            (8, u32::MAX),
            (count_offset, u32::MAX),
            (count_offset, 0),
            (count_offset + 4 + 40, u32::MAX),
        ] {
            let mut bytes = original.clone();
            bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
            assert!(parse_snapshot(snapshot.envelope.clone(), &bytes).is_err());
        }
        let mut extra = original.clone();
        extra.push(0);
        assert!(parse_snapshot(snapshot.envelope.clone(), &extra).is_err());
        // Correct outer AEAD is insufficient: each inner inventory and record
        // must authenticate, even if the outer snapshot was produced by a key holder.
        let mut bad = original.clone();
        bad[12 + manifest_len] ^= 1;
        let parsed = parse_snapshot(snapshot.envelope.clone(), &bad).unwrap();
        assert!(session
            .open_records(&parsed.inventory, &parsed.rows)
            .is_err());
        let mut bad = original;
        *bad.last_mut().unwrap() ^= 1;
        let parsed = parse_snapshot(snapshot.envelope.clone(), &bad).unwrap();
        assert!(session
            .open_records(&parsed.inventory, &parsed.rows)
            .is_err());
        let row = &snapshot.rows[0];
        let rows = vec![row.clone(), row.clone()];
        assert!(session.authenticate_records(&rows).is_err());
        let mut bytes = hex("snapshot");
        let duplicate_manifest = 28 + 96;
        bytes[8..12].copy_from_slice(&(duplicate_manifest as u32).to_be_bytes());
        let mut manifest = snapshot.inventory.manifest().to_vec();
        manifest[24..28].copy_from_slice(&2u32.to_be_bytes());
        manifest.extend_from_slice(&snapshot.inventory.manifest()[28..]);
        let mut duplicate = b"VPGSNP02".to_vec();
        duplicate.extend_from_slice(&(manifest.len() as u32).to_be_bytes());
        duplicate.extend_from_slice(&manifest);
        duplicate.extend_from_slice(snapshot.inventory.tag());
        duplicate.extend_from_slice(&2u32.to_be_bytes());
        duplicate.extend_from_slice(&bytes[count_offset + 4..]);
        duplicate.extend_from_slice(&bytes[count_offset + 4..]);
        assert!(parse_snapshot(snapshot.envelope, &duplicate).is_err());
    }
    #[test]
    fn failed_staging_or_publication_preserves_destination_and_cleans_temporary_files() {
        let mut random = [0; 16];
        getrandom::getrandom(&mut random).unwrap();
        let dir = std::env::temp_dir().join(format!("vpg-stage-test-{:x?}", random));
        fs::create_dir(&dir).unwrap();
        let dest = dir.join("backup");
        fs::write(&dest, hex("backup")).unwrap();
        let old = fs::read(&dest).unwrap();
        {
            let stage = Stage::new(&dest).unwrap();
            let mut calls = 0;
            assert!(matches!(
                stage.write(&vec![42; 100_000], &mut || {
                    calls += 1;
                    if calls == 2 {
                        Err(Error::Cancelled)
                    } else {
                        Ok(())
                    }
                }),
                Err(Error::Cancelled)
            ));
            assert_eq!(fs::read(&dest).unwrap(), old);
        }
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        {
            let stage = Stage::new(&dest).unwrap();
            stage.write(&hex("backup"), &mut || Ok(())).unwrap();
            assert!(matches!(
                stage.publish(BackupWriteMode::CreateNew),
                Err(Error::AlreadyExists)
            ));
            assert_eq!(fs::read(&dest).unwrap(), old);
        }
        let unrelated = dir.join("existing-vault");
        fs::write(&unrelated, b"SQLite format 3\0original").unwrap();
        {
            let stage = Stage::new(&unrelated).unwrap();
            stage.write(&hex("backup"), &mut || Ok(())).unwrap();
            assert!(stage.publish(BackupWriteMode::ReplaceExisting).is_err());
        }
        assert_eq!(fs::read(&unrelated).unwrap(), b"SQLite format 3\0original");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn interrupted_staging_child() {
        let Some(dir) = std::env::var_os("VPG_BACKUP_CHILD_DIR") else {
            return;
        };
        let dir = PathBuf::from(dir);
        let stage = Stage::new(&dir.join("destination")).unwrap();
        let (snapshot, _) = fixture();
        if std::env::var_os("VPG_BACKUP_CHILD_RECOVERY").is_some() {
            Vault::write_recovery(&stage.file, &snapshot).unwrap();
        } else {
            stage.write(&hex("backup"), &mut || Ok(())).unwrap();
        }
        // Publish the completed path atomically: existence alone must not let
        // the parent observe an empty/partial fs::write before killing us.
        fs::write(dir.join("ready.pending"), stage.directory.to_str().unwrap()).unwrap();
        fs::rename(dir.join("ready.pending"), dir.join("ready")).unwrap();
        loop {
            std::thread::park();
        }
    }
    #[test]
    fn killed_export_and_recovery_leave_only_encrypted_staging_and_preserve_existing_files() {
        for recovery in [false, true] {
            let mut random = [0; 16];
            getrandom::getrandom(&mut random).unwrap();
            let dir = std::env::temp_dir().join(format!("vpg-kill-backup-{:x?}", random));
            fs::create_dir(&dir).unwrap();
            let dest = dir.join("destination");
            fs::write(&dest, hex("backup")).unwrap();
            let old = fs::read(&dest).unwrap();
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "backup::tests::interrupted_staging_child",
                    "--nocapture",
                ])
                .env("VPG_BACKUP_CHILD_DIR", &dir);
            if recovery {
                command.env("VPG_BACKUP_CHILD_RECOVERY", "1");
            }
            let mut child = command.spawn().unwrap();
            let start = std::time::Instant::now();
            while !dir.join("ready").exists() {
                if start.elapsed() > std::time::Duration::from_secs(30) {
                    let _ = child.kill();
                    panic!("staging child timeout");
                }
                assert!(child.try_wait().unwrap().is_none());
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            child.kill().unwrap();
            child.wait().unwrap();
            assert_eq!(fs::read(&dest).unwrap(), old);
            let stage = PathBuf::from(fs::read_to_string(dir.join("ready")).unwrap());
            for entry in fs::read_dir(&stage).unwrap() {
                let bytes = fs::read(entry.unwrap().path()).unwrap();
                assert!(!bytes
                    .windows(hex("plaintext").len())
                    .any(|w| w == hex("plaintext")));
                let record = crate::Record::parse(&hex("plaintext")).unwrap();
                for sentinel in [&record.password, &record.login, &record.notes] {
                    if !sentinel.is_empty() {
                        assert!(!bytes
                            .windows(sentinel.len())
                            .any(|w| w == sentinel.as_bytes()));
                    }
                }
                let password = hex("password");
                assert!(!bytes.windows(password.len()).any(|w| w == password));
            }
            if recovery {
                let mut v = Vault::open(stage.join("encrypted")).unwrap();
                v.unlock(&hex("password")).unwrap();
                assert_eq!(v.records().unwrap().len(), 1);
            }
            fs::remove_dir_all(&dir).unwrap();
        }
    }
}
