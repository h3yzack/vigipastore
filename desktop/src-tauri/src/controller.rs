mod backup_reminder;
#[cfg(all(feature = "native", target_os = "macos"))]
mod browser_access;
#[cfg(all(feature = "native", target_os = "macos"))]
pub(crate) use browser_access::valid_origin;
mod csv;
mod favorites;
#[cfg(all(feature = "native", target_os = "macos"))]
mod touch_id;
mod vault_switch;

use crate::vault_catalog::{VaultCatalog, VaultEntry};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use vigipastore_core::{
    BackupWriteMode, CancellationToken, GeneratedPassword, KdfParams, PassphraseOptions,
    PasswordDate, PasswordOptions, Record, RecoveredVault, Vault,
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, String>;
pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
pub(crate) fn development_creation_enabled() -> bool {
    cfg!(all(
        debug_assertions,
        vigipastore_development_profile,
        feature = "development-vault-creation"
    ))
}
pub(crate) fn creation_params() -> Option<KdfParams> {
    if development_creation_enabled() {
        return Some(KdfParams {
            memory_kib: 65536,
            iterations: 2,
            parallelism: 1,
        });
    }
    let target = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "macos-arm64"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "windows-x64"
    } else {
        return None;
    };
    vigipastore_core::creation_profile(target)
        .ok()
        .flatten()
        .map(|profile| profile.params)
}
pub(crate) fn creation_enabled() -> bool {
    creation_params().is_some()
}
pub(crate) fn data_directory(default: PathBuf, development_override: Option<PathBuf>) -> PathBuf {
    if development_creation_enabled() {
        development_override.unwrap_or_else(|| default.join("development"))
    } else {
        default
    }
}
pub(crate) struct Gate {
    transition: Mutex<()>,
    epoch: AtomicU64,
    last_activity: AtomicU64,
    timeout: AtomicU64,
    unlocked: AtomicBool,
    recovery: AtomicBool,
}
impl Gate {
    pub(crate) fn new() -> Self {
        Self {
            transition: Mutex::new(()),
            epoch: AtomicU64::new(0),
            last_activity: AtomicU64::new(now()),
            timeout: AtomicU64::new(300),
            unlocked: AtomicBool::new(false),
            recovery: AtomicBool::new(false),
        }
    }
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }
    pub(crate) fn timeout(&self) -> u64 {
        self.timeout.load(Ordering::SeqCst)
    }
    pub(crate) fn touch(&self) {
        self.last_activity.store(now(), Ordering::SeqCst);
    }
    pub(crate) fn expired(&self) -> bool {
        now()
            .checked_sub(self.last_activity.load(Ordering::SeqCst))
            .is_none_or(|elapsed| elapsed >= self.timeout())
    }
    pub(crate) fn valid(&self, epoch: u64) -> bool {
        epoch == self.epoch() && (!self.has_session() || !self.expired())
    }
    #[cfg(test)]
    pub(crate) fn lock(&self) {
        self.lock_at(None);
    }
    fn lock_at(&self, expected: Option<u64>) -> Option<u64> {
        let _guard = self.transition.lock().unwrap_or_else(|e| e.into_inner());
        if expected.is_some_and(|epoch| epoch != self.epoch()) {
            return None;
        }
        self.publish_lock();
        Some(self.epoch())
    }
    fn publish_lock(&self) {
        self.unlocked.store(false, Ordering::SeqCst);
        self.recovery.store(false, Ordering::SeqCst);
        self.epoch.fetch_add(1, Ordering::SeqCst);
    }
    pub(crate) fn complete(&self, epoch: u64, unlocked: bool, recovery: bool) -> bool {
        let _guard = self.transition.lock().unwrap_or_else(|e| e.into_inner());
        if !self.valid(epoch) {
            return false;
        }
        if unlocked || recovery {
            self.touch();
        }
        self.unlocked.store(unlocked, Ordering::SeqCst);
        self.recovery.store(recovery, Ordering::SeqCst);
        true
    }
    pub(crate) fn set_timeout(&self, seconds: u64) -> Result<()> {
        if !(60..=3600).contains(&seconds) {
            return Err("InvalidConfiguration".into());
        }
        self.timeout.store(seconds, Ordering::SeqCst);
        Ok(())
    }
    pub(crate) fn has_session(&self) -> bool {
        self.is_unlocked() || self.recovery.load(Ordering::SeqCst)
    }
    pub(crate) fn is_unlocked(&self) -> bool {
        self.unlocked.load(Ordering::SeqCst)
    }
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Operation {
    Status {},
    Create {
        password: String,
        confirmation: String,
    },
    Unlock {
        password: String,
    },
    PickVault {
        id: Option<String>,
    },
    SwitchVault {
        id: String,
        #[serde(deserialize_with = "deserialize_secret")]
        password: Zeroizing<String>,
    },
    CreateVault {
        name: String,
        #[serde(deserialize_with = "deserialize_secret")]
        password: Zeroizing<String>,
        #[serde(deserialize_with = "deserialize_secret")]
        confirmation: Zeroizing<String>,
        restore: bool,
    },
    #[serde(rename_all = "camelCase")]
    ChangeMasterPassword {
        #[serde(deserialize_with = "deserialize_secret")]
        current_password: Zeroizing<String>,
        #[serde(deserialize_with = "deserialize_secret")]
        new_password: Zeroizing<String>,
        #[serde(deserialize_with = "deserialize_secret")]
        confirmation: Zeroizing<String>,
    },
    List {
        query: Option<String>,
    },
    ListTags {},
    PasswordReuse {},
    PasswordAge {},
    WeakPasswords {},
    Read {
        id: String,
    },
    SetFavorite {
        id: String,
        favorite: bool,
    },
    Save {
        id: Option<String>,
        record: RecordInput,
    },
    Delete {
        id: String,
    },
    Generate {
        length: usize,
        uppercase: bool,
        lowercase: bool,
        digits: bool,
        symbols: bool,
    },
    GeneratePassphrase {
        word_count: usize,
        separator: char,
    },
    Export {
        replace: bool,
    },
    SetBackupReminder {
        days: u8,
    },
    CsvPreview {},
    CsvCommit {
        draft: u64,
        rows: Vec<usize>,
    },
    CsvCancel {
        draft: u64,
    },
    Recover {
        password: String,
    },
    RecoveryList {},
    RecoveryActivate {},
    RecoveryImport {
        ids: Vec<String>,
    },
    CloseRecovery {},
    Configure {
        seconds: u64,
    },
    Copy {
        id: Option<String>,
        field: String,
    },
}
pub(crate) fn deserialize_secret<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecordInput {
    pub title: String,
    pub login: String,
    pub password: String,
    pub website: String,
    pub notes: String,
    pub tags: Vec<String>,
}
impl From<RecordInput> for Record {
    fn from(r: RecordInput) -> Self {
        Self {
            created_at: 0,
            modified_at: 0,
            password_date: None,
            title: r.title,
            login: r.login,
            password: r.password,
            website: r.website,
            notes: r.notes,
            tags: r.tags,
        }
    }
}
pub(crate) fn id(s: &str) -> Result<[u8; 16]> {
    if s.len() != 32 || !s.is_ascii() {
        return Err("InvalidFormat".into());
    }
    let mut id = [0; 16];
    for (i, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| "InvalidFormat")?;
    }
    Ok(id)
}
pub(crate) fn hex<const N: usize>(id: &[u8; N]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}
fn error(e: vigipastore_core::Error) -> String {
    format!("{e:?}")
}
fn password_change_error(failure: vigipastore_core::Error) -> String {
    use vigipastore_core::Error;
    match failure {
        Error::UnlockFailed => "CurrentPasswordIncorrect".into(),
        Error::InvalidFormat => "InvalidMasterPassword".into(),
        Error::UnsupportedFormat => "PasswordChangeUnavailable".into(),
        failure => error(failure),
    }
}
fn summary(r: vigipastore_core::StoredRecord) -> Value {
    json!({"id":hex(&r.id),"title":r.record.title,"login":r.record.login,"tags":r.record.tags})
}
fn saved_password_date(record: &Record) -> Value {
    match record.saved_password_date() {
        Some(PasswordDate::TrackedSince(at)) => json!({"kind":"tracked_since","at":at}),
        Some(PasswordDate::Updated(at)) => json!({"kind":"updated","at":at}),
        None => Value::Null,
    }
}
const BACKUP_EXPORT_TIMESTAMP_MARKER: &[u8] = b"VPE1";
const MAX_DESKTOP_TIMESTAMP_MS: u64 = 8_640_000_000_000_000;

fn read_backup_export(path: &Path) -> io::Result<u64> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid backup export timestamp",
        )
    };
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(invalid());
    }

    let mut bytes = Vec::new();
    let limit = BACKUP_EXPORT_TIMESTAMP_MARKER.len() + size_of::<u64>() + 1;
    File::open(path)?
        .take(limit as u64)
        .read_to_end(&mut bytes)?;
    let timestamp = bytes
        .strip_prefix(BACKUP_EXPORT_TIMESTAMP_MARKER)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u64::from_le_bytes)
        .filter(|time| (1..=MAX_DESKTOP_TIMESTAMP_MS).contains(time))
        .ok_or_else(invalid)?;
    Ok(timestamp)
}

fn desktop_timestamp() -> Option<u64> {
    now()
        .checked_mul(1000)
        .filter(|time| (1..=MAX_DESKTOP_TIMESTAMP_MS).contains(time))
}

fn record_backup_export(path: &Path, timestamp: u64) -> io::Result<()> {
    // The user can export to any writable location, including this path.
    // Preserve foreign files even if they appeared during backup publication.
    let replace = match read_backup_export(path) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error),
    };
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staged = tempfile::NamedTempFile::new_in(directory)?;
    staged.write_all(BACKUP_EXPORT_TIMESTAMP_MARKER)?;
    staged.write_all(&timestamp.to_le_bytes())?;
    staged.as_file().sync_all()?;
    if replace {
        staged.persist(path)?;
    } else {
        staged.persist_noclobber(path)?;
    }
    Ok(())
}

struct PickedVault {
    token: String,
    path: PathBuf,
    relocation: Option<String>,
}
struct Data {
    path: PathBuf,
    vault_id: String,
    catalog: Option<VaultCatalog>,
    picked: Option<PickedVault>,
    next_pick: u64,
    vault: Option<Vault>,
    recovery: Option<RecoveredVault>,
    generated: Option<Zeroizing<String>>,
    csv_draft: Option<crate::csv_import::Draft>,
    csv_draft_sequence: u64,
    favorites: Option<favorites::Favorites>,
    unrecorded_backup_export: Option<u64>,
}
impl Data {
    fn entry(&self) -> Option<&VaultEntry> {
        self.catalog.as_ref()?.entry(&self.vault_id)
    }

    fn exists(&self) -> bool {
        self.entry().is_some() || self.path.exists()
    }

    fn metadata_directory(&self) -> &Path {
        self.catalog.as_ref().map_or_else(
            || self.path.parent().unwrap_or_else(|| Path::new(".")),
            |catalog| catalog.root.as_path(),
        )
    }

    #[cfg(all(feature = "native", target_os = "macos"))]
    fn transfer_recovery_directory(&self) -> PathBuf {
        let name = if self.vault_id == crate::vault_catalog::DEFAULT_VAULT {
            "Transfer Recovery".to_owned()
        } else {
            format!("Transfer Recovery-{}", self.vault_id)
        };
        self.metadata_directory().join(name)
    }

    fn lock(&mut self) {
        if let Some(v) = &mut self.vault {
            v.lock();
        }
        self.recovery = None;
        self.generated = None;
        self.csv_draft = None;
        self.favorites = None;
        self.unrecorded_backup_export = None;
    }
}

#[repr(u8)]
enum TrackingIssue {
    StorageUnavailable = 1,
    RecoveryRequired = 2,
    UnsupportedPlatform = 3,
}

#[cfg(all(feature = "native", target_os = "macos"))]
type LoadAdministrator =
    fn(
        [u8; 16],
        [u8; 32],
    ) -> vigipastore_core::Result<Option<vigipastore_pairing::AdministratorState>>;

pub(crate) struct Controller {
    pub(crate) gate: Arc<Gate>,
    data: Mutex<Data>,
    handoff: RwLock<()>,
    cancellation: Mutex<Option<CancellationToken>>,
    tracking_issue: AtomicU8,
    #[cfg(all(feature = "native", target_os = "macos"))]
    load_administrator: LoadAdministrator,
    #[cfg(all(feature = "native", target_os = "macos"))]
    load_checkpoint: crate::protected::LoadCheckpoint,
}
impl Controller {
    #[cfg(test)]
    pub(crate) fn new(path: PathBuf) -> Self {
        Self::with_storage(path, crate::vault_catalog::DEFAULT_VAULT.to_owned(), None)
    }

    pub(crate) fn with_catalog(directory: PathBuf) -> io::Result<Self> {
        let catalog = VaultCatalog::open(directory)?;
        let id = catalog.selected().to_owned();
        let path = catalog
            .entry(&id)
            .map_or_else(|| catalog.default_path(), |entry| entry.path.clone());
        Ok(Self::with_storage(path, id, Some(catalog)))
    }

    fn with_storage(path: PathBuf, vault_id: String, catalog: Option<VaultCatalog>) -> Self {
        Self {
            gate: Arc::new(Gate::new()),
            data: Mutex::new(Data {
                path,
                vault_id,
                catalog,
                picked: None,
                next_pick: 0,
                vault: None,
                recovery: None,
                generated: None,
                csv_draft: None,
                csv_draft_sequence: 0,
                favorites: None,
                unrecorded_backup_export: None,
            }),
            handoff: RwLock::new(()),
            cancellation: Mutex::new(None),
            tracking_issue: AtomicU8::new(0),
            #[cfg(all(feature = "native", target_os = "macos"))]
            load_administrator: crate::protected::load_administrator,
            #[cfg(all(feature = "native", target_os = "macos"))]
            load_checkpoint: crate::protected::load_checkpoint,
        }
    }
    #[cfg(test)]
    pub(crate) fn lock(&self) {
        self.lock_at(None);
    }

    pub(crate) fn lock_at(&self, epoch: Option<u64>) -> Option<u64> {
        let locked = self.gate.lock_at(epoch)?;
        if let Ok(token) = self.cancellation.lock() {
            if self.gate.epoch() == locked {
                if let Some(token) = &*token {
                    token.cancel();
                }
            }
        }
        if let Ok(mut data) = self.data.try_lock() {
            if self.gate.epoch() == locked {
                data.lock();
            }
        }
        Some(locked)
    }
    pub(crate) fn purge_locked(&self) {
        if let Ok(mut data) = self.data.try_lock() {
            if !self.gate.has_session() {
                data.lock();
            }
        }
    }

    #[cfg(all(feature = "native", target_os = "macos"))]
    fn start_tracking(&self, vault: &mut Vault) {
        use crate::protected::KeychainCheckpoint;
        use vigipastore_core::Error;

        let issue = (|| {
            let envelope = vault.authenticated_envelope()?;
            let header = envelope.header();
            let vault_id = header.vault_id();
            let envelope_hash =
                vigipastore_pairing::envelope_hash(header.as_bytes(), envelope.wrapped_key());
            let checkpoint = KeychainCheckpoint::new(vault_id, self.load_checkpoint);
            let Some(state) = (self.load_administrator)(vault_id, envelope_hash)? else {
                return vault.guard_missing_tracking_identity(&checkpoint);
            };
            let group = state.membership().group().clone();
            vault.enable_local_tracking(&group, state.into_keys(), Box::new(checkpoint))
        })();
        self.set_tracking_issue(match issue {
            Ok(()) => None,
            Err(Error::Io | Error::Busy) => Some(TrackingIssue::StorageUnavailable),
            Err(_) => Some(TrackingIssue::RecoveryRequired),
        });
    }

    fn set_tracking_issue(&self, issue: Option<TrackingIssue>) {
        self.tracking_issue
            .store(issue.map_or(0, |issue| issue as u8), Ordering::SeqCst);
    }

    pub(crate) fn tracking_issue(&self) -> Option<&'static str> {
        if !self.gate.is_unlocked() {
            return None;
        }
        match self.tracking_issue.load(Ordering::SeqCst) {
            x if x == TrackingIssue::StorageUnavailable as u8 => Some("StorageUnavailable"),
            x if x == TrackingIssue::RecoveryRequired as u8 => Some("RecoveryRequired"),
            x if x == TrackingIssue::UnsupportedPlatform as u8 => Some("UnsupportedPlatform"),
            _ => None,
        }
    }

    #[cfg(all(feature = "native", target_os = "macos"))]
    pub(crate) fn with_sync<T>(
        &self,
        epoch: u64,
        op: impl FnOnce(&Vault) -> vigipastore_core::Result<T>,
    ) -> Result<T> {
        let data = self.data.lock().map_err(|_| "Busy")?;
        let check = || {
            if !self.gate.valid(epoch) || !self.gate.is_unlocked() {
                return Err("Locked".to_owned());
            }
            if self.tracking_issue().is_some() {
                return Err("TrackingUnavailable".to_owned());
            }
            Ok(())
        };
        check()?;
        let result = op(data.vault.as_ref().ok_or("Locked")?).map_err(error)?;
        check()?;
        Ok(result)
    }

    #[cfg(all(feature = "native", target_os = "macos"))]
    pub(crate) fn pairing_descriptor(&self, epoch: u64) -> Result<([u8; 16], [u8; 32])> {
        let data = self.data.lock().map_err(|_| "Busy")?;
        if !self.gate.valid(epoch) || !self.gate.is_unlocked() {
            return Err("Locked".into());
        }
        let vault = data.vault.as_ref().ok_or("Locked")?;
        let envelope = vault.authenticated_envelope().map_err(error)?;
        let header = envelope.header();
        Ok((
            header.vault_id(),
            vigipastore_pairing::envelope_hash(header.as_bytes(), envelope.wrapped_key()),
        ))
    }

    #[cfg(all(feature = "native", target_os = "macos"))]
    pub(crate) fn with_standalone_pairing_descriptor<T>(
        &self,
        epoch: u64,
        action: impl FnOnce([u8; 16], [u8; 32]) -> Result<T>,
    ) -> Result<T> {
        let data = self.data.lock().map_err(|_| "Busy")?;
        let vault = data.vault.as_ref().ok_or("Locked")?;
        vault
            .with_standalone_pairing_envelope(|envelope| {
                if !self.gate.valid(epoch) || !self.gate.is_unlocked() {
                    return Err("Locked".into());
                }
                action(
                    envelope.header().vault_id(),
                    vigipastore_pairing::envelope_hash(
                        envelope.header().as_bytes(),
                        envelope.wrapped_key(),
                    ),
                )
            })
            .map_err(error)?
    }

    #[cfg(all(feature = "native", target_os = "macos"))]
    pub(crate) fn transfer_package(&self, epoch: u64) -> Result<Option<Vec<u8>>> {
        let data = self.data.lock().map_err(|_| "Busy")?;
        if !self.gate.valid(epoch) || !self.gate.is_unlocked() {
            return Err("Locked".into());
        }
        if self.tracking_issue().is_some() {
            return Err("TrackingUnavailable".into());
        }
        let vault = data.vault.as_ref().ok_or("Locked")?;
        if vault.has_transfer_history() {
            vault.first_transfer_package().map(Some).map_err(error)
        } else {
            Ok(None)
        }
    }

    #[cfg(all(feature = "native", target_os = "macos"))]
    pub(crate) fn transfer_ready(&self, epoch: u64) -> Result<bool> {
        let data = self.data.lock().map_err(|_| "Busy")?;
        if !self.gate.valid(epoch) || !self.gate.is_unlocked() {
            return Err("Locked".into());
        }
        Ok(data.vault.as_ref().ok_or("Locked")?.has_transfer_history())
    }

    #[cfg(all(feature = "native", target_os = "macos"))]
    pub(crate) fn transfer_recovery_directory(&self, epoch: u64) -> Result<PathBuf> {
        let data = self.data.lock().map_err(|_| "Busy")?;
        if !self.gate.valid(epoch) || !self.gate.is_unlocked() {
            return Err("Locked".into());
        }
        Ok(data.transfer_recovery_directory())
    }

    #[cfg(all(feature = "native", target_os = "macos"))]
    pub(crate) fn prepare_transfer(
        &self,
        epoch: u64,
        membership: &vigipastore_pairing::Membership,
        keys: &vigipastore_pairing::DeviceKeys,
        still_active: impl Fn() -> bool,
    ) -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        use vigipastore_core::Error;

        let mut data = self.data.lock().map_err(|_| "Busy")?;
        let folder = data.transfer_recovery_directory();
        let vault = data.vault.as_mut().ok_or("Locked")?;
        let check = || {
            if self.gate.valid(epoch) && self.gate.is_unlocked() && still_active() {
                Ok(())
            } else {
                Err(Error::Cancelled)
            }
        };
        vault.cancellation_token().reset();
        check().map_err(error)?;
        if vault.has_transfer_history() {
            return Ok(());
        }
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&folder) {
            Ok(()) => {}
            Err(failure)
                if failure.kind() == std::io::ErrorKind::AlreadyExists
                    && folder
                        .symlink_metadata()
                        .is_ok_and(|metadata| metadata.is_dir()) => {}
            Err(_) => return Err("Io".into()),
        }
        std::fs::File::open(folder.parent().ok_or("Io")?)
            .and_then(|parent| parent.sync_all())
            .map_err(|_| "Io")?;
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "ClockUnavailable")?
            .as_nanos();
        let destination = folder.join(format!("Recovery-{timestamp}.vpgbackup"));
        vault
            .backup_and_prepare_transfer(destination, membership, keys, check)
            .map_err(error)?;
        self.ensure(epoch, &mut data)?;
        self.start_tracking(data.vault.as_mut().ok_or("Locked")?);
        self.ensure(epoch, &mut data)?;
        Ok(())
    }

    fn check_password_change(&self, vault: &Vault) -> Result<()> {
        if vault.is_locked() {
            return Err("Locked".into());
        }
        if self.tracking_issue().is_some() || vault.has_transfer_history() {
            return Err("PasswordChangeUnavailable".into());
        }
        #[cfg(all(feature = "native", target_os = "macos"))]
        self.check_pairing_setup(vault.authenticated_envelope().map_err(error)?)
            .map_err(password_change_error)?;
        Ok(())
    }

    #[cfg(all(feature = "native", target_os = "macos"))]
    fn check_pairing_setup(
        &self,
        envelope: &vigipastore_core::LockedVault,
    ) -> vigipastore_core::Result<()> {
        use vigipastore_core::Error;
        let header = envelope.header();
        let hash = vigipastore_pairing::envelope_hash(header.as_bytes(), envelope.wrapped_key());
        match (self.load_administrator)(header.vault_id(), hash) {
            Ok(None) => Ok(()),
            Ok(Some(_)) => Err(Error::UnsupportedFormat),
            Err(_) => Err(Error::IntegrityFailed),
        }
    }

    fn backup_export_path(data: &Data, vault: &Vault) -> Result<PathBuf> {
        let id = vault
            .authenticated_envelope()
            .map_err(error)?
            .header()
            .vault_id();
        Ok(data
            .metadata_directory()
            .join(format!("last-backup-export-{}", hex(&id))))
    }

    pub(crate) fn status(&self) -> Value {
        let data = self.data.lock().ok();
        let tracking_issue = self.tracking_issue();
        let unlocked = self.gate.is_unlocked();
        let vault = data
            .as_ref()
            .and_then(|data| data.vault.as_ref())
            .filter(|_| unlocked);
        let password_change_available =
            vault.is_some_and(|vault| self.check_password_change(vault).is_ok());
        let csv_import_error = vault.and_then(|vault| self.check_csv_import(vault).err());
        let last_backup_export = vault
            .and_then(|vault| Self::backup_export_path(data.as_ref()?, vault).ok())
            .and_then(|path| read_backup_export(&path).ok());
        let backup_reminder = data
            .as_ref()
            .filter(|_| vault.is_some())
            .map(|data| backup_reminder::status(data, last_backup_export));
        json!({
            "readOnly": tracking_issue.is_some(),
            "trackingIssue": tracking_issue,
            "passwordChangeAvailable": password_change_available,
            "csvImportAvailable": vault.is_some() && csv_import_error.is_none(),
            "csvImportError": csv_import_error,
            "lastBackupExport": last_backup_export,
            "backupReminderUnavailable": backup_reminder.as_ref().is_some_and(|reminder| reminder.is_err()),
            "backupReminder": backup_reminder.and_then(|reminder| reminder.ok()),
            "epoch": self.gate.epoch(),
            "locked": !unlocked,
            "exists": data.as_ref().is_some_and(|data| data.exists()),
            "vaultId": data.as_ref().map(|data| &data.vault_id),
            "vaultName": data.as_ref().and_then(|data| data.entry()).map_or("My vault", |entry| &entry.name),
            "vaults": data.as_ref().and_then(|data| data.catalog.as_ref())
                .map(|catalog| catalog.entries().map(|entry| json!({
                    "id": entry.id, "name": entry.name, "missing": !entry.path.exists()
                })).collect::<Vec<_>>()).unwrap_or_default(),
            "creationEnabled": creation_enabled(),
            "timeout": self.gate.timeout()
        })
    }
    fn ensure(&self, epoch: u64, data: &mut Data) -> Result<()> {
        if !self.gate.valid(epoch) {
            if epoch == self.gate.epoch() || !self.gate.has_session() {
                data.lock();
            }
            return Err("Locked".into());
        }
        Ok(())
    }
    fn unlock_vault(&self, data: &mut Data, vault: Vault) -> Result<()> {
        *self.cancellation.lock().map_err(|_| "Busy")? = Some(vault.cancellation_token());
        self.set_tracking_issue(None);
        #[cfg(all(feature = "native", target_os = "macos"))]
        let vault = {
            let mut vault = vault;
            self.start_tracking(&mut vault);
            vault
        };
        #[cfg(not(all(feature = "native", target_os = "macos")))]
        if vault.has_transfer_history() {
            self.set_tracking_issue(Some(TrackingIssue::UnsupportedPlatform));
        }
        data.vault = Some(vault);
        Ok(())
    }

    pub(crate) fn apply(
        &self,
        epoch: u64,
        operation: Operation,
        path: Option<PathBuf>,
    ) -> Result<Value> {
        if matches!(operation, Operation::Status {}) {
            return Ok(self.status());
        }
        let _handoff = self.handoff.try_read().map_err(|_| "Busy")?;
        let mut data = self.data.lock().map_err(|_| "Busy")?;
        self.ensure(epoch, &mut data)?;
        if self.tracking_issue().is_some()
            && matches!(
                operation,
                Operation::Save { .. }
                    | Operation::Delete { .. }
                    | Operation::RecoveryImport { .. }
            )
        {
            return Err("TrackingUnavailable".into());
        }
        let operation = match operation {
            Operation::PickVault { id } => return Self::pick_vault(&mut data, id, path),
            other => other,
        };
        if let Some(v) = &data.vault {
            v.cancellation_token().reset();
        }
        let mut password_changed = false;
        let result = (|| match operation {
            Operation::Status {} => unreachable!("status handled before taking the data lock"),
            Operation::PickVault { .. } => unreachable!("picker handled before completing session"),
            Operation::SwitchVault { .. } | Operation::CreateVault { .. } => {
                Err("InvalidFormat".into())
            }
            Operation::Create {
                password,
                confirmation,
            } => {
                let password = Zeroizing::new(password);
                let confirmation = Zeroizing::new(confirmation);
                let params = creation_params().ok_or("CreationGated")?;
                if password.as_str() != confirmation.as_str() {
                    return Err("ConfirmationMismatch".into());
                }
                if data.vault.is_some() || data.exists() {
                    return Err("AlreadyExists".into());
                }
                let vault =
                    Vault::create(&data.path, password.as_bytes(), params).map_err(error)?;
                if let Some(catalog) = data.catalog.as_mut() {
                    catalog
                        .use_entry(catalog.default_entry(Some(Self::vault_identity(&vault)?)))?;
                }
                self.unlock_vault(&mut data, vault)?;
                Ok(Value::Null)
            }
            Operation::Unlock { password } => {
                let password = Zeroizing::new(password);
                data.lock();
                data.vault = None;
                self.gate.unlocked.store(false, Ordering::SeqCst);
                let vault = Self::open_target(&data.path, password.as_bytes())?;
                let identity = Self::vault_identity(&vault)?;
                let current = data.vault_id.clone();
                if let Some(catalog) = data.catalog.as_mut() {
                    let mut entry = catalog
                        .entry(&current)
                        .cloned()
                        .unwrap_or_else(|| catalog.default_entry(None));
                    if entry.identity.is_some_and(|expected| expected != identity) {
                        return Err("VaultIdentityMismatch".into());
                    }
                    if entry.identity.is_none() {
                        entry.identity = Some(identity);
                        catalog.use_entry(entry)?;
                    }
                }
                self.unlock_vault(&mut data, vault)?;
                Ok(Value::Null)
            }
            Operation::ChangeMasterPassword {
                current_password,
                new_password,
                confirmation,
            } => {
                let vault = data.vault.as_mut().ok_or("Locked")?;
                self.check_password_change(vault)?;
                if new_password.as_str() != confirmation.as_str() {
                    return Err("ConfirmationMismatch".into());
                }
                if new_password.as_str() == current_password.as_str() {
                    return Err("PasswordUnchanged".into());
                }
                let _transition = vault
                    .change_master_password_with_commit_guard(
                        current_password.as_bytes(),
                        new_password.as_bytes(),
                        |_envelope| {
                            #[cfg(all(feature = "native", target_os = "macos"))]
                            self.check_pairing_setup(_envelope)?;
                            let transition = self
                                .gate
                                .transition
                                .lock()
                                .map_err(|_| vigipastore_core::Error::Busy)?;
                            self.gate
                                .valid(epoch)
                                .then_some(transition)
                                .ok_or(vigipastore_core::Error::Cancelled)
                        },
                    )
                    .map_err(password_change_error)?;
                data.lock();
                self.gate.publish_lock();
                password_changed = true;
                Ok(Value::Null)
            }
            Operation::List { query } => {
                let v = data.vault.as_ref().ok_or("Locked")?;
                let rows = v.search(query.as_deref().unwrap_or("")).map_err(error)?;
                let favorites = data.favorites().ok();
                Ok(Value::Array(
                    rows.into_iter()
                        .map(|row| {
                            let favorite = favorites.is_some_and(|ids| ids.contains(&row.id));
                            let mut value = summary(row);
                            value["favorite"] = json!(favorite);
                            value
                        })
                        .collect(),
                ))
            }
            Operation::ListTags {} => {
                let vault = data.vault.as_ref().ok_or("Locked")?;
                let tags: std::collections::BTreeSet<_> = vault
                    .records()
                    .map_err(error)?
                    .into_iter()
                    .flat_map(|mut row| std::mem::take(&mut row.record.tags))
                    .filter(|tag| !tag.trim().is_empty())
                    .collect();
                Ok(json!(tags))
            }
            Operation::PasswordReuse {} => {
                let vault = data.vault.as_ref().ok_or("Locked")?;
                let groups = vault.reused_password_groups().map_err(error)?;
                Ok(Value::Array(
                    groups
                        .into_iter()
                        .map(|group| {
                            Value::Array(
                                group
                                    .into_iter()
                                    .map(|row| json!({"id":hex(&row.id),"title":row.title}))
                                    .collect(),
                            )
                        })
                        .collect(),
                ))
            }
            Operation::PasswordAge {} => {
                let vault = data.vault.as_ref().ok_or("Locked")?;
                Ok(Value::Array(
                    vault
                        .records()
                        .map_err(error)?
                        .into_iter()
                        .filter(|row| !row.record.password.is_empty())
                        .map(|row| {
                            json!({
                                "id":hex(&row.id),
                                "title":row.record.title,
                                "passwordDate":saved_password_date(&row.record),
                            })
                        })
                        .collect(),
                ))
            }
            Operation::WeakPasswords {} => {
                use vigipastore_core::WeakPasswordReason;

                let vault = data.vault.as_ref().ok_or("Locked")?;
                let findings = vault.weak_password_findings().map_err(error)?;
                Ok(Value::Array(
                    findings
                        .into_iter()
                        .map(|finding| {
                            let reasons: Vec<_> = finding
                                .reasons
                                .into_iter()
                                .map(|reason| match reason {
                                    WeakPasswordReason::Common => "common",
                                    WeakPasswordReason::VeryShort => "very_short",
                                })
                                .collect();
                            json!({"id":hex(&finding.id),"title":finding.title,"reasons":reasons})
                        })
                        .collect(),
                ))
            }
            Operation::Read { id: record_id } => {
                let r = data
                    .vault
                    .as_ref()
                    .ok_or("Locked")?
                    .record(id(&record_id)?)
                    .map_err(error)?;
                let favorite = data.favorites().is_ok_and(|ids| ids.contains(&r.id));
                Ok(
                    json!({"id":hex(&r.id),"title":r.record.title,"login":r.record.login,"favorite":favorite,"password":r.record.password,"website":r.record.website,"notes":r.record.notes,"tags":r.record.tags,"createdAt":r.record.created_at,"modifiedAt":r.record.modified_at,"passwordDate":saved_password_date(&r.record)}),
                )
            }
            Operation::SetFavorite {
                id: record_id,
                favorite,
            } => {
                self.set_favorite(epoch, &mut data, id(&record_id)?, favorite)?;
                Ok(json!(favorite))
            }
            Operation::Save {
                id: record_id,
                record,
            } => {
                let v = data.vault.as_mut().ok_or("Locked")?;
                let record: Record = record.into();
                let record_id = if let Some(s) = record_id {
                    let i = id(&s)?;
                    v.update_record(i, &record).map_err(error)?;
                    i
                } else {
                    v.create_record(&record).map_err(error)?
                };
                Ok(json!(hex(&record_id)))
            }
            Operation::Delete { id: record_id } => {
                data.vault
                    .as_mut()
                    .ok_or("Locked")?
                    .delete_record(id(&record_id)?)
                    .map_err(error)?;
                Ok(Value::Null)
            }
            Operation::Generate {
                length,
                uppercase,
                lowercase,
                digits,
                symbols,
            } => self.generate_secret(&mut data, || {
                vigipastore_core::generate_password(&PasswordOptions {
                    length,
                    uppercase,
                    lowercase,
                    digits,
                    symbols,
                })
            }),
            Operation::GeneratePassphrase {
                word_count,
                separator,
            } => self.generate_secret(&mut data, || {
                vigipastore_core::generate_passphrase(&PassphraseOptions {
                    word_count,
                    separator,
                })
            }),
            Operation::Export { replace } => {
                let vault = data.vault.as_ref().ok_or("Locked")?;
                let destination = path.ok_or("Cancelled")?;
                let timestamp_path = Self::backup_export_path(&data, vault)?;
                let durable = match vault
                    .export_backup_with_durability(&destination, BackupWriteMode::CreateNew)
                {
                    Err(vigipastore_core::Error::AlreadyExists) if replace => vault
                        .export_backup_with_durability(
                            &destination,
                            BackupWriteMode::ReplaceExisting,
                        ),
                    result => result,
                }
                .map_err(error)?;
                if !durable {
                    return Ok(json!("unconfirmed"));
                }
                let Some(timestamp) = desktop_timestamp() else {
                    return Ok(json!("unrecorded"));
                };
                if record_backup_export(&timestamp_path, timestamp).is_err() {
                    data.unrecorded_backup_export = Some(timestamp);
                    Ok(json!("unrecorded"))
                } else {
                    data.unrecorded_backup_export = None;
                    Ok(json!("recorded"))
                }
            }
            Operation::SetBackupReminder { days } => {
                self.set_backup_reminder(epoch, &data, days)?;
                Ok(Value::Null)
            }
            Operation::CsvPreview {} => self.preview_csv(epoch, &mut data, path.as_deref()),
            Operation::CsvCommit { draft, rows } => self.commit_csv(epoch, &mut data, draft, rows),
            Operation::CsvCancel { draft } => {
                if data
                    .csv_draft
                    .as_ref()
                    .is_some_and(|active| active.id == draft)
                {
                    data.csv_draft = None;
                }
                Ok(Value::Null)
            }
            Operation::Recover { password } => {
                let password = Zeroizing::new(password);
                if data.exists() && !self.gate.is_unlocked() {
                    return Err("Locked".into());
                }
                data.recovery = None;
                data.recovery = Some(
                    RecoveredVault::open(path.ok_or("Cancelled")?, password.as_bytes())
                        .map_err(error)?,
                );
                Ok(Value::Null)
            }
            Operation::RecoveryList {} => Ok(Value::Array(
                data.recovery
                    .as_ref()
                    .ok_or("NotFound")?
                    .records()
                    .map_err(error)?
                    .into_iter()
                    .map(summary)
                    .collect(),
            )),
            Operation::RecoveryActivate {} => {
                if data.exists() || data.vault.is_some() {
                    return Err("AlreadyExists".into());
                }
                let v = data
                    .recovery
                    .as_ref()
                    .ok_or("NotFound")?
                    .create_vault(&data.path)
                    .map_err(error)?;
                *self.cancellation.lock().map_err(|_| "Busy")? = Some(v.cancellation_token());
                data.vault = Some(v);
                data.recovery = None;
                Ok(Value::Null)
            }
            Operation::RecoveryImport { ids } => {
                if ids.len() > 100000 {
                    return Err("ResourceLimit".into());
                }
                let ids = ids.iter().map(|s| id(s)).collect::<Result<Vec<_>>>()?;
                let Data {
                    vault, recovery, ..
                } = &mut *data;
                vault
                    .as_mut()
                    .ok_or("Locked")?
                    .import_records(recovery.as_ref().ok_or("NotFound")?, &ids)
                    .map_err(error)?;
                Ok(Value::Null)
            }
            Operation::CloseRecovery {} => {
                data.recovery = None;
                Ok(Value::Null)
            }
            Operation::Configure { seconds } => {
                self.gate.set_timeout(seconds)?;
                Ok(Value::Null)
            }
            Operation::Copy { .. } => Err("InvalidFormat".into()),
        })();
        if password_changed {
            return result;
        }
        if data.vault.as_ref().is_some_and(Vault::tracking_blocked) {
            self.set_tracking_issue(Some(TrackingIssue::StorageUnavailable));
        }
        // A lock racing derivation/SQLite invalidates both success and failure data.
        self.ensure(epoch, &mut data)?;
        if !self.gate.complete(
            epoch,
            data.vault.as_ref().is_some_and(|v| !v.is_locked()),
            data.recovery.is_some(),
        ) {
            data.lock();
            return Err("Locked".into());
        }
        result
    }

    fn generate_secret(
        &self,
        data: &mut Data,
        generate: impl FnOnce() -> vigipastore_core::Result<GeneratedPassword>,
    ) -> Result<Value> {
        if !self.gate.is_unlocked() {
            return Err("Locked".into());
        }
        data.generated = None;
        let generated = generate().map_err(error)?;
        data.generated = Some(Zeroizing::new(generated.expose().to_owned()));
        Ok(json!(generated.expose()))
    }

    pub(crate) fn secret(
        &self,
        epoch: u64,
        record_id: Option<String>,
        field: String,
    ) -> Result<Zeroizing<String>> {
        let mut data = self.data.lock().map_err(|_| "Busy")?;
        self.ensure(epoch, &mut data)?;
        if !self.gate.is_unlocked() {
            return Err("Locked".into());
        }
        let value = if let Some(record_id) = record_id {
            let r = data
                .vault
                .as_ref()
                .ok_or("Locked")?
                .record(id(&record_id)?)
                .map_err(error)?;
            match field.as_str() {
                "password" => r.record.password.clone(),
                "login" => r.record.login.clone(),
                _ => return Err("InvalidFormat".into()),
            }
        } else {
            if field != "generated" {
                return Err("InvalidFormat".into());
            }
            data.generated
                .as_ref()
                .ok_or("NotFound")?
                .as_str()
                .to_owned()
        };
        self.ensure(epoch, &mut data)?;
        Ok(Zeroizing::new(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lock_invalidates_pending_requests_and_defaults_to_five_minutes() {
        let gate = Gate::new();
        let epoch = gate.epoch();
        assert_eq!(gate.timeout(), 300);
        gate.lock();
        assert!(!gate.valid(epoch));
    }
    #[test]
    fn ordinary_macos_creation_uses_measured_policy_and_development_path_is_debug_only() {
        let macos_target = cfg!(all(target_os = "macos", target_arch = "aarch64"));
        assert_eq!(
            creation_enabled(),
            macos_target
                || cfg!(all(
                    debug_assertions,
                    vigipastore_development_profile,
                    feature = "development-vault-creation"
                ))
        );
        let default = PathBuf::from("ordinary-app-data");
        let override_path = PathBuf::from("development-only-path");
        let no_override = data_directory(default.clone(), None);
        assert_eq!(
            no_override,
            if development_creation_enabled() {
                default.join("development")
            } else {
                default.clone()
            }
        );
        let selected = data_directory(default.clone(), Some(override_path.clone()));
        if cfg!(all(
            debug_assertions,
            vigipastore_development_profile,
            feature = "development-vault-creation"
        )) {
            assert_eq!(selected, override_path);
        } else {
            assert_eq!(selected, default);
        }
        if macos_target
            && !cfg!(all(
                debug_assertions,
                vigipastore_development_profile,
                feature = "development-vault-creation"
            ))
        {
            assert_eq!(
                creation_params().unwrap(),
                KdfParams {
                    memory_kib: 262144,
                    iterations: 5,
                    parallelism: 1
                }
            );
        }
    }

    #[test]
    fn inactivity_expiry_and_invalid_timeouts_fail_closed() {
        let gate = Gate::new();
        assert!(gate.set_timeout(0).is_err());
        assert!(gate.set_timeout(3601).is_err());
        gate.set_timeout(60).unwrap();
        let epoch = gate.epoch();
        gate.unlocked
            .store(true, std::sync::atomic::Ordering::SeqCst);
        gate.last_activity
            .store(0, std::sync::atomic::Ordering::SeqCst);
        assert!(!gate.valid(epoch));
    }
    #[test]
    fn completed_work_cannot_resurrect_a_locked_session() {
        let gate = Gate::new();
        let epoch = gate.epoch();
        gate.lock();
        assert!(!gate.complete(epoch, true, false));
        assert!(!gate.is_unlocked());
    }
    #[test]
    #[ignore = "invoke explicitly under Cargo release profile"]
    // This test intentionally asserts compilation configuration in an explicit CI invocation.
    #[allow(clippy::assertions_on_constants)]
    fn release_creation_uses_approved_profile_even_with_development_feature() {
        assert!(!cfg!(vigipastore_development_profile));
        assert!(!development_creation_enabled());
        assert_eq!(
            data_directory(
                PathBuf::from("release-data"),
                Some(PathBuf::from("ignored-override"))
            ),
            PathBuf::from("release-data")
        );
        if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            assert_eq!(
                creation_params().unwrap(),
                KdfParams {
                    memory_kib: 262144,
                    iterations: 5,
                    parallelism: 1
                }
            );
        } else {
            assert!(!creation_enabled());
        }
    }
}

#[cfg(test)]
mod workflow_tests {
    use super::*;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "vpg-desktop-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
        fn controller(&self, name: &str) -> Controller {
            let controller = Controller::new(self.path(name));
            #[cfg(all(feature = "native", target_os = "macos"))]
            let controller = Controller {
                load_administrator: |_, _| Ok(None),
                #[cfg(all(feature = "native", target_os = "macos"))]
                load_checkpoint: |_| Ok(None),
                ..controller
            };
            controller
        }
        fn source(&self) -> Vault {
            Vault::create(
                self.path("source"),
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
    fn op(value: Value) -> Operation {
        serde_json::from_value(value).unwrap()
    }
    fn record() -> Record {
        Record {
            created_at: 1700000000000,
            modified_at: 1700000000123,
            password_date: None,
            title: "Test 家".into(),
            login: "test@example.test".into(),
            password: "password sentinel".into(),
            notes: "private notes".into(),
            website: "https://example.test".into(),
            tags: vec!["tag".into()],
        }
    }

    #[test]
    fn change_master_password_requires_confirmation_and_locks_on_success() {
        let fixture = Fixture::new();
        let mut vault = fixture.source();
        let record_id = hex(&vault.create_record(&record()).unwrap());
        drop(vault);
        let controller = fixture.controller("source");
        let unlock = |password: &str| {
            controller.apply(
                controller.gate.epoch(),
                op(json!({"kind":"unlock","password":password})),
                None,
            )
        };
        let change = |current: &str, confirmation: &str| {
            controller.apply(
                0,
                op(
                    json!({"kind":"change_master_password","currentPassword":current,
                    "newPassword":"replacement password","confirmation":confirmation}),
                ),
                None,
            )
        };
        unlock("test password").unwrap();
        assert_eq!(controller.status()["passwordChangeAvailable"], true);
        controller
            .apply(
                0,
                Operation::SetFavorite {
                    id: record_id,
                    favorite: true,
                },
                None,
            )
            .unwrap();
        controller
            .apply(
                0,
                Operation::Export { replace: false },
                Some(fixture.path("backup")),
            )
            .unwrap();
        let last_export = controller.status()["lastBackupExport"].as_u64().unwrap();
        assert_eq!(
            change("test password", "different").unwrap_err(),
            "ConfirmationMismatch"
        );
        assert_eq!(
            change("wrong", "replacement password").unwrap_err(),
            "CurrentPasswordIncorrect"
        );
        assert!(controller.gate.is_unlocked());
        change("test password", "replacement password").unwrap();
        assert!(!controller.gate.is_unlocked());
        assert_eq!(controller.gate.epoch(), 1);
        assert_eq!(controller.status()["passwordChangeAvailable"], false);
        assert_eq!(unlock("test password").unwrap_err(), "UnlockFailed");
        unlock("replacement password").unwrap();
        assert_eq!(controller.status()["lastBackupExport"], last_export);
        assert_eq!(
            controller
                .apply(1, Operation::List { query: None }, None)
                .unwrap()[0]["favorite"],
            true
        );
    }

    #[cfg(all(feature = "native", target_os = "macos"))]
    #[test]
    fn saved_pairing_setup_blocks_password_change_before_transfer() {
        let fixture = Fixture::new();
        drop(fixture.source());
        let mut controller = fixture.controller("source");
        controller
            .apply(
                0,
                op(json!({"kind":"unlock","password":"test password"})),
                None,
            )
            .unwrap();
        controller.load_administrator = |vault, hash| {
            vigipastore_pairing::AdministratorState::create(
                vault,
                hash,
                "192.168.1.2:12345".parse().unwrap(),
            )
            .map(Some)
            .map_err(|_| vigipastore_core::Error::Io)
        };
        assert_eq!(controller.status()["passwordChangeAvailable"], false);
        assert_eq!(controller.status()["csvImportError"], "CsvSyncUnavailable");
        assert_eq!(controller.status()["csvImportAvailable"], false);
        assert_eq!(
            controller
                .apply(
                    0,
                    op(
                        json!({"kind":"change_master_password","currentPassword":"test password",
                    "newPassword":"new password","confirmation":"new password"})
                    ),
                    None,
                )
                .unwrap_err(),
            "PasswordChangeUnavailable"
        );
        assert!(controller.gate.is_unlocked());
    }
    #[cfg(all(feature = "native", target_os = "macos"))]
    #[test]
    fn unavailable_protected_state_keeps_records_readable_and_blocks_writes() {
        let fixture = Fixture::new();
        let mut vault = fixture.source();
        let id = hex(&vault.create_record(&record()).unwrap());
        drop(vault);
        let mut controller = fixture.controller("source");
        controller.load_administrator = |_, _| Err(vigipastore_core::Error::Io);
        controller
            .apply(
                0,
                op(json!({"kind":"unlock","password":"test password"})),
                None,
            )
            .unwrap();
        assert_eq!(controller.status()["trackingIssue"], "StorageUnavailable");
        assert_eq!(
            controller
                .apply(0, op(json!({"kind":"read","id":id})), None)
                .unwrap()["title"],
            record().title
        );
        assert_eq!(
            controller
                .apply(0, op(json!({"kind":"delete","id":id})), None)
                .unwrap_err(),
            "TrackingUnavailable"
        );
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn release_creation_persists_approved_header_and_rejects_replacement() {
        let f = Fixture::new();
        let path = f.path("new-vault");
        let c = Controller::new(path.clone());
        assert_eq!(c.apply(0, op(json!({"kind":"create","password":"synthetic password","confirmation":"different"})), None).unwrap_err(), "ConfirmationMismatch");
        assert!(!path.exists());
        c.apply(0, op(json!({"kind":"create","password":"synthetic password","confirmation":"synthetic password"})), None).unwrap();
        assert_eq!(c.status()["locked"], false);
        assert_eq!(c.status()["exists"], true);
        let backup = f.path("new-backup");
        c.data
            .lock()
            .unwrap()
            .vault
            .as_ref()
            .unwrap()
            .export_backup(&backup, BackupWriteMode::CreateNew)
            .unwrap();
        let bytes = std::fs::read(backup).unwrap();
        let expected = if development_creation_enabled() {
            (65536_u32, 2_u32)
        } else {
            (262144_u32, 5_u32)
        };
        assert_eq!(&bytes[60..64], &expected.0.to_be_bytes());
        assert_eq!(&bytes[64..68], &expected.1.to_be_bytes());
        let before = std::fs::read(&path).unwrap();
        assert_eq!(c.apply(0, op(json!({"kind":"create","password":"synthetic password","confirmation":"synthetic password"})), None).unwrap_err(), "AlreadyExists");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    fn export_fixture() -> (Fixture, Controller) {
        let f = Fixture::new();
        let mut source = f.source();
        source.create_record(&record()).unwrap();
        drop(source);
        let c = f.controller("source");
        c.apply(
            0,
            Operation::Unlock {
                password: "test password".into(),
            },
            None,
        )
        .unwrap();
        (f, c)
    }

    #[test]
    fn favorites_persist_and_failed_replacement_keeps_the_current_preference() {
        let (f, c) = export_fixture();
        let list = |controller: &Controller| {
            controller
                .apply(0, Operation::List { query: None }, None)
                .unwrap()
        };
        let row = &list(&c)[0];
        let record_id = row["id"].as_str().unwrap();
        let set = |favorite| Operation::SetFavorite {
            id: record_id.to_owned(),
            favorite,
        };
        assert_eq!(row["favorite"], false);
        assert_eq!(c.apply(0, set(true), None).unwrap(), true);
        assert_eq!(list(&c)[0]["favorite"], true);
        drop(c);

        let c = f.controller("source");
        c.apply(
            0,
            Operation::Unlock {
                password: "test password".into(),
            },
            None,
        )
        .unwrap();
        assert_eq!(list(&c)[0]["favorite"], true);
        assert_eq!(
            c.apply(
                0,
                Operation::Read {
                    id: record_id.to_owned()
                },
                None
            )
            .unwrap()["favorite"],
            true
        );

        let identity = {
            let data = c.data.lock().unwrap();
            Controller::vault_identity(data.vault.as_ref().unwrap()).unwrap()
        };
        let sidecar = f.path(&format!("favorites-{}", hex(&identity)));
        let original = f.path("saved-favorites");
        std::fs::rename(&sidecar, &original).unwrap();
        std::fs::create_dir(&sidecar).unwrap();
        assert_eq!(
            c.apply(0, set(false), None).unwrap_err(),
            "FavoritesUnavailable"
        );
        assert_eq!(list(&c)[0]["favorite"], true);
        std::fs::remove_dir(&sidecar).unwrap();
        std::fs::rename(original, sidecar).unwrap();
        assert_eq!(c.apply(0, set(false), None).unwrap(), false);
        assert_eq!(list(&c)[0]["favorite"], false);
    }

    #[test]
    fn csv_review_is_redacted_and_commit_accepts_only_confirmed_rows() {
        let (f, c) = export_fixture();
        let path = f.path("synthetic.csv");
        let input = b"title,username,password,website,notes\nExample mail,alex,synthetic-secret,https://example.test,private-example-note\n,missing-title,p,,\nExample forum,alex,forum-example,,";
        std::fs::write(&path, input).unwrap();
        let original = c.apply(0, Operation::List { query: None }, None).unwrap();
        let preview = || {
            c.apply(0, Operation::CsvPreview {}, Some(path.clone()))
                .unwrap()
        };

        let cancelled = preview();
        let cancelled_id = cancelled["draft"].as_u64().unwrap();
        c.apply(
            0,
            Operation::CsvCancel {
                draft: cancelled_id,
            },
            None,
        )
        .unwrap();
        assert_eq!(
            c.apply(
                0,
                Operation::CsvCommit {
                    draft: cancelled_id,
                    rows: vec![2]
                },
                None
            )
            .unwrap_err(),
            "CsvReviewExpired"
        );

        let review = preview();
        let output = review.to_string();
        assert!(!output.contains("synthetic-secret"));
        assert!(!output.contains("private-example-note"));
        assert_eq!(review["rows"][1]["error"], "TitleRequired");
        let draft = review["draft"].as_u64().unwrap();
        for invalid in [vec![2, 3], vec![2, 2], vec![9]] {
            assert_eq!(
                c.apply(
                    0,
                    Operation::CsvCommit {
                        draft,
                        rows: invalid
                    },
                    None
                )
                .unwrap_err(),
                "InvalidCsvSelection"
            );
            assert_eq!(
                c.apply(0, Operation::List { query: None }, None).unwrap(),
                original
            );
        }
        assert_eq!(
            c.apply(
                0,
                Operation::CsvCommit {
                    draft,
                    rows: vec![2]
                },
                None
            )
            .unwrap(),
            1
        );
        assert_eq!(
            c.apply(
                0,
                Operation::CsvCommit {
                    draft,
                    rows: vec![2]
                },
                None
            )
            .unwrap_err(),
            "CsvReviewExpired"
        );
        let after = c.apply(0, Operation::List { query: None }, None).unwrap();
        let rows = after.as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.contains(&original[0]));
        let id = rows
            .iter()
            .find(|row| row["title"] == "Example mail")
            .unwrap()["id"]
            .as_str()
            .unwrap();
        let added = c
            .apply(0, Operation::Read { id: id.to_owned() }, None)
            .unwrap();
        assert_eq!(added["password"], "synthetic-secret");
        assert_eq!(added["notes"], "private-example-note");
        assert_eq!(added["website"], "https://example.test");
        assert_eq!(std::fs::read(path).unwrap(), input);
    }

    #[test]
    fn csv_review_is_cleared_when_the_vault_locks() {
        let (f, c) = export_fixture();
        let path = f.path("synthetic.csv");
        std::fs::write(&path, b"title,username,password,website,notes\nExample,,,,").unwrap();
        let review = c.apply(0, Operation::CsvPreview {}, Some(path)).unwrap();
        let draft = review["draft"].as_u64().unwrap();
        c.lock();
        let epoch = c.gate.epoch();
        c.apply(
            epoch,
            Operation::Unlock {
                password: "test password".into(),
            },
            None,
        )
        .unwrap();
        assert_eq!(
            c.apply(
                epoch,
                Operation::CsvCommit {
                    draft,
                    rows: vec![2]
                },
                None
            )
            .unwrap_err(),
            "CsvReviewExpired"
        );
        assert_eq!(
            c.apply(epoch, Operation::List { query: None }, None)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn handoff_locks_on_submission_and_isolates_records_favorites_and_export_history() {
        let f = Fixture::new();
        let legacy = f.source();
        drop(legacy);
        std::fs::rename(f.path("source"), f.path("vault.sqlite")).unwrap();
        let c = Controller::with_catalog(f.0.clone()).unwrap();
        assert_eq!(c.status()["vaults"][0]["name"], "My vault");
        c.apply(
            0,
            op(json!({"kind":"unlock","password":"test password"})),
            None,
        )
        .unwrap();
        c.apply(
            0,
            Operation::Export { replace: false },
            Some(f.path("personal-backup")),
        )
        .unwrap();
        let backup_time = c.status()["lastBackupExport"].as_u64().unwrap();
        c.apply(0, Operation::SetBackupReminder { days: 7 }, None)
            .unwrap();

        let unsupported = f.path("unsupported.sqlite");
        std::fs::write(&unsupported, b"not a vault").unwrap();
        assert_eq!(
            c.apply(
                0,
                Operation::PickVault { id: None },
                Some(unsupported.clone())
            )
            .unwrap_err(),
            "VaultUnsupportedFile"
        );
        assert_eq!(std::fs::read(unsupported).unwrap(), b"not a vault");
        assert!(c.gate.is_unlocked());

        let work_file = f.path("Work.sqlite");
        let mut work = Vault::create(
            &work_file,
            b"work password",
            KdfParams {
                memory_kib: 65536,
                iterations: 2,
                parallelism: 1,
            },
        )
        .unwrap();
        let mut row = record();
        row.title = "Work account".into();
        work.create_record(&row).unwrap();
        drop(work);

        let candidate = c
            .apply(
                0,
                Operation::PickVault { id: None },
                Some(work_file.clone()),
            )
            .unwrap();
        assert_eq!(candidate["name"], "Work");
        assert!(c.gate.is_unlocked());
        assert_eq!(c.gate.epoch(), 0);
        let target = candidate["id"].as_str().unwrap();
        let switch = |password| op(json!({"kind":"switch_vault","id":target,"password":password}));
        assert_eq!(
            c.handoff(0, switch("wrong password"), || {
                assert!(!c.gate.is_unlocked());
                assert_eq!(c.gate.epoch(), 1);
                assert!(c.data.lock().unwrap().vault.is_none());
            })
            .unwrap_err(),
            "UnlockFailed"
        );
        assert_eq!(c.status()["vaults"].as_array().unwrap().len(), 1);
        assert!(c.apply(1, Operation::List { query: None }, None).is_err());

        c.handoff(1, switch("work password"), || {}).unwrap();
        let work_id = c.status()["vaultId"].as_str().unwrap().to_owned();
        assert!(c.lock_at(Some(0)).is_none());
        assert_eq!(c.status()["lastBackupExport"], Value::Null);
        assert_eq!(c.status()["backupReminder"], json!({"days":0,"dueAt":null}));
        c.apply(2, Operation::SetBackupReminder { days: 30 }, None)
            .unwrap();
        assert_eq!(
            c.apply(0, Operation::List { query: None }, None)
                .unwrap_err(),
            "Locked"
        );
        let work_rows = c.apply(2, Operation::List { query: None }, None).unwrap();
        assert_eq!(work_rows[0]["title"], "Work account");
        assert_eq!(work_rows[0]["favorite"], false);
        let work_record_id = work_rows[0]["id"].as_str().unwrap().to_owned();
        let favorite_work_record = || Operation::SetFavorite {
            id: work_record_id.clone(),
            favorite: true,
        };
        c.apply(2, favorite_work_record(), None).unwrap();
        c.handoff(
            2,
            op(json!({"kind":"switch_vault","id":"default","password":"test password"})),
            || {},
        )
        .unwrap();
        assert_eq!(c.status()["lastBackupExport"], backup_time);
        assert_eq!(c.status()["backupReminder"]["days"], 7);
        assert_eq!(
            c.apply(3, Operation::List { query: None }, None)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            0
        );
        assert_eq!(
            c.apply(3, favorite_work_record(), None).unwrap_err(),
            "NotFound"
        );
        drop(c);

        std::fs::rename(work_file, f.path("Moved.sqlite")).unwrap();
        let c = Controller::with_catalog(f.0.clone()).unwrap();
        assert_eq!(c.status()["locked"], true);
        assert_eq!(c.status()["vaultId"], "default");
        assert_eq!(c.status()["vaults"][1]["missing"], true);
        let relocated = c
            .apply(
                0,
                Operation::PickVault {
                    id: Some(work_id.clone()),
                },
                Some(f.path("Moved.sqlite")),
            )
            .unwrap();
        c.handoff(
            0,
            op(json!({"kind":"switch_vault","id":relocated["id"],"password":"work password"})),
            || {},
        )
        .unwrap();
        assert_eq!(c.status()["vaultId"], work_id);
        assert_eq!(c.status()["vaults"][1]["missing"], false);
        assert_eq!(c.status()["backupReminder"]["days"], 30);
        assert_eq!(
            c.apply(1, Operation::List { query: None }, None).unwrap()[0]["favorite"],
            true
        );
    }

    #[test]
    fn opening_a_copy_cannot_register_the_same_vault_identity_twice() {
        let f = Fixture::new();
        let source = f.source();
        source
            .export_backup(f.path("backup"), BackupWriteMode::CreateNew)
            .unwrap();
        drop(source);
        let recovered = RecoveredVault::open(f.path("backup"), b"test password").unwrap();
        drop(recovered.create_vault(f.path("vault.sqlite")).unwrap());
        drop(recovered.create_vault(f.path("copy.sqlite")).unwrap());
        let c = Controller::with_catalog(f.0.clone()).unwrap();
        let copy = c
            .apply(
                0,
                Operation::PickVault { id: None },
                Some(f.path("copy.sqlite")),
            )
            .unwrap();
        assert_eq!(
            c.handoff(
                0,
                op(json!({"kind":"switch_vault","id":copy["id"],"password":"test password"})),
                || {}
            )
            .unwrap_err(),
            "DuplicateVault"
        );
        assert_eq!(c.status()["vaults"].as_array().unwrap().len(), 1);
        assert!(f.path("copy.sqlite").is_file());
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn restore_as_new_vault_uses_a_fresh_identity_and_preserves_the_original() {
        let f = Fixture::new();
        let mut source = f.source();
        source.create_record(&record()).unwrap();
        let source_identity = Controller::vault_identity(&source).unwrap();
        source
            .export_backup(f.path("backup"), BackupWriteMode::CreateNew)
            .unwrap();
        drop(source);
        std::fs::rename(f.path("source"), f.path("vault.sqlite")).unwrap();
        let c = Controller::with_catalog(f.0.clone()).unwrap();
        c.apply(
            0,
            op(json!({"kind":"unlock","password":"test password"})),
            None,
        )
        .unwrap();
        let original = c.apply(0, Operation::List { query: None }, None).unwrap();
        c.apply(
            0,
            op(json!({"kind":"recover","password":"test password"})),
            Some(f.path("backup")),
        )
        .unwrap();
        c.handoff(0, op(json!({"kind":"create_vault","name":"Recovered","password":"new vault password","confirmation":"new vault password","restore":true})), || {}).unwrap();
        assert_eq!(c.status()["vaultName"], "Recovered");
        let restored = c.apply(1, Operation::List { query: None }, None).unwrap();
        assert_eq!(restored[0]["title"], original[0]["title"]);
        assert_ne!(restored[0]["id"], original[0]["id"]);
        {
            let data = c.data.lock().unwrap();
            let vault = data.vault.as_ref().unwrap();
            assert_ne!(Controller::vault_identity(vault).unwrap(), source_identity);
            assert!(!vault.has_transfer_history());
        }
        c.handoff(
            1,
            op(json!({"kind":"switch_vault","id":"default","password":"test password"})),
            || {},
        )
        .unwrap();
        assert_eq!(
            c.apply(2, Operation::List { query: None }, None).unwrap(),
            original
        );
    }

    #[test]
    fn backup_reminder_uses_enable_time_until_an_export_is_confirmed() {
        const DAY: u64 = 86_400_000;
        let (f, c) = export_fixture();
        let reminder = |controller: &Controller| controller.status()["backupReminder"].clone();
        let set = |controller: &Controller, days| {
            controller.apply(0, Operation::SetBackupReminder { days }, None)
        };
        assert_eq!(reminder(&c), json!({"days":0,"dueAt":null}));
        assert_eq!(set(&c, 21).unwrap_err(), "InvalidConfiguration");
        set(&c, 7).unwrap();
        let enabled_at = reminder(&c)["dueAt"].as_u64().unwrap() - 7 * DAY;
        set(&c, 14).unwrap();
        assert_eq!(reminder(&c)["dueAt"], enabled_at + 14 * DAY);
        drop(c);

        let c = f.controller("source");
        assert_eq!(reminder(&c), Value::Null);
        c.apply(
            0,
            op(json!({"kind":"unlock","password":"test password"})),
            None,
        )
        .unwrap();
        assert_eq!(
            reminder(&c),
            json!({"days":14,"dueAt":enabled_at + 14 * DAY})
        );

        let export_timestamp_path = {
            let data = c.data.lock().unwrap();
            Controller::backup_export_path(&data, data.vault.as_ref().unwrap()).unwrap()
        };
        let old_export = enabled_at - 21 * DAY;
        record_backup_export(&export_timestamp_path, old_export).unwrap();
        assert_eq!(reminder(&c)["dueAt"], old_export + 14 * DAY);
        assert_eq!(
            c.apply(0, Operation::Export { replace: false }, None)
                .unwrap_err(),
            "Cancelled"
        );
        assert_eq!(reminder(&c)["dueAt"], old_export + 14 * DAY);

        let destination = f.path("manual-backup");
        std::fs::write(&destination, b"existing file").unwrap();
        assert_eq!(
            c.apply(
                0,
                Operation::Export { replace: false },
                Some(destination.clone())
            )
            .unwrap_err(),
            "AlreadyExists"
        );
        assert_eq!(reminder(&c)["dueAt"], old_export + 14 * DAY);
        std::fs::remove_file(&destination).unwrap();
        assert_eq!(
            c.apply(0, Operation::Export { replace: false }, Some(destination))
                .unwrap(),
            "recorded"
        );
        let stamp = c.status()["lastBackupExport"].as_u64().unwrap();
        assert!(stamp > old_export);
        assert_eq!(reminder(&c)["dueAt"], stamp + 14 * DAY);
        set(&c, 0).unwrap();
        assert_eq!(reminder(&c), json!({"days":0,"dueAt":null}));
    }

    #[test]
    fn confirmed_export_is_remembered_across_restarts_and_failed_exports() {
        let (f, c) = export_fixture();
        assert_eq!(c.status()["lastBackupExport"], Value::Null);
        let destination = f.path("recorded-backup");
        assert_eq!(
            c.apply(
                0,
                Operation::Export { replace: false },
                Some(destination.clone())
            )
            .unwrap(),
            "recorded"
        );
        let stamp = c.status()["lastBackupExport"].as_u64().unwrap();
        assert!(stamp > 0);
        assert_eq!(
            c.apply(0, Operation::Export { replace: false }, None)
                .unwrap_err(),
            "Cancelled"
        );
        assert_eq!(
            c.apply(0, Operation::Export { replace: false }, Some(destination))
                .unwrap_err(),
            "AlreadyExists"
        );
        assert_eq!(c.status()["lastBackupExport"], stamp);
        let path = c.data.lock().unwrap().path.clone();
        drop(c);
        let reopened = Controller::new(path);
        reopened
            .apply(
                0,
                Operation::Unlock {
                    password: "test password".into(),
                },
                None,
            )
            .unwrap();
        assert_eq!(reopened.status()["lastBackupExport"], stamp);
    }

    #[test]
    fn export_to_the_timestamp_path_keeps_the_encrypted_backup() {
        let (_fixture, c) = export_fixture();
        c.apply(0, Operation::SetBackupReminder { days: 7 }, None)
            .unwrap();
        let destination = {
            let data = c.data.lock().unwrap();
            Controller::backup_export_path(&data, data.vault.as_ref().unwrap()).unwrap()
        };
        assert_eq!(
            c.apply(
                0,
                Operation::Export { replace: false },
                Some(destination.clone())
            )
            .unwrap(),
            "unrecorded"
        );
        assert_eq!(c.status()["lastBackupExport"], Value::Null);
        let session_timestamp = c.data.lock().unwrap().unrecorded_backup_export.unwrap();
        assert_eq!(
            c.status()["backupReminder"]["dueAt"],
            session_timestamp + 7 * 86_400_000
        );
        let recovered = RecoveredVault::open(destination, b"test password").unwrap();
        assert_eq!(recovered.records().unwrap().len(), 1);
    }

    #[test]
    fn invalid_backups_preserve_the_current_vault_and_clear_previous_recovery() {
        let (f, c) = export_fixture();
        let backup = f.path("backup");
        let corrupt = f.path("corrupt-backup");
        c.apply(
            0,
            Operation::Export { replace: false },
            Some(backup.clone()),
        )
        .unwrap();
        std::fs::write(&corrupt, b"invalid backup").unwrap();
        let records = c.apply(0, Operation::List { query: None }, None).unwrap();
        for (path, password) in [(&backup, "wrong password"), (&corrupt, "test password")] {
            c.apply(
                0,
                Operation::Recover {
                    password: "test password".into(),
                },
                Some(backup.clone()),
            )
            .unwrap();
            assert!(c
                .apply(
                    0,
                    Operation::Recover {
                        password: password.into()
                    },
                    Some(path.to_path_buf())
                )
                .is_err());
            assert_eq!(
                c.apply(0, Operation::RecoveryList {}, None).unwrap_err(),
                "NotFound"
            );
            assert_eq!(
                c.apply(0, Operation::List { query: None }, None).unwrap(),
                records
            );
        }
    }

    #[test]
    fn export_new_destinations_succeeds_with_either_replacement_permission() {
        let (f, c) = export_fixture();
        let expected = c
            .data
            .lock()
            .unwrap()
            .vault
            .as_ref()
            .unwrap()
            .records()
            .unwrap()
            .remove(0)
            .record
            .canonical_bytes()
            .unwrap();
        for replace in [false, true] {
            let destination = f.path(if replace {
                "new-allowed"
            } else {
                "new-protected"
            });
            c.apply(0, Operation::Export { replace }, Some(destination.clone()))
                .unwrap();
            let recovered = RecoveredVault::open(destination, b"test password").unwrap();
            let rows = recovered.records().unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(
                rows[0].record.canonical_bytes().unwrap().as_slice(),
                expected.as_slice()
            );
        }
    }

    #[test]
    fn export_existing_backup_requires_permission_and_replacement_contains_current_records() {
        let (f, c) = export_fixture();
        let destination = f.path("backup");
        c.apply(
            0,
            Operation::Export { replace: false },
            Some(destination.clone()),
        )
        .unwrap();
        let before = std::fs::read(&destination).unwrap();
        let mut added = record();
        added.title = "Added after first backup".into();
        c.data
            .lock()
            .unwrap()
            .vault
            .as_mut()
            .unwrap()
            .create_record(&added)
            .unwrap();
        let expected: Vec<_> = c
            .data
            .lock()
            .unwrap()
            .vault
            .as_ref()
            .unwrap()
            .records()
            .unwrap()
            .into_iter()
            .map(|r| r.record.canonical_bytes().unwrap())
            .collect();
        assert_eq!(
            c.apply(
                0,
                Operation::Export { replace: false },
                Some(destination.clone())
            )
            .unwrap_err(),
            "AlreadyExists"
        );
        assert_eq!(std::fs::read(&destination).unwrap(), before);
        c.apply(
            0,
            Operation::Export { replace: true },
            Some(destination.clone()),
        )
        .unwrap();
        let recovered = RecoveredVault::open(destination, b"test password").unwrap();
        let rows = recovered.records().unwrap();
        assert_eq!(rows.len(), 2);
        for value in expected {
            assert!(rows
                .iter()
                .any(|row| row.record.canonical_bytes().unwrap().as_slice() == value.as_slice()));
        }
    }

    #[test]
    fn export_replacement_refuses_databases_unrelated_files_and_directories() {
        let (f, c) = export_fixture();
        let unrelated = f.path("unrelated");
        std::fs::write(&unrelated, b"preserve this unrelated file").unwrap();
        let directory = f.path("directory");
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("keep"), b"preserve directory contents").unwrap();
        for destination in [f.path("source"), unrelated] {
            let before = std::fs::read(&destination).unwrap();
            assert!(c
                .apply(
                    0,
                    Operation::Export { replace: true },
                    Some(destination.clone())
                )
                .is_err());
            assert_eq!(std::fs::read(&destination).unwrap(), before);
        }
        assert!(c
            .apply(
                0,
                Operation::Export { replace: true },
                Some(directory.clone())
            )
            .is_err());
        assert_eq!(
            std::fs::read(directory.join("keep")).unwrap(),
            b"preserve directory contents"
        );
        assert_eq!(
            c.apply(0, Operation::List { query: None }, None)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn export_replacement_refuses_symlink_even_when_it_targets_a_backup() {
        let (f, c) = export_fixture();
        let destination = f.path("backup");
        let link = f.path("link");
        c.apply(
            0,
            Operation::Export { replace: false },
            Some(destination.clone()),
        )
        .unwrap();
        let before = std::fs::read(&destination).unwrap();
        std::os::unix::fs::symlink(&destination, &link).unwrap();
        assert!(c
            .apply(0, Operation::Export { replace: true }, Some(link.clone()))
            .is_err());
        assert!(std::fs::symlink_metadata(link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read(destination).unwrap(), before);
    }

    #[test]
    fn record_dates_are_read_only_in_ipc_and_survive_edits() {
        let (_f, c) = export_fixture();
        let row = c.apply(0, Operation::List { query: None }, None).unwrap();
        let record_id = row[0]["id"].as_str().unwrap().to_owned();
        let before = c
            .apply(
                0,
                Operation::Read {
                    id: record_id.clone(),
                },
                None,
            )
            .unwrap();
        assert!(before["createdAt"].as_u64().is_some());
        assert_eq!(before["createdAt"], before["modifiedAt"]);
        for field in [
            "createdAt",
            "modifiedAt",
            "created_at",
            "modified_at",
            "passwordDate",
            "password_date",
        ] {
            let mut payload = json!({"kind":"save","id":record_id,"record":{"title":"forged","login":"","password":"","website":"","notes":"","tags":[]}});
            payload["record"][field] = json!(1);
            assert!(serde_json::from_value::<Operation>(payload).is_err());
        }
        c.apply(0,op(json!({"kind":"save","id":record_id,"record":{"title":"edited","login":"","password":"","website":"","notes":"","tags":[]}})),None).unwrap();
        let after = c.apply(0, Operation::Read { id: record_id }, None).unwrap();
        assert_eq!(after["createdAt"], before["createdAt"]);
        assert!(after["modifiedAt"].as_u64().unwrap() >= before["modifiedAt"].as_u64().unwrap());
    }

    #[test]
    fn weak_password_report_returns_only_reasons_and_metadata_until_lock() {
        let f = Fixture::new();
        let mut source = f.source();
        let mut entry = record();
        entry.title = "Review this login".into();
        entry.password = "123456".into();
        let id = source.create_record(&entry).unwrap();
        entry.title = "Blank password".into();
        entry.password.clear();
        source.create_record(&entry).unwrap();
        drop(source);

        let c = f.controller("source");
        let epoch = c.gate.epoch();
        let scan = || c.apply(epoch, op(json!({"kind":"weak_passwords"})), None);
        assert_eq!(scan(), Err("Locked".into()));
        c.apply(
            epoch,
            Operation::Unlock {
                password: "test password".into(),
            },
            None,
        )
        .unwrap();
        assert_eq!(
            scan().unwrap(),
            json!([{"id":hex(&id),"title":"Review this login","reasons":["common","very_short"]}])
        );
        c.apply(
            epoch,
            op(json!({
                "kind":"save","id":hex(&id),"record":{"title":"Review this login","login":"",
                "password":"fixture replacement only","website":"","notes":"","tags":[]}
            })),
            None,
        )
        .unwrap();
        assert_eq!(scan().unwrap(), json!([]));
        c.lock();
        assert_eq!(scan(), Err("Locked".into()));
    }

    #[test]
    fn password_age_report_only_returns_titles_ids_and_saved_password_dates() {
        let f = Fixture::new();
        let mut source = f.source();
        let mut entry = record();
        entry.title = "dated login".into();
        entry.password = "dummy original".into();
        let id = source.create_record(&entry).unwrap();
        entry.password = "dummy replacement".into();
        source.update_record(id, &entry).unwrap();
        let updated_at = source.record(id).unwrap().record.modified_at;
        entry.title = "without a password".into();
        entry.password.clear();
        source.create_record(&entry).unwrap();
        drop(source);

        let controller = f.controller("source");
        let epoch = controller.gate.epoch();
        let report = || controller.apply(epoch, Operation::PasswordAge {}, None);
        assert_eq!(report(), Err("Locked".into()));
        controller
            .apply(
                epoch,
                Operation::Unlock {
                    password: "test password".into(),
                },
                None,
            )
            .unwrap();
        let expected = json!({"kind":"updated","at":updated_at});
        assert_eq!(
            report().unwrap(),
            json!([{"id":hex(&id),"title":"dated login","passwordDate":expected}])
        );
        assert_eq!(
            controller
                .apply(epoch, Operation::Read { id: hex(&id) }, None)
                .unwrap()["passwordDate"],
            expected
        );
        controller.lock();
        assert_eq!(report(), Err("Locked".into()));
    }

    #[test]
    fn passphrase_generation_is_unlocked_only_and_reuses_the_generated_clipboard_slot() {
        let fixture = Fixture::new();
        drop(fixture.source());
        let c = fixture.controller("source");
        let epoch = c.gate.epoch();
        let generate = |word_count| {
            c.apply(
                epoch,
                op(json!({"kind":"generate_passphrase","word_count":word_count,"separator":"_"})),
                None,
            )
        };
        assert_eq!(generate(6), Err("Locked".into()));
        c.apply(
            epoch,
            Operation::Unlock {
                password: "test password".into(),
            },
            None,
        )
        .unwrap();
        let value = generate(6).unwrap();
        let phrase = value.as_str().unwrap();
        assert_eq!(phrase.split('_').count(), 6);
        assert_eq!(
            c.secret(epoch, None, "generated".into()).unwrap().as_str(),
            phrase
        );
        assert_eq!(generate(3), Err("InvalidConfiguration".into()));
        assert!(
            matches!(c.secret(epoch, None, "generated".into()), Err(error) if error == "NotFound")
        );
        generate(4).unwrap();
        c.lock();
        assert!(c.secret(epoch, None, "generated".into()).is_err());
    }

    #[test]
    fn record_tag_catalog_is_distinct_and_independent_of_record_search() {
        let f = Fixture::new();
        let mut source = f.source();
        let mut entry = record();
        entry.title = "Email".into();
        entry.tags = vec!["Work".into(), "a,b".into(), " ".into()];
        source.create_record(&entry).unwrap();
        entry.title = "Photos".into();
        entry.tags = vec!["Work".into(), "家".into()];
        source.create_record(&entry).unwrap();
        drop(source);

        let c = f.controller("source");
        let epoch = c.gate.epoch();
        assert_eq!(
            c.apply(epoch, Operation::ListTags {}, None),
            Err("Locked".into())
        );
        c.apply(
            epoch,
            Operation::Unlock {
                password: "test password".into(),
            },
            None,
        )
        .unwrap();
        let rows = c
            .apply(
                epoch,
                Operation::List {
                    query: Some("Email".into()),
                },
                None,
            )
            .unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 1);
        assert_eq!(rows[0]["tags"], json!(["Work", "a,b", " "]));
        assert_eq!(
            c.apply(epoch, Operation::ListTags {}, None).unwrap(),
            json!(["Work", "a,b", "家"])
        );
        c.lock();
        assert_eq!(
            c.apply(epoch, Operation::ListTags {}, None),
            Err("Locked".into())
        );
    }

    #[test]
    fn password_reuse_request_returns_only_record_ids_and_titles_while_unlocked() {
        let f = Fixture::new();
        let mut source = f.source();
        let mut entry = record();
        entry.title = "Personal email".into();
        entry.password = "demo shared password".into();
        let first = source.create_record(&entry).unwrap();
        entry.title = "Photo library".into();
        let second = source.create_record(&entry).unwrap();
        drop(source);

        let c = f.controller("source");
        let scan = |epoch| c.apply(epoch, op(json!({"kind":"password_reuse"})), None);
        let epoch = c.gate.epoch();
        assert_eq!(scan(epoch), Err("Locked".into()));
        c.apply(
            epoch,
            Operation::Unlock {
                password: "test password".into(),
            },
            None,
        )
        .unwrap();
        assert_eq!(
            scan(epoch).unwrap(),
            json!([[{"id":hex(&first),"title":"Personal email"},{"id":hex(&second),"title":"Photo library"}]])
        );
        c.lock();
        assert_eq!(scan(epoch), Err("Locked".into()));
    }

    #[test]
    fn full_workflow_uses_core_and_lists_only_metadata() {
        let f = Fixture::new();
        let mut source = f.source();
        let id = source.create_record(&record()).unwrap();
        drop(source);
        let c = f.controller("source");
        let epoch = c.gate.epoch();
        assert!(c
            .apply(epoch, Operation::List { query: None }, None)
            .is_err());
        c.apply(
            epoch,
            Operation::Unlock {
                password: "test password".into(),
            },
            None,
        )
        .unwrap();
        let rows = c
            .apply(
                epoch,
                Operation::List {
                    query: Some("家".into()),
                },
                None,
            )
            .unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 1);
        assert!(rows[0].get("password").is_none());
        assert!(rows[0].get("notes").is_none());
        let mut r = record();
        r.title = "Edited".into();
        let dto = RecordInput {
            title: r.title.clone(),
            login: r.login.clone(),
            password: r.password.clone(),
            website: r.website.clone(),
            notes: r.notes.clone(),
            tags: r.tags.clone(),
        };
        c.apply(
            epoch,
            Operation::Save {
                id: Some(hex(&id)),
                record: dto,
            },
            None,
        )
        .unwrap();
        assert_eq!(
            c.apply(epoch, Operation::Read { id: hex(&id) }, None)
                .unwrap()["title"],
            "Edited"
        );
        let generated = c
            .apply(
                epoch,
                Operation::Generate {
                    length: 8,
                    uppercase: true,
                    lowercase: true,
                    digits: true,
                    symbols: true,
                },
                None,
            )
            .unwrap();
        assert_eq!(generated.as_str().unwrap().len(), 8);
        assert_eq!(
            c.secret(epoch, None, "generated".into()).unwrap().as_str(),
            generated.as_str().unwrap()
        );
        assert!(c.secret(epoch, Some(hex(&id)), "notes".into()).is_err());
        c.apply(
            epoch,
            Operation::Export { replace: false },
            Some(f.path("backup")),
        )
        .unwrap();
        c.apply(epoch, Operation::Delete { id: hex(&id) }, None)
            .unwrap();
        c.apply(
            epoch,
            op(json!({"kind":"save","id":null,"record":{"title":"Existing record","login":"","password":"","website":"","notes":"","tags":[]}})),
            None,
        ).unwrap();
        let existing_rows = c
            .apply(epoch, Operation::List { query: None }, None)
            .unwrap();
        c.apply(
            epoch,
            Operation::Recover {
                password: "test password".into(),
            },
            Some(f.path("backup")),
        )
        .unwrap();
        assert_eq!(
            c.apply(epoch, Operation::RecoveryList {}, None)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        c.apply(
            epoch,
            Operation::RecoveryImport {
                ids: vec![hex(&id)],
            },
            None,
        )
        .unwrap();
        let rows = c
            .apply(epoch, Operation::List { query: None }, None)
            .unwrap();
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.contains(&existing_rows[0]));
        let imported = rows.iter().find(|row| row["title"] == "Edited").unwrap();
        assert_ne!(imported["id"], hex(&id));
        c.lock();
        assert!(c
            .apply(epoch, Operation::List { query: None }, None)
            .is_err());
        assert!(c.secret(c.gate.epoch(), None, "generated".into()).is_err());
        assert!(c
            .apply(
                c.gate.epoch(),
                Operation::Unlock {
                    password: "wrong".into()
                },
                None
            )
            .is_err());
        assert!(!c.gate.is_unlocked());
    }
    #[test]
    fn clean_install_recovery_can_be_activated_but_never_overwrites_existing_vault() {
        let f = Fixture::new();
        let mut source = f.source();
        source.create_record(&record()).unwrap();
        source
            .export_backup(f.path("backup"), BackupWriteMode::CreateNew)
            .unwrap();
        drop(source);
        let c = f.controller("active");
        let epoch = c.gate.epoch();
        c.apply(
            epoch,
            Operation::Recover {
                password: "test password".into(),
            },
            Some(f.path("backup")),
        )
        .unwrap();
        assert!(c.gate.has_session());
        assert!(!c.gate.is_unlocked());
        let active = f.path("active");
        assert!(!active.exists());

        // An existing vault can appear between reviewing and confirming a restore.
        std::fs::copy(f.path("source"), &active).unwrap();
        let before = std::fs::read(&active).unwrap();
        assert_eq!(
            c.apply(epoch, Operation::RecoveryActivate {}, None)
                .unwrap_err(),
            "AlreadyExists"
        );
        assert_eq!(std::fs::read(&active).unwrap(), before);
        std::fs::remove_file(&active).unwrap();

        c.apply(epoch, Operation::RecoveryActivate {}, None)
            .unwrap();
        assert!(c.status()["exists"].as_bool().unwrap());
        assert!(!c.gate.is_unlocked());
        let before = std::fs::read(f.path("active")).unwrap();
        assert_eq!(
            c.apply(
                epoch,
                Operation::Recover {
                    password: "test password".into()
                },
                Some(f.path("backup")),
            )
            .unwrap_err(),
            "Locked"
        );
        assert!(c
            .apply(epoch, Operation::RecoveryActivate {}, None)
            .is_err());
        assert_eq!(before, std::fs::read(f.path("active")).unwrap());
        c.apply(
            epoch,
            Operation::Unlock {
                password: "test password".into(),
            },
            None,
        )
        .unwrap();
        assert_eq!(
            c.apply(epoch, Operation::List { query: None }, None)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
    #[test]
    fn locked_recovery_has_inactivity_limit_and_no_stale_results() {
        let f = Fixture::new();
        let source = f.source();
        source
            .export_backup(f.path("backup"), BackupWriteMode::CreateNew)
            .unwrap();
        drop(source);
        let c = f.controller("empty");
        let epoch = c.gate.epoch();
        c.apply(
            epoch,
            Operation::Recover {
                password: "test password".into(),
            },
            Some(f.path("backup")),
        )
        .unwrap();
        c.gate.last_activity.store(0, Ordering::SeqCst);
        assert_eq!(
            c.apply(epoch, Operation::RecoveryList {}, None)
                .unwrap_err(),
            "Locked"
        );
        assert!(c.data.lock().unwrap().recovery.is_none());
    }
    #[test]
    fn ipc_rejects_unknown_fields_malformed_ids_and_gated_creation() {
        assert!(
            serde_json::from_value::<Operation>(json!({"kind":"status","path":"/arbitrary"}))
                .is_err()
        );
        for s in [
            "",
            "12",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "éééééééééééééééé",
        ] {
            assert!(id(s).is_err());
        }
        let f = Fixture::new();
        let c = f.controller("active");
        if !creation_enabled() {
            assert_eq!(c.apply(0,op(json!({"kind":"create","password":"test password","confirmation":"test password"})),None).unwrap_err(),"CreationGated");
            assert!(!f.path("active").exists());
        }
    }
}
