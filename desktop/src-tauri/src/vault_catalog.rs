use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

pub(crate) const DEFAULT_VAULT: &str = "default";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VaultEntry {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub identity: Option<[u8; 16]>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    entries: Vec<VaultEntry>,
    last_used: String,
}

pub(crate) struct VaultCatalog {
    pub root: PathBuf,
    index: Index,
    _lock: File,
}

impl VaultCatalog {
    pub fn open(root: PathBuf) -> io::Result<Self> {
        let root = fs::canonicalize(root)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(root.join("vault-catalog.lock"))?;
        lock.try_lock().map_err(io::Error::other)?;

        let index = match fs::read(root.join("vault-catalog.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Index {
                entries: Vec::new(),
                last_used: DEFAULT_VAULT.to_owned(),
            },
            Err(error) => return Err(error),
        };
        let mut catalog = Self {
            root,
            index,
            _lock: lock,
        };
        catalog.validate()?;
        if catalog.entry(DEFAULT_VAULT).is_none() && catalog.default_path().is_file() {
            let mut index = catalog.index.clone();
            index.entries.insert(0, catalog.default_entry(None));
            catalog.save(index)?;
        }
        Ok(catalog)
    }

    fn validate(&self) -> io::Result<()> {
        let mut ids = HashSet::new();
        let mut paths = HashSet::new();
        let mut identities = HashSet::new();
        if self.index.entries.iter().any(|entry| {
            !entry.path.is_absolute()
                || !ids.insert(&entry.id)
                || !paths.insert(&entry.path)
                || entry
                    .identity
                    .is_some_and(|identity| !identities.insert(identity))
                || name(&entry.name).is_err()
                || (entry.id != DEFAULT_VAULT
                    && entry
                        .identity
                        .is_none_or(|identity| crate::controller::hex(&identity) != entry.id))
        }) || (self.index.last_used != DEFAULT_VAULT
            && self.entry(&self.index.last_used).is_none())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid vault catalog",
            ));
        }
        Ok(())
    }

    pub fn default_path(&self) -> PathBuf {
        self.root.join("vault.sqlite")
    }

    pub fn default_entry(&self, identity: Option<[u8; 16]>) -> VaultEntry {
        VaultEntry {
            id: DEFAULT_VAULT.to_owned(),
            name: "My vault".to_owned(),
            path: self.default_path(),
            identity,
        }
    }

    pub fn selected(&self) -> &str {
        &self.index.last_used
    }

    pub fn entry(&self, id: &str) -> Option<&VaultEntry> {
        self.index.entries.iter().find(|entry| entry.id == id)
    }

    pub fn entries(&self) -> impl Iterator<Item = &VaultEntry> {
        self.index.entries.iter()
    }

    pub fn use_entry(&mut self, entry: VaultEntry) -> Result<(), String> {
        if self.index.entries.iter().any(|known| {
            known.id != entry.id
                && (known.path == entry.path
                    || entry.identity.is_some() && known.identity == entry.identity)
        }) {
            return Err("DuplicateVault".into());
        }
        if self
            .entry(&entry.id)
            .is_some_and(|known| known.identity.is_some() && known.identity != entry.identity)
        {
            return Err("VaultIdentityMismatch".into());
        }

        let mut index = self.index.clone();
        index.last_used.clone_from(&entry.id);
        if let Some(known) = index.entries.iter_mut().find(|known| known.id == entry.id) {
            *known = entry;
        } else {
            index.entries.push(entry);
        }
        self.save(index)
            .map_err(|_| "VaultCatalogUnavailable".into())
    }

    fn save(&mut self, index: Index) -> io::Result<()> {
        let mut staged = tempfile::NamedTempFile::new_in(&self.root)?;
        serde_json::to_writer(&mut staged, &index).map_err(io::Error::other)?;
        staged.flush()?;
        staged.as_file().sync_all()?;
        staged.persist(self.root.join("vault-catalog.json"))?;
        self.index = index;
        Ok(())
    }
}

pub(crate) fn name(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() || value.encode_utf16().count() > 64 || value.chars().any(char::is_control)
    {
        return Err("InvalidVaultName".into());
    }
    Ok(value.to_owned())
}

pub(crate) fn file_label(path: &Path) -> String {
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .and_then(|stem| name(stem).ok())
        .unwrap_or_else(|| "Local vault".to_owned())
}
