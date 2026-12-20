use super::{creation_params, error, hex, Controller, Data, Operation, PickedVault, Result};
use crate::vault_catalog::{self, VaultCatalog, VaultEntry, DEFAULT_VAULT};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use vigipastore_core::{Error, KdfParams, RecoveredVault, Vault};
use zeroize::Zeroizing;

enum Target {
    Open {
        entry: VaultEntry,
        password: Zeroizing<String>,
    },
    Create {
        name: String,
        params: KdfParams,
        password: Zeroizing<String>,
        recovery: Option<Box<RecoveredVault>>,
    },
}

impl Target {
    fn from_request(data: &mut Data, unlocked: bool, operation: Operation) -> Result<Self> {
        let catalog = data.catalog.as_ref().ok_or("VaultCatalogUnavailable")?;
        match operation {
            Operation::SwitchVault { id, password } => {
                let entry = if let Some(entry) = catalog.entry(&id) {
                    entry.clone()
                } else {
                    let picked = data
                        .picked
                        .as_ref()
                        .filter(|picked| picked.token == id)
                        .ok_or("VaultFileMissing")?;
                    let known = picked.relocation.as_ref().and_then(|id| catalog.entry(id));
                    if known.is_some_and(|entry| entry.identity.is_none()) {
                        return Err("VaultIdentityUnknown".into());
                    }
                    VaultEntry {
                        id: known.map_or_else(String::new, |entry| entry.id.clone()),
                        name: known.map_or_else(
                            || vault_catalog::file_label(&picked.path),
                            |entry| entry.name.clone(),
                        ),
                        path: picked.path.clone(),
                        identity: known.and_then(|entry| entry.identity),
                    }
                };
                Ok(Self::Open { entry, password })
            }
            Operation::CreateVault {
                name,
                password,
                confirmation,
                restore,
            } => {
                let params = creation_params().ok_or("CreationGated")?;
                let name = vault_catalog::name(&name)?;
                if password.as_str() != confirmation.as_str() {
                    return Err("ConfirmationMismatch".into());
                }
                let recovery = if restore {
                    if !unlocked {
                        return Err("Locked".into());
                    }
                    Some(Box::new(data.recovery.take().ok_or("NotFound")?))
                } else {
                    None
                };
                Ok(Self::Create {
                    name,
                    params,
                    password,
                    recovery,
                })
            }
            _ => Err("InvalidFormat".into()),
        }
    }
}

impl Controller {
    pub(super) fn vault_identity(vault: &Vault) -> Result<[u8; 16]> {
        Ok(vault
            .authenticated_envelope()
            .map_err(error)?
            .header()
            .vault_id())
    }

    pub(super) fn open_target(path: &Path, password: &[u8]) -> Result<Vault> {
        if !path.exists() {
            return Err("VaultFileMissing".into());
        }
        let mut vault = Vault::open(path).map_err(vault_file_error)?;
        vault.unlock(password).map_err(error)?;
        Ok(vault)
    }

    pub(super) fn pick_vault(
        data: &mut Data,
        id: Option<String>,
        path: Option<PathBuf>,
    ) -> Result<Value> {
        let catalog = data.catalog.as_ref().ok_or("VaultCatalogUnavailable")?;
        let path = path.ok_or("Cancelled")?;
        if !path
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.is_file())
        {
            return Err("VaultFileUnavailable".into());
        }
        let path = path.canonicalize().map_err(|_| "VaultFileUnavailable")?;
        let known = catalog.entries().find(|entry| entry.path == path);
        if let Some(entry) = known {
            if id.as_ref().is_some_and(|id| id != &entry.id) {
                return Err("VaultIdentityMismatch".into());
            }
            return Ok(json!({"id": entry.id, "name": entry.name}));
        }

        let identity = Vault::inspect_vault_id(&path).map_err(vault_file_error)?;
        let name = match id.as_deref() {
            Some(id) => {
                let known = catalog.entry(id).ok_or("VaultFileMissing")?;
                let expected = known.identity.ok_or("VaultIdentityUnknown")?;
                if expected != identity {
                    return Err("VaultIdentityMismatch".into());
                }
                known.name.clone()
            }
            None => vault_catalog::file_label(&path),
        };
        data.next_pick = data.next_pick.checked_add(1).ok_or("ResourceLimit")?;
        let token = format!("picked-{}", data.next_pick);
        data.picked = Some(PickedVault {
            token: token.clone(),
            path,
            relocation: id,
        });
        Ok(json!({"id": token, "name": name}))
    }

    pub(crate) fn handoff(
        &self,
        epoch: u64,
        operation: Operation,
        after_lock: impl FnOnce(),
    ) -> Result<Value> {
        let _handoff = self.handoff.write().map_err(|_| "Busy")?;
        let mut data = self.data.lock().map_err(|_| "Busy")?;
        self.ensure(epoch, &mut data)?;
        let target = Target::from_request(&mut data, self.gate.is_unlocked(), operation)?;

        // Stop working with the source before authentication touches the target.
        let epoch = self.lock_at(Some(epoch)).ok_or("Locked")?;
        data.lock();
        data.vault = None;
        drop(data);
        after_lock();

        let mut data = self.data.lock().map_err(|_| "Busy")?;
        self.ensure(epoch, &mut data)?;
        let catalog = data.catalog.as_mut().ok_or("VaultCatalogUnavailable")?;
        let (entry, vault, managed_directory) = match target {
            Target::Open {
                mut entry,
                password,
            } => {
                let vault = Self::open_target(&entry.path, password.as_bytes())?;
                let identity = Self::vault_identity(&vault)?;
                if entry.identity.is_some_and(|expected| expected != identity) {
                    return Err("VaultIdentityMismatch".into());
                }

                if entry.id.is_empty() {
                    // An upgraded vault may not yet have been opened by this version.
                    entry.id = hex(&identity);
                    if catalog.entry(&entry.id).is_some()
                        || unverified_default_matches(catalog, identity)
                    {
                        return Err("DuplicateVault".into());
                    }
                }
                entry.identity = Some(identity);
                (entry, vault, None)
            }
            Target::Create {
                name,
                params,
                password,
                recovery,
            } => {
                let directory = tempfile::Builder::new()
                    .prefix("vault-")
                    .tempdir_in(&catalog.root)
                    .map_err(|_| "VaultCatalogUnavailable")?;
                let path = directory.path().join("vault.sqlite");
                let mut vault = Vault::create(&path, password.as_bytes(), params).map_err(error)?;
                if let Some(recovered) = recovery.as_ref() {
                    let ids: Vec<_> = recovered.record_ids().collect();
                    vault.import_records(recovered, &ids).map_err(error)?;
                }
                let identity = Self::vault_identity(&vault)?;
                let entry = VaultEntry {
                    id: hex(&identity),
                    name,
                    path,
                    identity: Some(identity),
                };
                (entry, vault, Some(directory))
            }
        };

        if !self.gate.valid(epoch) {
            // Close SQLite before removing the unpublished managed directory on Windows.
            drop(vault);
            return Err("Locked".into());
        }
        if let Err(failure) = catalog.use_entry(entry.clone()) {
            drop(vault);
            return Err(failure);
        }
        if let Some(directory) = managed_directory {
            let _ = directory.keep();
        }
        data.vault_id = entry.id;
        data.path = entry.path;
        data.picked = None;
        self.unlock_vault(&mut data, vault)?;
        if !self.gate.complete(epoch, true, false) {
            data.lock();
            return Err("Locked".into());
        }
        Ok(Value::Null)
    }
}

fn unverified_default_matches(catalog: &VaultCatalog, identity: [u8; 16]) -> bool {
    catalog
        .entry(DEFAULT_VAULT)
        .filter(|entry| entry.identity.is_none() && entry.path.exists())
        .is_some_and(|entry| {
            Vault::inspect_vault_id(&entry.path).is_ok_and(|stored| stored == identity)
        })
}

fn vault_file_error(failure: Error) -> String {
    match failure {
        Error::InvalidFormat => "VaultUnsupportedFile".to_owned(),
        Error::Io => "VaultFileUnavailable".to_owned(),
        failure => error(failure),
    }
}
