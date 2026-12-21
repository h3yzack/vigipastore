use super::{error, hex, Controller, Data, Result};
use crate::{touch_id::Storage, vault_catalog::VaultEntry};
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use vigipastore_core::Vault;

type Binding = [u8; 32];

pub(crate) struct Enrollment {
    marker: PathBuf,
    binding: Binding,
    identity: [u8; 16],
}

impl Enrollment {
    fn account(&self) -> String {
        format!("{}-{}", hex(&self.identity), hex(&self.binding))
    }

    fn for_entry(directory: &Path, entry: &VaultEntry) -> Result<Option<Self>> {
        let Some(identity) = entry.identity else {
            return Ok(None);
        };
        let marker = marker_path(directory, &identity);
        let Some(binding) = marker_binding(&marker)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            marker,
            binding,
            identity,
        }))
    }

    pub(crate) fn revoke(&self, store: &impl Storage) -> Result<()> {
        store.delete(&self.account())?;
        self.remove_marker()
    }

    fn matches(&self, entry: &VaultEntry) -> bool {
        Vault::inspect_device_unlock(&entry.path)
            .is_ok_and(|(identity, binding)| self.identity == identity && self.binding == binding)
    }

    fn remove_marker(&self) -> Result<()> {
        if marker_binding(&self.marker)? == Some(self.binding) {
            fs::remove_file(&self.marker).map_err(|_| "TouchIdUnavailable")?;
        }
        Ok(())
    }
}

fn marker_path(directory: &Path, identity: &[u8; 16]) -> PathBuf {
    directory.join(format!("touch-id-{}", hex(identity)))
}

fn marker_binding(path: &Path) -> Result<Option<Binding>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(metadata) if metadata.is_file() && metadata.len() == 32 => {}
        _ => return Err("TouchIdUnavailable".into()),
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(33).read_to_end(&mut bytes))
        .map_err(|_| "TouchIdUnavailable")?;
    Ok(Some(bytes.try_into().map_err(|_| "TouchIdUnavailable")?))
}

fn entry(data: &Data, id: Option<&str>) -> Result<VaultEntry> {
    data.catalog
        .as_ref()
        .and_then(|catalog| catalog.entry(id.unwrap_or(&data.vault_id)))
        .cloned()
        .ok_or_else(|| "TouchIdEnrollmentInvalid".to_owned())
}

impl Controller {
    pub(crate) fn touch_id_status(&self, id: Option<&str>, store: &impl Storage) -> Value {
        let supported = store.supported();
        let available = supported && store.available();
        let enabled = supported
            && (|| -> Result<bool> {
                let (entry, enrollment) = {
                    let data = self.data.try_lock().map_err(|_| "Busy")?;
                    let entry = entry(&data, id)?;
                    let enrollment = Enrollment::for_entry(data.metadata_directory(), &entry)?;
                    (entry, enrollment)
                };
                Ok(enrollment.is_some_and(|enrollment| enrollment.matches(&entry)))
            })()
            .unwrap_or(false);
        json!({"supported":supported,"available":available,"enabled":enabled})
    }

    pub(crate) fn current_touch_enrollment(&self) -> Option<Enrollment> {
        let data = self.data.lock().ok()?;
        Enrollment::for_entry(data.metadata_directory(), data.entry()?).ok()?
    }

    pub(crate) fn enable_touch_id(
        &self,
        epoch: u64,
        password: &[u8],
        store: &impl Storage,
    ) -> Result<()> {
        if !store.available() {
            return Err("TouchIdUnavailable".into());
        }
        let _handoff = self.handoff.try_read().map_err(|_| "Busy")?;
        let (entry, previous, enrollment, key) = {
            let mut data = self.data.try_lock().map_err(|_| "Busy")?;
            self.ensure(epoch, &mut data)?;
            if !self.gate.is_unlocked() {
                return Err("Locked".into());
            }
            let entry = entry(&data, None)?;
            let previous = Enrollment::for_entry(data.metadata_directory(), &entry)?;
            let vault = data.vault.as_ref().ok_or("Locked")?;
            let (binding, key) = vault
                .device_unlock_credential(password)
                .map_err(super::password_change_error)?;
            let identity = Self::vault_identity(vault)?;
            if entry.identity != Some(identity) {
                return Err("VaultIdentityMismatch".into());
            }
            if previous.as_ref().is_some_and(|old| old.binding == binding) {
                return Err("TouchIdAlreadyEnabled".into());
            }
            let enrollment = Enrollment {
                marker: marker_path(data.metadata_directory(), &identity),
                identity,
                binding,
            };
            (entry, previous, enrollment, key)
        };

        // Recover an item left by an interrupted enrollment before requesting approval again.
        store.delete(&enrollment.account())?;
        store.store(&enrollment.account(), &key)?;
        let published = (|| {
            let directory = enrollment.marker.parent().ok_or("TouchIdUnavailable")?;
            let mut staged =
                tempfile::NamedTempFile::new_in(directory).map_err(|_| "TouchIdUnavailable")?;
            staged
                .write_all(&enrollment.binding)
                .map_err(|_| "TouchIdUnavailable")?;
            staged
                .as_file()
                .sync_all()
                .map_err(|_| "TouchIdUnavailable")?;
            let still_matches = enrollment.matches(&entry);
            let _transition = self.gate.transition.lock().map_err(|_| "Busy")?;
            if !self.gate.valid(epoch) || !self.gate.is_unlocked() || !still_matches {
                return Err("TouchIdEnrollmentInvalid".into());
            }
            if previous.is_some() {
                staged
                    .persist(&enrollment.marker)
                    .map_err(|_| "TouchIdUnavailable")?;
            } else {
                staged
                    .persist_noclobber(&enrollment.marker)
                    .map_err(|_| "TouchIdUnavailable")?;
            }
            Ok(())
        })();
        if published.is_err() {
            let _ = store.delete(&enrollment.account());
        } else if let Some(previous) = previous {
            let _ = store.delete(&previous.account());
        }
        published
    }

    pub(crate) fn disable_touch_id(&self, epoch: u64, store: &impl Storage) -> Result<()> {
        let _handoff = self.handoff.try_read().map_err(|_| "Busy")?;
        let mut data = self.data.try_lock().map_err(|_| "Busy")?;
        self.ensure(epoch, &mut data)?;
        if !self.gate.is_unlocked() {
            return Err("Locked".into());
        }
        let entry = entry(&data, None)?;
        if let Some(enrollment) = Enrollment::for_entry(data.metadata_directory(), &entry)? {
            enrollment.revoke(store)?;
        }
        Ok(())
    }

    pub(crate) fn unlock_with_touch_id(
        &self,
        epoch: u64,
        id: Option<&str>,
        store: &impl Storage,
        after_lock: impl FnOnce(),
    ) -> Result<()> {
        if !store.supported() {
            return Err("TouchIdUnavailable".into());
        }
        let _handoff = self.handoff.try_write().map_err(|_| "Busy")?;
        let (entry, enrollment, epoch) = {
            let mut data = self.data.try_lock().map_err(|_| "Busy")?;
            self.ensure(epoch, &mut data)?;
            if id.is_none() && self.gate.is_unlocked() {
                return Err("Locked".into());
            }
            let entry = entry(&data, id)?;
            let enrollment = Enrollment::for_entry(data.metadata_directory(), &entry)?
                .filter(|enrollment| enrollment.matches(&entry))
                .ok_or("TouchIdEnrollmentInvalid")?;
            // Authentication is starting. Retire the source before prompting for the target.
            let epoch = self.lock_at(Some(epoch)).ok_or("Locked")?;
            data.lock();
            data.vault = None;
            (entry, enrollment, epoch)
        };
        after_lock();
        let key = match store.load(&enrollment.account()) {
            Ok(key) => key,
            Err(failure) => {
                if failure == "TouchIdEnrollmentInvalid" {
                    let _ = enrollment.revoke(store);
                }
                return Err(failure);
            }
        };
        if !self.gate.valid(epoch) {
            return Err("Locked".into());
        }
        let mut vault = Vault::open(&entry.path).map_err(error)?;
        vault
            .unlock_with_device_credential(&enrollment.binding, &key)
            .map_err(error)?;
        if Self::vault_identity(&vault)? != enrollment.identity {
            return Err("VaultIdentityMismatch".into());
        }

        let mut data = self.data.try_lock().map_err(|_| "Busy")?;
        self.ensure(epoch, &mut data)?;
        data.catalog
            .as_mut()
            .ok_or("VaultCatalogUnavailable")?
            .use_entry(entry.clone())?;
        data.vault_id = entry.id;
        data.path = entry.path;
        data.picked = None;
        self.unlock_vault(&mut data, vault)?;
        if !self.gate.complete(epoch, true, false) {
            data.lock();
            return Err("Locked".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{controller::Operation, touch_id::Keychain};
    use std::{
        cell::{Cell, RefCell},
        collections::BTreeMap,
    };
    use vigipastore_core::KdfParams;
    use zeroize::Zeroizing;

    const PASSWORD: &str = "dummy biometrics password";
    const NEW_PASSWORD: &str = "dummy replacement password";

    #[derive(Default)]
    struct TestKeychain {
        enabled: bool,
        items: RefCell<BTreeMap<String, Zeroizing<Binding>>>,
        load_error: Cell<Option<&'static str>>,
        store_error: Cell<Option<&'static str>>,
    }

    impl Storage for TestKeychain {
        fn supported(&self) -> bool {
            self.enabled
        }
        fn available(&self) -> bool {
            self.enabled
        }
        fn store(&self, account: &str, key: &Binding) -> Result<()> {
            if let Some(error) = self.store_error.get() {
                return Err(error.into());
            }
            self.items
                .borrow_mut()
                .insert(account.into(), Zeroizing::new(*key));
            Ok(())
        }
        fn load(&self, account: &str) -> Result<Zeroizing<Binding>> {
            if let Some(error) = self.load_error.get() {
                return Err(error.into());
            }
            self.items
                .borrow()
                .get(account)
                .cloned()
                .ok_or_else(|| "TouchIdEnrollmentInvalid".into())
        }
        fn delete(&self, account: &str) -> Result<()> {
            self.items.borrow_mut().remove(account);
            Ok(())
        }
    }

    fn create(path: &Path) {
        Vault::create(
            path,
            PASSWORD.as_bytes(),
            KdfParams {
                memory_kib: 19456,
                iterations: 2,
                parallelism: 1,
            },
        )
        .unwrap();
    }

    fn unlock(controller: &Controller, epoch: u64, password: &str) {
        controller
            .apply(
                epoch,
                Operation::Unlock {
                    password: password.into(),
                },
                None,
            )
            .unwrap();
    }

    #[test]
    fn absent_or_cancelled_enrollment_and_failed_unlock_preserve_password_access() {
        let root = tempfile::tempdir().unwrap();
        create(&root.path().join("vault.sqlite"));
        let c = Controller::with_catalog(root.path().to_path_buf()).unwrap();
        unlock(&c, 0, PASSWORD);
        let off = TestKeychain::default();
        assert_eq!(c.touch_id_status(None, &off)["supported"], false);
        assert_eq!(
            c.enable_touch_id(0, PASSWORD.as_bytes(), &off),
            Err("TouchIdUnavailable".into())
        );

        let store = TestKeychain {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(c.touch_id_status(None, &store)["enabled"], false);
        assert_eq!(
            c.enable_touch_id(0, b"incorrect", &store),
            Err("CurrentPasswordIncorrect".into())
        );
        store.store_error.set(Some("TouchIdCancelled"));
        assert_eq!(
            c.enable_touch_id(0, PASSWORD.as_bytes(), &store),
            Err("TouchIdCancelled".into())
        );
        assert_eq!(c.touch_id_status(None, &store)["enabled"], false);
        store.store_error.set(None);
        c.enable_touch_id(0, PASSWORD.as_bytes(), &store).unwrap();
        assert_eq!(c.touch_id_status(None, &store)["enabled"], true);
        drop(c);

        let c = Controller::with_catalog(root.path().to_path_buf()).unwrap();
        assert_eq!(c.touch_id_status(None, &store)["enabled"], true);
        store.load_error.set(Some("TouchIdCancelled"));
        assert_eq!(
            c.unlock_with_touch_id(0, None, &store, || {}),
            Err("TouchIdCancelled".into())
        );
        assert_eq!(c.status()["locked"], true);
        assert_eq!(c.touch_id_status(None, &store)["enabled"], true);
        unlock(&c, 1, PASSWORD);

        c.lock();
        store.load_error.set(None);
        c.unlock_with_touch_id(2, None, &store, || {}).unwrap();
        assert_eq!(c.status()["locked"], false);
        c.disable_touch_id(3, &store).unwrap();
        assert_eq!(c.touch_id_status(None, &store)["enabled"], false);
        assert!(store.items.borrow().is_empty());
    }

    #[test]
    fn touch_id_only_opens_the_enrolled_target_and_rejects_a_late_result() {
        let root = tempfile::tempdir().unwrap();
        create(&root.path().join("vault.sqlite"));
        let c = Controller::with_catalog(root.path().to_path_buf()).unwrap();
        unlock(&c, 0, PASSWORD);
        let store = TestKeychain {
            enabled: true,
            ..Default::default()
        };
        c.enable_touch_id(0, PASSWORD.as_bytes(), &store).unwrap();
        let work = root.path().join("Work.sqlite");
        create(&work);
        let candidate = c
            .apply(0, Operation::PickVault { id: None }, Some(work))
            .unwrap();
        let switch = |id: &str| Operation::SwitchVault {
            id: id.into(),
            password: Zeroizing::new(PASSWORD.into()),
        };
        c.handoff(0, switch(candidate["id"].as_str().unwrap()), || {})
            .unwrap();
        let work_id = c.status()["vaultId"].as_str().unwrap().to_owned();
        assert_eq!(c.touch_id_status(None, &store)["enabled"], false);
        assert_eq!(c.touch_id_status(Some("default"), &store)["enabled"], true);
        c.enable_touch_id(1, PASSWORD.as_bytes(), &store).unwrap();
        store.load_error.set(Some("TouchIdCancelled"));
        assert_eq!(
            c.unlock_with_touch_id(1, Some("default"), &store, || {
                assert_eq!(c.status()["locked"], true);
            }),
            Err("TouchIdCancelled".into())
        );
        assert_eq!(c.status()["vaultId"], work_id);
        assert_eq!(c.status()["locked"], true);

        store.load_error.set(None);
        assert_eq!(
            c.unlock_with_touch_id(2, Some("default"), &store, || c.lock()),
            Err("Locked".into())
        );
        assert_eq!(c.status()["locked"], true);
        c.unlock_with_touch_id(4, Some("default"), &store, || {})
            .unwrap();
        assert_eq!(c.status()["vaultId"], "default");
        assert_eq!(c.status()["locked"], false);
    }

    #[test]
    fn password_change_and_biometry_invalidation_require_reenrollment() {
        let root = tempfile::tempdir().unwrap();
        create(&root.path().join("vault.sqlite"));
        let c = Controller {
            load_administrator: |_, _| Ok(None),
            load_checkpoint: |_| Ok(None),
            ..Controller::with_catalog(root.path().to_path_buf()).unwrap()
        };
        unlock(&c, 0, PASSWORD);
        let store = TestKeychain {
            enabled: true,
            ..Default::default()
        };
        c.enable_touch_id(0, PASSWORD.as_bytes(), &store).unwrap();
        let old = c.current_touch_enrollment().unwrap();
        let old_key = store.load(&old.account()).unwrap();
        c.apply(
            0,
            Operation::ChangeMasterPassword {
                current_password: Zeroizing::new(PASSWORD.into()),
                new_password: Zeroizing::new(NEW_PASSWORD.into()),
                confirmation: Zeroizing::new(NEW_PASSWORD.into()),
            },
            None,
        )
        .unwrap();

        // Even a left-over Keychain item and local marker cannot open the new envelope.
        let mut file = Vault::open(root.path().join("vault.sqlite")).unwrap();
        let (_, new_binding) =
            Vault::inspect_device_unlock(root.path().join("vault.sqlite")).unwrap();
        assert!(file
            .unlock_with_device_credential(&new_binding, &old_key)
            .is_err());
        assert!(file.is_locked());
        assert_eq!(c.touch_id_status(None, &store)["enabled"], false);
        assert_eq!(
            c.unlock_with_touch_id(1, None, &store, || {}),
            Err("TouchIdEnrollmentInvalid".into())
        );
        old.revoke(&store).unwrap();
        unlock(&c, 1, NEW_PASSWORD);
        c.enable_touch_id(1, NEW_PASSWORD.as_bytes(), &store)
            .unwrap();
        c.lock();
        store.load_error.set(Some("TouchIdEnrollmentInvalid"));
        assert_eq!(
            c.unlock_with_touch_id(2, None, &store, || {}),
            Err("TouchIdEnrollmentInvalid".into())
        );
        assert_eq!(c.touch_id_status(None, &store)["enabled"], false);
        unlock(&c, 3, NEW_PASSWORD);
    }

    #[test]
    fn native_bridge_disables_touch_id_in_the_unprovisioned_test_binary() {
        assert!(!Keychain.supported());
        assert!(!Keychain.available());
    }
}
