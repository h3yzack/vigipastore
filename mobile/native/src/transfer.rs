use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use vigipastore_core::{Error as VaultError, PreparedRestore};
use vigipastore_pairing::{
    receive_first_transfer, Message, PairingError, PhoneState, TransferOffer, MAX_BOOTSTRAP_BYTES,
};
use zeroize::Zeroizing;

use crate::{
    pairing::{removal_stage, MobilePairing, PairingStage, ProtectedPairingStorage},
    tracking::{enable_local_edits, ProtectedCheckpoint},
    MobileVault,
};

const STAGE_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
type Tip = (u8, [u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum TransferOutcome {
    Ready,
    Installed,
    Removed,
    RemovalStorageUnavailable,
    WrongPassword,
    Retry,
}

struct Stage {
    meta: PathBuf,
    data: PathBuf,
}

impl Stage {
    fn new(directory: &Path) -> Self {
        Self {
            meta: directory.join("first-transfer.meta"),
            data: directory.join("first-transfer.enc"),
        }
    }

    fn clear(&self) {
        let _ = fs::remove_file(&self.meta);
        let _ = fs::remove_file(&self.data);
    }

    fn clear_if_expired(&self) {
        let current = fs::symlink_metadata(&self.meta)
            .ok()
            .filter(|metadata| metadata.is_file())
            .and_then(|metadata| metadata.modified().ok())
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|elapsed| elapsed <= STAGE_LIFETIME);
        if !current {
            self.clear();
        }
    }

    fn load(&self, group: [u8; 16], tip: Tip) -> Option<(TransferOffer, u64)> {
        let metadata = fs::symlink_metadata(&self.meta).ok()?;
        let data = fs::symlink_metadata(&self.data).ok()?;
        if !metadata.is_file()
            || !data.is_file()
            || metadata.len() != 105
            || metadata.modified().ok()?.elapsed().ok()? > STAGE_LIFETIME
        {
            return None;
        }
        let mut bytes = [0; 105];
        File::open(&self.meta).ok()?.read_exact(&mut bytes).ok()?;
        if bytes[..16] != group || bytes[16] != tip.0 || bytes[17..49] != tip.1 {
            return None;
        }
        let offer = TransferOffer {
            id: bytes[49..65].try_into().ok()?,
            length: u64::from_be_bytes(bytes[65..73].try_into().ok()?),
            hash: bytes[73..].try_into().ok()?,
        };
        (offer.length > 0
            && offer.length <= MAX_BOOTSTRAP_BYTES as u64
            && data.len() <= offer.length)
            .then_some((offer, data.len()))
    }

    fn start(&self, group: [u8; 16], tip: Tip, offer: TransferOffer) -> std::io::Result<()> {
        self.clear();
        let data = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.data)?;
        data.sync_all()?;
        let mut meta = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.meta)?;
        meta.write_all(&group)?;
        meta.write_all(&[tip.0])?;
        meta.write_all(&tip.1)?;
        meta.write_all(&offer.id)?;
        meta.write_all(&offer.length.to_be_bytes())?;
        meta.write_all(&offer.hash)?;
        meta.sync_all()
    }

    fn append(&self, offset: u64, chunk: &[u8]) -> std::io::Result<()> {
        let mut file = OpenOptions::new().append(true).open(&self.data)?;
        if file.metadata()?.len() != offset {
            return Err(std::io::Error::other("transfer offset changed"));
        }
        file.write_all(chunk)?;
        file.sync_data()
    }
}

#[uniffi::export]
impl MobilePairing {
    pub fn download_first_vault(
        &self,
        generation: u64,
        directory: String,
        bytes: Vec<u8>,
        storage: Box<dyn ProtectedPairingStorage>,
    ) -> TransferOutcome {
        let bytes = Zeroizing::new(bytes);
        if !self.begin(generation) {
            return TransferOutcome::Retry;
        }
        let directory = Path::new(&directory);
        let stage = Stage::new(directory);
        stage.clear_if_expired();
        let result = (|| {
            if directory.join("vault.sqlite").symlink_metadata().is_ok() {
                return Err(PairingError::Unauthorized);
            }
            let mut state = PhoneState::decode(&bytes)?;
            let (mut channel, _) =
                self.authorized_channel(generation, &mut state, &*storage, |_| {})?;
            let tip = state.tip.ok_or(PairingError::Unauthorized)?;
            let resume = stage.load(state.group.id, tip);
            if resume.is_none() {
                stage.clear();
            }
            let offer = receive_first_transfer(&mut channel, resume, |offer, offset, chunk| {
                if self.generation() != generation {
                    return Err(PairingError::Transport);
                }
                if offset == 0 {
                    stage
                        .start(state.group.id, tip, offer)
                        .map_err(|_| PairingError::Transport)?;
                }
                stage
                    .append(offset, chunk)
                    .map_err(|_| PairingError::Transport)?;
                self.set_progress(generation, offset + chunk.len() as u64, offer.length);
                Ok(())
            })?;
            let file = File::open(&stage.data).map_err(|_| PairingError::Transport)?;
            if !offer
                .verify_reader(file)
                .map_err(|_| PairingError::Transport)?
            {
                return Err(PairingError::Invalid);
            }
            Ok(())
        })();
        if removal_stage(&result).is_some()
            || self.generation() == generation
                && matches!(
                    result,
                    Err(PairingError::Unauthorized | PairingError::Invalid | PairingError::Expired)
                )
        {
            stage.clear();
        }
        let failure = removal_stage(&result).unwrap_or(match result {
            Err(PairingError::Busy) => PairingStage::TransferWaiting,
            _ => PairingStage::TransferFailed,
        });
        if self.finish(
            generation,
            result.is_ok(),
            PairingStage::TransferReady,
            failure,
        ) {
            TransferOutcome::Ready
        } else if result == Err(PairingError::Removed) {
            TransferOutcome::Removed
        } else if result == Err(PairingError::RemovalStorageUnavailable) {
            TransferOutcome::RemovalStorageUnavailable
        } else {
            TransferOutcome::Retry
        }
    }

    pub fn install_first_vault(
        &self,
        generation: u64,
        vault: std::sync::Arc<MobileVault>,
        bytes: Vec<u8>,
        password: String,
        storage: Box<dyn ProtectedPairingStorage>,
        checkpoint: Box<dyn ProtectedCheckpoint>,
    ) -> TransferOutcome {
        let (bytes, password) = (Zeroizing::new(bytes), Zeroizing::new(password));
        if !self.begin(generation) {
            return TransferOutcome::Retry;
        }
        let vault_generation = vault.session.lock().unwrap().generation;
        let directory = vault.path.parent().expect("vault path has a parent");
        let stage = Stage::new(directory);
        stage.clear_if_expired();
        let result = (|| {
            let mut state = PhoneState::decode(&bytes).map_err(|error| {
                if error == PairingError::Removed {
                    stage.clear();
                    TransferOutcome::Removed
                } else {
                    TransferOutcome::Retry
                }
            })?;
            let tip = state.tip.ok_or(TransferOutcome::Retry)?;
            let (offer, offset) = stage
                .load(state.group.id, tip)
                .ok_or(TransferOutcome::Retry)?;
            if offset != offer.length {
                return Err(TransferOutcome::Retry);
            }
            let mut package = Vec::new();
            package
                .try_reserve_exact(offer.length as usize + 1)
                .map_err(|_| TransferOutcome::Retry)?;
            let mut file = File::open(&stage.data)
                .map_err(|_| TransferOutcome::Retry)?
                .take(offer.length + 1);
            loop {
                if self.generation() != generation {
                    return Err(TransferOutcome::Retry);
                }
                let read = (&mut file)
                    .take(65536)
                    .read_to_end(&mut package)
                    .map_err(|_| TransferOutcome::Retry)?;
                if read == 0 {
                    break;
                }
            }
            if !offer.matches_package(&package) {
                stage.clear();
                return Err(TransferOutcome::Retry);
            }
            let prepared = PreparedRestore::prepare_first_transfer_checked(
                &vault.path,
                &package,
                &state.group,
                password.as_bytes(),
                || {
                    if self.generation() == generation {
                        Ok(())
                    } else {
                        Err(VaultError::Cancelled)
                    }
                },
            );
            drop(password);
            drop(package);
            drop(file);
            let (prepared, package_tip) = match prepared {
                Ok(result) => result,
                Err(VaultError::UnlockFailed) => return Err(TransferOutcome::WrongPassword),
                Err(
                    VaultError::IntegrityFailed
                    | VaultError::AlreadyExists
                    | VaultError::UnsupportedFormat
                    | VaultError::InvalidFormat,
                ) => {
                    stage.clear();
                    return Err(TransferOutcome::Retry);
                }
                Err(_) => return Err(TransferOutcome::Retry),
            };
            let (mut channel, _) = self
                .authorized_channel(generation, &mut state, &*storage, |_| {})
                .map_err(|error| {
                    if matches!(
                        error,
                        PairingError::Removed | PairingError::RemovalStorageUnavailable
                    ) {
                        stage.clear();
                        return if error == PairingError::Removed {
                            TransferOutcome::Removed
                        } else {
                            TransferOutcome::RemovalStorageUnavailable
                        };
                    }
                    if error == PairingError::Unauthorized && self.generation() == generation {
                        stage.clear();
                    }
                    TransferOutcome::Retry
                })?;
            if state.tip != Some(package_tip) || package_tip != tip {
                stage.clear();
                return Err(TransferOutcome::Retry);
            }
            let published = {
                let attempt = self.attempt.lock().unwrap();
                if attempt.generation != generation {
                    return Err(TransferOutcome::Retry);
                }
                let published = match prepared.publish_first_transfer() {
                    Ok(published) => published,
                    Err(error) => {
                        if error == VaultError::AlreadyExists {
                            stage.clear();
                        }
                        return Err(TransferOutcome::Retry);
                    }
                };
                stage.clear();
                published
            };
            // A lost ACK does not roll back an already-installed vault.
            if published.is_durable() {
                let _ = Message::TransferAck {
                    id: offer.id,
                    hash: offer.hash,
                }
                .write(&mut channel);
                if self.generation() != generation {
                    return Ok(());
                }
                let Ok(mut unlocked) = published.open() else {
                    return Ok(());
                };
                enable_local_edits(&mut unlocked, state, checkpoint);
                let attempt = self.attempt.lock().unwrap();
                if attempt.generation == generation {
                    vault.activate_import(vault_generation, unlocked);
                }
            }
            Ok(())
        })();
        let failure = match result {
            Err(TransferOutcome::WrongPassword) => PairingStage::TransferReady,
            Err(TransferOutcome::Removed) => PairingStage::Disconnected,
            Err(TransferOutcome::RemovalStorageUnavailable) => PairingStage::RemovalPending,
            _ => PairingStage::TransferFailed,
        };
        self.finish(generation, result.is_ok(), PairingStage::Connected, failure);
        result.map_or_else(|error| error, |()| TransferOutcome::Installed)
    }

    pub fn clean_interrupted_first_transfer(&self, directory: String) {
        let directory = Path::new(&directory);
        Stage::new(directory).clear_if_expired();
        PreparedRestore::clear_interrupted_first_transfer(directory.join("vault.sqlite"));
    }

    pub fn discard_first_transfer(&self, directory: String) {
        Stage::new(Path::new(&directory)).clear();
    }
}

impl MobilePairing {
    fn set_progress(&self, generation: u64, received: u64, total: u64) {
        let mut attempt = self.attempt.lock().unwrap();
        if attempt.generation == generation {
            attempt.stage = Some(PairingStage::Downloading { received, total });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        pairing::EnrollmentOutcome, sync::SyncOutcome, tests::TestCheckpoint, Outcome, RecordInput,
    };
    use std::{
        net::{TcpListener, UdpSocket},
        sync::{Arc, Mutex},
    };
    use vigipastore_core::{KdfParams, Record, RecoveredVault, Vault};
    use vigipastore_pairing::{
        enroll_on_mac, envelope_hash, send_requested_transfer, serve_membership, sync_on_mac,
        AdministratorState, Channel, Cursor, DeviceKeys, Enrollment, Grant, Invitation, Revoke,
        SyncBackend,
    };

    #[derive(Clone, Default)]
    struct ProtectedState(Arc<Mutex<Vec<u8>>>);

    impl ProtectedPairingStorage for ProtectedState {
        fn save(&self, bytes: Vec<u8>) -> bool {
            *self.0.lock().unwrap() = bytes;
            true
        }
    }

    impl ProtectedState {
        fn read(&self) -> Vec<u8> {
            self.0.lock().unwrap().clone()
        }
    }

    struct InterruptedRemoval(Arc<Mutex<Vec<u8>>>);

    impl ProtectedPairingStorage for InterruptedRemoval {
        fn save(&self, bytes: Vec<u8>) -> bool {
            *self.0.lock().unwrap() = bytes;
            false
        }
    }

    struct DesktopVault<'a>(&'a Vault, [u8; 16]);

    impl SyncBackend for DesktopVault<'_> {
        fn cursors(&mut self) -> Result<Vec<Cursor>, PairingError> {
            self.0.sync_cursors().map_err(|_| PairingError::Invalid)
        }
        fn known_hash(&mut self, origin: [u8; 16], counter: u64) -> Result<[u8; 32], PairingError> {
            self.0
                .sync_hash(origin, counter)
                .map_err(|_| PairingError::Invalid)
        }
        fn read_range(
            &mut self,
            origin: [u8; 16],
            first: u64,
            count: u8,
        ) -> Result<Vec<Vec<u8>>, PairingError> {
            self.0
                .sync_read(origin, first, count)
                .map_err(|_| PairingError::Invalid)
        }
        fn commit(&mut self, entries: &[Vec<u8>]) -> Result<usize, PairingError> {
            self.0
                .sync_receive(entries)
                .map_err(|_| PairingError::Invalid)
        }
        fn acknowledge(&mut self, cursor: Cursor) -> Result<(), PairingError> {
            self.0
                .sync_ack(self.1, cursor)
                .map_err(|_| PairingError::Invalid)
        }
        fn revoked_offset(&mut self, origin: [u8; 16]) -> Result<u64, PairingError> {
            self.0
                .sync_revoked_offset(origin)
                .map_err(|_| PairingError::Invalid)
        }
        fn stage_revoked(
            &mut self,
            origin: [u8; 16],
            first: u64,
            entries: &[Vec<u8>],
        ) -> Result<(), PairingError> {
            self.0
                .sync_stage_revoked(origin, first, entries)
                .map_err(|_| PairingError::Invalid)
        }
    }

    #[test]
    fn partial_stage_is_bound_to_the_offer_and_membership_and_expires() {
        let temp = tempfile::tempdir().unwrap();
        let stage = Stage::new(temp.path());
        let group = [1; 16];
        let tip = (1, [2; 32]);
        let offer = TransferOffer::for_package(b"encrypted").unwrap();
        stage.start(group, tip, offer).unwrap();
        stage.append(0, b"enc").unwrap();
        assert_eq!(stage.load(group, tip), Some((offer, 3)));
        assert_eq!(stage.load(group, (2, [2; 32])), None);
        assert_eq!(stage.load([0; 16], tip), None);
        assert!(stage.append(2, b"wrong offset").is_err());
        File::open(&stage.meta)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - STAGE_LIFETIME - Duration::from_secs(1))
            .unwrap();
        assert_eq!(stage.load(group, tip), None);
        stage.clear();
        assert!(!stage.data.exists());
    }

    #[test]
    fn saved_pairing_transfers_edits_offline_and_syncs_conflicts() {
        let mac = tempfile::tempdir().unwrap();
        let phone = tempfile::tempdir().unwrap();
        let directory = phone.path().to_str().unwrap();
        let imported = Arc::new(MobileVault::new(directory.into()));
        let password = "test-only vault password";
        // Select the host's private LAN address without sending any packets.
        let route = UdpSocket::bind("0.0.0.0:0").unwrap();
        if route.connect("10.0.0.1:9").is_err() {
            eprintln!("Skipping LAN bridge exercise: no route to a private network");
            return;
        }
        let address = route.local_addr().unwrap().ip();
        if !matches!(address, std::net::IpAddr::V4(ip) if ip.is_private()) {
            eprintln!("Skipping LAN bridge exercise: no private IPv4 address");
            return;
        }
        let listener = TcpListener::bind((address, 0)).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let mut vault = Vault::create(
            mac.path().join("vault.sqlite"),
            password.as_bytes(),
            KdfParams {
                memory_kib: 19456,
                iterations: 2,
                parallelism: 1,
            },
        )
        .unwrap();
        let id = vault
            .create_record(&Record {
                title: "Example record".into(),
                login: "example".into(),
                password: "record password".into(),
                website: String::new(),
                notes: String::new(),
                tags: Vec::new(),
                created_at: 0,
                modified_at: 0,
            })
            .unwrap();
        let before = vault.record(id).unwrap().record;
        let envelope = vault.authenticated_envelope().unwrap();
        let admin = AdministratorState::create(
            envelope.header().vault_id(),
            envelope_hash(envelope.header().as_bytes(), envelope.wrapped_key()),
            endpoint,
        )
        .unwrap();
        let backup_path = mac.path().join("encrypted.vpgbackup");
        let device = DeviceKeys::generate().unwrap();
        let grant = Grant {
            peer: device.peer(),
            name: "Test phone".into(),
            transcript_hash: [1; 32],
        };
        let membership = admin
            .membership()
            .propose_grant(grant.clone(), admin.keys().signing())
            .unwrap();
        let package = vault
            .backup_and_prepare_transfer(&backup_path, &membership, admin.keys(), || Ok(()))
            .unwrap();
        assert_eq!(
            RecoveredVault::open(&backup_path, password.as_bytes())
                .unwrap()
                .records()
                .unwrap()[0]
                .id,
            id
        );
        let offer = TransferOffer::for_package(&package).unwrap();
        let protected = ProtectedState::default();
        let checkpoint = TestCheckpoint::default();
        assert!(protected.save(
            PhoneState {
                keys: device,
                endpoint,
                group: membership.group().clone(),
                grant: grant.clone(),
                verified: true,
                tip: None,
            }
            .encode()
            .unwrap()
            .to_vec()
        ));
        let pairing = MobilePairing::new();
        let invitation = Invitation::new(
            membership.group().id,
            membership.group().vault,
            membership.group().administrator,
            endpoint,
            std::time::Instant::now(),
        )
        .unwrap();
        let qr = invitation.qr().unwrap().to_string();
        let saved = protected.read();
        std::thread::scope(|threads| {
            let mut enrollment = Enrollment::new(invitation);
            let mut unchanged = membership.clone();
            let listener = &listener;
            let admin = &admin;
            let server = threads.spawn(move || {
                let (socket, _) = listener.accept().unwrap();
                let mut channel =
                    Channel::accept(socket, admin.keys().tls(), true, vec![]).unwrap();
                assert_eq!(
                    enroll_on_mac(
                        &mut channel,
                        &mut enrollment,
                        admin.keys().signing(),
                        &mut unchanged,
                        |_, _| panic!("duplicate asked the Mac for approval"),
                        |_| panic!("duplicate wrote Mac membership"),
                    ),
                    Err(PairingError::AlreadyPaired)
                );
            });
            assert!(matches!(
                pairing.pair(
                    pairing.generation(),
                    qr,
                    "Test phone".into(),
                    Some(protected.read()),
                    Box::new(protected.clone()),
                ),
                EnrollmentOutcome::AlreadyPaired
            ));
            server.join().unwrap();
        });
        assert_eq!(protected.read(), saved);
        std::thread::scope(|threads| {
            let server = threads.spawn(|| {
                for _ in 0..2 {
                    let (socket, _) = listener.accept().unwrap();
                    let mut channel = Channel::accept(
                        socket,
                        admin.keys().tls(),
                        false,
                        vec![grant.peer.tls_spki],
                    )
                    .unwrap();
                    serve_membership(&mut channel, &membership).unwrap();
                    let request = Message::read(&mut channel).unwrap();
                    match request {
                        Message::TransferRequest { .. } => {
                            send_requested_transfer(&mut channel, request, offer, &package, || {
                                Ok(())
                            })
                            .unwrap()
                        }
                        Message::TransferAck { id, hash } => {
                            assert_eq!(id, offer.id);
                            assert_eq!(hash, offer.hash);
                            assert!(phone.path().join("vault.sqlite").is_file());
                        }
                        _ => panic!("unexpected transfer message"),
                    }
                }
            });
            assert_eq!(
                pairing.download_first_vault(
                    pairing.generation(),
                    directory.into(),
                    protected.read(),
                    Box::new(protected.clone()),
                ),
                TransferOutcome::Ready
            );
            assert!(!phone.path().join("vault.sqlite").exists());
            assert_eq!(
                pairing.install_first_vault(
                    pairing.generation(),
                    Arc::clone(&imported),
                    protected.read(),
                    "wrong password".into(),
                    Box::new(protected.clone()),
                    Box::new(checkpoint.clone()),
                ),
                TransferOutcome::WrongPassword
            );
            assert!(!phone.path().join("vault.sqlite").exists());
            assert_eq!(
                pairing.install_first_vault(
                    pairing.generation(),
                    Arc::clone(&imported),
                    protected.read(),
                    password.into(),
                    Box::new(protected.clone()),
                    Box::new(checkpoint.clone()),
                ),
                TransferOutcome::Installed
            );
            server.join().unwrap();
        });
        assert!(!Stage::new(phone.path()).data.exists());
        assert!(matches!(imported.status(), Outcome::Unlocked));
        assert!(!imported.is_read_only());
        assert_eq!(
            imported.list_records(String::new()).unwrap()[0].title,
            before.title
        );
        imported.lock();
        assert!(matches!(imported.status(), crate::Outcome::Locked));
        let record_id = id;
        let id: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
        let unlock =
            |pairing| imported.unlock(password.into(), pairing, Box::new(checkpoint.clone()));
        assert!(matches!(unlock(None), Outcome::Unlocked));
        assert!(imported.is_read_only());
        let after = imported.read_record(id.clone()).unwrap();
        assert_eq!(before.title, after.fields.title);
        assert_eq!(before.password, after.fields.password);
        assert_eq!(before.created_at as i64, after.created_at);
        assert_eq!(before.modified_at as i64, after.modified_at);
        assert!(imported.delete_record(id.clone()).is_err());

        imported.lock();
        assert!(matches!(unlock(Some(protected.read())), Outcome::Unlocked));
        assert!(!imported.is_read_only());
        let updated = imported
            .save_record(
                Some(id.clone()),
                RecordInput {
                    title: "Edited offline".into(),
                    ..after.fields
                },
            )
            .unwrap();
        assert_eq!(updated, id);
        imported.lock();
        assert!(matches!(unlock(Some(protected.read())), Outcome::Unlocked));
        assert!(!imported.is_read_only());
        assert_eq!(
            imported.read_record(id.clone()).unwrap().fields.title,
            "Edited offline"
        );

        let admin_keys = AdministratorState::decode(
            &admin.encode().unwrap(),
            membership.group().vault,
            membership.envelope_hash(),
        )
        .unwrap()
        .into_keys();
        vault
            .enable_local_tracking(
                membership.group(),
                admin_keys,
                Box::new(crate::tracking::Checkpoint(Box::new(
                    TestCheckpoint::default(),
                ))),
            )
            .unwrap();
        vault.delete_record(record_id).unwrap();

        let exchange = |desktop: &mut Vault| {
            std::thread::scope(|threads| {
                let (listener, admin, grant, membership) = (&listener, &admin, &grant, &membership);
                let server = threads.spawn(move || {
                    let (socket, _) = listener.accept().unwrap();
                    let mut channel = Channel::accept(
                        socket,
                        admin.keys().tls(),
                        false,
                        vec![grant.peer.tls_spki],
                    )
                    .unwrap();
                    serve_membership(&mut channel, membership).unwrap();
                    let Message::SyncHello(hello) = Message::read(&mut channel).unwrap() else {
                        panic!("expected a sync hello");
                    };
                    sync_on_mac(
                        &mut channel,
                        membership,
                        hello,
                        &mut DesktopVault(desktop, grant.peer.id),
                    )
                    .unwrap();
                });
                assert!(matches!(
                    pairing.sync_now(
                        pairing.generation(),
                        Arc::clone(&imported),
                        protected.read(),
                        Box::new(protected.clone())
                    ),
                    SyncOutcome::Ok
                ));
                server.join().unwrap();
            });
        };
        exchange(&mut vault);
        assert_eq!(vault.sync_status().unwrap().conflicts, [record_id]);
        let versions = imported.sync_conflict(id.clone()).unwrap();
        let edit = versions
            .iter()
            .find(|variant| variant.fields.is_some())
            .unwrap();
        assert_eq!(edit.fields.as_ref().unwrap().title, "Edited offline");
        let heads = versions
            .iter()
            .map(|variant| variant.head.clone())
            .collect();
        assert!(imported
            .resolve_conflict(id.clone(), heads, edit.head.clone())
            .unwrap());

        exchange(&mut vault);
        assert_eq!(
            vault.record(record_id).unwrap().record.title,
            "Edited offline"
        );
        assert!(vault.sync_status().unwrap().conflicts.is_empty());
        assert_eq!(imported.sync_status().unwrap().unwrap().pending, 0);

        let active_pairing = protected.read();
        std::thread::scope(|threads| {
            let server = threads.spawn(|| drop(listener.accept().unwrap()));
            assert!(matches!(
                pairing.sync_now(
                    pairing.generation(),
                    Arc::clone(&imported),
                    protected.read(),
                    Box::new(protected.clone())
                ),
                SyncOutcome::Offline
            ));
            server.join().unwrap();
        });
        assert_eq!(protected.read(), active_pairing);
        assert!(matches!(imported.status(), Outcome::Unlocked));

        let pending = imported.read_record(id.clone()).unwrap();
        imported
            .save_record(
                Some(id.clone()),
                RecordInput {
                    title: "Local edit after last sync".into(),
                    ..pending.fields
                },
            )
            .unwrap();
        let cutoff = vault
            .sync_cursors()
            .unwrap()
            .into_iter()
            .find(|cursor| cursor.origin == grant.peer.id)
            .unwrap();
        let removed = membership
            .propose_revoke(
                Revoke {
                    device: grant.peer.id,
                    cutoff_counter: cutoff.counter,
                    cutoff_hash: cutoff.hash,
                },
                admin.keys().signing(),
            )
            .unwrap();
        let pending_evidence = Arc::new(Mutex::new(Vec::new()));
        std::thread::scope(|threads| {
            let server = threads.spawn(|| {
                let (socket, _) = listener.accept().unwrap();
                let mut channel =
                    Channel::accept(socket, admin.keys().tls(), false, vec![grant.peer.tls_spki])
                        .unwrap();
                assert_eq!(
                    serve_membership(&mut channel, &removed),
                    Err(PairingError::Removed)
                );
                assert!(Message::read(&mut channel).is_err());
            });
            assert!(matches!(
                pairing.sync_now(
                    pairing.generation(),
                    Arc::clone(&imported),
                    protected.read(),
                    Box::new(InterruptedRemoval(Arc::clone(&pending_evidence)))
                ),
                SyncOutcome::RemovalStorageUnavailable
            ));
            server.join().unwrap();
        });
        assert!(matches!(imported.status(), Outcome::UnlockedRemovalPending));
        assert!(imported.is_read_only());
        assert!(imported.delete_record(id.clone()).is_err());
        assert_eq!(protected.read(), active_pairing);
        assert!(matches!(
            pairing.sync_now(
                pairing.generation(),
                Arc::clone(&imported),
                protected.read(),
                Box::new(protected.clone())
            ),
            SyncOutcome::RemovalStorageUnavailable
        ));
        let evidence = std::mem::take(&mut *pending_evidence.lock().unwrap());
        assert!(protected.save(evidence));
        imported.confirm_saved_removal(protected.read());
        assert!(pairing.is_disconnected(protected.read()));
        assert!(pairing.is_verified(protected.read()));
        assert!(matches!(imported.status(), Outcome::UnlockedDisconnected));
        assert!(imported.is_read_only());
        assert!(imported.delete_record(id.clone()).is_err());
        assert!(matches!(
            pairing.sync_now(
                pairing.generation(),
                Arc::clone(&imported),
                active_pairing,
                Box::new(protected.clone())
            ),
            SyncOutcome::Removed
        ));
        let disconnected = MobilePairing::new();
        assert!(matches!(
            disconnected.stage(Some(protected.read())),
            PairingStage::Disconnected
        ));
        imported.lock();
        let restarted = MobileVault::new(directory.into());
        assert!(matches!(
            restarted.unlock(
                password.into(),
                Some(protected.read()),
                Box::new(checkpoint.clone())
            ),
            Outcome::UnlockedDisconnected
        ));
        assert_eq!(
            restarted.read_record(id.clone()).unwrap().fields.title,
            "Local edit after last sync"
        );
        assert!(restarted.delete_record(id).is_err());
        assert_eq!(
            vault.record(record_id).unwrap().record.title,
            "Edited offline"
        );

        let recovery = tempfile::tempdir().unwrap();
        let restored = MobileVault::new(recovery.path().to_str().unwrap().into());
        restored
            .restore_backup(
                backup_path.to_str().unwrap().into(),
                password.into(),
                restored.backup_generation(),
            )
            .unwrap();
        assert!(matches!(
            restored.unlock(
                password.into(),
                Some(protected.read()),
                Box::new(checkpoint),
            ),
            Outcome::UnlockedDisconnected
        ));
        assert_eq!(
            restored.list_records(String::new()).unwrap()[0].title,
            "Example record"
        );
    }
}
