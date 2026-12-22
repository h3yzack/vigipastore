use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use vigipastore_core::{Error as VaultError, PreparedRestore};
use vigipastore_pairing::{
    receive_first_transfer, Channel, Membership, Message, PairingError, PhoneState, TransferOffer,
    MAX_BOOTSTRAP_BYTES,
};
use zeroize::Zeroizing;

use crate::{
    pairing::{removal_stage, MobilePairing, PairingStage, ProtectedPairingStorage},
    rejoin::RejoinTrust,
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

#[uniffi::export(callback_interface)]
pub trait RejoinActivation: Send + Sync {
    /// Atomically select the durable candidate using this protected binding.
    /// Platform implementations must not call back into this vault or pairing.
    fn activate(&self, binding: Vec<u8>) -> bool;
}

struct Rejoin<'a> {
    source: &'a MobileVault,
    generation: u64,
    trust: RejoinTrust,
    activation: Box<dyn RejoinActivation>,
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
        self.download_transfer(generation, directory, Zeroizing::new(bytes), storage, None)
    }

    pub fn download_rejoin_vault(
        &self,
        generation: u64,
        directory: String,
        source: Arc<MobileVault>,
        removed: Vec<u8>,
        bytes: Vec<u8>,
        storage: Box<dyn ProtectedPairingStorage>,
    ) -> TransferOutcome {
        let removed = Zeroizing::new(removed);
        let bytes = Zeroizing::new(bytes);
        if self.generation() != generation
            || source.path == Path::new(&directory).join("vault.sqlite")
        {
            return TransferOutcome::Retry;
        }
        let Ok((trust, _)) = RejoinTrust::from_source(&source, &removed) else {
            return TransferOutcome::Retry;
        };
        self.download_transfer(generation, directory, bytes, storage, Some(trust))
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
        self.install_transfer(
            generation,
            vault,
            Zeroizing::new(bytes),
            Zeroizing::new(password),
            storage,
            checkpoint,
            None,
        )
    }

    pub fn install_rejoin_vault(
        &self,
        generation: u64,
        source: Arc<MobileVault>,
        removed: Vec<u8>,
        vault: Arc<MobileVault>,
        bytes: Vec<u8>,
        password: String,
        storage: Box<dyn ProtectedPairingStorage>,
        checkpoint: Box<dyn ProtectedCheckpoint>,
        activation: Box<dyn RejoinActivation>,
    ) -> TransferOutcome {
        let removed = Zeroizing::new(removed);
        let bytes = Zeroizing::new(bytes);
        let password = Zeroizing::new(password);
        if source.path == vault.path || self.generation() != generation {
            return TransferOutcome::Retry;
        }
        let Ok((trust, source_generation)) = RejoinTrust::from_source(&source, &removed) else {
            return TransferOutcome::Retry;
        };
        self.install_transfer(
            generation,
            vault,
            bytes,
            password,
            storage,
            checkpoint,
            Some(Rejoin {
                source: &source,
                generation: source_generation,
                trust,
                activation,
            }),
        )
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

fn acknowledge(channel: &mut Channel, offer: TransferOffer) {
    let _ = Message::TransferAck {
        id: offer.id,
        hash: offer.hash,
    }
    .write(channel);
}

impl MobilePairing {
    fn download_transfer(
        &self,
        generation: u64,
        directory: String,
        bytes: Zeroizing<Vec<u8>>,
        storage: Box<dyn ProtectedPairingStorage>,
        trust: Option<RejoinTrust>,
    ) -> TransferOutcome {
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
            if let Some(trust) = &trust {
                if !trust.accepts(&state.group, state.grant.peer) {
                    return Err(PairingError::Unauthorized);
                }
            }
            let (mut channel, _) = self.authorized_channel_checked(
                generation,
                &mut state,
                &*storage,
                |_| {},
                |membership| {
                    if let Some(trust) = &trust {
                        trust
                            .verify_membership(membership)
                            .map_err(|_| PairingError::Unauthorized)?;
                    }
                    Ok(())
                },
            )?;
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

    fn install_transfer(
        &self,
        generation: u64,
        vault: Arc<MobileVault>,
        bytes: Zeroizing<Vec<u8>>,
        password: Zeroizing<String>,
        storage: Box<dyn ProtectedPairingStorage>,
        checkpoint: Box<dyn ProtectedCheckpoint>,
        rejoin: Option<Rejoin<'_>>,
    ) -> TransferOutcome {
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
            if let Some(rejoin) = &rejoin {
                if !rejoin.trust.accepts(&state.group, state.grant.peer) {
                    return Err(TransferOutcome::Retry);
                }
                if vault.path.symlink_metadata().is_ok() {
                    let mut unlocked = vigipastore_core::Vault::open(&vault.path)
                        .map_err(|_| TransferOutcome::Retry)?;
                    unlocked.unlock(password.as_bytes()).map_err(|error| {
                        if error == VaultError::UnlockFailed {
                            TransferOutcome::WrongPassword
                        } else {
                            TransferOutcome::Retry
                        }
                    })?;
                    let (mut channel, current) = self.transfer_channel(
                        generation,
                        &mut state,
                        &*storage,
                        &stage,
                        Some(rejoin),
                    )?;
                    let offer = stage
                        .load(state.group.id, tip)
                        .filter(|(offer, offset)| offer.length == *offset && state.tip == Some(tip))
                        .map(|(offer, _)| offer);
                    self.select_rejoined_vault(
                        generation,
                        &vault,
                        vault_generation,
                        rejoin,
                        unlocked,
                        state,
                        &current,
                        checkpoint,
                    )?;
                    stage.clear();
                    if let Some(offer) = offer {
                        acknowledge(&mut channel, offer);
                    }
                    return Ok(());
                }
            }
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
            let (mut channel, current) =
                self.transfer_channel(generation, &mut state, &*storage, &stage, rejoin.as_ref())?;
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
                        if rejoin.is_none() && error == VaultError::AlreadyExists {
                            stage.clear();
                        }
                        return Err(TransferOutcome::Retry);
                    }
                };
                if rejoin.is_none() {
                    stage.clear();
                }
                published
            };
            if let Some(rejoin) = &rejoin {
                if !published.is_durable() {
                    return Err(TransferOutcome::Retry);
                }
                let unlocked = published.open().map_err(|_| TransferOutcome::Retry)?;
                self.select_rejoined_vault(
                    generation,
                    &vault,
                    vault_generation,
                    rejoin,
                    unlocked,
                    state,
                    &current,
                    checkpoint,
                )?;
                stage.clear();
                acknowledge(&mut channel, offer);
                return Ok(());
            }
            // A lost ACK does not roll back an already-installed vault.
            if published.is_durable() {
                acknowledge(&mut channel, offer);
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

    fn transfer_channel(
        &self,
        generation: u64,
        state: &mut PhoneState,
        storage: &dyn ProtectedPairingStorage,
        stage: &Stage,
        rejoin: Option<&Rejoin<'_>>,
    ) -> Result<(Channel, Membership), TransferOutcome> {
        self.authorized_channel_checked(
            generation,
            state,
            storage,
            |_| {},
            |membership| {
                if let Some(rejoin) = rejoin {
                    rejoin
                        .trust
                        .verify_membership(membership)
                        .map_err(|_| PairingError::Unauthorized)?;
                }
                Ok(())
            },
        )
        .map_err(|error| match error {
            PairingError::Removed => {
                stage.clear();
                TransferOutcome::Removed
            }
            PairingError::RemovalStorageUnavailable => {
                stage.clear();
                TransferOutcome::RemovalStorageUnavailable
            }
            PairingError::Unauthorized if self.generation() == generation => {
                stage.clear();
                TransferOutcome::Retry
            }
            _ => TransferOutcome::Retry,
        })
    }

    fn select_rejoined_vault(
        &self,
        generation: u64,
        vault: &MobileVault,
        vault_generation: u64,
        rejoin: &Rejoin<'_>,
        mut unlocked: vigipastore_core::Vault,
        state: PhoneState,
        current: &Membership,
        checkpoint: Box<dyn ProtectedCheckpoint>,
    ) -> Result<(), TransferOutcome> {
        let binding = rejoin.trust.binding(state.grant.peer);
        rejoin
            .trust
            .verify_membership(current)
            .map_err(|_| TransferOutcome::Retry)?;
        rejoin
            .trust
            .enable_candidate(&mut unlocked, state, checkpoint)
            .map_err(|_| TransferOutcome::Retry)?;
        unlocked
            .sync_membership(current)
            .map_err(|_| TransferOutcome::Retry)?;
        let directory = vault.path.parent().ok_or(TransferOutcome::Retry)?;
        File::open(directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| TransferOutcome::Retry)?;

        let attempt = self.attempt.lock().unwrap();
        let mut source = rejoin.source.session.lock().unwrap();
        let mut candidate = vault.session.lock().unwrap();
        if attempt.generation != generation
            || source.generation != rejoin.generation
            || source.working
            || (source.vault.is_some() && (!source.is_disconnected() || !source.removal_saved))
            || candidate.generation != vault_generation
            || candidate.working
            || candidate.vault.is_some()
        {
            return Err(TransferOutcome::Retry);
        }
        if !rejoin.activation.activate(binding) {
            return Err(TransferOutcome::Retry);
        }
        source.vault = None;
        source.active_vault_id = None;
        source.generation = source.generation.wrapping_add(1);
        candidate.activate(unlocked);
        Ok(())
    }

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
        pairing::EnrollmentOutcome,
        rejoin::{MobileRejoinArchive, RejoinSelection, RejoinStatus},
        sync::SyncOutcome,
        tests::TestCheckpoint,
        Outcome, RecordInput,
    };
    use std::{
        net::{TcpListener, UdpSocket},
        sync::{Arc, Mutex},
    };
    use vigipastore_core::{KdfParams, PasswordDate, Record, RecoveredVault, Vault};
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

    struct SelectSlot(Option<Arc<Mutex<Vec<u8>>>>);

    impl RejoinActivation for SelectSlot {
        fn activate(&self, binding: Vec<u8>) -> bool {
            match &self.0 {
                Some(selected) => {
                    *selected.lock().unwrap() = binding;
                    true
                }
                None => false,
            }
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
                password_date: None,
            })
            .unwrap();
        let mut seeded = vault.record(id).unwrap().record;
        seeded.password = "desktop replacement before transfer".into();
        vault.update_record(id, &seeded).unwrap();
        let before = vault.record(id).unwrap().record;
        let seed_date = Some(PasswordDate::Updated(before.modified_at));
        let read_password_date = |mobile: &MobileVault, id| {
            mobile
                .with_records(|vault| {
                    vault
                        .record(id)
                        .map(|row| row.record.password_date)
                        .map_err(Into::into)
                })
                .unwrap()
        };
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
        assert_eq!(read_password_date(&imported, record_id), seed_date);
        assert!(imported.delete_record(id.clone()).is_err());

        imported.lock();
        assert!(matches!(unlock(Some(protected.read())), Outcome::Unlocked));
        assert!(!imported.is_read_only());
        let updated = imported
            .save_record(
                Some(id.clone()),
                RecordInput {
                    title: "Edited offline".into(),
                    password: "phone replacement while offline".into(),
                    ..after.fields
                },
            )
            .unwrap();
        assert_eq!(updated, id);
        let edited = imported.read_record(id.clone()).unwrap();
        let phone_date = Some(PasswordDate::Updated(edited.modified_at as u64));
        assert_eq!(read_password_date(&imported, record_id), phone_date);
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
        let resolved = vault.record(record_id).unwrap().record;
        assert_eq!(resolved.password, "phone replacement while offline");
        assert_eq!(resolved.password_date, phone_date);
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
        let restarted = Arc::new(MobileVault::new(directory.into()));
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
        assert!(restarted.delete_record(id.clone()).is_err());

        let candidate_dir = tempfile::tempdir().unwrap();
        let candidate_path = candidate_dir.path().to_str().unwrap();
        let candidate = Arc::new(MobileVault::new(candidate_path.into()));
        let candidate_protected = ProtectedState::default();
        let candidate_checkpoint = TestCheckpoint::default();
        let old_evidence = protected.read();
        let archive_path = candidate_dir.path().join("recovery.sqlite");
        let archive_path = archive_path.to_str().unwrap();
        let metadata = restarted
            .create_rejoin_archive(
                archive_path.into(),
                old_evidence.clone(),
                Box::new(checkpoint.clone()),
            )
            .unwrap();
        restarted.lock();
        let invitation = Invitation::new(
            removed.group().id,
            removed.group().vault,
            removed.group().administrator,
            endpoint,
            std::time::Instant::now(),
        )
        .unwrap();
        let qr = invitation.qr().unwrap().to_string();
        let rejoin = MobilePairing::new();
        let authorized = std::thread::scope(|threads| {
            let server = threads.spawn(|| {
                let mut enrollment = Enrollment::new(invitation);
                let mut authorized = removed.clone();
                let (socket, _) = listener.accept().unwrap();
                let mut channel =
                    Channel::accept(socket, admin.keys().tls(), true, vec![]).unwrap();
                enroll_on_mac(
                    &mut channel,
                    &mut enrollment,
                    admin.keys().signing(),
                    &mut authorized,
                    |_, _| Ok(()),
                    |_| Ok(()),
                )
                .unwrap();
                authorized
            });
            let phone = threads.spawn(|| {
                rejoin.pair_rejoin(
                    rejoin.generation(),
                    qr,
                    "Test phone".into(),
                    Arc::clone(&restarted),
                    old_evidence.clone(),
                    None,
                    Box::new(candidate_protected.clone()),
                )
            });
            while !phone.is_finished() {
                if let PairingStage::Confirm { code } = rejoin.stage(None) {
                    rejoin.approve(code);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(matches!(phone.join().unwrap(), EnrollmentOutcome::Paired));
            server.join().unwrap()
        });
        let new_peer = PhoneState::decode(&candidate_protected.read())
            .unwrap()
            .grant
            .peer;
        assert_ne!(new_peer.id, grant.peer.id);
        assert_ne!(new_peer.signing_key, grant.peer.signing_key);
        assert_ne!(new_peer.tls_spki, grant.peer.tls_spki);
        vault.sync_membership(&authorized).unwrap();
        let next_package = vault.first_transfer_package().unwrap();
        let next_offer = TransferOffer::for_package(&next_package).unwrap();
        let selected_binding = Arc::new(Mutex::new(Vec::new()));
        std::thread::scope(|threads| {
            let server = threads.spawn(|| {
                for attempt in 0..3 {
                    let (socket, _) = listener.accept().unwrap();
                    let mut channel =
                        Channel::accept(socket, admin.keys().tls(), false, vec![new_peer.tls_spki])
                            .unwrap();
                    serve_membership(&mut channel, &authorized).unwrap();
                    let request = Message::read(&mut channel);
                    match attempt {
                        0 => send_requested_transfer(
                            &mut channel,
                            request.unwrap(),
                            next_offer,
                            &next_package,
                            || Ok(()),
                        )
                        .unwrap(),
                        1 => assert!(request.is_err(), "rejected selection acknowledged"),
                        _ => assert!(matches!(request.unwrap(), Message::TransferAck { id, hash }
                            if id == next_offer.id && hash == next_offer.hash)),
                    }
                }
            });
            assert_eq!(
                rejoin.download_rejoin_vault(
                    rejoin.generation(),
                    candidate_path.into(),
                    Arc::clone(&restarted),
                    old_evidence.clone(),
                    candidate_protected.read(),
                    Box::new(candidate_protected.clone()),
                ),
                TransferOutcome::Ready
            );
            let install = |accept: bool| {
                rejoin.install_rejoin_vault(
                    rejoin.generation(),
                    Arc::clone(&restarted),
                    old_evidence.clone(),
                    Arc::clone(&candidate),
                    candidate_protected.read(),
                    password.into(),
                    Box::new(candidate_protected.clone()),
                    Box::new(candidate_checkpoint.clone()),
                    Box::new(SelectSlot(accept.then(|| Arc::clone(&selected_binding)))),
                )
            };
            assert_eq!(install(false), TransferOutcome::Retry);
            assert!(matches!(restarted.status(), Outcome::Locked));
            assert!(!matches!(candidate.status(), Outcome::Unlocked));
            assert_eq!(install(true), TransferOutcome::Installed);
            server.join().unwrap();
        });
        assert_eq!(protected.read(), old_evidence);
        assert!(matches!(restarted.status(), Outcome::Locked));
        assert!(matches!(
            restarted.unlock(
                password.into(),
                Some(old_evidence),
                Box::new(checkpoint.clone())
            ),
            Outcome::UnlockedDisconnected
        ));
        assert_eq!(
            restarted.read_record(id.clone()).unwrap().fields.title,
            "Local edit after last sync"
        );
        assert!(matches!(candidate.status(), Outcome::Unlocked));
        let binding = selected_binding.lock().unwrap().clone();
        let mut substituted = binding.clone();
        *substituted.last_mut().unwrap() ^= 1;
        assert!(!candidate.is_rejoin_slot_bound(
            candidate_protected.read(),
            metadata.clone(),
            substituted
        ));
        candidate.lock();
        let resumed = MobileVault::new(candidate_path.into());
        assert!(resumed.is_rejoin_slot_bound(
            candidate_protected.read(),
            metadata.clone(),
            binding.clone()
        ));
        assert!(matches!(
            resumed.unlock_rejoined(
                password.into(),
                candidate_protected.read(),
                Box::new(candidate_checkpoint.clone()),
                metadata.clone(),
                binding,
            ),
            Outcome::Unlocked
        ));
        assert_eq!(
            resumed.read_record(id.clone()).unwrap().fields.title,
            "Edited offline"
        );
        let archive = Arc::new(
            MobileRejoinArchive::open(archive_path.into(), password.into(), metadata).unwrap(),
        );
        let comparisons = resumed
            .compare_rejoin_archive(Arc::clone(&archive))
            .unwrap();
        let comparison = comparisons.into_iter().find(|row| row.id == id).unwrap();
        assert!(matches!(comparison.status, RejoinStatus::Different));
        let version = comparison
            .versions
            .into_iter()
            .find(|version| version.title.as_deref() == Some("Local edit after last sync"))
            .unwrap();
        assert_eq!(
            archive
                .read_version(id.clone(), version.change.clone())
                .unwrap()
                .unwrap()
                .title,
            "Local edit after last sync"
        );
        let imported = resumed
            .import_rejoin_versions(
                Arc::clone(&archive),
                vec![RejoinSelection {
                    id: id.clone(),
                    change: version.change,
                    token: comparison.token,
                }],
            )
            .unwrap();
        assert_eq!(
            resumed.read_record(id).unwrap().fields.title,
            "Edited offline"
        );
        assert_eq!(
            resumed
                .read_record(imported[0].clone())
                .unwrap()
                .fields
                .title,
            "Local edit after last sync"
        );
        let recovered_id = crate::records::decode_id(&imported[0]).unwrap();
        assert_eq!(read_password_date(&resumed, recovered_id), phone_date);
        archive.lock_archive();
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
        assert_eq!(read_password_date(&restored, record_id), seed_date);
    }
}
