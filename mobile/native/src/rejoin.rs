use std::sync::{Arc, Mutex};
use vigipastore_core::{
    ArchiveSelection, ArchiveStatus, CancellationToken, DisconnectedArchive, Error, Vault,
};
use vigipastore_pairing::{envelope_hash, Group, Membership, PeerIdentity, PhoneState};
use zeroize::Zeroizing;

use crate::{
    records::{decode_id, encode_id},
    sync::{head_id, parse_head},
    tracking::{Checkpoint, ProtectedCheckpoint},
    MobileVault, Outcome, RecordFailure, RecordInput,
};

const PEER_BYTES: usize = 16 + 32 + 32;
const TRUST_BYTES: usize = 1 + 16 + 16 + PEER_BYTES * 2 + 32 + 1 + 32;

#[derive(Debug, uniffi::Error)]
pub enum RejoinFailure {
    Locked,
    Busy,
    Interrupted,
    UnlockFailed,
    InvalidRecovery,
    AlreadyExists,
    ConflictChanged,
    LimitExceeded,
    Unavailable,
}

impl std::fmt::Display for RejoinFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for RejoinFailure {}

impl From<RecordFailure> for RejoinFailure {
    fn from(error: RecordFailure) -> Self {
        match error {
            RecordFailure::Locked => Self::Locked,
            RecordFailure::Busy => Self::Busy,
            RecordFailure::Interrupted => Self::Interrupted,
            RecordFailure::InvalidInput | RecordFailure::NotFound => Self::InvalidRecovery,
            RecordFailure::LimitExceeded => Self::LimitExceeded,
            RecordFailure::Unavailable => Self::Unavailable,
        }
    }
}

impl From<Error> for RejoinFailure {
    fn from(error: Error) -> Self {
        match error {
            Error::Locked => Self::Locked,
            Error::Busy => Self::Busy,
            Error::Cancelled => Self::Interrupted,
            Error::UnlockFailed => Self::UnlockFailed,
            Error::AlreadyExists => Self::AlreadyExists,
            Error::ConflictChanged => Self::ConflictChanged,
            Error::ResourceLimit => Self::LimitExceeded,
            Error::InvalidFormat | Error::IntegrityFailed | Error::UnsupportedFormat => {
                Self::InvalidRecovery
            }
            _ => Self::Unavailable,
        }
    }
}

#[derive(uniffi::Enum)]
pub enum RejoinStatus {
    Matching,
    Different,
    CurrentDeleted,
    CurrentUnresolved,
    OnlyInArchive,
}

#[derive(uniffi::Record)]
pub struct RejoinComparison {
    pub id: String,
    pub status: RejoinStatus,
    pub token: Vec<u8>,
    pub versions: Vec<RejoinVersion>,
}

#[derive(uniffi::Record)]
pub struct RejoinVersion {
    pub change: String,
    pub deleted: bool,
    pub title: Option<String>,
}

#[derive(uniffi::Record)]
pub struct RejoinSelection {
    pub id: String,
    pub change: String,
    pub token: Vec<u8>,
}

#[derive(uniffi::Object)]
pub struct MobileRejoinArchive {
    archive: Mutex<Option<Arc<Mutex<DisconnectedArchive>>>>,
    cancellation: CancellationToken,
}

#[uniffi::export]
impl MobileRejoinArchive {
    #[uniffi::constructor]
    pub fn open(path: String, password: String, metadata: Vec<u8>) -> Result<Self, RejoinFailure> {
        let password = Zeroizing::new(password);
        let metadata = Zeroizing::new(metadata);
        let (trust, checkpoint) = RejoinTrust::decode(&metadata)?;
        let archive = DisconnectedArchive::open(
            path,
            password.as_bytes(),
            &trust.group,
            trust.origin,
            checkpoint,
        )?;
        Ok(Self {
            cancellation: archive.cancellation_token(),
            archive: Mutex::new(Some(Arc::new(Mutex::new(archive)))),
        })
    }

    pub fn lock_archive(&self) {
        self.cancellation.cancel();
        self.archive.lock().unwrap().take();
    }

    pub fn read_version(
        &self,
        id: String,
        change: String,
    ) -> Result<Option<RecordInput>, RejoinFailure> {
        let archive = self.opened()?;
        let archive = archive.lock().unwrap();
        Ok(archive
            .version(decode_id(&id)?, parse_head(&change)?)?
            .map(Into::into))
    }
}

impl MobileRejoinArchive {
    fn opened(&self) -> Result<Arc<Mutex<DisconnectedArchive>>, RejoinFailure> {
        self.archive
            .lock()
            .unwrap()
            .clone()
            .ok_or(RejoinFailure::Locked)
    }
}

#[uniffi::export]
impl MobileVault {
    pub fn create_rejoin_archive(
        &self,
        path: String,
        removed: Vec<u8>,
        checkpoint: Box<dyn ProtectedCheckpoint>,
    ) -> Result<Vec<u8>, RejoinFailure> {
        let removed = Zeroizing::new(removed);
        self.with_records(|vault| {
            let result = (|| {
                let trust = RejoinTrust::verify_source(self, vault, &removed)?;
                let proof = Zeroizing::new(vault.create_disconnected_archive(
                    path,
                    &trust.group,
                    trust.origin,
                    &Checkpoint(checkpoint),
                )?);
                let mut metadata = trust.encode();
                metadata.extend(proof.iter());
                Ok(metadata)
            })();
            Ok(result)
        })?
    }

    pub fn verify_rejoin_archive(
        &self,
        path: String,
        removed: Vec<u8>,
        metadata: Vec<u8>,
    ) -> Result<(), RejoinFailure> {
        let removed = Zeroizing::new(removed);
        let metadata = Zeroizing::new(metadata);
        self.with_records(|vault| {
            let result = (|| {
                let trust = RejoinTrust::verify_source(self, vault, &removed)?;
                let (saved, checkpoint) = RejoinTrust::decode(&metadata)?;
                if saved.encode() != trust.encode() {
                    return Err(Error::IntegrityFailed.into());
                }
                Ok(vault.verify_disconnected_archive(
                    path,
                    &trust.group,
                    trust.origin,
                    checkpoint,
                )?)
            })();
            Ok(result)
        })?
    }

    pub fn compare_rejoin_archive(
        &self,
        archive: Arc<MobileRejoinArchive>,
    ) -> Result<Vec<RejoinComparison>, RejoinFailure> {
        let archive = archive.opened()?;
        let archive = archive.lock().unwrap();
        let rows =
            self.with_records(|vault| Ok(vault.compare_disconnected_archive(&archive)))??;
        Ok(rows
            .into_iter()
            .map(|row| RejoinComparison {
                id: encode_id(row.id),
                status: match row.status {
                    ArchiveStatus::Matching => RejoinStatus::Matching,
                    ArchiveStatus::Different => RejoinStatus::Different,
                    ArchiveStatus::CurrentDeleted => RejoinStatus::CurrentDeleted,
                    ArchiveStatus::CurrentUnresolved => RejoinStatus::CurrentUnresolved,
                    ArchiveStatus::OnlyInArchive => RejoinStatus::OnlyInArchive,
                },
                token: row.token.to_vec(),
                versions: row
                    .versions
                    .into_iter()
                    .map(|version| RejoinVersion {
                        change: head_id(version.change),
                        deleted: version.deleted,
                        title: version.title,
                    })
                    .collect(),
            })
            .collect())
    }

    pub fn import_rejoin_versions(
        &self,
        archive: Arc<MobileRejoinArchive>,
        selected: Vec<RejoinSelection>,
    ) -> Result<Vec<String>, RejoinFailure> {
        let archive = archive.opened()?;
        let archive = archive.lock().unwrap();
        let selected = selected
            .into_iter()
            .map(|item| {
                Ok(ArchiveSelection {
                    id: decode_id(&item.id)?,
                    change: parse_head(&item.change)?,
                    token: item
                        .token
                        .try_into()
                        .map_err(|_| RejoinFailure::InvalidRecovery)?,
                })
            })
            .collect::<Result<Vec<_>, RejoinFailure>>()?;
        let ids = self
            .with_records(|vault| Ok(vault.import_disconnected_versions(&archive, &selected)))??;
        Ok(ids.into_iter().map(encode_id).collect())
    }

    pub fn is_rejoin_slot_bound(
        &self,
        bytes: Vec<u8>,
        metadata: Vec<u8>,
        binding: Vec<u8>,
    ) -> bool {
        let bytes = Zeroizing::new(bytes);
        let metadata = Zeroizing::new(metadata);
        self.path
            .symlink_metadata()
            .is_ok_and(|entry| entry.is_file())
            && RejoinTrust::decode(&metadata)
                .and_then(|(trust, _)| trust.bound_state(&bytes, &binding))
                .is_ok()
    }

    pub fn unlock_rejoined(
        &self,
        password: String,
        pairing: Vec<u8>,
        checkpoint: Box<dyn ProtectedCheckpoint>,
        metadata: Vec<u8>,
        binding: Vec<u8>,
    ) -> Outcome {
        let password = Zeroizing::new(password);
        let pairing = Zeroizing::new(pairing);
        let metadata = Zeroizing::new(metadata);
        self.run(|| {
            let (trust, _) = RejoinTrust::decode(&metadata)?;
            let (state, removal) = trust.bound_state(&pairing, &binding)?;
            let mut vault = Vault::open(&self.path)?;
            vault.unlock(password.as_bytes())?;
            trust.verify_envelope(&vault)?;
            // The active slot was selected only after its initial checkpoint
            // was durable. Loss of that checkpoint blocks reopening.
            if checkpoint.load().map_err(|_| Error::Io)?.is_none() {
                return Err(Error::IntegrityFailed);
            }
            match removal {
                Some(_) => self.disconnect(state.group.vault, true),
                None if self.seen_removal(state.group.vault).is_some() => {}
                None => trust.enable_candidate(&mut vault, state, checkpoint)?,
            }
            Ok(vault)
        })
    }
}

pub(crate) struct RejoinTrust {
    pub(crate) group: Group,
    origin: PeerIdentity,
    envelope: [u8; 32],
    removal_tip: (u8, [u8; 32]),
}

impl RejoinTrust {
    pub(crate) fn from_source(
        source: &MobileVault,
        evidence: &[u8],
    ) -> Result<(Self, u64), RejoinFailure> {
        let trust = Self::from_evidence(evidence)?;
        if !source
            .path
            .symlink_metadata()
            .is_ok_and(|entry| entry.is_file())
        {
            return Err(RejoinFailure::InvalidRecovery);
        }
        let session = source.session.lock().unwrap();
        if session.working {
            return Err(RejoinFailure::Busy);
        }
        if let Some(vault) = &session.vault {
            trust.verify_envelope(vault)?;
            if !session.is_disconnected() || !session.removal_saved {
                return Err(RejoinFailure::InvalidRecovery);
            }
        }
        Ok((trust, session.generation))
    }

    fn from_evidence(evidence: &[u8]) -> Result<Self, Error> {
        let (state, removal) =
            PhoneState::decode_with_removal(evidence).map_err(|_| Error::IntegrityFailed)?;
        let removal = removal
            .filter(|_| state.verified)
            .ok_or(Error::IntegrityFailed)?;
        Ok(Self {
            group: state.group,
            origin: state.grant.peer,
            envelope: removal.envelope_hash(),
            removal_tip: removal.tip(),
        })
    }

    fn verify_source(source: &MobileVault, vault: &Vault, evidence: &[u8]) -> Result<Self, Error> {
        let trust = Self::from_evidence(evidence)?;
        if source.seen_removal(trust.group.vault) != Some(true) || !vault.is_read_only() {
            return Err(Error::IntegrityFailed);
        }
        trust.verify_envelope(vault)?;
        Ok(trust)
    }

    pub(crate) fn accepts(&self, group: &Group, fresh: PeerIdentity) -> bool {
        self.group == *group
            && self.origin.id != fresh.id
            && self.origin.tls_spki != fresh.tls_spki
            && self.origin.signing_key != fresh.signing_key
    }

    pub(crate) fn verify_membership(&self, membership: &Membership) -> Result<(), Error> {
        if membership.group() != &self.group
            || membership.envelope_hash() != self.envelope
            || !membership.contains_tip(self.removal_tip)
            || membership.revocation(self.origin.id).is_none()
        {
            return Err(Error::IntegrityFailed);
        }
        Ok(())
    }

    fn verify_envelope(&self, vault: &Vault) -> Result<(), Error> {
        let envelope = vault.authenticated_envelope()?;
        if envelope.header().vault_id() != self.group.vault
            || envelope_hash(envelope.header().as_bytes(), envelope.wrapped_key()) != self.envelope
        {
            return Err(Error::IntegrityFailed);
        }
        Ok(())
    }

    pub(crate) fn enable_candidate(
        &self,
        vault: &mut Vault,
        state: PhoneState,
        checkpoint: Box<dyn ProtectedCheckpoint>,
    ) -> Result<(), Error> {
        self.verify_envelope(vault)?;
        if !state.verified || state.tip.is_none() || !self.accepts(&state.group, state.grant.peer) {
            return Err(Error::IntegrityFailed);
        }
        let peer = state.grant.peer;
        vault.enable_local_tracking(&state.group, state.keys, Box::new(Checkpoint(checkpoint)))?;
        let membership = vault.sync_current_membership()?;
        self.verify_membership(&membership)?;
        if !membership.active_grants().any(|grant| grant.peer == peer) {
            return Err(Error::IntegrityFailed);
        }
        Ok(())
    }

    pub(crate) fn binding(&self, peer: PeerIdentity) -> Vec<u8> {
        let mut binding = self.encode();
        write_peer(&mut binding, peer);
        binding
    }

    fn bound_state(
        &self,
        bytes: &[u8],
        binding: &[u8],
    ) -> Result<(PhoneState, Option<Membership>), Error> {
        let (state, removal) =
            PhoneState::decode_with_removal(bytes).map_err(|_| Error::IntegrityFailed)?;
        if !state.verified
            || state.tip.is_none()
            || !self.accepts(&state.group, state.grant.peer)
            || self.binding(state.grant.peer) != binding
        {
            return Err(Error::IntegrityFailed);
        }
        if let Some(proof) = &removal {
            self.verify_membership(proof)?;
        }
        Ok((state, removal))
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TRUST_BYTES);
        out.push(1);
        out.extend(self.group.id);
        out.extend(self.group.vault);
        write_peer(&mut out, self.group.administrator);
        write_peer(&mut out, self.origin);
        out.extend(self.envelope);
        out.push(self.removal_tip.0);
        out.extend(self.removal_tip.1);
        out
    }

    fn decode(metadata: &[u8]) -> Result<(Self, &[u8]), Error> {
        match metadata {
            [1, id @ ..] if metadata.len() > TRUST_BYTES => {
                let mut bytes = id;
                let group = Group {
                    id: take(&mut bytes)?,
                    vault: take(&mut bytes)?,
                    administrator: read_peer(&mut bytes)?,
                };
                let origin = read_peer(&mut bytes)?;
                let envelope = take(&mut bytes)?;
                let ([index], hash) = (take(&mut bytes)?, take(&mut bytes)?);
                Ok((
                    Self {
                        group,
                        origin,
                        envelope,
                        removal_tip: (index, hash),
                    },
                    bytes,
                ))
            }
            _ => Err(Error::InvalidFormat),
        }
    }
}

fn write_peer(out: &mut Vec<u8>, peer: PeerIdentity) {
    out.extend(peer.id);
    out.extend(peer.tls_spki);
    out.extend(peer.signing_key);
}

fn read_peer(bytes: &mut &[u8]) -> Result<PeerIdentity, Error> {
    Ok(PeerIdentity {
        id: take(bytes)?,
        tls_spki: take(bytes)?,
        signing_key: take(bytes)?,
    })
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Error> {
    let (value, rest) = bytes.split_first_chunk::<N>().ok_or(Error::InvalidFormat)?;
    *bytes = rest;
    Ok(*value)
}
