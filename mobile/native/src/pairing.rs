use std::{
    net::{Shutdown, TcpStream},
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};
use vigipastore_pairing::{
    enroll_on_phone, verify_membership, Channel, DeviceKeys, Group, Invitation, PairingError,
    PhoneState, TlsMode,
};
use zeroize::Zeroizing;

use crate::{rejoin::RejoinTrust, MobileVault};

#[uniffi::export(callback_interface)]
pub trait ProtectedPairingStorage: Send + Sync {
    fn save(&self, bytes: Vec<u8>) -> bool;
}

#[derive(Clone, uniffi::Enum)]
pub enum PairingStage {
    Idle,
    Connecting,
    Confirm { code: String },
    AwaitingMac,
    Pending,
    Paired,
    Connected,
    Disconnected,
    RemovalPending,
    Failed,
    Downloading { received: u64, total: u64 },
    TransferReady,
    TransferWaiting,
    TransferFailed,
}

#[derive(uniffi::Enum)]
pub enum EnrollmentOutcome {
    Paired,
    AlreadyPaired,
    Incomplete,
}

#[derive(Default)]
pub(crate) struct Attempt {
    pub(crate) generation: u64,
    busy: bool,
    approved: bool,
    socket: Option<TcpStream>,
    pub(crate) stage: Option<PairingStage>,
}

#[derive(Default, uniffi::Object)]
pub struct MobilePairing {
    pub(crate) attempt: Mutex<Attempt>,
    wake: Condvar,
}

#[uniffi::export]
impl MobilePairing {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stage(&self, saved: Option<Vec<u8>>) -> PairingStage {
        let saved = saved.map(Zeroizing::new);
        let attempt = self.attempt.lock().unwrap();
        if let Some(stage) = &attempt.stage {
            if saved.is_none() || !matches!(stage, PairingStage::Failed) {
                return stage.clone();
            }
        }
        match saved {
            None => PairingStage::Idle,
            Some(bytes) => match PhoneState::decode(&bytes) {
                Ok(state) if state.verified => PairingStage::Paired,
                Ok(_) => PairingStage::Pending,
                Err(PairingError::Removed) => PairingStage::Disconnected,
                Err(_) => PairingStage::Failed,
            },
        }
    }

    pub fn approve(&self, code: String) -> bool {
        let mut attempt = self.attempt.lock().unwrap();
        if matches!(&attempt.stage, Some(PairingStage::Confirm { code: expected }) if *expected == code)
        {
            attempt.approved = true;
            attempt.stage = Some(PairingStage::AwaitingMac);
            self.wake.notify_all();
            true
        } else {
            false
        }
    }

    pub fn cancel(&self) {
        let mut attempt = self.attempt.lock().unwrap();
        attempt.generation = attempt.generation.wrapping_add(1);
        attempt.stage = None;
        attempt.approved = false;
        if let Some(stream) = attempt.socket.take() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        self.wake.notify_all();
    }

    pub fn generation(&self) -> u64 {
        self.attempt.lock().unwrap().generation
    }

    pub fn pair(
        &self,
        generation: u64,
        qr: String,
        model: String,
        saved: Option<Vec<u8>>,
        storage: Box<dyn ProtectedPairingStorage>,
    ) -> EnrollmentOutcome {
        self.pair_enrollment(generation, qr, model, saved, storage, None)
    }

    pub fn pair_rejoin(
        &self,
        generation: u64,
        qr: String,
        model: String,
        source: Arc<MobileVault>,
        removed: Vec<u8>,
        saved: Option<Vec<u8>>,
        storage: Box<dyn ProtectedPairingStorage>,
    ) -> EnrollmentOutcome {
        self.pair_enrollment(
            generation,
            qr,
            model,
            saved,
            storage,
            Some((source, Zeroizing::new(removed))),
        )
    }

    pub fn reconnect(
        &self,
        generation: u64,
        bytes: Vec<u8>,
        storage: Box<dyn ProtectedPairingStorage>,
    ) -> bool {
        let bytes = Zeroizing::new(bytes);
        if !self.begin(generation) {
            return false;
        };
        let result = (|| {
            let mut state = PhoneState::decode(&bytes)?;
            self.authorized_channel(generation, &mut state, &*storage, |_| {})?;
            Ok::<_, PairingError>(())
        })();
        self.finish(
            generation,
            result.is_ok(),
            PairingStage::Connected,
            removal_stage(&result).unwrap_or(PairingStage::Failed),
        )
    }

    pub fn is_verified(&self, bytes: Vec<u8>) -> bool {
        let bytes = Zeroizing::new(bytes);
        PhoneState::decode_with_removal(&bytes).is_ok_and(|(state, _)| state.verified)
    }

    pub fn is_disconnected(&self, bytes: Vec<u8>) -> bool {
        let bytes = Zeroizing::new(bytes);
        matches!(PhoneState::decode(&bytes), Err(PairingError::Removed))
    }
}

impl MobilePairing {
    fn pair_enrollment(
        &self,
        generation: u64,
        qr: String,
        model: String,
        saved: Option<Vec<u8>>,
        storage: Box<dyn ProtectedPairingStorage>,
        rejoin: Option<(Arc<MobileVault>, Zeroizing<Vec<u8>>)>,
    ) -> EnrollmentOutcome {
        let qr = Zeroizing::new(qr);
        let saved = saved.map(Zeroizing::new);
        if !self.begin(generation) {
            return EnrollmentOutcome::Incomplete;
        };
        let mut pending = false;
        let mut already_paired = false;
        let result = (|| {
            let previous = match saved {
                Some(bytes) => match PhoneState::decode(&bytes) {
                    Ok(state) => Some(state),
                    Err(PairingError::Removed) => return Err(PairingError::AlreadyPaired),
                    Err(error) => return Err(error),
                },
                None => None,
            };
            let invite = Invitation::parse(&qr)?;
            let group = Group {
                id: invite.group,
                vault: invite.vault,
                administrator: invite.mac,
            };
            if let Some((source, removed)) = rejoin {
                let (trust, _) = RejoinTrust::from_source(&source, &removed)
                    .map_err(|_| PairingError::Unauthorized)?;
                if trust.group != group
                    || previous
                        .as_ref()
                        .is_some_and(|state| !trust.accepts(&state.group, state.grant.peer))
                {
                    return Err(PairingError::Unauthorized);
                }
            }
            already_paired = previous.is_some();
            let (keys, name) = match previous {
                Some(state) if state.group == group => (state.keys, state.grant.name),
                Some(_) => return Err(PairingError::AlreadyPaired),
                None => (DeviceKeys::generate()?, pairing_device_name(model)),
            };
            let mut channel = Channel::connect(
                invite.endpoint,
                TlsMode::Pair,
                keys.tls(),
                invite.mac.tls_spki,
            )?;
            self.admit(generation, &channel)?;
            let grant = enroll_on_phone(
                &mut channel,
                &invite,
                keys.peer(),
                name,
                keys.signing(),
                |code, grant| {
                    if already_paired {
                        return Err(PairingError::AlreadyPaired);
                    }
                    self.confirm(generation, code)?;
                    let encoded =
                        PhoneState::encode_approval(&keys, invite.endpoint, &group, grant)?;
                    self.persist(generation, &*storage, encoded)?;
                    pending = true;
                    Ok(())
                },
            )?;
            let verified = PhoneState {
                keys,
                endpoint: invite.endpoint,
                group,
                grant,
                verified: true,
                tip: None,
            };
            self.persist(generation, &*storage, verified.encode()?)
        })();
        if self.finish(
            generation,
            result.is_ok(),
            PairingStage::Paired,
            if pending {
                PairingStage::Pending
            } else {
                PairingStage::Failed
            },
        ) {
            EnrollmentOutcome::Paired
        } else if already_paired || result == Err(PairingError::AlreadyPaired) {
            EnrollmentOutcome::AlreadyPaired
        } else {
            EnrollmentOutcome::Incomplete
        }
    }

    pub(crate) fn authorized_channel(
        &self,
        generation: u64,
        state: &mut PhoneState,
        storage: &dyn ProtectedPairingStorage,
        on_removed: impl Fn(bool),
    ) -> Result<(Channel, vigipastore_pairing::Membership), PairingError> {
        self.authorized_channel_checked(generation, state, storage, on_removed, |_| Ok(()))
    }

    pub(crate) fn authorized_channel_checked(
        &self,
        generation: u64,
        state: &mut PhoneState,
        storage: &dyn ProtectedPairingStorage,
        on_removed: impl Fn(bool),
        check: impl FnOnce(&vigipastore_pairing::Membership) -> Result<(), PairingError>,
    ) -> Result<(Channel, vigipastore_pairing::Membership), PairingError> {
        let mut channel = Channel::connect(
            state.endpoint,
            TlsMode::Reconnect,
            state.keys.tls(),
            state.group.administrator.tls_spki,
        )?;
        self.admit(generation, &channel)?;
        let current = verify_membership(&mut channel, &state.group, &state.grant, state.tip)?;
        check(&current)?;
        if current.revocation(state.grant.peer.id).is_some() {
            let evidence = state.encode_removed(&current)?;
            on_removed(false);
            // A valid signed removal remains authoritative if the app was
            // backgrounded after receiving it. Never proceed with data sync.
            if !storage.save(evidence.to_vec()) {
                return Err(PairingError::RemovalStorageUnavailable);
            }
            on_removed(true);
            return Err(PairingError::Removed);
        }
        if state.tip != Some(current.tip()) {
            state.verified = true;
            state.tip = Some(current.tip());
            self.persist(generation, storage, state.encode()?)?;
        }
        Ok((channel, current))
    }

    pub(crate) fn begin(&self, generation: u64) -> bool {
        let mut attempt = self.attempt.lock().unwrap();
        if attempt.busy || attempt.generation != generation {
            return false;
        }
        attempt.busy = true;
        attempt.stage = Some(PairingStage::Connecting);
        true
    }

    pub(crate) fn admit(&self, generation: u64, channel: &Channel) -> Result<(), PairingError> {
        let mut attempt = self.attempt.lock().unwrap();
        if attempt.generation != generation {
            return Err(PairingError::Unauthorized);
        }
        attempt.socket = Some(channel.cancellation_handle()?);
        Ok(())
    }

    fn confirm(&self, generation: u64, code: &str) -> Result<(), PairingError> {
        let mut attempt = self.attempt.lock().unwrap();
        if attempt.generation != generation {
            return Err(PairingError::Unauthorized);
        }
        attempt.stage = Some(PairingStage::Confirm {
            code: code.to_owned(),
        });
        let expires = Instant::now() + Duration::from_secs(120);
        while attempt.generation == generation && Instant::now() < expires {
            if attempt.approved {
                return Ok(());
            }
            (attempt, _) = self
                .wake
                .wait_timeout(attempt, expires.saturating_duration_since(Instant::now()))
                .unwrap();
        }
        Err(PairingError::Unauthorized)
    }

    pub(crate) fn persist(
        &self,
        generation: u64,
        storage: &dyn ProtectedPairingStorage,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<(), PairingError> {
        let attempt = self.attempt.lock().unwrap();
        if attempt.generation != generation {
            return Err(PairingError::Unauthorized);
        }
        if !storage.save(bytes.to_vec()) {
            return Err(PairingError::Transport);
        }
        Ok(())
    }

    pub(crate) fn finish(
        &self,
        generation: u64,
        success: bool,
        completed: PairingStage,
        failed: PairingStage,
    ) -> bool {
        let mut attempt = self.attempt.lock().unwrap();
        attempt.busy = false;
        attempt.approved = false;
        attempt.socket = None;
        if attempt.generation != generation {
            return false;
        }
        attempt.stage = Some(if success { completed } else { failed });
        success
    }
}

pub(crate) fn removal_stage<T>(result: &Result<T, PairingError>) -> Option<PairingStage> {
    match result {
        Err(PairingError::Removed) => Some(PairingStage::Disconnected),
        Err(PairingError::RemovalStorageUnavailable) => Some(PairingStage::RemovalPending),
        _ => None,
    }
}

fn pairing_device_name(model: String) -> String {
    let mut name: String = model
        .chars()
        .filter(|character| !character.is_control())
        .collect();
    name.truncate(name.floor_char_boundary(80));
    let name = name.trim();
    if name.is_empty() || name.eq_ignore_ascii_case("unknown") {
        "Android phone".to_owned()
    } else {
        name.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_invalidates_a_queued_pairing_before_it_can_begin() {
        let pairing = MobilePairing::new();
        let admitted = pairing.generation();
        pairing.cancel();
        assert!(!pairing.begin(admitted));
        assert!(pairing.begin(pairing.generation()));
    }
}

#[cfg(test)]
mod device_name_tests {
    use super::pairing_device_name;

    #[test]
    fn uses_a_bounded_android_model_or_the_generic_label() {
        assert_eq!(
            pairing_device_name(" Example Phone ".into()),
            "Example Phone"
        );
        assert_eq!(pairing_device_name("\t\n".into()), "Android phone");
        assert_eq!(pairing_device_name("unknown".into()), "Android phone");
        assert_eq!(pairing_device_name("Example\nPhone".into()), "ExamplePhone");
        assert_eq!(
            pairing_device_name(format!("A{}", "界".repeat(30))).len(),
            79
        );
    }
}
