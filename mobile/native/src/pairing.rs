use std::{
    net::{Shutdown, TcpStream},
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};
use vigipastore_pairing::{
    enroll_on_phone, verify_membership, Channel, DeviceKeys, Group, Invitation, PairingError,
    PhoneState, TlsMode,
};
use zeroize::Zeroizing;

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
    Failed,
    Downloading { received: u64, total: u64 },
    TransferReady,
    TransferWaiting,
    TransferFailed,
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
        storage: Box<dyn ProtectedPairingStorage>,
    ) -> bool {
        let qr = Zeroizing::new(qr);
        if !self.begin(generation) {
            return false;
        };
        let mut pending = false;
        let result = (|| {
            let invite = Invitation::parse(&qr)?;
            let group = Group {
                id: invite.group,
                vault: invite.vault,
                administrator: invite.mac,
            };
            let keys = DeviceKeys::generate()?;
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
                pairing_device_name(model),
                keys.signing(),
                |code, grant| {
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
        self.finish(
            generation,
            result.is_ok(),
            PairingStage::Paired,
            if pending {
                PairingStage::Pending
            } else {
                PairingStage::Failed
            },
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
            self.authorized_channel(generation, &mut state, &*storage)?;
            Ok::<_, PairingError>(())
        })();
        self.finish(
            generation,
            result.is_ok(),
            PairingStage::Connected,
            PairingStage::Failed,
        )
    }

    pub fn is_verified(&self, bytes: Vec<u8>) -> bool {
        let bytes = Zeroizing::new(bytes);
        PhoneState::decode(&bytes).is_ok_and(|state| state.verified)
    }
}

impl MobilePairing {
    pub(crate) fn authorized_channel(
        &self,
        generation: u64,
        state: &mut PhoneState,
        storage: &dyn ProtectedPairingStorage,
    ) -> Result<(Channel, vigipastore_pairing::Membership), PairingError> {
        let mut channel = Channel::connect(
            state.endpoint,
            TlsMode::Reconnect,
            state.keys.tls(),
            state.group.administrator.tls_spki,
        )?;
        self.admit(generation, &channel)?;
        let current = verify_membership(&mut channel, &state.group, &state.grant, state.tip)?;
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
