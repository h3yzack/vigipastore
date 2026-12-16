use crate::{Group, Invitation, PairHello, PairingError, PeerIdentity, Transcript};
use std::time::Instant;

pub struct Enrollment {
    invitation: Invitation,
    pending: Option<Pending>,
}

struct Pending {
    phone: PeerIdentity,
    transcript: Transcript,
    mac_approved: bool,
    phone_approved: bool,
}

impl Enrollment {
    pub fn new(invitation: Invitation) -> Self {
        Self {
            invitation,
            pending: None,
        }
    }

    pub(crate) fn group(&self) -> Group {
        Group {
            id: self.invitation.group,
            vault: self.invitation.vault,
            administrator: self.invitation.mac,
        }
    }

    pub fn accept_hello(
        &mut self,
        hello: &PairHello,
        connection_spki: [u8; 32],
        exporter: [u8; 32],
        now: Instant,
    ) -> Result<&Transcript, PairingError> {
        if hello.invitation != self.invitation.id || hello.peer.tls_spki != connection_spki {
            return Err(PairingError::Unauthorized);
        }
        let transcript = Transcript::new(&self.invitation, hello.peer, &hello.name, exporter)?;
        self.invitation.reserve(*hello.secret, hello.peer, now)?;
        let pending = self.pending.insert(Pending {
            phone: hello.peer,
            transcript,
            mac_approved: false,
            phone_approved: false,
        });
        Ok(&pending.transcript)
    }

    pub fn approve_mac(&mut self, transcript_hash: [u8; 32]) -> Result<(), PairingError> {
        let pending = self.pending.as_mut().ok_or(PairingError::Unauthorized)?;
        if pending.transcript.hash() != transcript_hash {
            return Err(PairingError::Unauthorized);
        }
        pending.mac_approved = true;
        Ok(())
    }

    pub fn approve_phone(
        &mut self,
        transcript_hash: [u8; 32],
        signature: [u8; 64],
    ) -> Result<(), PairingError> {
        let pending = self.pending.as_mut().ok_or(PairingError::Unauthorized)?;
        if pending.transcript.hash() != transcript_hash {
            return Err(PairingError::Unauthorized);
        }
        pending.transcript.verify_approval(signature)?;
        pending.phone_approved = true;
        Ok(())
    }

    /// Persist the grant in the caller's transaction before reporting success.
    /// Expiry, cancellation and duplicate publication all fail closed.
    pub fn commit<T>(
        &mut self,
        now: Instant,
        persist: impl FnOnce(PeerIdentity, [u8; 32]) -> Result<T, PairingError>,
    ) -> Result<T, PairingError> {
        if !self
            .pending
            .as_ref()
            .is_some_and(|p| p.mac_approved && p.phone_approved)
        {
            return Err(PairingError::Unauthorized);
        }
        let pending = self.pending.take().expect("approved reservation");
        self.invitation.consume(pending.phone, now)?;
        persist(pending.phone, pending.transcript.hash())
    }

    pub(crate) fn cancel_if_reserved(&mut self) {
        if self.pending.is_some() {
            self.cancel();
        }
    }

    pub(crate) fn finish_duplicate(&mut self, now: Instant) -> Result<(), PairingError> {
        let pending = self.pending.take().ok_or(PairingError::Unauthorized)?;
        self.invitation.consume(pending.phone, now)
    }

    pub fn cancel(&mut self) {
        self.invitation.cancel();
        self.pending = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn grant_requires_both_approvals_and_commits_only_once() {
        let now = Instant::now();
        let mac_key = SigningKey::from_bytes(&[1; 32]);
        let phone_key = SigningKey::from_bytes(&[2; 32]);
        let mac = PeerIdentity {
            id: [1; 16],
            tls_spki: [3; 32],
            signing_key: mac_key.verifying_key().to_bytes(),
        };
        let phone = PeerIdentity {
            id: [2; 16],
            tls_spki: [4; 32],
            signing_key: phone_key.verifying_key().to_bytes(),
        };
        let invitation = Invitation::new(
            [3; 16],
            [4; 16],
            mac,
            "192.168.1.23:39012".parse().unwrap(),
            now,
        )
        .unwrap();
        let hello = PairHello {
            invitation: invitation.id,
            secret: zeroize::Zeroizing::new(*invitation.secret()),
            peer: phone,
            name: "Test phone".to_owned(),
        };
        let mut enrollment = Enrollment::new(invitation);
        assert!(enrollment
            .accept_hello(&hello, [0; 32], [5; 32], now)
            .is_err());
        let transcript = enrollment
            .accept_hello(&hello, phone.tls_spki, [5; 32], now)
            .unwrap();
        let digest = transcript.hash();
        let signed = transcript.approve(&phone_key).unwrap();
        enrollment.approve_phone(digest, signed).unwrap();
        assert!(enrollment
            .commit(now, |_, _| -> Result<(), _> { panic!("premature grant") })
            .is_err());
        enrollment.approve_mac(digest).unwrap();
        assert_eq!(
            enrollment.commit(now, |member, hash| {
                assert_eq!(member, phone);
                assert_eq!(hash, digest);
                Ok(1)
            }),
            Ok(1)
        );
        assert!(enrollment
            .commit(now, |_, _| -> Result<(), _> { panic!("duplicate grant") })
            .is_err());
    }
}
