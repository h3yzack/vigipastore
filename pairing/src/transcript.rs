use crate::{
    membership::{validate_name, write_peer},
    Invitation, PairingError, PeerIdentity,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use minicbor::Encoder;
use sha2::{Digest, Sha256};

pub struct Transcript {
    group: [u8; 16],
    vault: [u8; 16],
    invitation: [u8; 16],
    mac: PeerIdentity,
    phone: PeerIdentity,
    phone_name: String,
    exporter: [u8; 32],
}

impl Transcript {
    pub fn new(
        invitation: &Invitation,
        phone: PeerIdentity,
        phone_name: &str,
        exporter: [u8; 32],
    ) -> Result<Self, PairingError> {
        validate_name(phone_name)?;
        if phone.id == invitation.mac.id {
            return Err(PairingError::Invalid);
        }
        Ok(Self {
            group: invitation.group,
            vault: invitation.vault,
            invitation: invitation.id,
            mac: invitation.mac,
            phone,
            phone_name: phone_name.to_owned(),
            exporter,
        })
    }

    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.challenge_bytes("vpg-pair-transcript-1")).into()
    }

    pub fn display_code(&self) -> String {
        let hash = self.hash();
        let prefix = u32::from_be_bytes(hash[..4].try_into().expect("four hash bytes"));
        format!("{:08}", prefix % 100_000_000)
    }

    pub fn challenge(&self, key: &SigningKey) -> Result<[u8; 64], PairingError> {
        sign(
            key,
            self.mac.signing_key,
            &self.challenge_bytes("vpg-pair-challenge-1"),
        )
    }

    pub fn verify_challenge(&self, signature: [u8; 64]) -> Result<(), PairingError> {
        verify(
            self.mac.signing_key,
            &self.challenge_bytes("vpg-pair-challenge-1"),
            signature,
        )
    }

    pub(crate) fn prove_identity(&self, key: &SigningKey) -> Result<[u8; 64], PairingError> {
        sign(
            key,
            self.phone.signing_key,
            &self.challenge_bytes("vpg-pair-identity-1"),
        )
    }

    pub(crate) fn verify_identity(&self, signature: [u8; 64]) -> Result<(), PairingError> {
        verify(
            self.phone.signing_key,
            &self.challenge_bytes("vpg-pair-identity-1"),
            signature,
        )
    }

    pub fn approve(&self, key: &SigningKey) -> Result<[u8; 64], PairingError> {
        sign(key, self.phone.signing_key, &self.approval_bytes())
    }

    pub fn verify_approval(&self, signature: [u8; 64]) -> Result<(), PairingError> {
        verify(self.phone.signing_key, &self.approval_bytes(), signature)
    }

    pub(crate) fn body(&self) -> Vec<u8> {
        let mut writer = Encoder::new(Vec::new());
        writer
            .array(11)
            .unwrap()
            .bytes(&self.group)
            .unwrap()
            .bytes(&self.vault)
            .unwrap()
            .bytes(&self.invitation)
            .unwrap();
        write_peer(&mut writer, &self.mac);
        write_peer(&mut writer, &self.phone);
        writer
            .str(&self.phone_name)
            .unwrap()
            .bytes(&self.exporter)
            .unwrap();
        writer.into_writer()
    }

    fn challenge_bytes(&self, domain: &str) -> Vec<u8> {
        let mut writer = Encoder::new(Vec::new());
        writer.array(2).unwrap().str(domain).unwrap();
        writer.writer_mut().extend(self.body());
        writer.into_writer()
    }

    fn approval_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::new(Vec::new());
        encoder
            .array(2)
            .expect("Vec writes cannot fail")
            .str("vpg-pair-approve-1")
            .expect("Vec writes cannot fail")
            .array(1)
            .expect("Vec writes cannot fail")
            .bytes(&self.hash())
            .expect("Vec writes cannot fail");
        encoder.into_writer()
    }
}

fn sign(key: &SigningKey, expected: [u8; 32], bytes: &[u8]) -> Result<[u8; 64], PairingError> {
    if key.verifying_key().to_bytes() != expected {
        return Err(PairingError::Unauthorized);
    }
    Ok(key.sign(bytes).to_bytes())
}

fn verify(key: [u8; 32], bytes: &[u8], signature: [u8; 64]) -> Result<(), PairingError> {
    VerifyingKey::from_bytes(&key)
        .and_then(|key| key.verify_strict(bytes, &Signature::from_bytes(&signature)))
        .map_err(|_| PairingError::Unauthorized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn changing_connection_or_device_invalidates_approvals() {
        let mac_key = SigningKey::from_bytes(&[1; 32]);
        let phone_key = SigningKey::from_bytes(&[2; 32]);
        let mac = PeerIdentity {
            id: [1; 16],
            tls_spki: [3; 32],
            signing_key: mac_key.verifying_key().to_bytes(),
        };
        let mut phone = PeerIdentity {
            id: [2; 16],
            tls_spki: [4; 32],
            signing_key: phone_key.verifying_key().to_bytes(),
        };
        let invitation = Invitation::new(
            [3; 16],
            [4; 16],
            mac,
            "192.168.1.23:39012".parse().unwrap(),
            Instant::now(),
        )
        .unwrap();
        let original = Transcript::new(&invitation, phone, "Test phone", [5; 32]).unwrap();
        let challenge = original.challenge(&mac_key).unwrap();
        let approval = original.approve(&phone_key).unwrap();
        let proof = original.prove_identity(&phone_key).unwrap();
        original.verify_challenge(challenge).unwrap();
        original.verify_approval(approval).unwrap();
        original.verify_identity(proof).unwrap();
        assert!(original.verify_approval(proof).is_err());
        assert_eq!(original.display_code().len(), 8);
        assert!(original.approve(&mac_key).is_err());
        let reconnect = Transcript::new(&invitation, phone, "Test phone", [6; 32]).unwrap();
        assert!(reconnect.verify_challenge(challenge).is_err());
        assert!(reconnect.verify_identity(proof).is_err());
        assert!(reconnect.verify_approval(approval).is_err());
        phone.tls_spki = [9; 32];
        let changed_phone = Transcript::new(&invitation, phone, "Test phone", [5; 32]).unwrap();
        assert!(changed_phone.verify_approval(approval).is_err());
    }
}
