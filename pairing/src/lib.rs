mod bootstrap;
mod enrollment;
mod exchange;
mod history;
mod invitation;
mod membership;
mod seed;
mod socket;
mod state;
mod sync;
mod transcript;
mod transfer;
mod transport;
mod wire;

pub use bootstrap::{
    bootstrap_hash, bootstrap_with_membership, decode_bootstrap, decode_bootstrap_checked,
    encode_bootstrap, BootstrapPackage, MAX_BOOTSTRAP_BYTES,
};
pub use enrollment::Enrollment;
pub use exchange::{enroll_on_mac, enroll_on_phone, serve_membership, verify_membership};
pub use history::{inspect_change, ChangeId, ChangeInfo, ChangeRecord, History};
pub use invitation::{Invitation, PairingError, PeerIdentity};
pub use membership::{
    envelope_hash, Entry, Grant, Group, Membership, Revoke, MAX_DEVICES, MAX_LIFETIME_DEVICES,
    MAX_MEMBERSHIP_ENTRIES,
};
pub use seed::{SeedChain, SeedRow};
pub use socket::Channel;
pub use state::{AdministratorState, DeviceKeys, PhoneState};
pub use sync::{sync_on_mac, sync_on_phone, SyncBackend};
pub use transcript::Transcript;
pub use transfer::{receive_first_transfer, send_first_transfer, send_requested_transfer};
pub use transport::{TlsIdentity, TlsMode};
pub use wire::{Cursor, Message, PairHello, SyncHello, TransferOffer};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::{Duration, Instant};

    fn invitation() -> Invitation {
        Invitation::new(
            [1; 16],
            [2; 16],
            PeerIdentity {
                id: [3; 16],
                tls_spki: [4; 32],
                signing_key: [5; 32],
            },
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 23)), 39012),
            Instant::now(),
        )
        .unwrap()
    }

    #[test]
    fn qr_round_trips_and_rejects_bad_addresses_or_encoding() {
        let input = invitation();
        let qr = input.qr().unwrap();
        let decoded = Invitation::parse(&qr).unwrap();
        assert_eq!(decoded.mac, input.mac);
        assert_eq!(decoded.endpoint, input.endpoint);
        assert!(Invitation::parse(&format!("{}=", qr.as_str())).is_err());
        assert!(Invitation::parse(&format!("{}A", qr.as_str())).is_err());
        assert!(Invitation::parse(&"A".repeat(1025)).is_err());
        assert!(Invitation::new(
            [1; 16],
            [2; 16],
            input.mac,
            "203.0.113.4:39012".parse().unwrap(),
            Instant::now()
        )
        .is_err());
    }

    #[test]
    fn invitation_reservation_is_single_use_and_bound_to_the_peer() {
        let mut invitation = invitation();
        let now = Instant::now();
        let other = PeerIdentity {
            id: [7; 16],
            tls_spki: [8; 32],
            signing_key: [9; 32],
        };
        let secret = invitation.secret().to_owned();
        assert!(invitation.reserve([9; 32], other, now).is_err());
        invitation.reserve(secret, other, now).unwrap();
        assert!(invitation.reserve(secret, other, now).is_err());
        assert!(invitation.consume(invitation.mac, now).is_err());
        invitation.consume(other, now).unwrap();
        assert!(invitation.consume(other, now).is_err());
    }

    #[test]
    fn locking_or_expiry_invalidates_even_a_reserved_invitation() {
        let mut cancelled = invitation();
        let mut expired = invitation();
        let now = Instant::now();
        let phone = PeerIdentity {
            id: [7; 16],
            tls_spki: [8; 32],
            signing_key: [9; 32],
        };
        cancelled.reserve(*cancelled.secret(), phone, now).unwrap();
        cancelled.cancel();
        assert!(cancelled.consume(phone, now).is_err());
        expired.reserve(*expired.secret(), phone, now).unwrap();
        assert!(expired
            .consume(phone, now + Duration::from_secs(120))
            .is_err());
    }
}

#[cfg(test)]
mod seed_tests {
    use super::*;

    #[test]
    fn seed_history_is_bound_to_the_group_and_chain() {
        let admin = DeviceKeys::generate().unwrap();
        let group = Group {
            id: [1; 16],
            vault: [2; 16],
            administrator: admin.peer(),
        };
        let first = SeedRow {
            id: [3; 16],
            nonce: [4; 24],
            ciphertext: &[5; 32],
        };
        let second = SeedRow {
            id: [6; 16],
            nonce: [7; 24],
            ciphertext: &[8; 32],
        };
        let mut signer = SeedChain::new(&group);
        let a = signer.sign(first, admin.signing()).unwrap();
        let b = signer.sign(second, admin.signing()).unwrap();

        let mut verifier = SeedChain::new(&group);
        assert!(verifier.verify(second, &b).is_err());
        verifier.verify(first, &a).unwrap();
        assert!(verifier.verify(first, &a).is_err());
        let mut altered = b.clone();
        let last = altered.len() - 1;
        altered[last] ^= 1;
        assert!(verifier.verify(second, &altered).is_err());
        verifier.verify(second, &b).unwrap();
        assert_eq!(verifier.tip(), signer.tip());
    }
}

#[cfg(test)]
mod bootstrap_tests {
    use super::*;

    #[test]
    fn bootstrap_package_verifies_and_rejects_tampering() {
        let admin = DeviceKeys::generate().unwrap();
        let group = Group {
            id: [1; 16],
            vault: [2; 16],
            administrator: admin.peer(),
        };
        let header = [3; 96];
        let wrapped = [4; 48];
        let membership = Membership::create(
            group.clone(),
            envelope_hash(&header, &wrapped),
            admin.signing(),
        )
        .unwrap();
        let row = SeedRow {
            id: [5; 16],
            nonce: [6; 24],
            ciphertext: &[7; 32],
        };
        let entry = SeedChain::new(&group).sign(row, admin.signing()).unwrap();
        let package = encode_bootstrap(&membership, &header, &wrapped, &[entry]).unwrap();
        let mut raw = minicbor::Decoder::new(&package);
        assert_eq!(raw.array().unwrap(), Some(6));
        for _ in 0..6 {
            raw.skip().unwrap();
        }
        assert_eq!(raw.position(), package.len());
        let verified = decode_bootstrap(&package, &group).unwrap();
        assert_eq!(verified.header, header);
        assert_eq!(verified.rows[0].id, row.id);
        assert_eq!(verified.rows[0].ciphertext, row.ciphertext);
        let mut altered = package;
        let last = altered.len() - 1;
        altered[last] ^= 1;
        assert!(decode_bootstrap(&altered, &group).is_err());
    }
}
