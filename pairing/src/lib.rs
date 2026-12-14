mod enrollment;
mod exchange;
mod invitation;
mod membership;
mod socket;
mod state;
mod transcript;
mod transport;
mod wire;

pub use enrollment::Enrollment;
pub use exchange::{enroll_on_mac, enroll_on_phone, serve_membership, verify_membership};
pub use invitation::{Invitation, PairingError, PeerIdentity};
pub use membership::{envelope_hash, Entry, Grant, Group, Membership, MAX_DEVICES};
pub use socket::Channel;
pub use state::{AdministratorState, DeviceKeys, PhoneState};
pub use transcript::Transcript;
pub use transport::{TlsIdentity, TlsMode};
pub use wire::{Message, PairHello, SyncHello};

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
