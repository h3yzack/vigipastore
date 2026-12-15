use crate::{
    Channel, Enrollment, Grant, Group, Invitation, Membership, Message, PairHello, PairingError,
    PeerIdentity, SyncHello, TlsMode, Transcript,
};
use ed25519_dalek::SigningKey;
use std::time::Instant;
use zeroize::Zeroizing;

pub(crate) struct ChannelBinding {
    pub peer_spki: [u8; 32],
    pub exporter: [u8; 32],
}

/// Invoked after authenticated TLS enrollment. The two callbacks are local UI
/// approval and protected persistence. The caller serializes membership commits.
pub fn enroll_on_mac(
    connection: &mut Channel,
    enrollment: &mut Enrollment,
    administrator: &SigningKey,
    membership: &mut Membership,
    confirm: impl FnOnce(&str, &str) -> Result<(), PairingError>,
    persist: impl FnOnce(&Membership) -> Result<(), PairingError>,
) -> Result<(), PairingError> {
    let channel = connection.pairing_binding()?;
    if enrollment.group() != *membership.group() {
        return Err(PairingError::Unauthorized);
    }
    let result = (|| {
        let Message::PairHello(hello) = Message::read(connection)? else {
            return Err(PairingError::Unauthorized);
        };
        let transcript =
            enrollment.accept_hello(&hello, channel.peer_spki, channel.exporter, Instant::now())?;
        let hash = transcript.hash();
        let signature = transcript.challenge(administrator)?;
        Message::challenge(transcript, signature).write(connection)?;
        confirm(&hello.name, &transcript.display_code())?;
        enrollment.approve_mac(hash)?;
        let Message::Approval {
            hash: phone_hash,
            signature,
        } = Message::read(connection)?
        else {
            return Err(PairingError::Unauthorized);
        };
        enrollment.approve_phone(phone_hash, signature)?;
        connection.require_open()?;
        let grant = enrollment.commit(Instant::now(), |peer, transcript_hash| {
            let next = membership.propose_grant(
                Grant {
                    peer,
                    name: hello.name,
                    transcript_hash,
                },
                administrator,
            )?;
            persist(&next)?;
            let entry = next.entries().last().expect("new grant").clone();
            *membership = next;
            Ok(entry)
        })?;
        Message::Result { hash, grant }.write(connection)
    })();
    // Any failed attempt after reservation burns the invitation. Unauthenticated
    // attempts must not let another LAN user invalidate a displayed invitation.
    enrollment.cancel_if_reserved();
    result
}

pub fn enroll_on_phone(
    connection: &mut Channel,
    invitation: &Invitation,
    peer: PeerIdentity,
    name: String,
    key: &SigningKey,
    confirm_and_persist: impl FnOnce(&str, &Grant) -> Result<(), PairingError>,
) -> Result<Grant, PairingError> {
    let channel = connection.pairing_binding()?;
    if channel.peer_spki != invitation.mac.tls_spki
        || key.verifying_key().to_bytes() != peer.signing_key
    {
        return Err(PairingError::Unauthorized);
    }
    let transcript = Transcript::new(invitation, peer, &name, channel.exporter)?;
    Message::PairHello(PairHello {
        invitation: invitation.id,
        secret: Zeroizing::new(*invitation.secret()),
        peer,
        name: name.clone(),
    })
    .write(connection)?;
    Message::read(connection)?.verify_challenge(&transcript)?;
    let hash = transcript.hash();
    let expected = Grant {
        peer,
        name,
        transcript_hash: hash,
    };
    confirm_and_persist(&transcript.display_code(), &expected)?;
    Message::Approval {
        hash,
        signature: transcript.approve(key)?,
    }
    .write(connection)?;
    let Message::Result {
        hash: returned_hash,
        grant,
    } = Message::read(connection)?
    else {
        return Err(PairingError::Unauthorized);
    };
    if hash != returned_hash {
        return Err(PairingError::Unauthorized);
    }
    grant.verify_grant(
        &Group {
            id: invitation.group,
            vault: invitation.vault,
            administrator: invitation.mac,
        },
        &expected,
    )?;
    Ok(expected)
}

pub fn serve_membership(
    connection: &mut Channel,
    membership: &Membership,
) -> Result<(), PairingError> {
    if connection.mode() != TlsMode::Reconnect
        || !membership
            .grants()
            .any(|grant| grant.peer.tls_spki == connection.peer_spki())
    {
        return Err(PairingError::Unauthorized);
    }
    let group = membership.group();
    let current = current_hello(membership);
    Message::SyncHello(current).write(connection)?;
    let Message::SyncHello(hello) = Message::read(connection)? else {
        return Err(PairingError::Unauthorized);
    };
    if hello != pending_hello(group) {
        return Err(PairingError::Unauthorized);
    }
    Message::Membership {
        first_index: 0,
        entries: membership.entries().to_vec(),
    }
    .write(connection)?;
    let Message::SyncHello(agreed) = Message::read(connection)? else {
        return Err(PairingError::Unauthorized);
    };
    if agreed != current_hello(membership) {
        return Err(PairingError::Unauthorized);
    }
    Message::SyncHello(agreed).write(connection)
}

pub fn verify_membership(
    connection: &mut Channel,
    group: &Group,
    expected: &Grant,
    previous_tip: Option<(u8, [u8; 32])>,
) -> Result<Membership, PairingError> {
    if connection.mode() != TlsMode::Reconnect
        || connection.peer_spki() != group.administrator.tls_spki
    {
        return Err(PairingError::Unauthorized);
    }
    Message::SyncHello(pending_hello(group)).write(connection)?;
    let Message::SyncHello(hello) = Message::read(connection)? else {
        return Err(PairingError::Unauthorized);
    };
    let Message::Membership {
        first_index: 0,
        entries,
    } = Message::read(connection)?
    else {
        return Err(PairingError::Unauthorized);
    };
    let membership = Membership::validate(group.clone(), entries)?;
    if hello != current_hello(&membership)
        || !membership.grants().any(|grant| grant == expected)
        || previous_tip.is_some_and(|tip| !membership.contains_tip(tip))
    {
        return Err(PairingError::Unauthorized);
    }
    Message::SyncHello(hello).write(connection)?;
    let Message::SyncHello(confirmed) = Message::read(connection)? else {
        return Err(PairingError::Unauthorized);
    };
    if confirmed != current_hello(&membership) {
        return Err(PairingError::Unauthorized);
    }
    Ok(membership)
}

pub(crate) fn current_hello(membership: &Membership) -> SyncHello {
    let (index, membership_hash) = membership.tip();
    SyncHello {
        index,
        membership_hash,
        envelope_hash: membership.envelope_hash(),
        ..pending_hello(membership.group())
    }
}

fn pending_hello(group: &Group) -> SyncHello {
    SyncHello {
        group: group.id,
        vault: group.vault,
        index: 0,
        membership_hash: [0; 32],
        envelope_hash: [0; 32],
        cursors: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AdministratorState, DeviceKeys, PhoneState};
    use std::net::{Shutdown, TcpListener};

    #[test]
    fn lost_enrollment_result_recovers_the_committed_grant_after_restart() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let stored_endpoint = format!("192.168.0.5:{}", endpoint.port()).parse().unwrap();
        let mac = AdministratorState::create([1; 16], [2; 32], stored_endpoint).unwrap();
        let group = mac.membership().group().clone();
        let invite = Invitation::new(
            group.id,
            group.vault,
            group.administrator,
            stored_endpoint,
            Instant::now(),
        )
        .unwrap();
        let qr = invite.qr().unwrap();
        let phone = DeviceKeys::generate().unwrap();
        let peer = phone.peer();
        let mut pending = None;
        let mut code = None;
        let mut mac_code = None;
        let mut saved_mac = None;

        std::thread::scope(|threads| {
            let server = threads.spawn(|| {
                let (tcp, _) = listener.accept().unwrap();
                let mut channel = Channel::accept(tcp, mac.keys().tls(), true, vec![]).unwrap();
                let socket = channel.cancellation_handle().unwrap();
                let mut membership = mac.membership().clone();
                let result = enroll_on_mac(
                    &mut channel,
                    &mut Enrollment::new(invite),
                    mac.keys().signing(),
                    &mut membership,
                    |_, displayed| {
                        mac_code = Some(displayed.to_owned());
                        Ok(())
                    },
                    |candidate| {
                        saved_mac =
                            Some(mac.encode_with_dates(candidate, &[Some(1_800_000_000_000)])?);
                        socket.shutdown(Shutdown::Both).unwrap();
                        Ok(())
                    },
                );
                assert_eq!(result, Err(PairingError::Transport));
                assert_eq!(membership.grants().count(), 1);
            });
            let scanned = Invitation::parse(&qr).unwrap();
            let mut channel =
                Channel::connect(endpoint, TlsMode::Pair, phone.tls(), scanned.mac.tls_spki)
                    .unwrap();
            let result = enroll_on_phone(
                &mut channel,
                &scanned,
                peer,
                "Phone".to_owned(),
                phone.signing(),
                |displayed, expected| {
                    code = Some(displayed.to_owned());
                    pending = Some(expected.clone());
                    Ok(())
                },
            );
            assert_eq!(result, Err(PairingError::Transport));
            server.join().unwrap();
        });
        assert_eq!(code, mac_code);
        assert_eq!(code.as_deref().unwrap().len(), 8);

        let mac_bytes = saved_mac.unwrap();
        assert!(AdministratorState::decode(&mac_bytes, [1; 16], [3; 32]).is_err());
        let mac = AdministratorState::decode(&mac_bytes, [1; 16], [2; 32]).unwrap();
        assert_eq!(mac.paired_at(), &[Some(1_800_000_000_000)]);
        let phone = PhoneState {
            keys: phone,
            endpoint: stored_endpoint,
            group,
            grant: pending.unwrap(),
            verified: false,
            tip: None,
        };
        let phone = PhoneState::decode(&phone.encode().unwrap()).unwrap();
        assert!(!phone.verified);

        std::thread::scope(|threads| {
            let server = threads.spawn(|| {
                let (tcp, _) = listener.accept().unwrap();
                let allowlist = mac
                    .membership()
                    .grants()
                    .map(|grant| grant.peer.tls_spki)
                    .collect();
                let mut channel = Channel::accept(tcp, mac.keys().tls(), false, allowlist).unwrap();
                serve_membership(&mut channel, mac.membership()).unwrap();
            });
            let mut channel = Channel::connect(
                endpoint,
                TlsMode::Reconnect,
                phone.keys.tls(),
                phone.group.administrator.tls_spki,
            )
            .unwrap();
            let verified =
                verify_membership(&mut channel, &phone.group, &phone.grant, phone.tip).unwrap();
            assert_eq!(verified.grants().count(), 1);
            assert_eq!(verified.tip(), mac.membership().tip());
            server.join().unwrap();
        });
    }
}
