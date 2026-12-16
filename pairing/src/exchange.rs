use crate::{
    wire::{ALREADY_PAIRED, MAX_MEMBERSHIP_BATCH},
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
        let (hello, proof) = match Message::read(connection)? {
            Message::PairHello(hello) => (hello, None),
            Message::ProvenPairHello { hello, proof } => (hello, Some(proof)),
            _ => return Err(PairingError::Unauthorized),
        };
        let transcript =
            enrollment.accept_hello(&hello, channel.peer_spki, channel.exporter, Instant::now())?;
        if let Some(proof) = proof {
            transcript.verify_identity(proof)?;
            if membership
                .active_grants()
                .any(|grant| grant.peer == hello.peer)
            {
                enrollment.finish_duplicate(Instant::now())?;
                Message::Error(ALREADY_PAIRED).write(connection)?;
                return Err(PairingError::AlreadyPaired);
            }
        }
        membership.check_new_peer(hello.peer)?;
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
    Message::ProvenPairHello {
        hello: PairHello {
            invitation: invitation.id,
            secret: Zeroizing::new(*invitation.secret()),
            peer,
            name: name.clone(),
        },
        proof: transcript.prove_identity(key)?,
    }
    .write(connection)?;
    match Message::read(connection)? {
        Message::Error(ALREADY_PAIRED) => return Err(PairingError::AlreadyPaired),
        challenge => challenge.verify_challenge(&transcript)?,
    }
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
    if connection.mode() != TlsMode::Reconnect {
        return Err(PairingError::Unauthorized);
    }
    let peer = membership
        .grants()
        .find(|grant| grant.peer.tls_spki == connection.peer_spki())
        .ok_or(PairingError::Unauthorized)?;
    let group = membership.group();
    let current = current_hello(membership);
    Message::SyncHello(current).write(connection)?;
    let Message::SyncHello(hello) = Message::read(connection)? else {
        return Err(PairingError::Unauthorized);
    };
    if hello != pending_hello(group) {
        return Err(PairingError::Unauthorized);
    }
    for (batch, entries) in membership
        .entries()
        .chunks(MAX_MEMBERSHIP_BATCH)
        .enumerate()
    {
        Message::Membership {
            first_index: (batch * MAX_MEMBERSHIP_BATCH) as u8,
            entries: entries.to_vec(),
        }
        .write(connection)?;
    }
    if membership.revocation(peer.peer.id).is_some() {
        connection.finish_removal_notification();
        return Err(PairingError::Removed);
    }
    let Message::SyncHello(agreed) = Message::read(connection)? else {
        return Err(PairingError::Unauthorized);
    };
    if agreed != current_hello(membership) {
        return Err(PairingError::Unauthorized);
    }
    Message::SyncHello(agreed).write(connection)
}

/// Verify the pinned administrator's full chain before any vault traffic.
/// The caller must persist a matching revocation and end the session.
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
    if hello.group != group.id || hello.vault != group.vault || !hello.cursors.is_empty() {
        return Err(PairingError::Unauthorized);
    }
    let count = usize::from(hello.index) + 1;
    let mut entries = Vec::with_capacity(count);
    while entries.len() < count {
        let Message::Membership {
            first_index,
            entries: batch,
        } = Message::read(connection)?
        else {
            return Err(PairingError::Unauthorized);
        };
        if usize::from(first_index) != entries.len() || batch.len() > count - entries.len() {
            return Err(PairingError::Unauthorized);
        }
        entries.extend(batch);
    }
    let membership = Membership::validate(group.clone(), entries)?;
    if hello != current_hello(&membership)
        || !membership.grants().any(|grant| grant == expected)
        || previous_tip.is_some_and(|tip| !membership.contains_tip(tip))
    {
        return Err(PairingError::Unauthorized);
    }
    if membership.revocation(expected.peer.id).is_some() {
        connection.finish_removal_notification();
        return Ok(membership);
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
    use crate::{
        AdministratorState, DeviceKeys, PhoneState, Revoke, MAX_LIFETIME_DEVICES,
        MAX_MEMBERSHIP_ENTRIES,
    };
    use std::net::{Shutdown, TcpListener};

    #[test]
    fn exact_active_phone_enrollment_returns_already_paired_without_mutation() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let stored_endpoint = format!("192.168.0.5:{}", endpoint.port()).parse().unwrap();
        let mac = AdministratorState::create([1; 16], [2; 32], stored_endpoint).unwrap();
        let phone = DeviceKeys::generate().unwrap();
        let grant = Grant {
            peer: phone.peer(),
            name: "Phone".to_owned(),
            transcript_hash: [3; 32],
        };
        let mut membership = mac
            .membership()
            .propose_grant(grant, mac.keys().signing())
            .unwrap();
        let original_tip = membership.tip();
        let group = membership.group();
        let invite = Invitation::new(
            group.id,
            group.vault,
            group.administrator,
            stored_endpoint,
            Instant::now(),
        )
        .unwrap();
        let scanned = Invitation::parse(invite.qr().unwrap().as_str()).unwrap();

        std::thread::scope(|threads| {
            let server = threads.spawn(|| {
                let (tcp, _) = listener.accept().unwrap();
                let mut channel = Channel::accept(tcp, mac.keys().tls(), true, vec![]).unwrap();
                enroll_on_mac(
                    &mut channel,
                    &mut Enrollment::new(invite),
                    mac.keys().signing(),
                    &mut membership,
                    |_, _| panic!("duplicate must skip Mac approval"),
                    |_| panic!("duplicate must skip persistence"),
                )
            });
            let mut channel =
                Channel::connect(endpoint, TlsMode::Pair, phone.tls(), scanned.mac.tls_spki)
                    .unwrap();
            let result = enroll_on_phone(
                &mut channel,
                &scanned,
                phone.peer(),
                "Phone Renamed".to_owned(),
                phone.signing(),
                |_, _| panic!("duplicate must skip phone approval"),
            );
            assert_eq!(result, Err(PairingError::AlreadyPaired));
            assert_eq!(server.join().unwrap(), Err(PairingError::AlreadyPaired));
        });
        assert_eq!(membership.tip(), original_tip);
    }

    #[test]
    fn removed_phone_receives_the_maximum_signed_chain_without_a_data_session() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let stored_endpoint = format!("192.168.0.5:{}", endpoint.port()).parse().unwrap();
        let mac = AdministratorState::create([1; 16], [2; 32], stored_endpoint).unwrap();
        let phone_keys = DeviceKeys::generate().unwrap();
        let grant = Grant {
            peer: phone_keys.peer(),
            name: "Phone".to_owned(),
            transcript_hash: [100; 32],
        };
        let mut membership = mac
            .membership()
            .propose_grant(grant.clone(), mac.keys().signing())
            .unwrap();
        let phone = PhoneState {
            keys: phone_keys,
            endpoint: stored_endpoint,
            group: membership.group().clone(),
            grant: grant.clone(),
            verified: true,
            tip: Some(membership.tip()),
        };
        let remove = |membership: &Membership, peer: PeerIdentity| {
            membership
                .propose_revoke(
                    Revoke {
                        device: peer.id,
                        cutoff_counter: 0,
                        cutoff_hash: [0; 32],
                    },
                    mac.keys().signing(),
                )
                .unwrap()
        };
        membership = remove(&membership, grant.peer);
        for i in 1..MAX_LIFETIME_DEVICES as u8 - 1 {
            let peer = PeerIdentity {
                id: [i; 16],
                tls_spki: [i; 32],
                signing_key: SigningKey::from_bytes(&[i; 32]).verifying_key().to_bytes(),
            };
            membership = membership
                .propose_grant(
                    Grant {
                        peer,
                        name: "x".repeat(80),
                        transcript_hash: [i; 32],
                    },
                    mac.keys().signing(),
                )
                .unwrap();
            membership = remove(&membership, peer);
        }
        assert_eq!(membership.entries().len(), MAX_MEMBERSHIP_ENTRIES);
        assert_eq!(membership.grants().count(), MAX_LIFETIME_DEVICES - 1);
        assert_eq!(membership.active_grants().count(), 0);
        assert_eq!(
            membership
                .propose_grant(
                    Grant {
                        peer: DeviceKeys::generate().unwrap().peer(),
                        ..grant
                    },
                    mac.keys().signing(),
                )
                .err(),
            Some(PairingError::Busy)
        );
        let dates = vec![Some(1_800_000_000_000); membership.grants().count()];
        let protected = mac.encode_with_dates(&membership, &dates).unwrap();
        let mac = AdministratorState::decode(&protected, [1; 16], [2; 32]).unwrap();
        assert_eq!(mac.paired_at(), dates);

        std::thread::scope(|threads| {
            let server = threads.spawn(|| {
                let (tcp, _) = listener.accept().unwrap();
                let mut channel = Channel::accept(
                    tcp,
                    mac.keys().tls(),
                    false,
                    vec![phone.grant.peer.tls_spki],
                )
                .unwrap();
                assert_eq!(
                    serve_membership(&mut channel, mac.membership()),
                    Err(PairingError::Removed)
                );
            });
            let mut channel = Channel::connect(
                endpoint,
                TlsMode::Reconnect,
                phone.keys.tls(),
                phone.group.administrator.tls_spki,
            )
            .unwrap();
            let received =
                verify_membership(&mut channel, &phone.group, &phone.grant, phone.tip).unwrap();
            assert_eq!(received.tip(), membership.tip());
            assert!(received.revocation(phone.grant.peer.id).is_some());
            assert_eq!(
                Message::TransferRequest {
                    id: None,
                    offset: 0
                }
                .write(&mut channel),
                Err(PairingError::Transport)
            );
            let mut evidence = phone.encode_removed(&received).unwrap();
            assert!(matches!(
                PhoneState::decode(&evidence),
                Err(PairingError::Removed)
            ));
            let (reopened, proof) = PhoneState::decode_with_removal(&evidence).unwrap();
            assert_eq!(reopened.tip, phone.tip);
            assert_eq!(proof.unwrap().tip(), received.tip());
            *evidence.last_mut().unwrap() ^= 1;
            assert!(PhoneState::decode_with_removal(&evidence).is_err());
            server.join().unwrap();
        });
    }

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
