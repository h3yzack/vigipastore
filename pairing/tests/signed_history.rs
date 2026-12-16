use vigipastore_pairing::{
    decode_bootstrap, encode_bootstrap, envelope_hash, DeviceKeys, Grant, Group, History,
    Membership,
};

const HEADER: [u8; 96] = [3; 96];
const WRAPPED: [u8; 48] = [4; 48];

fn setup() -> (DeviceKeys, DeviceKeys, Membership, Membership) {
    let admin = DeviceKeys::generate().unwrap();
    let phone = DeviceKeys::generate().unwrap();
    let group = Group {
        id: [1; 16],
        vault: [2; 16],
        administrator: admin.peer(),
    };
    let genesis =
        Membership::create(group, envelope_hash(&HEADER, &WRAPPED), admin.signing()).unwrap();
    let admitted = genesis
        .propose_grant(
            Grant {
                peer: phone.peer(),
                name: "Phone".to_owned(),
                transcript_hash: [8; 32],
            },
            admin.signing(),
        )
        .unwrap();
    (admin, phone, genesis, admitted)
}

#[test]
fn replay_checks_origin_chain_and_keeps_state_on_failure() {
    let (admin, phone, genesis, admitted) = setup();
    let mut signer = History::new(admitted.clone());
    let id = [5; 16];
    let first = signer.sign(id, Some(([6; 24], &[7; 32])), &admin).unwrap();
    let second = signer.sign(id, Some(([8; 24], &[9; 32])), &phone).unwrap();
    let third = signer.sign(id, None, &admin).unwrap();

    assert!(History::new(genesis).replay(&first).is_err());
    let mut verifier = History::new(admitted);
    assert!(verifier.replay(&second).is_err());
    let mut noncanonical = vec![0x98, 2];
    noncanonical.extend_from_slice(&first[1..]);
    assert!(verifier.replay(&noncanonical).is_err());
    assert_eq!(
        verifier.replay(&first).unwrap().payload,
        Some(([6; 24], &[7; 32][..]))
    );
    assert!(verifier.replay(&third).is_err());
    let mut altered = second.clone();
    *altered.last_mut().unwrap() ^= 1;
    assert!(verifier.replay(&altered).is_err());
    assert_eq!(verifier.tip(phone.peer().id), (0, [0; 32]));
    verifier.replay(&second).unwrap();
    assert_eq!(verifier.replay(&third).unwrap().payload, None);
    verifier.replay(&first).unwrap();
    assert_eq!(verifier.len(), 3);
    assert_eq!(verifier.tip(admin.peer().id), signer.tip(admin.peer().id));
}

#[test]
fn bootstrap_projects_replacements_and_deletions() {
    let (admin, phone, _, membership) = setup();
    let mut signer = History::new(membership.clone());
    let a = [5; 16];
    let b = [6; 16];
    let payload = Some(([6; 24], &[7; 32][..]));
    let changes = [
        signer.sign(b, payload, &admin).unwrap(),
        signer.sign(a, payload, &admin).unwrap(),
        signer.sign(a, None, &admin).unwrap(),
        signer.sign(b, Some(([8; 24], &[9; 33])), &admin).unwrap(),
    ];
    let package = encode_bootstrap(&membership, &HEADER, &WRAPPED, &changes).unwrap();
    let decoded = decode_bootstrap(&package, membership.group()).unwrap();
    assert_eq!(decoded.changes.len(), 4);
    assert_eq!(decoded.rows.len(), 1);
    assert_eq!(decoded.rows[0].id, b);
    assert_eq!(decoded.rows[0].nonce, [8; 24]);
    assert_eq!(decoded.rows[0].ciphertext, &[9; 33]);
    assert_eq!(decoded.payloads.len(), 3);
    assert_eq!(decoded.payloads[0].id, b);
    assert_eq!(decoded.payloads[0].ciphertext, &[7; 32]);
    assert_eq!(decoded.payloads[1].id, a);
    assert_eq!(decoded.payloads[1].ciphertext, &[7; 32]);
    assert_eq!(decoded.payloads[2].id, b);
    assert_eq!(decoded.payloads[2].ciphertext, &[9; 33]);

    let phone_entry = signer.sign(b, payload, &phone).unwrap();
    let package = encode_bootstrap(
        &membership,
        &HEADER,
        &WRAPPED,
        &changes.iter().chain([&phone_entry]).collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(
        decode_bootstrap(&package, membership.group()).unwrap().rows[0].nonce,
        [6; 24]
    );
}

#[test]
fn replay_preserves_concurrent_heads_and_rejects_reused_counter() {
    let (admin, phone, _, membership) = setup();
    let id = [5; 16];
    let payload = Some(([6; 24], &[7; 32][..]));
    let mut accepted = History::new(membership.clone());
    let mut diverged = History::new(membership);
    let base = accepted.sign(id, payload, &admin).unwrap();
    diverged.replay(&base).unwrap();

    let stale_parent = diverged.sign(id, payload, &phone).unwrap();
    let new_head = accepted.sign(id, payload, &admin).unwrap();
    let reused_counter = diverged.sign(id, None, &admin).unwrap();
    accepted.replay(&stale_parent).unwrap();
    assert!(accepted.replay(&reused_counter).is_err());
    assert_eq!(accepted.len(), 3);
    assert!(accepted.sign(id, None, &phone).is_err());
    let package = encode_bootstrap(
        accepted.membership(),
        &HEADER,
        &WRAPPED,
        &[&base, &new_head, &stale_parent],
    )
    .unwrap();
    let decoded = decode_bootstrap(&package, accepted.membership().group()).unwrap();
    assert!(decoded.rows.is_empty());
    assert_eq!(decoded.payloads.len(), 3);
}

#[test]
fn replay_recomputes_the_vector_even_for_an_authentic_signature() {
    use ed25519_dalek::Signer;
    use minicbor::{Decoder, Encoder};

    let (admin, phone, _, membership) = setup();
    let id = [5; 16];
    let payload = Some(([6; 24], &[7; 32][..]));
    let mut signer = History::new(membership.clone());
    let base = signer.sign(id, payload, &admin).unwrap();
    let update = signer.sign(id, payload, &phone).unwrap();

    let mut decoder = Decoder::new(&update);
    assert_eq!(decoder.array().unwrap(), Some(2));
    let body_start = decoder.position();
    assert_eq!(decoder.array().unwrap(), Some(11));
    for _ in 0..8 {
        decoder.skip().unwrap();
    }
    assert_eq!(decoder.array().unwrap(), Some(2));
    assert_eq!(decoder.array().unwrap(), Some(2));
    decoder.bytes().unwrap();
    let vector_counter = decoder.position();
    assert_eq!(decoder.u64().unwrap(), 1);
    for _ in 0..3 {
        decoder.skip().unwrap();
    }
    let body_end = decoder.position();
    assert_eq!(decoder.bytes().unwrap().len(), 64);

    let mut body = update[body_start..body_end].to_vec();
    body[vector_counter - body_start] = 2;
    let mut input = Encoder::new(Vec::new());
    input.array(2).unwrap().str("vpg-change-1").unwrap();
    input.writer_mut().extend_from_slice(&body);
    let signature = phone.signing().sign(input.writer()).to_bytes();
    let mut forged = Encoder::new(Vec::new());
    forged.array(2).unwrap();
    forged.writer_mut().extend_from_slice(&body);
    forged.bytes(&signature).unwrap();

    let mut verifier = History::new(membership);
    verifier.replay(&base).unwrap();
    assert!(verifier.replay(forged.writer()).is_err());
    verifier.replay(&update).unwrap();
    assert_eq!(verifier.len(), 2);
}

#[test]
fn seed_and_local_history_share_the_genesis_wire_format() {
    use vigipastore_pairing::{SeedChain, SeedRow};

    let (admin, _, membership, _) = setup();
    let mut legacy = SeedChain::new(membership.group());
    let row = SeedRow {
        id: [5; 16],
        nonce: [6; 24],
        ciphertext: &[7; 32],
    };
    let seed = legacy.sign(row, admin.signing()).unwrap();
    let mut history = History::new(membership.clone());
    let signed = history
        .sign(row.id, Some((row.nonce, row.ciphertext)), &admin)
        .unwrap();
    assert_eq!(signed, seed);
    assert_eq!(history.tip(admin.peer().id), legacy.tip());

    let duplicate = encode_bootstrap(&membership, &HEADER, &WRAPPED, &[&seed, &seed]).unwrap();
    assert!(decode_bootstrap(&duplicate, membership.group()).is_err());
}

#[test]
fn entry_limit_includes_cbor_and_signature_overhead() {
    let (admin, _, membership, _) = setup();
    let mut history = History::new(membership.clone());
    let id = [5; 16];
    let nonce = [6; 24];
    let max_entry = 2 * 1024 * 1024;
    // A first upsert with a five-byte ciphertext header has 226 bytes of framing.
    let ciphertext = vec![7; max_entry - 225];
    assert!(history
        .sign(id, Some((nonce, &ciphertext)), &admin)
        .is_err());
    assert!(history.is_empty());
    let entry = history
        .sign(
            id,
            Some((nonce, &ciphertext[..ciphertext.len() - 1])),
            &admin,
        )
        .unwrap();
    assert_eq!(entry.len(), max_entry);
    let mut verifier = History::new(membership);
    verifier.replay(&entry).unwrap();
    let mut oversized = entry;
    oversized.push(0);
    assert!(verifier.replay(&oversized).is_err());
    assert_eq!(verifier.len(), 1);
}

#[test]
fn bootstrap_rejects_excessive_history_before_allocating_a_package() {
    let (_, _, membership, _) = setup();
    let too_many = vec![&[0_u8][..]; 100_001];
    assert!(encode_bootstrap(&membership, &HEADER, &WRAPPED, &too_many).is_err());

    let frame = vec![0_u8; 2 * 1024 * 1024];
    let too_many_bytes = vec![frame.as_slice(); 125];
    assert!(encode_bootstrap(&membership, &HEADER, &WRAPPED, &too_many_bytes).is_err());
}

#[test]
fn resolution_requires_the_confirmed_heads_and_survives_bootstrap() {
    use vigipastore_pairing::{inspect_change, PairingError};
    let (admin, phone, _, membership) = setup();
    let id = [7; 16];
    let mut left = History::new(membership.clone());
    let mut right = History::new(membership.clone());
    let value = Some(([9; 24], &[1; 32][..]));
    let base = left.sign(id, value, &admin).unwrap();
    right.replay(&base).unwrap();
    let edit = left.sign(id, value, &admin).unwrap();
    let delete = right.sign(id, None, &phone).unwrap();
    let mut fresh = History::new(membership.clone());
    assert_eq!(fresh.replay(&delete), Err(PairingError::MissingDependency));
    assert!(fresh.is_empty());
    left.replay(&delete).unwrap();
    right.replay(&edit).unwrap();
    let heads = left.heads(&id).to_vec();
    assert_eq!(heads.len(), 2);
    assert_eq!(right.heads(&id), heads);
    let mut stale = heads.clone();
    stale[0].1 += 1;
    assert!(left.sign_resolution(id, value, &stale, &admin).is_err());
    let resolution = left.sign_resolution(id, None, &heads, &admin).unwrap();
    let info = inspect_change(&resolution).unwrap();
    assert_eq!(info.parents, heads);
    assert_eq!(left.known_hash(info.id.0, info.id.1), Some(info.hash));
    right.replay(&resolution).unwrap();
    right.replay(&edit).unwrap();
    assert_eq!(right.heads(&id), [info.id]);
    let entries = [&resolution, &edit, &base, &delete];
    let package = encode_bootstrap(&membership, &HEADER, &WRAPPED, &entries).unwrap();
    let ordered = [&base, &edit, &delete, &resolution];
    assert_eq!(
        encode_bootstrap(&membership, &HEADER, &WRAPPED, &ordered).unwrap(),
        package
    );
    let decoded = decode_bootstrap(&package, membership.group()).unwrap();
    assert_eq!(decoded.history.heads(&id), [info.id]);
    assert!(decoded.rows.is_empty());
    for entry in decoded.changes {
        fresh.replay(entry).unwrap();
    }
    assert_eq!(fresh.heads(&id), [info.id]);
    let incomplete =
        encode_bootstrap(&membership, &HEADER, &WRAPPED, &[&base, &edit, &resolution]).unwrap();
    assert!(decode_bootstrap(&incomplete, membership.group()).is_err());
}

#[test]
fn membership_extensions_are_canonical_pinned_and_monotonic() {
    let (admin, _, genesis, admitted) = setup();
    let mut history = History::new(genesis.clone());
    let mut bytes = admitted.encode_chain();
    let extension = Membership::decode_chain(genesis.group(), &bytes).unwrap();
    history.extend_membership(extension).unwrap();
    assert!(history.extend_membership(genesis.clone()).is_err());
    let rebound = Membership::create(genesis.group().clone(), [9; 32], admin.signing()).unwrap();
    assert!(history.extend_membership(rebound).is_err());
    assert_eq!(history.membership().tip(), admitted.tip());
    bytes.push(0);
    assert!(Membership::decode_chain(genesis.group(), &bytes).is_err());
    bytes.pop();
    bytes.splice(0..1, [0x98, 2]);
    assert!(Membership::decode_chain(genesis.group(), &bytes).is_err());
}

#[test]
fn a_third_offline_edit_remains_concurrent_with_a_resolution_in_either_order() {
    let (admin, phone, _, membership) = setup();
    let third = DeviceKeys::generate().unwrap();
    let membership = membership
        .propose_grant(
            Grant {
                peer: third.peer(),
                name: "Third".into(),
                transcript_hash: [44; 32],
            },
            admin.signing(),
        )
        .unwrap();
    let id = [5; 16];
    let value = Some(([1; 24], &[2; 32][..]));
    let mut a = History::new(membership.clone());
    let mut b = History::new(membership.clone());
    let mut c = History::new(membership.clone());
    let base = a.sign(id, value, &admin).unwrap();
    b.replay(&base).unwrap();
    c.replay(&base).unwrap();
    let edit = a.sign(id, value, &admin).unwrap();
    let delete = b.sign(id, None, &phone).unwrap();
    let late = c.sign(id, value, &third).unwrap();
    a.replay(&delete).unwrap();
    let heads = a.heads(&id).to_vec();
    let resolution = a.sign_resolution(id, None, &heads, &admin).unwrap();
    a.replay(&late).unwrap();
    c.replay(&edit).unwrap();
    c.replay(&delete).unwrap();
    assert!(c.sign_resolution(id, None, &heads, &third).is_err());
    c.replay(&resolution).unwrap();
    c.replay(&base).unwrap();
    assert_eq!(a.heads(&id), c.heads(&id));
    assert_eq!(a.heads(&id).len(), 2);
    let package = encode_bootstrap(
        &membership,
        &HEADER,
        &WRAPPED,
        &[base, edit, delete, late, resolution],
    )
    .unwrap();
    let restored = decode_bootstrap(&package, membership.group()).unwrap();
    assert!(restored.rows.is_empty());
    assert_eq!(restored.history.heads(&id), a.heads(&id));
}

#[test]
fn removal_keeps_the_cutoff_and_quarantines_only_record_dependencies() {
    let (admin, phone, _, admitted) = setup();
    let remaining = DeviceKeys::generate().unwrap();
    let membership = admitted
        .propose_grant(
            Grant {
                peer: remaining.peer(),
                name: "Second phone".into(),
                transcript_hash: [13; 32],
            },
            admin.signing(),
        )
        .unwrap();
    let removed = phone.peer().id;
    let mut history = History::new(membership.clone());
    let record = [11; 16];
    let other = [12; 16];
    let payload = Some(([6; 24], &[7; 32][..]));
    let first = history.sign(record, payload, &phone).unwrap();
    let cutoff_hash = history.tip(removed).1;
    let excluded = history.sign(record, payload, &phone).unwrap();
    let dependent = history.sign(record, payload, &remaining).unwrap();
    let independent = history.sign(other, payload, &remaining).unwrap();
    let removed_membership = membership
        .propose_revoke(
            vigipastore_pairing::Revoke {
                device: removed,
                cutoff_counter: 1,
                cutoff_hash,
            },
            admin.signing(),
        )
        .unwrap();

    history
        .extend_membership(removed_membership.clone())
        .unwrap();
    assert_eq!(history.tip(removed).0, 2);
    assert_eq!(history.admitted_tip(removed), (1, cutoff_hash));
    assert_eq!(history.heads(&record), &[(removed, 1)]);
    assert_eq!(history.heads(&other), &[(remaining.peer().id, 2)]);
    assert!(!history.eligible((removed, 2)));
    assert!(!history.eligible((remaining.peer().id, 1)));
    assert!(history.has_quarantine());
    assert!(history.sign(record, payload, &phone).is_err());

    let mut fresh = History::new(removed_membership);
    fresh.replay(&first).unwrap();
    fresh.replay(&dependent).unwrap();
    fresh.replay(&independent).unwrap();
    assert_eq!(fresh.heads(&record), history.heads(&record));
    assert_eq!(fresh.heads(&other), history.heads(&other));
    assert_eq!(
        fresh.tip(remaining.peer().id),
        history.tip(remaining.peer().id)
    );
    assert!(fresh.known_hash(removed, 2).is_none());
    history.replay(&excluded).unwrap();
    assert_eq!(history.heads(&record), &[(removed, 1)]);
    // After learning the removal, the remaining device can edit the eligible
    // version of the affected record without depending on its quarantined edit.
    let repair = history.sign(record, payload, &remaining).unwrap();
    fresh.replay(&repair).unwrap();
    assert_eq!(fresh.heads(&record), &[(remaining.peer().id, 3)]);
}

#[test]
fn bootstrap_requires_the_exact_administrator_signed_cutoff() {
    let (admin, phone, _, membership) = setup();
    let mut history = History::new(membership.clone());
    let origin = phone.peer().id;
    let payload = Some(([7; 24], &[9; 32][..]));
    let records = [[21; 16], [22; 16]];
    let first = history.sign(records[0], payload, &phone).unwrap();
    let second = history.sign(records[1], payload, &phone).unwrap();
    let cutoff = history.tip(origin);
    let membership = membership
        .propose_revoke(
            vigipastore_pairing::Revoke {
                device: origin,
                cutoff_counter: cutoff.0,
                cutoff_hash: cutoff.1,
            },
            admin.signing(),
        )
        .unwrap();
    let full = encode_bootstrap(&membership, &HEADER, &WRAPPED, &[&first, &second]).unwrap();
    let package = decode_bootstrap(&full, membership.group()).unwrap();
    assert_eq!(package.rows.len(), 2);
    assert_eq!(package.history.admitted_tip(origin), cutoff);
    let truncated = encode_bootstrap(&membership, &HEADER, &WRAPPED, &[&first]).unwrap();
    assert!(decode_bootstrap(&truncated, membership.group()).is_err());
}
