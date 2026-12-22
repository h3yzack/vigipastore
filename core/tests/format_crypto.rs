use vigipastore_core::{EncryptedRecord, Error, Header, Inventory, KdfParams, LockedVault, Record};

fn vector() -> serde_json::Value {
    serde_json::from_str(include_str!("../../docs/vectors/v2-test-vector.json")).unwrap()
}

fn hex(v: &serde_json::Value, name: &str) -> Vec<u8> {
    let s = v[name].as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn params() -> KdfParams {
    // Published test-only profile; no release default is implied.
    KdfParams {
        memory_kib: 19_456,
        iterations: 2,
        parallelism: 1,
    }
}

fn record() -> Record {
    Record {
        created_at: 1700000000000,
        modified_at: 1700000000123,
        password_date: None,
        login: "person@example.test".into(),
        notes: "private note".into(),
        password: "secret credential".into(),
        tags: vec!["personal".into()],
        title: "Example".into(),
        website: "https://example.test".into(),
    }
}

#[test]
fn published_vector_unlocks_and_authenticates_the_complete_record_set() {
    let v = vector();
    let locked = LockedVault::parse(&hex(&v, "header"), &hex(&v, "wrapped")).unwrap();
    let session = locked.unlock(&hex(&v, "password")).unwrap();
    let row = EncryptedRecord::parse(
        &hex(&v, "record_id"),
        &hex(&v, "record_nonce"),
        &hex(&v, "ciphertext"),
    )
    .unwrap();
    let inventory = Inventory::parse(&hex(&v, "manifest"), &hex(&v, "tag")).unwrap();
    let records = session.open_records(&inventory, &[row]).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].canonical_bytes().unwrap().as_slice(),
        hex(&v, "plaintext")
    );
    assert_eq!(locked.header().as_bytes().as_slice(), hex(&v, "header"));
}

#[test]
fn create_unlock_edit_and_empty_inventory_round_trip() {
    let (locked, session) = LockedVault::create(b"test master password", params()).unwrap();
    let empty = session.authenticate_records(&[]).unwrap();
    assert!(session.open_records(&empty, &[]).unwrap().is_empty());
    let first = session.encrypt_record(&record()).unwrap();
    let edited = session.encrypt_record_with_id(first.id, &record()).unwrap();
    assert_ne!(first.nonce, edited.nonce);
    assert_ne!(first.ciphertext, edited.ciphertext);
    let inventory = session
        .authenticate_records(std::slice::from_ref(&edited))
        .unwrap();
    drop(session);
    let session = locked.unlock(b"test master password").unwrap();
    let opened = session.open_records(&inventory, &[edited]).unwrap();
    assert_eq!(opened[0].password, "secret credential");
    assert_eq!(opened[0].login, "person@example.test");
    assert_eq!(opened[0].notes, "private note");
    assert_eq!(opened[0].tags, ["personal"]);
    assert_eq!(opened[0].website, "https://example.test");
    assert!(!format!("{:?}", opened[0]).contains("secret credential"));
}

#[test]
fn independent_creations_use_fresh_keys_ids_salts_and_nonces() {
    let (a, sa) = LockedVault::create(b"same password", params()).unwrap();
    let (b, sb) = LockedVault::create(b"same password", params()).unwrap();
    assert_ne!(a.header().vault_id(), b.header().vault_id());
    assert_ne!(
        &a.header().as_bytes()[32..48],
        &b.header().as_bytes()[32..48]
    );
    assert_ne!(
        &a.header().as_bytes()[60..84],
        &b.header().as_bytes()[60..84]
    );
    let ra = sa.encrypt_record(&record()).unwrap();
    let rb = sb.encrypt_record_with_id(ra.id, &record()).unwrap();
    let ia = sa.authenticate_records(std::slice::from_ref(&ra)).unwrap();
    assert!(sb.open_records(&ia, &[ra]).is_err());
    assert_ne!(rb.id, sb.encrypt_record(&record()).unwrap().id);
}

#[test]
fn wrong_password_and_modified_envelope_are_indistinguishable() {
    let v = vector();
    let header = hex(&v, "header");
    let wrapped = hex(&v, "wrapped");
    let locked = LockedVault::parse(&header, &wrapped).unwrap();
    assert!(matches!(
        locked.unlock(b"incorrect password"),
        Err(Error::UnlockFailed)
    ));
    for offset in [0, 16, 47] {
        let mut bad = wrapped.clone();
        bad[offset] ^= 1;
        assert!(matches!(
            LockedVault::parse(&header, &bad)
                .unwrap()
                .unlock(&hex(&v, "password")),
            Err(Error::UnlockFailed)
        ));
    }
    for offset in [16, 32, 60, 83] {
        let mut bad = header.clone();
        bad[offset] ^= 1;
        assert!(matches!(
            LockedVault::parse(&bad, &wrapped)
                .unwrap()
                .unlock(&hex(&v, "password")),
            Err(Error::UnlockFailed)
        ));
    }
}

#[test]
fn malformed_headers_and_excessive_kdf_requests_are_rejected_before_unlock() {
    let v = vector();
    let header = hex(&v, "header");
    let wrapped = hex(&v, "wrapped");
    for len in 0..96 {
        assert!(matches!(
            Header::parse(&header[..len]),
            Err(Error::InvalidFormat)
        ));
    }
    let mut extra = header.clone();
    extra.push(0);
    assert!(Header::parse(&extra).is_err());
    for len in 0..48 {
        assert!(LockedVault::parse(&header, &wrapped[..len]).is_err());
    }
    let mut extra = wrapped.clone();
    extra.push(0);
    assert!(LockedVault::parse(&header, &extra).is_err());
    for offset in [8, 10, 12, 14] {
        let mut bad = header.clone();
        bad[offset + 1] = 3;
        assert!(matches!(Header::parse(&bad), Err(Error::UnsupportedFormat)));
    }
    for offset in [0, 84, 95] {
        let mut bad = header.clone();
        bad[offset] ^= 1;
        assert!(matches!(Header::parse(&bad), Err(Error::InvalidFormat)));
    }
    for (offset, values) in [
        (48, vec![0u32, 19455, 262145, u32::MAX]),
        (52, vec![0, 1, 11, u32::MAX]),
        (56, vec![0, 5, u32::MAX]),
    ] {
        for value in values {
            let mut bad = header.clone();
            bad[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
            assert!(matches!(Header::parse(&bad), Err(Error::ResourceLimit)));
        }
    }
    for p in [
        KdfParams {
            memory_kib: 19456,
            iterations: 2,
            parallelism: 1,
        },
        KdfParams {
            memory_kib: 262144,
            iterations: 10,
            parallelism: 4,
        },
    ] {
        assert!(p.validate().is_ok());
    }
}

#[test]
fn passwords_are_bounded_and_not_normalized() {
    for password in [vec![], vec![b'a'; 1025], vec![0xff]] {
        assert!(matches!(
            LockedVault::create(&password, params()),
            Err(Error::InvalidFormat | Error::ResourceLimit)
        ));
    }
    let password = "é".repeat(512);
    let (locked, _) = LockedVault::create(password.as_bytes(), params()).unwrap();
    assert!(locked.unlock(password.as_bytes()).is_ok());
    assert!(matches!(
        locked.unlock("e\u{301}".repeat(512).as_bytes()),
        Err(Error::ResourceLimit)
    ));
    let (locked, _) = LockedVault::create("é".as_bytes(), params()).unwrap();
    assert!(matches!(
        locked.unlock("e\u{301}".as_bytes()),
        Err(Error::UnlockFailed)
    ));
}

#[test]
fn inventory_rejects_missing_added_replaced_modified_and_reordered_rows() {
    let (_, session) = LockedVault::create(b"test password", params()).unwrap();
    let mut rows = vec![
        session.encrypt_record(&record()).unwrap(),
        session.encrypt_record(&record()).unwrap(),
    ];
    rows.sort_by_key(|r| r.id);
    let inv = session.authenticate_records(&rows).unwrap();
    assert!(session.open_records(&inv, &rows).is_ok());
    assert!(matches!(
        session.open_records(&inv, &rows[..1]),
        Err(Error::IntegrityFailed)
    ));
    let ids: Vec<_> = rows.iter().map(|r| r.id).collect();
    let extra = session.encrypt_record(&record()).unwrap();
    rows.push(extra);
    rows.sort_by_key(|r| r.id);
    assert!(matches!(
        session.open_records(&inv, &rows),
        Err(Error::IntegrityFailed)
    ));
    rows.retain(|r| ids.contains(&r.id));
    rows.reverse();
    assert!(matches!(
        session.open_records(&inv, &rows),
        Err(Error::InvalidFormat)
    ));
    rows.reverse();
    let mut changed = rows.clone();
    changed[0].ciphertext[0] ^= 1;
    assert!(matches!(
        session.open_records(&inv, &changed),
        Err(Error::IntegrityFailed)
    ));
    let mut changed = rows.clone();
    changed[0].nonce[0] ^= 1;
    assert!(matches!(
        session.open_records(&inv, &changed),
        Err(Error::IntegrityFailed)
    ));
    let mut changed = rows.clone();
    changed[0] = session
        .encrypt_record_with_id(rows[0].id, &record())
        .unwrap();
    assert!(matches!(
        session.open_records(&inv, &changed),
        Err(Error::IntegrityFailed)
    ));
    // Even an authenticated inventory must not allow partial plaintext on a bad record tag.
    let mut changed = rows.clone();
    changed[1].ciphertext[0] ^= 1;
    let changed_inv = session.authenticate_records(&changed).unwrap();
    assert!(matches!(
        session.open_records(&changed_inv, &changed),
        Err(Error::IntegrityFailed)
    ));
    let duplicate = vec![rows[0].clone(), rows[0].clone()];
    assert!(matches!(
        session.authenticate_records(&duplicate),
        Err(Error::InvalidFormat)
    ));
}

#[test]
fn inventory_and_row_parsers_bound_lengths_counts_and_ordering() {
    let v = vector();
    let manifest = hex(&v, "manifest");
    let tag = hex(&v, "tag");
    for len in 0..manifest.len() {
        assert!(Inventory::parse(&manifest[..len], &tag).is_err());
    }
    let mut bad = manifest.clone();
    bad.push(0);
    assert!(Inventory::parse(&bad, &tag).is_err());
    let mut bad = manifest.clone();
    bad[24..28].copy_from_slice(&100001u32.to_be_bytes());
    assert!(matches!(
        Inventory::parse(&bad, &tag),
        Err(Error::ResourceLimit)
    ));
    let mut bad = manifest.clone();
    bad[0] ^= 1;
    assert!(Inventory::parse(&bad, &tag).is_err());
    assert!(Inventory::parse(&manifest, &tag[..31]).is_err());
    let mut bad = manifest.clone();
    bad[24..28].copy_from_slice(&2u32.to_be_bytes());
    bad.extend_from_slice(&manifest[28..]);
    assert!(matches!(
        Inventory::parse(&bad, &tag),
        Err(Error::InvalidFormat)
    ));
    for len in [0, 15, 1048593] {
        assert!(EncryptedRecord::parse(&[0; 16], &[0; 24], &vec![0; len]).is_err());
    }
    assert!(EncryptedRecord::parse(&[0; 15], &[0; 24], &[0; 16]).is_err());
    assert!(EncryptedRecord::parse(&[0; 16], &[0; 23], &[0; 16]).is_err());
}

#[test]
fn canonical_json_preserves_unicode_controls_and_tag_order() {
    let input=b"{\"created_at\":1700000000000,\"login\":\"\",\"modified_at\":1700000000123,\"notes\":\"\\u0000\\b\\t\\n\\f\\r\\\"\\\\/\",\"password\":\"\",\"tags\":[\"z\",\"a\"],\"title\":\"Example\",\"website\":\"\"}";
    assert_eq!(
        Record::parse(input)
            .unwrap()
            .canonical_bytes()
            .unwrap()
            .as_slice(),
        input
    );
    let input="{\"created_at\":1700000000000,\"login\":\"\",\"modified_at\":1700000000123,\"notes\":\"e\u{301} é 雪 😀\u{2028}\",\"password\":\"\",\"tags\":[],\"title\":\"é\",\"website\":\"\"}";
    assert_eq!(
        Record::parse(input.as_bytes())
            .unwrap()
            .canonical_bytes()
            .unwrap()
            .as_slice(),
        input.as_bytes()
    );
    let mut r = record();
    r.tags = vec!["x".into(); 128];
    assert!(r.canonical_bytes().is_ok());
    r.tags.push("x".into());
    assert!(matches!(r.canonical_bytes(), Err(Error::ResourceLimit)));
}

#[test]
fn malformed_noncanonical_duplicate_or_oversized_json_is_rejected() {
    let v = vector();
    let good = String::from_utf8(hex(&v, "plaintext")).unwrap();
    for bad in [
        format!(" {good}"),
        format!("{good}\n"),
        good.replace("\"title\":\"Example\"", "\"title\":\"\""),
        good.replace("\"title\":\"Example\"", "\"title\":3"),
        good.replace("\"tags\":[]", "\"tags\":[3]"),
        good.replace("\"tags\":[]", "\"tags\":[[]]"),
        good.replace("\"login\":\"\",", ""),
        good.replace("\"login\":\"\",", "\"login\":\"\",\"login\":\"\","),
        good.replace("\"login\":\"\",", "\"unknown\":\"\",\"login\":\"\","),
        good.replace("Example", r"\u0045xample"),
        good.replace("Example", r"\ud800"),
        good.replace("Example", r"\udc00"),
        format!("{good}{good}"),
    ] {
        assert!(
            matches!(Record::parse(bad.as_bytes()), Err(Error::InvalidFormat)),
            "accepted {bad}"
        );
    }
    assert!(Record::parse(&[0xff]).is_err());
    assert!(matches!(
        Record::parse(&vec![b' '; 1048577]),
        Err(Error::ResourceLimit)
    ));
    let mut r = record();
    r.notes = "x".repeat(1048576);
    assert!(matches!(r.canonical_bytes(), Err(Error::ResourceLimit)));
    r.notes = "\0".repeat(200000); // Escaping expands bytes beyond the limit.
    assert!(matches!(r.canonical_bytes(), Err(Error::ResourceLimit)));
}

#[test]
fn maximum_plaintext_size_round_trips_and_one_extra_byte_is_rejected() {
    let mut r = record();
    r.notes.clear();
    let overhead = r.canonical_bytes().unwrap().len();
    r.notes = "x".repeat(1_048_576 - overhead);
    let bytes = r.canonical_bytes().unwrap();
    assert_eq!(bytes.len(), 1_048_576);
    assert_eq!(
        Record::parse(&bytes).unwrap().notes.len(),
        1_048_576 - overhead
    );
    r.notes.push('x');
    assert!(matches!(r.canonical_bytes(), Err(Error::ResourceLimit)));
}

#[test]
fn authenticated_wrong_record_id_and_altered_inventory_fail_integrity_checks() {
    let v = vector();
    let locked = LockedVault::parse(&hex(&v, "header"), &hex(&v, "wrapped")).unwrap();
    let session = locked.unlock(&hex(&v, "password")).unwrap();
    let mut row = EncryptedRecord::parse(
        &hex(&v, "record_id"),
        &hex(&v, "record_nonce"),
        &hex(&v, "ciphertext"),
    )
    .unwrap();
    let mut bad_tag = hex(&v, "tag");
    bad_tag[0] ^= 1;
    let inv = Inventory::parse(&hex(&v, "manifest"), &bad_tag).unwrap();
    assert!(matches!(
        session.open_records(&inv, std::slice::from_ref(&row)),
        Err(Error::IntegrityFailed)
    ));
    let mut manifest = hex(&v, "manifest");
    manifest[8] ^= 1;
    let inv = Inventory::parse(&manifest, &hex(&v, "tag")).unwrap();
    assert!(matches!(
        session.open_records(&inv, std::slice::from_ref(&row)),
        Err(Error::IntegrityFailed)
    ));
    row.id[0] ^= 1;
    let rows = [row];
    let inv = session.authenticate_records(&rows).unwrap();
    assert!(matches!(
        session.open_records(&inv, &rows),
        Err(Error::IntegrityFailed)
    ));
}

#[test]
fn record_count_and_aggregate_backup_capacity_are_enforced_before_authentication() {
    let (_, session) = LockedVault::create(b"test password", params()).unwrap();
    let row = EncryptedRecord {
        id: [0; 16],
        nonce: [0; 24],
        ciphertext: vec![0; 16],
    };
    let rows = vec![row; 100_001];
    assert!(matches!(
        session.authenticate_records(&rows),
        Err(Error::ResourceLimit)
    ));
    drop(rows);
    // 256 maximum-length ciphertexts exceed the complete 256 MiB backup cap,
    // even though every individual row is within its own length bound.
    let rows: Vec<_> = (0u32..256)
        .map(|n| {
            let mut id = [0; 16];
            id[12..].copy_from_slice(&n.to_be_bytes());
            EncryptedRecord {
                id,
                nonce: [0; 24],
                ciphertext: vec![0; 1_048_592],
            }
        })
        .collect();
    assert!(matches!(
        session.authenticate_records(&rows),
        Err(Error::ResourceLimit)
    ));
}
