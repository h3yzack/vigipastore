//! Reference checks only; this crate is not the production vault implementation.
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

fn bytes(v: &serde_json::Value, name: &str) -> Vec<u8> {
    let s = v[name].as_str().unwrap();
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn key(vault_key: &[u8], id: &[u8], label: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(Some(id), vault_key)
        .expand(label, &mut out)
        .unwrap();
    out
}
fn seal(key: &[u8], nonce: &[u8], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new_from_slice(key)
        .unwrap()
        .encrypt(nonce.into(), Payload { msg: plain, aad })
        .unwrap()
}

#[test]
fn complete_fixture_matches_rust_crypto() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../v2-test-vector.json")).unwrap();
    let get = |name| bytes(&v, name);
    let mut header = b"VPGVLT02".to_vec();
    for version in [2u16, 1, 1, 1] {
        header.extend_from_slice(&version.to_be_bytes());
    }
    header.extend(get("vault_id"));
    header.extend(get("salt"));
    for n in [19456u32, 2, 1] {
        header.extend_from_slice(&n.to_be_bytes());
    }
    header.extend(get("wrap_nonce"));
    header.extend_from_slice(&[0u8; 12]);
    assert_eq!(header, get("header"));
    let mut wrapping = [0u8; 32];
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(19456, 2, 1, Some(32)).unwrap(),
    )
    .hash_password_into(&get("password"), &get("salt"), &mut wrapping)
    .unwrap();
    assert_eq!(wrapping.as_slice(), get("wrap_key"));
    let vault_key = get("vault_key");
    let id = get("vault_id");
    let wrapped = seal(&wrapping, &get("wrap_nonce"), &header, &vault_key);
    assert_eq!(wrapped, get("wrapped"));
    let record_key = key(&vault_key, &id, b"vigipastore/v2/records");
    let inventory_key = key(&vault_key, &id, b"vigipastore/v2/inventory");
    let backup_key = key(&vault_key, &id, b"vigipastore/v2/backup");
    assert_eq!(record_key.as_slice(), get("record_key"));
    assert_eq!(inventory_key.as_slice(), get("inventory_key"));
    assert_eq!(backup_key.as_slice(), get("backup_key"));
    let mut aad = b"VPGREC02".to_vec();
    aad.extend(&id);
    aad.extend(get("record_id"));
    aad.extend_from_slice(&2u16.to_be_bytes());
    assert_eq!(aad, get("record_aad"));
    let payload = serde_json::json!({"created_at":1700000000000u64,"modified_at":1700000000123u64,"login":"", "notes":"", "password":"", "tags":[], "title":"Example", "website":""});
    let plain = serde_json::to_vec(&payload).unwrap();
    assert_eq!(plain, get("plaintext"));
    let record = seal(&record_key, &get("record_nonce"), &aad, &plain);
    assert_eq!(record, get("ciphertext"));
    let mut entry = get("record_id");
    entry.extend(get("record_nonce"));
    entry.extend_from_slice(&(record.len() as u32).to_be_bytes());
    entry.extend(&record);
    let mut manifest = b"VPGMAN02".to_vec();
    manifest.extend(&id);
    manifest.extend_from_slice(&1u32.to_be_bytes());
    manifest.extend(get("record_id"));
    manifest.extend_from_slice(&Sha256::digest(&entry));
    assert_eq!(manifest, get("manifest"));
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&inventory_key).unwrap();
    mac.update(&manifest);
    let tag = mac.finalize().into_bytes();
    assert_eq!(tag.as_slice(), get("tag"));
    let mut snapshot = b"VPGSNP02".to_vec();
    snapshot.extend_from_slice(&(manifest.len() as u32).to_be_bytes());
    snapshot.extend(&manifest);
    snapshot.extend_from_slice(&tag);
    snapshot.extend_from_slice(&1u32.to_be_bytes());
    snapshot.extend(&entry);
    assert_eq!(snapshot, get("snapshot"));
    let mut prefix = b"VPGBKP02".to_vec();
    prefix.extend_from_slice(&(header.len() as u32).to_be_bytes());
    prefix.extend(&header);
    prefix.extend_from_slice(&(wrapped.len() as u32).to_be_bytes());
    prefix.extend(&wrapped);
    prefix.extend(get("backup_nonce"));
    prefix.extend_from_slice(&((snapshot.len() + 16) as u64).to_be_bytes());
    assert_eq!(prefix, get("backup_prefix"));
    let mut backup = prefix.clone();
    backup.extend(seal(&backup_key, &get("backup_nonce"), &prefix, &snapshot));
    assert_eq!(backup, get("backup"));
    // Metadata authentication failure must reject the whole plaintext.
    aad[0] ^= 1;
    assert!(XChaCha20Poly1305::new_from_slice(&record_key)
        .unwrap()
        .decrypt(
            get("record_nonce").as_slice().into(),
            Payload {
                msg: &record,
                aad: &aad
            }
        )
        .is_err());
    wrapping.zeroize();
    assert_eq!(wrapping, [0; 32]);
}

#[test]
fn native_dependencies_work_on_host() {
    let mut random = [0u8; 32];
    getrandom::getrandom(&mut random).unwrap();
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    assert!(
        rusqlite::version_number() >= 3_054_000,
        "bundled SQLite must include the WAL disclosure fix"
    );
    db.set_limit(
        rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH,
        8 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(
        db.limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH)
            .unwrap(),
        8 * 1024 * 1024
    );
    db.busy_timeout(std::time::Duration::from_secs(1)).unwrap();
    db.progress_handler(1000, Some(|| false)).unwrap();
    db.pragma_update(None, "trusted_schema", false).unwrap();
    let trusted: i64 = db
        .query_row("PRAGMA trusted_schema", [], |r| r.get(0))
        .unwrap();
    assert_eq!(trusted, 0);
    db.execute("CREATE TABLE check_blob (value BLOB NOT NULL)", [])
        .unwrap();
    db.execute("INSERT INTO check_blob VALUES (?1)", [&random[..]])
        .unwrap();
    let stored: Vec<u8> = db
        .query_row("SELECT value FROM check_blob", [], |r| r.get(0))
        .unwrap();
    assert_eq!(stored.as_slice(), random);
    random.zeroize();
    assert_eq!(random, [0; 32]);
}
