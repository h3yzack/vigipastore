use crate::format::validate_ciphertext;
use crate::{EncryptedRecord, Error, Header, Inventory, KdfParams, Record, Result};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{aead::AeadInPlace, KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use zeroize::Zeroizing;

static KDF_GATE: Mutex<()> = Mutex::new(());

#[derive(Clone)]
pub struct LockedVault {
    header: Header,
    wrapped_key: [u8; 48],
}

impl LockedVault {
    pub fn parse(header: &[u8], wrapped_key: &[u8]) -> Result<Self> {
        let header = Header::parse(header)?;
        let wrapped_key = wrapped_key.try_into().map_err(|_| Error::InvalidFormat)?;
        Ok(Self {
            header,
            wrapped_key,
        })
    }

    /// Create an in-memory header, key envelope and unlocked session. The caller
    /// must supply a measured creation profile and persist an empty inventory
    /// together with the header in issue #3's storage transaction.
    pub fn create(password: &[u8], params: KdfParams) -> Result<(Self, UnlockedVault)> {
        Self::create_with_entropy(password, params, |output| {
            getrandom::getrandom(output).map_err(|_| Error::EntropyFailed)
        })
    }

    fn create_with_entropy(
        password: &[u8],
        params: KdfParams,
        mut random: impl FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<(Self, UnlockedVault)> {
        validate_password(password)?;
        params.validate()?;
        let mut bytes = [0u8; 96];
        bytes[..8].copy_from_slice(b"VPGVLT02");
        bytes[9] = 2;
        for offset in [10, 12, 14] {
            bytes[offset + 1] = 1;
        }
        random(&mut bytes[16..32])?;
        random(&mut bytes[32..48])?;
        bytes[48..52].copy_from_slice(&params.memory_kib.to_be_bytes());
        bytes[52..56].copy_from_slice(&params.iterations.to_be_bytes());
        bytes[56..60].copy_from_slice(&params.parallelism.to_be_bytes());
        random(&mut bytes[60..84])?;
        let header = Header::parse(&bytes)?;
        let mut vault_key = Zeroizing::new([0u8; 32]);
        random(vault_key.as_mut())?;
        let wrapped_key = Self::wrap_key(password, &header, &vault_key)?;
        let session = UnlockedVault::from_key(header.vault_id(), vault_key)?;
        Ok((
            Self {
                header,
                wrapped_key,
            },
            session,
        ))
    }

    fn wrap_key(password: &[u8], header: &Header, vault_key: &[u8; 32]) -> Result<[u8; 48]> {
        let wrapping_key = derive_password(password, header)?;
        let bytes = header.as_bytes();
        let mut wrapped = Zeroizing::new(Vec::new());
        wrapped
            .try_reserve_exact(48)
            .map_err(|_| Error::ResourceLimit)?;
        wrapped.extend_from_slice(vault_key);
        let cipher = XChaCha20Poly1305::new_from_slice(wrapping_key.as_ref())
            .map_err(|_| Error::InvalidFormat)?;
        cipher
            .encrypt_in_place(XNonce::from_slice(&bytes[60..84]), bytes, &mut *wrapped)
            .map_err(|_| Error::InvalidFormat)?;
        wrapped
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidFormat)
    }

    pub fn header(&self) -> &Header {
        &self.header
    }
    pub fn wrapped_key(&self) -> &[u8; 48] {
        &self.wrapped_key
    }

    /// Blocking CPU work: platform adapters must call this off their UI thread.
    /// At most one derivation runs per process. Password bytes are borrowed and
    /// must be wiped by their owner; no password or fast verifier is retained.
    pub fn unlock(&self, password: &[u8]) -> Result<UnlockedVault> {
        UnlockedVault::from_key(self.header.vault_id(), self.unwrap_key(password)?)
    }

    pub(crate) fn device_unlock_binding(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"VigiPastore device unlock v1")
            .chain_update(self.header.as_bytes())
            .chain_update(self.wrapped_key)
            .finalize()
            .into()
    }

    pub(crate) fn verify_device_unlock_credential(
        &self,
        password: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>> {
        let credential = derive_password(password, &self.header)?;
        self.unwrap_with_credential(&credential)?;
        Ok(credential)
    }

    pub(crate) fn unlock_with_device_credential(
        &self,
        binding: &[u8; 32],
        credential: &[u8; 32],
    ) -> Result<UnlockedVault> {
        if self.device_unlock_binding() != *binding {
            return Err(Error::UnlockFailed);
        }
        UnlockedVault::from_key(
            self.header.vault_id(),
            self.unwrap_with_credential(credential)?,
        )
    }

    fn unwrap_key(&self, password: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let wrapping_key = derive_password(password, &self.header)?;
        self.unwrap_with_credential(&wrapping_key)
    }

    fn unwrap_with_credential(&self, wrapping_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(48)
            .map_err(|_| Error::ResourceLimit)?;
        bytes.extend_from_slice(&self.wrapped_key);
        let cipher = XChaCha20Poly1305::new_from_slice(wrapping_key.as_ref())
            .map_err(|_| Error::InvalidFormat)?;
        cipher
            .decrypt_in_place(
                XNonce::from_slice(&self.header.as_bytes()[60..84]),
                self.header.as_bytes(),
                &mut *bytes,
            )
            .map_err(|_| Error::UnlockFailed)?;
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&bytes);
        Ok(key)
    }

    pub(crate) fn rewrap(&self, current_password: &[u8], new_password: &[u8]) -> Result<Self> {
        validate_password(new_password)?;
        if current_password == new_password {
            return Err(Error::InvalidFormat);
        }
        let key = self.unwrap_key(current_password)?;
        let mut bytes = *self.header.as_bytes();
        getrandom::getrandom(&mut bytes[32..48]).map_err(|_| Error::EntropyFailed)?;
        getrandom::getrandom(&mut bytes[60..84]).map_err(|_| Error::EntropyFailed)?;
        let header = Header::parse(&bytes)?;
        let wrapped_key = Self::wrap_key(new_password, &header, &key)?;
        Ok(Self {
            header,
            wrapped_key,
        })
    }
}

fn validate_password(password: &[u8]) -> Result<()> {
    if password.len() > 1024 {
        return Err(Error::ResourceLimit);
    }
    if password.is_empty() || std::str::from_utf8(password).is_err() {
        return Err(Error::InvalidFormat);
    }
    Ok(())
}

fn derive_password(password: &[u8], header: &Header) -> Result<Zeroizing<[u8; 32]>> {
    validate_password(password)?;
    let params = header.params();
    params.validate()?;
    let params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|_| Error::InvalidFormat)?;
    let _guard = KDF_GATE.lock().map_err(|_| Error::Busy)?;
    // The library's convenience API allocates infallibly and leaves its working
    // memory to the allocator. Supply fallibly allocated, wiping memory instead.
    let mut blocks = Zeroizing::new(Vec::<Block>::new());
    blocks
        .try_reserve_exact(params.block_count())
        .map_err(|_| Error::ResourceLimit)?;
    blocks.resize(params.block_count(), Block::new());
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(
            password,
            &header.as_bytes()[32..48],
            key.as_mut(),
            blocks.as_mut_slice(),
        )
        .map_err(|_| Error::ResourceLimit)?;
    Ok(key)
}

pub struct UnlockedVault {
    vault_id: [u8; 16],
    record_key: Zeroizing<[u8; 32]>,
    inventory_key: Zeroizing<[u8; 32]>,
    backup_key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnlockedVault([REDACTED])")
    }
}

impl UnlockedVault {
    fn from_key(vault_id: [u8; 16], key: Zeroizing<[u8; 32]>) -> Result<Self> {
        let record_key = expand_key(&vault_id, &key, b"vigipastore/v2/records")?;
        let inventory_key = expand_key(&vault_id, &key, b"vigipastore/v2/inventory")?;
        let backup_key = expand_key(&vault_id, &key, b"vigipastore/v2/backup")?;
        // Discard the vault key; retain only independent derived domains.
        Ok(Self {
            vault_id,
            record_key,
            inventory_key,
            backup_key,
        })
    }

    pub(crate) fn backup_cipher(
        &self,
        prefix: &[u8; 192],
        bytes: &mut Vec<u8>,
        encrypt: bool,
    ) -> Result<()> {
        let cipher = XChaCha20Poly1305::new_from_slice(self.backup_key.as_ref())
            .map_err(|_| Error::InvalidFormat)?;
        let nonce = XNonce::from_slice(&prefix[160..184]);
        if encrypt {
            cipher
                .encrypt_in_place(nonce, prefix, bytes)
                .map_err(|_| Error::IntegrityFailed)
        } else {
            cipher
                .decrypt_in_place(nonce, prefix, bytes)
                .map_err(|_| Error::IntegrityFailed)
        }
    }

    pub fn encrypt_record(&self, record: &Record) -> Result<EncryptedRecord> {
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).map_err(|_| Error::EntropyFailed)?;
        self.encrypt_record_with_id(id, record)
    }

    pub fn encrypt_record_with_id(&self, id: [u8; 16], record: &Record) -> Result<EncryptedRecord> {
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).map_err(|_| Error::EntropyFailed)?;
        self.seal_record(id, nonce, record)
    }

    fn seal_record(
        &self,
        id: [u8; 16],
        nonce: [u8; 24],
        record: &Record,
    ) -> Result<EncryptedRecord> {
        let mut bytes = record.canonical_bytes()?;
        bytes
            .try_reserve_exact(16)
            .map_err(|_| Error::ResourceLimit)?;
        let cipher = XChaCha20Poly1305::new_from_slice(self.record_key.as_ref())
            .map_err(|_| Error::InvalidFormat)?;
        cipher
            .encrypt_in_place(
                XNonce::from_slice(&nonce),
                &self.record_aad(&id),
                &mut *bytes,
            )
            .map_err(|_| Error::InvalidFormat)?;
        Ok(EncryptedRecord {
            id,
            nonce,
            ciphertext: std::mem::take(&mut *bytes),
        })
    }

    pub fn authenticate_records(&self, records: &[EncryptedRecord]) -> Result<Inventory> {
        self.authenticate_records_checked(records, &mut || Ok(()))
    }

    pub(crate) fn authenticate_records_checked(
        &self,
        records: &[EncryptedRecord],
        check: &mut impl FnMut() -> Result<()>,
    ) -> Result<Inventory> {
        self.authenticate_rows_checked(records.iter().map(EncryptedRecord::as_row), check)
    }

    pub(crate) fn authenticate_rows_checked<'a>(
        &self,
        rows: impl ExactSizeIterator<Item = crate::format::EncryptedRow<'a>>,
        check: &mut impl FnMut() -> Result<()>,
    ) -> Result<Inventory> {
        let manifest = crate::format::manifest_rows_checked(&self.vault_id, rows, check)?;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.inventory_key.as_ref())
            .map_err(|_| Error::InvalidFormat)?;
        mac.update(&manifest);
        Ok(Inventory {
            manifest,
            tag: mac.finalize().into_bytes().into(),
        })
    }

    fn bootstrap_mac(&self, inventory: &Inventory, digest: &[u8; 32]) -> Hmac<Sha256> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.inventory_key.as_ref())
            .expect("fixed length HMAC key");
        mac.update(b"VigiPastore bootstrap storage authentication v1");
        mac.update(inventory.tag());
        mac.update(digest);
        mac
    }

    pub(crate) fn seal_bootstrap(&self, inventory: &Inventory, digest: &[u8; 32]) -> [u8; 32] {
        self.bootstrap_mac(inventory, digest)
            .finalize()
            .into_bytes()
            .into()
    }

    pub(crate) fn seal_receipt(
        &self,
        origin: &[u8; 16],
        peer: &[u8; 16],
        counter: u64,
        hash: &[u8; 32],
        last_success: u64,
    ) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.inventory_key.as_ref())
            .expect("fixed length HMAC key");
        mac.update(b"VigiPastore peer sync receipt v1");
        mac.update(origin);
        mac.update(peer);
        mac.update(&counter.to_be_bytes());
        mac.update(hash);
        mac.update(&last_success.to_be_bytes());
        mac.finalize().into_bytes().into()
    }

    pub(crate) fn archived_import_id(&self, archive: &[u8; 32], head: &[u8; 32]) -> [u8; 16] {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.inventory_key.as_ref())
            .expect("fixed length HMAC key");
        mac.update(b"VigiPastore archive import identity v1");
        mac.update(archive);
        mac.update(head);
        mac.finalize().into_bytes()[..16]
            .try_into()
            .expect("fixed length ID")
    }

    pub(crate) fn verify_bootstrap(&self, snapshot: &crate::storage::Snapshot) -> Result<()> {
        if let Some((digest, tag)) = &snapshot.bootstrap {
            self.bootstrap_mac(&snapshot.inventory, digest)
                .verify_slice(tag)
                .map_err(|_| Error::IntegrityFailed)?;
        }
        Ok(())
    }

    /// Verify the inventory and every record before returning any plaintext.
    /// Rows must be sorted by unsigned record ID; duplicate IDs are rejected.
    pub fn open_records(
        &self,
        inventory: &Inventory,
        records: &[EncryptedRecord],
    ) -> Result<Vec<Record>> {
        self.open_records_checked(inventory, records, &mut || Ok(()))
    }

    pub(crate) fn open_records_checked(
        &self,
        inventory: &Inventory,
        records: &[EncryptedRecord],
        check: &mut impl FnMut() -> Result<()>,
    ) -> Result<Vec<Record>> {
        self.verify_inventory(inventory, records, check)?;
        let mut output = Vec::new();
        output
            .try_reserve_exact(records.len())
            .map_err(|_| Error::ResourceLimit)?;
        for row in records {
            check()?;
            output.push(self.open_row(row.as_row())?);
        }
        Ok(output)
    }

    pub(crate) fn verify_records_checked(
        &self,
        inventory: &Inventory,
        records: &[EncryptedRecord],
        check: &mut impl FnMut() -> Result<()>,
    ) -> Result<()> {
        self.verify_inventory(inventory, records, check)?;
        for row in records {
            check()?;
            self.open_row(row.as_row())?;
        }
        Ok(())
    }

    pub(crate) fn verify_inventory(
        &self,
        inventory: &Inventory,
        records: &[EncryptedRecord],
        check: &mut impl FnMut() -> Result<()>,
    ) -> Result<()> {
        check()?;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.inventory_key.as_ref())
            .map_err(|_| Error::InvalidFormat)?;
        mac.update(&inventory.manifest);
        mac.verify_slice(&inventory.tag)
            .map_err(|_| Error::IntegrityFailed)?;
        if crate::format::manifest_checked(&self.vault_id, records, check)? != inventory.manifest {
            return Err(Error::IntegrityFailed);
        }
        Ok(())
    }

    pub(crate) fn open_row(
        &self,
        (id, nonce, ciphertext): crate::format::EncryptedRow<'_>,
    ) -> Result<Record> {
        validate_ciphertext(ciphertext.len())?;
        let mut plaintext = Zeroizing::new(Vec::new());
        plaintext
            .try_reserve_exact(ciphertext.len())
            .map_err(|_| Error::ResourceLimit)?;
        plaintext.extend_from_slice(ciphertext);
        let cipher = XChaCha20Poly1305::new_from_slice(self.record_key.as_ref())
            .map_err(|_| Error::InvalidFormat)?;
        cipher
            .decrypt_in_place(
                XNonce::from_slice(nonce),
                &self.record_aad(id),
                &mut *plaintext,
            )
            .map_err(|_| Error::IntegrityFailed)?;
        Record::parse(&plaintext)
    }

    fn record_aad(&self, id: &[u8; 16]) -> [u8; 42] {
        let mut bytes = [0u8; 42];
        bytes[..8].copy_from_slice(b"VPGREC02");
        bytes[8..24].copy_from_slice(&self.vault_id);
        bytes[24..40].copy_from_slice(id);
        bytes[40..42].copy_from_slice(&2u16.to_be_bytes());
        bytes
    }
}

fn expand_key(vault_id: &[u8; 16], key: &[u8; 32], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut output = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(vault_id), key)
        .expand(info, output.as_mut())
        .map_err(|_| Error::InvalidFormat)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn production_creation_and_encryption_reproduce_independent_fixture() {
        let v = vector();
        // Entropy injection is private; no fixed nonce/key API is exported.
        let inputs = [
            hex(&v, "vault_id"),
            hex(&v, "salt"),
            hex(&v, "wrap_nonce"),
            hex(&v, "vault_key"),
        ];
        let mut source = inputs.iter();
        let (locked, session) = LockedVault::create_with_entropy(
            &hex(&v, "password"),
            KdfParams {
                memory_kib: 19456,
                iterations: 2,
                parallelism: 1,
            },
            |output| {
                output.copy_from_slice(source.next().unwrap());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(locked.header().as_bytes().as_slice(), hex(&v, "header"));
        assert_eq!(locked.wrapped_key().as_slice(), hex(&v, "wrapped"));
        assert_eq!(
            derive_password(&hex(&v, "password"), locked.header())
                .unwrap()
                .as_slice(),
            hex(&v, "wrap_key")
        );
        assert_eq!(session.record_key.as_slice(), hex(&v, "record_key"));
        assert_eq!(session.inventory_key.as_slice(), hex(&v, "inventory_key"));
        let id = hex(&v, "record_id").try_into().unwrap();
        assert_eq!(session.record_aad(&id).as_slice(), hex(&v, "record_aad"));
        let row = session
            .seal_record(
                id,
                hex(&v, "record_nonce").try_into().unwrap(),
                &Record::parse(&hex(&v, "plaintext")).unwrap(),
            )
            .unwrap();
        assert_eq!(row.ciphertext, hex(&v, "ciphertext"));
        let inventory = session.authenticate_records(&[row]).unwrap();
        assert_eq!(inventory.manifest(), hex(&v, "manifest"));
        assert_eq!(inventory.tag().as_slice(), hex(&v, "tag"));
    }

    #[test]
    fn hkdf_matches_rfc5869_appendix_a1() {
        let salt: Vec<u8> = (0..13).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let mut okm = [0u8; 42];
        Hkdf::<Sha256>::new(Some(&salt), &[0x0b; 22])
            .expand(&info, &mut okm)
            .unwrap();
        let expected =
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
        let v = serde_json::json!({"okm":expected});
        assert_eq!(okm.as_slice(), hex(&v, "okm"));
    }

    #[test]
    fn entropy_failure_at_each_creation_stage_returns_no_vault() {
        for failure in 0..4 {
            let mut call = 0;
            let result = LockedVault::create_with_entropy(
                b"test password",
                KdfParams {
                    memory_kib: 19456,
                    iterations: 2,
                    parallelism: 1,
                },
                |output| {
                    if call == failure {
                        return Err(Error::EntropyFailed);
                    }
                    call += 1;
                    output.fill(17);
                    Ok(())
                },
            );
            assert!(matches!(result, Err(Error::EntropyFailed)));
        }
    }

    #[test]
    fn authenticated_noncanonical_plaintext_is_rejected_without_partial_records() {
        let v = vector();
        let locked = LockedVault::parse(&hex(&v, "header"), &hex(&v, "wrapped")).unwrap();
        let session = locked.unlock(&hex(&v, "password")).unwrap();
        let id = hex(&v, "record_id").try_into().unwrap();
        let nonce: [u8; 24] = hex(&v, "record_nonce").try_into().unwrap();
        let mut plaintext = hex(&v, "plaintext");
        plaintext.push(b' ');
        XChaCha20Poly1305::new_from_slice(session.record_key.as_ref())
            .unwrap()
            .encrypt_in_place(
                XNonce::from_slice(&nonce),
                &session.record_aad(&id),
                &mut plaintext,
            )
            .unwrap();
        let rows = [EncryptedRecord {
            id,
            nonce,
            ciphertext: plaintext,
        }];
        let inventory = session.authenticate_records(&rows).unwrap();
        assert!(matches!(
            session.open_records(&inventory, &rows),
            Err(Error::InvalidFormat)
        ));
    }
}
