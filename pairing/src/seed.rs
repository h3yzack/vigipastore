use crate::{
    history::{
        change_hash, head_len, signing_input, MAX_CHANGES, MAX_CHANGE_BYTES, MAX_HISTORY_BYTES,
        SIGNED_OVERHEAD,
    },
    Group, PairingError,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use minicbor::{Decoder, Encoder};

/// An existing encrypted vault row, without any decrypted record fields.
#[derive(Clone, Copy)]
pub struct SeedRow<'a> {
    pub id: [u8; 16],
    pub nonce: [u8; 24],
    pub ciphertext: &'a [u8],
}

/// Genesis history contains one upsert per existing record, in record ID order.
pub struct SeedChain<'a> {
    group: &'a Group,
    counter: u64,
    previous_hash: [u8; 32],
    previous_record: Option<[u8; 16]>,
    encoded_bytes: usize,
}

impl<'a> SeedChain<'a> {
    pub fn new(group: &'a Group) -> Self {
        Self {
            group,
            counter: 0,
            previous_hash: [0; 32],
            previous_record: None,
            encoded_bytes: 0,
        }
    }

    pub fn tip(&self) -> (u64, [u8; 32]) {
        (self.counter, self.previous_hash)
    }

    pub fn sign(&mut self, row: SeedRow<'_>, key: &SigningKey) -> Result<Vec<u8>, PairingError> {
        if key.verifying_key().to_bytes() != self.group.administrator.signing_key {
            return Err(PairingError::Unauthorized);
        }
        let body = self.body(row)?;
        let signature = key.sign(&signing_input(&body)).to_bytes();
        let entry = signed(&body, &signature);
        self.advance(row.id, &entry)?;
        Ok(entry)
    }

    pub fn verify(&mut self, row: SeedRow<'_>, entry: &[u8]) -> Result<(), PairingError> {
        if entry.len() > MAX_CHANGE_BYTES {
            return Err(PairingError::Invalid);
        }
        let body = self.body(row)?;
        // Seed entries have exactly one possible canonical body for this row
        // and chain position. Reject any other parents, vectors, or identity.
        if entry.first() != Some(&0x82)
            || !entry.get(1..).is_some_and(|tail| tail.starts_with(&body))
        {
            return Err(PairingError::Invalid);
        }
        let signature: [u8; 64] = Decoder::new(&entry[1 + body.len()..])
            .bytes()
            .map_err(|_| PairingError::Invalid)?
            .try_into()
            .map_err(|_| PairingError::Invalid)?;
        if signed(&body, &signature) != entry {
            return Err(PairingError::Invalid);
        }
        let key = VerifyingKey::from_bytes(&self.group.administrator.signing_key)
            .map_err(|_| PairingError::Unauthorized)?;
        key.verify_strict(&signing_input(&body), &Signature::from_bytes(&signature))
            .map_err(|_| PairingError::Unauthorized)?;
        self.advance(row.id, entry)
    }

    fn body(&self, row: SeedRow<'_>) -> Result<Vec<u8>, PairingError> {
        if self.counter >= MAX_CHANGES as u64
            || row.ciphertext.len() > MAX_CHANGE_BYTES
            || self
                .previous_record
                .is_some_and(|previous| previous >= row.id)
        {
            return Err(PairingError::Invalid);
        }
        let counter = self.counter + 1;
        let origin = self.group.administrator.id;
        let mut writer = Encoder::new(Vec::new());
        writer
            .array(11)
            .unwrap()
            .bytes(&self.group.id)
            .unwrap()
            .bytes(&self.group.vault)
            .unwrap()
            .bytes(&origin)
            .unwrap()
            .u64(counter)
            .unwrap()
            .bytes(&self.previous_hash)
            .unwrap()
            .u8(0)
            .unwrap()
            .bytes(&row.id)
            .unwrap()
            .array(0)
            .unwrap()
            .array(1)
            .unwrap()
            .array(2)
            .unwrap()
            .bytes(&origin)
            .unwrap()
            .u64(counter)
            .unwrap()
            .u8(0)
            .unwrap()
            .array(2)
            .unwrap()
            .bytes(&row.nonce)
            .unwrap();
        let entry_len = writer.writer().len()
            + head_len(row.ciphertext.len() as u64)
            + row.ciphertext.len()
            + SIGNED_OVERHEAD;
        if entry_len > MAX_CHANGE_BYTES || entry_len > MAX_HISTORY_BYTES - self.encoded_bytes {
            return Err(PairingError::Invalid);
        }
        writer.bytes(row.ciphertext).unwrap();
        Ok(writer.into_writer())
    }

    fn advance(&mut self, id: [u8; 16], entry: &[u8]) -> Result<(), PairingError> {
        let total = self.encoded_bytes + entry.len();
        if entry.len() > MAX_CHANGE_BYTES || total > MAX_HISTORY_BYTES {
            return Err(PairingError::Invalid);
        }
        self.previous_hash = change_hash(entry);
        self.previous_record = Some(id);
        self.encoded_bytes = total;
        self.counter += 1;
        Ok(())
    }
}

fn signed(body: &[u8], signature: &[u8; 64]) -> Vec<u8> {
    let mut writer = Encoder::new(Vec::new());
    writer.array(2).unwrap();
    writer.writer_mut().extend_from_slice(body);
    writer.bytes(signature).unwrap();
    writer.into_writer()
}
