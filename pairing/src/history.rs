use crate::{membership::invalid, DeviceKeys, Membership, PairingError};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub(crate) const MAX_CHANGES: usize = 100_000;
pub(crate) const MAX_HISTORY_BYTES: usize = 248 * 1024 * 1024;
pub(crate) const MAX_CHANGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_VECTOR: usize = 64;
// Canonical CBOR headers for [domain, body] and [domain, signedEntry].
const SIGNING_PREFIX: &[u8] = b"\x82\x6cvpg-change-1";
const HASH_PREFIX: &[u8] = b"\x82\x71vpg-change-hash-1";
// One outer array byte and a 64-byte signature with a two-byte CBOR header.
pub(crate) const SIGNED_OVERHEAD: usize = 67;

type ChangeId = ([u8; 16], u64);
type Vector = Vec<ChangeId>;
type Writer = Encoder<Vec<u8>>;

/// The encrypted record mutation authenticated by one signed history entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChangeRecord<'a> {
    pub id: [u8; 16],
    pub payload: Option<([u8; 24], &'a [u8])>,
}

struct Head {
    change: ChangeId,
    vector: Vector,
}

/// Verifies a linear history for each record, with independent chains per origin.
pub struct History {
    membership: Membership,
    origins: HashMap<[u8; 16], Vec<[u8; 32]>>,
    heads: HashMap<[u8; 16], Head>,
    count: usize,
    encoded_bytes: usize,
}

impl History {
    pub fn new(membership: Membership) -> Self {
        Self {
            membership,
            origins: HashMap::new(),
            heads: HashMap::new(),
            count: 0,
            encoded_bytes: 0,
        }
    }

    pub fn membership(&self) -> &Membership {
        &self.membership
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Includes records whose current change is a tombstone.
    pub fn contains_record(&self, id: &[u8; 16]) -> bool {
        self.heads.contains_key(id)
    }

    pub fn tip(&self, origin: [u8; 16]) -> (u64, [u8; 32]) {
        self.origins
            .get(&origin)
            .and_then(|hashes| hashes.last().map(|hash| (hashes.len() as u64, *hash)))
            .unwrap_or((0, [0; 32]))
    }

    /// Replay a complete canonical entry. An exact duplicate leaves history unchanged.
    pub fn replay<'a>(&mut self, entry: &'a [u8]) -> Result<ChangeRecord<'a>, PairingError> {
        if entry.len() > MAX_CHANGE_BYTES {
            return Err(PairingError::Invalid);
        }
        let mut reader = Decoder::new(entry);
        let signed = read_entry(&mut reader)?;
        if reader.position() != entry.len() {
            return Err(PairingError::Invalid);
        }
        self.accept(signed, false)
    }

    pub(crate) fn replay_bootstrap<'a>(
        &mut self,
        reader: &mut Decoder<'a>,
    ) -> Result<ChangeRecord<'a>, PairingError> {
        let signed = read_entry(reader)?;
        if signed.change.origin != self.membership.group().administrator.id {
            return Err(PairingError::Unauthorized);
        }
        self.accept(signed, true)
    }

    /// Derive the next origin counter and same-record parent, then sign and append.
    pub fn sign(
        &mut self,
        id: [u8; 16],
        payload: Option<([u8; 24], &[u8])>,
        keys: &DeviceKeys,
    ) -> Result<Vec<u8>, PairingError> {
        if self.count >= MAX_CHANGES
            || payload.is_some_and(|(_, ciphertext)| ciphertext.len() > MAX_CHANGE_BYTES)
        {
            return Err(PairingError::Invalid);
        }
        let peer = keys.peer();
        let group = self.membership.group();
        let membership_index = self.membership.tip().0;
        if self.membership.authorized_peer(peer.id, membership_index) != Some(peer) {
            return Err(PairingError::Unauthorized);
        }
        let (counter, previous_hash) = self.tip(peer.id);
        let counter = counter.checked_add(1).ok_or(PairingError::Invalid)?;
        let parent = self.heads.get(&id);
        if parent.is_none() && payload.is_none() {
            return Err(PairingError::Invalid);
        }
        let vector = derive_vector(parent, peer.id, counter)?;
        let change = Change {
            group: group.id,
            vault: group.vault,
            origin: peer.id,
            counter,
            previous_hash,
            membership_index,
            record: ChangeRecord { id, payload },
            parent: parent.map(|head| head.change),
            vector,
        };
        let entry = change.sign(keys.signing(), MAX_HISTORY_BYTES - self.encoded_bytes)?;
        self.advance(change, entry.len(), change_hash(&entry));
        Ok(entry)
    }

    fn accept<'a>(
        &mut self,
        signed: SignedChange<'a>,
        bootstrap: bool,
    ) -> Result<ChangeRecord<'a>, PairingError> {
        let SignedChange {
            change,
            entry,
            body,
            signature,
        } = signed;
        let group = self.membership.group();
        if change.group != group.id || change.vault != group.vault || change.counter == 0 {
            return Err(PairingError::Invalid);
        }
        let (counter, previous_hash) = self.tip(change.origin);
        if change.counter <= counter {
            if bootstrap
                || self.origins[&change.origin][(change.counter - 1) as usize] != change_hash(entry)
            {
                return Err(PairingError::Invalid);
            }
            return Ok(change.record);
        }
        if counter.checked_add(1) != Some(change.counter)
            || previous_hash != change.previous_hash
            || self.count >= MAX_CHANGES
            || entry.len() > MAX_HISTORY_BYTES - self.encoded_bytes
        {
            return Err(PairingError::Invalid);
        }
        let parent = self.heads.get(&change.record.id);
        if change.parent != parent.map(|head| head.change)
            || (parent.is_none() && change.record.payload.is_none())
            || change.vector != derive_vector(parent, change.origin, change.counter)?
        {
            return Err(PairingError::Invalid);
        }
        let peer = self
            .membership
            .authorized_peer(change.origin, change.membership_index)
            .ok_or(PairingError::Unauthorized)?;
        let key =
            VerifyingKey::from_bytes(&peer.signing_key).map_err(|_| PairingError::Unauthorized)?;
        key.verify_strict(&signing_input(body), &Signature::from_bytes(&signature))
            .map_err(|_| PairingError::Unauthorized)?;
        let record = change.record;
        self.advance(change, entry.len(), change_hash(entry));
        Ok(record)
    }

    fn advance(&mut self, change: Change<'_>, len: usize, hash: [u8; 32]) {
        self.origins.entry(change.origin).or_default().push(hash);
        self.heads.insert(
            change.record.id,
            Head {
                change: (change.origin, change.counter),
                vector: change.vector,
            },
        );
        self.count += 1;
        self.encoded_bytes += len;
    }
}

fn derive_vector(
    parent: Option<&Head>,
    origin: [u8; 16],
    counter: u64,
) -> Result<Vector, PairingError> {
    let mut vector = parent.map_or_else(Vector::new, |head| head.vector.clone());
    match vector.binary_search_by_key(&origin, |&(id, _)| id) {
        Ok(index) => vector[index].1 = counter,
        Err(index) if vector.len() < MAX_VECTOR => vector.insert(index, (origin, counter)),
        Err(_) => return Err(PairingError::Invalid),
    }
    Ok(vector)
}

struct Change<'a> {
    group: [u8; 16],
    vault: [u8; 16],
    origin: [u8; 16],
    counter: u64,
    previous_hash: [u8; 32],
    membership_index: u8,
    record: ChangeRecord<'a>,
    parent: Option<ChangeId>,
    vector: Vector,
}

impl Change<'_> {
    fn sign(&self, key: &SigningKey, remaining: usize) -> Result<Vec<u8>, PairingError> {
        let mut writer = Encoder::new(SIGNING_PREFIX.to_vec());
        self.write_prefix(&mut writer);
        let ciphertext_len = self.record.payload.map_or(0, |(_, ciphertext)| {
            head_len(ciphertext.len() as u64) + ciphertext.len()
        });
        let length =
            writer.writer().len() - SIGNING_PREFIX.len() + ciphertext_len + SIGNED_OVERHEAD;
        if length > MAX_CHANGE_BYTES.min(remaining) {
            return Err(PairingError::Invalid);
        }
        writer
            .writer_mut()
            .try_reserve_exact(ciphertext_len + SIGNED_OVERHEAD)
            .map_err(invalid)?;
        if let Some((_, ciphertext)) = self.record.payload {
            writer.bytes(ciphertext).unwrap();
        }
        let mut entry = writer.into_writer();
        let signature = key.sign(&entry).to_bytes();
        // The opening array marker is shared by the signature input and signed entry.
        entry.drain(1..SIGNING_PREFIX.len());
        let mut writer = Encoder::new(entry);
        writer.bytes(&signature).unwrap();
        Ok(writer.into_writer())
    }

    fn write_prefix(&self, writer: &mut Writer) {
        writer
            .array(11)
            .unwrap()
            .bytes(&self.group)
            .unwrap()
            .bytes(&self.vault)
            .unwrap()
            .bytes(&self.origin)
            .unwrap()
            .u64(self.counter)
            .unwrap()
            .bytes(&self.previous_hash)
            .unwrap()
            .u8(self.membership_index)
            .unwrap()
            .bytes(&self.record.id)
            .unwrap();
        writer.array(u64::from(self.parent.is_some())).unwrap();
        if let Some(parent) = self.parent {
            write_pair(writer, parent);
        }
        writer.array(self.vector.len() as u64).unwrap();
        for &pair in &self.vector {
            write_pair(writer, pair);
        }
        if let Some((nonce, _)) = self.record.payload {
            writer
                .u8(0)
                .unwrap()
                .array(2)
                .unwrap()
                .bytes(&nonce)
                .unwrap();
        } else {
            writer.u8(1).unwrap().null().unwrap();
        }
    }
}

struct SignedChange<'a> {
    change: Change<'a>,
    entry: &'a [u8],
    body: &'a [u8],
    signature: [u8; 64],
}

fn read_entry<'a>(reader: &mut Decoder<'a>) -> Result<SignedChange<'a>, PairingError> {
    let start = reader.position();
    expect_array(reader, 2)?;
    let body_start = reader.position();
    expect_array(reader, 11)?;
    let group = read_fixed(reader)?;
    let vault = read_fixed(reader)?;
    let origin = read_fixed(reader)?;
    let counter = read_uint(reader)?;
    let previous_hash = read_fixed(reader)?;
    let membership_index = read_uint(reader)?.try_into().map_err(invalid)?;
    let id = read_fixed(reader)?;
    let parent = match read_array(reader)? {
        0 => None,
        1 => Some(read_pair(reader)?),
        _ => return Err(PairingError::Invalid),
    };
    let count = read_array(reader)?;
    if count > MAX_VECTOR as u64 {
        return Err(PairingError::Invalid);
    }
    let mut vector = Vector::with_capacity(count as usize);
    for _ in 0..count {
        let (id, value) = read_pair(reader)?;
        if vector.last().is_some_and(|&(last, _)| last >= id) {
            return Err(PairingError::Invalid);
        }
        vector.push((id, value));
    }
    let payload = match read_uint(reader)? {
        0 => {
            expect_array(reader, 2)?;
            Some((read_fixed(reader)?, read_bytes(reader)?))
        }
        1 => {
            reader.null().map_err(invalid)?;
            None
        }
        _ => return Err(PairingError::Invalid),
    };
    let body_end = reader.position();
    let signature = read_fixed(reader)?;
    let end = reader.position();
    if end - start > MAX_CHANGE_BYTES {
        return Err(PairingError::Invalid);
    }
    Ok(SignedChange {
        change: Change {
            group,
            vault,
            origin,
            counter,
            previous_hash,
            membership_index,
            record: ChangeRecord { id, payload },
            parent,
            vector,
        },
        entry: &reader.input()[start..end],
        body: &reader.input()[body_start..body_end],
        signature,
    })
}

fn write_pair(writer: &mut Writer, (origin, counter): ChangeId) {
    writer
        .array(2)
        .unwrap()
        .bytes(&origin)
        .unwrap()
        .u64(counter)
        .unwrap();
}

fn read_pair(reader: &mut Decoder<'_>) -> Result<ChangeId, PairingError> {
    expect_array(reader, 2)?;
    Ok((read_fixed(reader)?, read_uint(reader)?))
}

fn expect_array(reader: &mut Decoder<'_>, expected: u64) -> Result<(), PairingError> {
    if read_array(reader)? != expected {
        return Err(PairingError::Invalid);
    }
    Ok(())
}

fn read_array(reader: &mut Decoder<'_>) -> Result<u64, PairingError> {
    let start = reader.position();
    let length = reader
        .array()
        .map_err(invalid)?
        .ok_or(PairingError::Invalid)?;
    check_head(reader.position() - start, length)?;
    Ok(length)
}

fn read_uint(reader: &mut Decoder<'_>) -> Result<u64, PairingError> {
    let start = reader.position();
    let value = reader.u64().map_err(invalid)?;
    check_head(reader.position() - start, value)?;
    Ok(value)
}

fn read_fixed<const N: usize>(reader: &mut Decoder<'_>) -> Result<[u8; N], PairingError> {
    read_bytes(reader)?.try_into().map_err(invalid)
}

fn read_bytes<'a>(reader: &mut Decoder<'a>) -> Result<&'a [u8], PairingError> {
    let start = reader.position();
    let data = reader.bytes().map_err(invalid)?;
    check_head(reader.position() - start - data.len(), data.len() as u64)?;
    Ok(data)
}

fn check_head(actual: usize, value: u64) -> Result<(), PairingError> {
    if actual != head_len(value) {
        return Err(PairingError::Invalid);
    }
    Ok(())
}

pub(crate) fn head_len(value: u64) -> usize {
    match value {
        0..=23 => 1,
        24..=255 => 2,
        256..=65535 => 3,
        65536..=4294967295 => 5,
        _ => 9,
    }
}

pub(crate) fn signing_input(body: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(SIGNING_PREFIX.len() + body.len());
    input.extend_from_slice(SIGNING_PREFIX);
    input.extend_from_slice(body);
    input
}

pub(crate) fn change_hash(entry: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(HASH_PREFIX);
    hash.update(entry);
    hash.finalize().into()
}
