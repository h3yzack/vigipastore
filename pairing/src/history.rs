use crate::{membership::invalid, DeviceKeys, Membership, PairingError};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

pub(crate) const MAX_CHANGES: usize = 100_000;
pub(crate) const MAX_HISTORY_BYTES: usize = 248 * 1024 * 1024;
pub(crate) const MAX_CHANGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_VECTOR: usize = 64;
// Canonical CBOR headers for [domain, body] and [domain, signedEntry].
const SIGNING_PREFIX: &[u8] = b"\x82\x6cvpg-change-1";
const HASH_PREFIX: &[u8] = b"\x82\x71vpg-change-hash-1";
// One outer array byte and a 64-byte signature with a two-byte CBOR header.
pub(crate) const SIGNED_OVERHEAD: usize = 67;

pub type ChangeId = ([u8; 16], u64);
type Vector = Vec<ChangeId>;
type Writer = Encoder<Vec<u8>>;

/// The encrypted record mutation authenticated by one signed history entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChangeRecord<'a> {
    pub id: [u8; 16],
    pub payload: Option<([u8; 24], &'a [u8])>,
}

/// Canonical metadata only. Call History::replay before trusting the entry.
#[derive(Debug)]
pub struct ChangeInfo<'a> {
    pub id: ChangeId,
    pub record: ChangeRecord<'a>,
    pub parents: Vec<ChangeId>,
    pub hash: [u8; 32],
}

pub fn inspect_change(entry: &[u8]) -> Result<ChangeInfo<'_>, PairingError> {
    let change = parse(entry)?.change;
    Ok(ChangeInfo {
        id: (change.origin, change.counter),
        record: change.record,
        parents: change.parents,
        hash: change_hash(entry),
    })
}

pub(crate) fn change_dependencies(entry: &[u8]) -> Result<(ChangeId, Vec<ChangeId>), PairingError> {
    let change = parse(entry)?.change;
    Ok(((change.origin, change.counter), change.parents))
}

pub(crate) fn read_change_bytes<'a>(reader: &mut Decoder<'a>) -> Result<&'a [u8], PairingError> {
    Ok(read_entry(reader)?.entry)
}

fn parse(entry: &[u8]) -> Result<SignedChange<'_>, PairingError> {
    if entry.len() > MAX_CHANGE_BYTES {
        return Err(PairingError::Invalid);
    }
    let mut reader = Decoder::new(entry);
    let signed = read_entry(&mut reader)?;
    if reader.position() != entry.len() {
        return Err(PairingError::Invalid);
    }
    Ok(signed)
}

struct Node {
    hash: [u8; 32],
    record: [u8; 16],
    vector: Vector,
    parents: Vec<ChangeId>,
    eligible: bool,
}

/// Verifies causal record histories and independent hash chains per origin.
pub struct History {
    membership: Membership,
    origins: HashMap<[u8; 16], Vec<Node>>,
    heads: HashMap<[u8; 16], Vec<ChangeId>>,
    latest: HashMap<([u8; 16], [u8; 16]), u64>,
    eligible_latest: HashMap<([u8; 16], [u8; 16]), u64>,
    order: Vec<ChangeId>,
    record_ids: HashSet<[u8; 16]>,
    quarantined: usize,
    count: usize,
    encoded_bytes: usize,
}

impl History {
    pub fn new(membership: Membership) -> Self {
        Self {
            membership,
            origins: HashMap::new(),
            heads: HashMap::new(),
            latest: HashMap::new(),
            eligible_latest: HashMap::new(),
            order: Vec::new(),
            record_ids: HashSet::new(),
            quarantined: 0,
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
        self.record_ids.contains(id)
    }

    pub fn tip(&self, origin: [u8; 16]) -> (u64, [u8; 32]) {
        self.origins
            .get(&origin)
            .and_then(|hashes| hashes.last().map(|hash| (hashes.len() as u64, hash.hash)))
            .unwrap_or((0, [0; 32]))
    }

    /// Replay a complete canonical entry. An exact duplicate leaves history unchanged.
    pub fn replay<'a>(&mut self, entry: &'a [u8]) -> Result<ChangeRecord<'a>, PairingError> {
        self.accept(parse(entry)?)
    }

    pub fn extend_membership(&mut self, next: Membership) -> Result<(), PairingError> {
        if next.group() != self.membership.group()
            || next.envelope_hash() != self.membership.envelope_hash()
            || !next.contains_tip(self.membership.tip())
        {
            return Err(PairingError::Unauthorized);
        }
        let changed = self.membership.revocations().count() != next.revocations().count();
        self.membership = next;
        if changed {
            self.reproject();
        }
        Ok(())
    }

    pub fn has_quarantine(&self) -> bool {
        self.quarantined != 0
            || self.membership.revocations().any(|cutoff| {
                self.tip(cutoff.device).0 >= cutoff.cutoff_counter
                    && self.known_hash(cutoff.device, cutoff.cutoff_counter)
                        != Some(cutoff.cutoff_hash)
            })
    }

    /// Authenticate origin-chain proof before any record is applied.
    pub fn verify_prefix_link(
        &self,
        entry: &[u8],
        origin: [u8; 16],
        counter: u64,
        previous: [u8; 32],
    ) -> Result<[u8; 32], PairingError> {
        let signed = parse(entry)?;
        let change = &signed.change;
        let group = self.membership.group();
        if change.group != group.id
            || change.vault != group.vault
            || change.origin != origin
            || change.counter != counter
            || change.previous_hash != previous
        {
            return Err(PairingError::Invalid);
        }
        let peer = self
            .membership
            .authorized_peer(origin, change.membership_index)
            .ok_or(PairingError::Unauthorized)?;
        VerifyingKey::from_bytes(&peer.signing_key)
            .and_then(|key| {
                key.verify_strict(
                    &signing_input(signed.body),
                    &Signature::from_bytes(&signed.signature),
                )
            })
            .map_err(|_| PairingError::Unauthorized)?;
        Ok(change_hash(entry))
    }

    /// The available prefix for a revoked origin is usable only after its
    /// final signed hash matches the administrator's cutoff.
    pub fn admitted_tip(&self, origin: [u8; 16]) -> (u64, [u8; 32]) {
        if let Some(cutoff) = self.membership.revocation(origin) {
            if self.known_hash(origin, cutoff.cutoff_counter) == Some(cutoff.cutoff_hash) {
                return (cutoff.cutoff_counter, cutoff.cutoff_hash);
            }
            return (0, [0; 32]);
        }
        self.tip(origin)
    }

    pub fn eligible(&self, id: ChangeId) -> bool {
        self.node(id).is_some_and(|node| node.eligible)
    }

    pub fn known_parent_or_revoked(&self, id: ChangeId) -> bool {
        self.node(id).is_some() || self.parent_is_above_cutoff(id)
    }

    fn parent_is_above_cutoff(&self, (device, counter): ChangeId) -> bool {
        self.membership
            .revocation(device)
            .is_some_and(|cutoff| counter > cutoff.cutoff_counter)
    }

    fn can_project(&self, id: ChangeId, parents: &[ChangeId]) -> bool {
        self.membership.revocation(id.0).is_none_or(|cutoff| {
            id.1 <= cutoff.cutoff_counter && self.admitted_tip(id.0).0 == cutoff.cutoff_counter
        }) && parents.iter().all(|parent| self.eligible(*parent))
    }

    fn reproject(&mut self) {
        self.heads.clear();
        self.eligible_latest.clear();
        self.quarantined = 0;
        for index in 0..self.order.len() {
            let id = self.order[index];
            let node = &self.origins[&id.0][(id.1 - 1) as usize];
            let eligible = self.can_project(id, &node.parents);
            let node = &mut self.origins.get_mut(&id.0).expect("known origin")[(id.1 - 1) as usize];
            node.eligible = eligible;
            if eligible {
                self.eligible_latest.insert((node.record, id.0), id.1);
                update_heads(&mut self.heads, node.record, id, &node.parents);
            } else {
                self.quarantined += 1;
            }
        }
    }

    pub fn heads(&self, id: &[u8; 16]) -> &[ChangeId] {
        self.heads.get(id).map_or(&[], Vec::as_slice)
    }

    fn node(&self, (origin, counter): ChangeId) -> Option<&Node> {
        self.origins
            .get(&origin)?
            .get(usize::try_from(counter.checked_sub(1)?).ok()?)
    }

    pub fn known_hash(&self, origin: [u8; 16], counter: u64) -> Option<[u8; 32]> {
        if counter == 0 {
            return Some([0; 32]);
        }
        self.node((origin, counter)).map(|node| node.hash)
    }

    /// Derive the next origin counter and same-record parent, then sign and append.
    pub fn sign(
        &mut self,
        id: [u8; 16],
        payload: Option<([u8; 24], &[u8])>,
        keys: &DeviceKeys,
    ) -> Result<Vec<u8>, PairingError> {
        if self.heads(&id).len() > 1 {
            return Err(PairingError::Invalid);
        }
        self.append(id, payload, keys)
    }

    pub fn sign_resolution(
        &mut self,
        id: [u8; 16],
        payload: Option<([u8; 24], &[u8])>,
        expected: &[ChangeId],
        keys: &DeviceKeys,
    ) -> Result<Vec<u8>, PairingError> {
        if expected.len() < 2 || self.heads(&id) != expected {
            return Err(PairingError::Invalid);
        }
        self.append(id, payload, keys)
    }

    fn append(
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
        let parents = self.heads(&id).to_vec();
        if parents.is_empty() && payload.is_none() {
            return Err(PairingError::Invalid);
        }
        let vector = self.derive_vector(id, &parents, peer.id, counter)?;
        let change = Change {
            group: group.id,
            vault: group.vault,
            origin: peer.id,
            counter,
            previous_hash,
            membership_index,
            record: ChangeRecord { id, payload },
            parents,
            vector,
        };
        let entry = change.sign(keys.signing(), MAX_HISTORY_BYTES - self.encoded_bytes)?;
        self.advance(change, entry.len(), change_hash(&entry));
        Ok(entry)
    }

    fn accept<'a>(&mut self, signed: SignedChange<'a>) -> Result<ChangeRecord<'a>, PairingError> {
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
            if self.known_hash(change.origin, change.counter) != Some(change_hash(entry)) {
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
        let peer = self
            .membership
            .authorized_peer(change.origin, change.membership_index)
            .ok_or(PairingError::Unauthorized)?;
        let key =
            VerifyingKey::from_bytes(&peer.signing_key).map_err(|_| PairingError::Unauthorized)?;
        key.verify_strict(&signing_input(body), &Signature::from_bytes(&signature))
            .map_err(|_| PairingError::Unauthorized)?;
        if change.parents.is_empty() && change.record.payload.is_none() {
            return Err(PairingError::Invalid);
        }
        let mut absent_quarantined_parent = false;
        for &parent in &change.parents {
            if parent.1 == 0 || (parent.0 == change.origin && parent.1 >= change.counter) {
                return Err(PairingError::Invalid);
            }
            match self.node(parent) {
                Some(node) if node.record == change.record.id => {}
                Some(_) => return Err(PairingError::Invalid),
                None if self.parent_is_above_cutoff(parent) => absent_quarantined_parent = true,
                None => return Err(PairingError::MissingDependency),
            }
        }
        if absent_quarantined_parent {
            // The cutoff forbids retrieving that parent's bytes. The signed
            // entry is retained only as origin chain proof; it cannot project.
            if !change.vector.contains(&(change.origin, change.counter))
                || change.parents.iter().any(|(origin, counter)| {
                    !change
                        .vector
                        .iter()
                        .any(|(peer, value)| peer == origin && value >= counter)
                })
            {
                return Err(PairingError::Invalid);
            }
        } else if change.vector
            != self.derive_vector(
                change.record.id,
                &change.parents,
                change.origin,
                change.counter,
            )?
        {
            return Err(PairingError::Invalid);
        }
        let record = change.record;
        self.advance(change, entry.len(), change_hash(entry));
        Ok(record)
    }

    fn advance(&mut self, change: Change<'_>, len: usize, hash: [u8; 32]) {
        let id = (change.origin, change.counter);
        let record = change.record.id;
        let cutoff = self.membership.revocation(change.origin).cloned();
        let eligible = self.can_project(id, &change.parents);
        if eligible {
            self.eligible_latest
                .insert((record, change.origin), change.counter);
            update_heads(&mut self.heads, record, id, &change.parents);
        } else {
            self.quarantined += 1;
        }
        self.origins.entry(change.origin).or_default().push(Node {
            hash,
            record,
            vector: change.vector,
            parents: change.parents,
            eligible,
        });
        self.order.push(id);
        self.record_ids.insert(record);
        self.latest.insert((record, change.origin), change.counter);
        self.count += 1;
        self.encoded_bytes += len;
        if cutoff.is_some_and(|cutoff| cutoff.cutoff_counter == id.1) {
            self.reproject();
        }
    }

    fn derive_vector(
        &self,
        record: [u8; 16],
        parents: &[ChangeId],
        origin: [u8; 16],
        counter: u64,
    ) -> Result<Vector, PairingError> {
        let mut merged = std::collections::BTreeMap::new();
        for &parent in parents {
            if parent.1 == 0 || (parent.0 == origin && parent.1 >= counter) {
                return Err(PairingError::Invalid);
            }
            let node = self.node(parent).ok_or(PairingError::MissingDependency)?;
            if node.record != record {
                return Err(PairingError::Invalid);
            }
            for &(peer, value) in &node.vector {
                let current = merged.entry(peer).or_insert(0);
                *current = value.max(*current);
            }
        }
        // Every accepted author version descends from its previous version of
        // this record. Only parent-derived (never supplied) clocks prove that.
        let key = (record, origin);
        let previous = self.latest.get(&key);
        let previous_is_quarantined = previous.is_some_and(|n| !self.eligible((origin, *n)));
        if merged.get(&origin) != previous
            && !(previous_is_quarantined && merged.get(&origin) == self.eligible_latest.get(&key))
        {
            return Err(PairingError::Invalid);
        }
        merged.insert(origin, counter);
        if merged.len() > MAX_VECTOR {
            return Err(PairingError::Invalid);
        }
        Ok(merged.into_iter().collect())
    }
}

fn update_heads(
    records: &mut HashMap<[u8; 16], Vec<ChangeId>>,
    record: [u8; 16],
    id: ChangeId,
    parents: &[ChangeId],
) {
    let heads = records.entry(record).or_default();
    heads.retain(|head| parents.binary_search(head).is_err());
    heads.push(id);
    heads.sort_unstable();
}

struct Change<'a> {
    group: [u8; 16],
    vault: [u8; 16],
    origin: [u8; 16],
    counter: u64,
    previous_hash: [u8; 32],
    membership_index: u8,
    record: ChangeRecord<'a>,
    parents: Vec<ChangeId>,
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
        writer.array(self.parents.len() as u64).unwrap();
        for &parent in &self.parents {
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
    let parent_count = read_array(reader)?;
    if parent_count > MAX_VECTOR as u64 {
        return Err(PairingError::Invalid);
    }
    let mut parents = Vec::with_capacity(parent_count as usize);
    for _ in 0..parent_count {
        let parent = read_pair(reader)?;
        if parent.1 == 0 || parents.last().is_some_and(|last| *last >= parent) {
            return Err(PairingError::Invalid);
        }
        parents.push(parent);
    }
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
            parents,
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
