use crate::{
    envelope_hash,
    history::{
        change_dependencies, read_change_bytes, MAX_CHANGES, MAX_CHANGE_BYTES, MAX_HISTORY_BYTES,
    },
    membership::{array, bytes, invalid},
    Entry, Group, History, Membership, PairingError, SeedRow, MAX_LIFETIME_DEVICES,
    MAX_MEMBERSHIP_ENTRIES,
};
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};

pub const MAX_BOOTSTRAP_BYTES: usize = 256 * 1024 * 1024;
type Writer = Encoder<Vec<u8>>;

pub struct BootstrapPackage<'a> {
    pub header: [u8; 96],
    pub wrapped_key: [u8; 48],
    pub membership: Membership,
    /// Uncontested live rows, ordered by record ID. Conflicts remain in history.
    pub rows: Vec<SeedRow<'a>>,
    /// Every encrypted upsert, including superseded payloads, in change order.
    pub payloads: Vec<SeedRow<'a>>,
    /// Verified entries in causal replay order, independent of wire order.
    pub changes: Vec<&'a [u8]>,
    pub history: History,
}

pub fn encode_bootstrap(
    membership: &Membership,
    header: &[u8; 96],
    wrapped_key: &[u8; 48],
    changes: &[impl AsRef<[u8]>],
) -> Result<Vec<u8>, PairingError> {
    if changes.len() > MAX_CHANGES
        || membership.envelope_hash() != envelope_hash(header, wrapped_key)
    {
        return Err(PairingError::Invalid);
    }
    let mut writer = Encoder::new(Vec::new());
    write_prefix(&mut writer, membership.group(), header, wrapped_key);
    writer.array(membership.entries().len() as u64).unwrap();
    for entry in membership.entries() {
        entry.encode(&mut writer);
    }
    writer.array(changes.len() as u64).unwrap();
    let mut history_bytes = 0;
    for change in changes {
        let len = change.as_ref().len();
        history_bytes += len;
        if !(1..=MAX_CHANGE_BYTES).contains(&len) || history_bytes > MAX_HISTORY_BYTES {
            return Err(PairingError::Invalid);
        }
    }
    let buffer = writer.writer_mut();
    if history_bytes > MAX_BOOTSTRAP_BYTES - buffer.len() {
        return Err(PairingError::Invalid);
    }
    buffer.try_reserve_exact(history_bytes).map_err(invalid)?;
    let mut sorted = changes
        .iter()
        .map(|change| {
            let entry = change.as_ref();
            Ok((change_dependencies(entry)?.0, entry))
        })
        .collect::<Result<Vec<_>, PairingError>>()?;
    sorted.sort_unstable_by_key(|&(id, _)| id);
    for (_, entry) in sorted {
        buffer.extend_from_slice(entry);
    }
    Ok(writer.into_writer())
}

pub fn decode_bootstrap<'a>(
    package: &'a [u8],
    pinned: &Group,
) -> Result<BootstrapPackage<'a>, PairingError> {
    decode_bootstrap_checked(package, pinned, || Ok(()))
}

pub fn decode_bootstrap_checked<'a>(
    package: &'a [u8],
    pinned: &Group,
    mut check: impl FnMut() -> Result<(), PairingError>,
) -> Result<BootstrapPackage<'a>, PairingError> {
    check()?;
    if package.len() > MAX_BOOTSTRAP_BYTES {
        return Err(PairingError::Invalid);
    }
    let mut reader = Decoder::new(package);
    array(&mut reader, 6)?;
    if bytes::<16>(&mut reader)? != pinned.id || bytes::<16>(&mut reader)? != pinned.vault {
        return Err(PairingError::Unauthorized);
    }
    let header = bytes(&mut reader)?;
    let wrapped_key = bytes(&mut reader)?;
    let mut prefix = Encoder::new(Vec::new());
    write_prefix(&mut prefix, pinned, &header, &wrapped_key);
    if package[..reader.position()] != *prefix.writer() {
        return Err(PairingError::Invalid);
    }
    let count = bounded_array(&mut reader, MAX_MEMBERSHIP_ENTRIES)?;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let start = reader.position();
        let entry = Entry::decode(&mut reader)?;
        let mut canonical = Encoder::new(Vec::new());
        entry.encode(&mut canonical);
        if package[start..reader.position()] != *canonical.writer() {
            return Err(PairingError::Invalid);
        }
        entries.push(entry);
    }
    let count = bounded_array(&mut reader, MAX_CHANGES)?;
    // The final array contains only signed entries, so its encoded history size
    // is known before any entry verification or projection allocation.
    let history_bytes = package.len() - reader.position();
    if history_bytes > MAX_HISTORY_BYTES || count > history_bytes {
        return Err(PairingError::Invalid);
    }
    let membership = Membership::validate(pinned.clone(), entries)?;
    if membership.envelope_hash() != envelope_hash(&header, &wrapped_key) {
        return Err(PairingError::Unauthorized);
    }
    let mut variants = BTreeMap::new();
    let mut payloads = Vec::new();
    payloads.try_reserve_exact(count).map_err(invalid)?;
    let mut changes = Vec::new();
    changes.try_reserve_exact(count).map_err(invalid)?;
    let mut history = History::new(membership);
    // Signed bytes are grouped by origin on the wire. Only the next entry
    // per origin can be ready. Check its parents before expensive verification.
    let mut queues = BTreeMap::new();
    let mut previous = None;
    for _ in 0..count {
        check()?;
        let entry = read_change_bytes(&mut reader)?;
        let (id, parents) = change_dependencies(entry)?;
        if previous.is_some_and(|last| last >= id)
            || queues.len() == MAX_LIFETIME_DEVICES && !queues.contains_key(&id.0)
        {
            return Err(PairingError::Invalid);
        }
        previous = Some(id);
        queues
            .entry(id.0)
            .or_insert_with(VecDeque::new)
            .push_back((entry, parents));
    }
    if reader.position() != package.len() {
        return Err(PairingError::Invalid);
    }
    while changes.len() < count {
        let before = changes.len();
        for queue in queues.values_mut() {
            while let Some((entry, parents)) = queue.front() {
                if parents
                    .iter()
                    .any(|&parent| !history.known_parent_or_revoked(parent))
                {
                    break;
                }
                check()?;
                let info = crate::inspect_change(entry)?;
                if history
                    .membership()
                    .revocation(info.id.0)
                    .is_some_and(|cutoff| info.id.1 > cutoff.cutoff_counter)
                {
                    return Err(PairingError::Unauthorized);
                }
                let record = history.replay(entry)?;
                changes.push(*entry);
                if let Some((nonce, ciphertext)) = record.payload {
                    let row = SeedRow {
                        id: record.id,
                        nonce,
                        ciphertext,
                    };
                    payloads.push(row);
                    variants.insert((record.id, info.id), row);
                }
                queue.pop_front();
            }
        }
        if before == changes.len() {
            return Err(PairingError::Invalid);
        }
    }
    if history.has_quarantine()
        || history
            .membership()
            .revocations()
            .any(|cutoff| history.admitted_tip(cutoff.device).0 != cutoff.cutoff_counter)
    {
        return Err(PairingError::Reconciliation);
    }
    let rows = variants
        .into_iter()
        .filter_map(|((record, id), row)| (history.heads(&record) == [id]).then_some(row))
        .collect();
    Ok(BootstrapPackage {
        header,
        wrapped_key,
        membership: history.membership().clone(),
        rows,
        payloads,
        changes,
        history,
    })
}

pub fn bootstrap_with_membership(
    package: &[u8],
    current: &Membership,
) -> Result<Option<Vec<u8>>, PairingError> {
    let verified = decode_bootstrap(package, current.group())?;
    if !current.contains_tip(verified.membership.tip()) {
        return Err(PairingError::Unauthorized);
    }
    if current.tip() == verified.membership.tip() {
        return Ok(None);
    }
    encode_bootstrap(
        current,
        &verified.header,
        &verified.wrapped_key,
        &verified.changes,
    )
    .map(Some)
}

pub fn bootstrap_hash(package: &[u8]) -> [u8; 32] {
    let mut hash = bootstrap_hasher(package.len() as u64);
    hash.update(package);
    hash.finalize().into()
}

pub(crate) fn bootstrap_hasher(length: u64) -> Sha256 {
    let mut writer = Encoder::new(Vec::new());
    writer.array(2).unwrap().str("vpg-bootstrap-1").unwrap();
    let mut hash = Sha256::new();
    hash.update(writer.into_writer());
    match length {
        0..=23 => hash.update([0x40 | length as u8]),
        24..=255 => hash.update([0x58, length as u8]),
        256..=65535 => {
            hash.update([0x59]);
            hash.update((length as u16).to_be_bytes());
        }
        65536..=4294967295 => {
            hash.update([0x5a]);
            hash.update((length as u32).to_be_bytes());
        }
        _ => {
            hash.update([0x5b]);
            hash.update(length.to_be_bytes());
        }
    }
    hash
}

fn write_prefix(writer: &mut Writer, group: &Group, header: &[u8; 96], wrapped: &[u8; 48]) {
    writer
        .array(6)
        .unwrap()
        .bytes(&group.id)
        .unwrap()
        .bytes(&group.vault)
        .unwrap()
        .bytes(header)
        .unwrap()
        .bytes(wrapped)
        .unwrap();
}

fn bounded_array(reader: &mut Decoder<'_>, limit: usize) -> Result<usize, PairingError> {
    let start = reader.position();
    let count = reader
        .array()
        .map_err(invalid)?
        .ok_or(PairingError::Invalid)?;
    if count > limit as u64 {
        return Err(PairingError::Invalid);
    }
    let mut writer = Encoder::new(Vec::new());
    writer.array(count).unwrap();
    if reader.input()[start..reader.position()] != *writer.writer() {
        return Err(PairingError::Invalid);
    }
    Ok(count as usize)
}
