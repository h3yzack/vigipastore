use crate::{
    envelope_hash,
    membership::{array, bytes, invalid},
    Entry, Group, Membership, PairingError, SeedChain, SeedRow, MAX_DEVICES,
};
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};

pub const MAX_BOOTSTRAP_BYTES: usize = 256 * 1024 * 1024;
const MAX_SEED_ENTRIES: usize = 100_000;
type Writer = Encoder<Vec<u8>>;

pub struct BootstrapPackage<'a> {
    pub header: [u8; 96],
    pub wrapped_key: [u8; 48],
    pub membership: Membership,
    pub rows: Vec<SeedRow<'a>>,
    changes: Vec<&'a [u8]>,
}

pub fn encode_bootstrap(
    membership: &Membership,
    header: &[u8; 96],
    wrapped_key: &[u8; 48],
    changes: &[impl AsRef<[u8]>],
) -> Result<Vec<u8>, PairingError> {
    if changes.len() > MAX_SEED_ENTRIES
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
    for change in changes {
        let change = change.as_ref();
        let buffer = writer.writer_mut();
        if change.len() > MAX_BOOTSTRAP_BYTES - buffer.len() {
            return Err(PairingError::Invalid);
        }
        buffer.extend_from_slice(change);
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
    let count = bounded_array(&mut reader, MAX_DEVICES)?;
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
    let membership = Membership::validate(pinned.clone(), entries)?;
    if membership.envelope_hash() != envelope_hash(&header, &wrapped_key) {
        return Err(PairingError::Unauthorized);
    }
    let count = bounded_array(&mut reader, MAX_SEED_ENTRIES)?;
    let mut rows = Vec::new();
    rows.try_reserve_exact(count).map_err(invalid)?;
    let mut changes = Vec::new();
    changes.try_reserve_exact(count).map_err(invalid)?;
    let mut chain = SeedChain::new(pinned);
    for _ in 0..count {
        check()?;
        let start = reader.position();
        let row = read_seed(&mut reader)?;
        let change = &package[start..reader.position()];
        chain.verify(row, change)?;
        changes.push(change);
        rows.push(row);
    }
    if reader.position() != package.len() {
        return Err(PairingError::Invalid);
    }
    Ok(BootstrapPackage {
        header,
        wrapped_key,
        membership,
        rows,
        changes,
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

fn read_seed<'a>(reader: &mut Decoder<'a>) -> Result<SeedRow<'a>, PairingError> {
    array(reader, 2)?;
    array(reader, 11)?;
    bytes::<16>(reader)?;
    bytes::<16>(reader)?;
    bytes::<16>(reader)?;
    reader.u64().map_err(invalid)?;
    bytes::<32>(reader)?;
    reader.u8().map_err(invalid)?;
    let id = bytes(reader)?;
    array(reader, 0)?;
    array(reader, 1)?;
    array(reader, 2)?;
    bytes::<16>(reader)?;
    reader.u64().map_err(invalid)?;
    reader.u8().map_err(invalid)?;
    array(reader, 2)?;
    let nonce = bytes(reader)?;
    let ciphertext = reader.bytes().map_err(invalid)?;
    bytes::<64>(reader)?;
    Ok(SeedRow {
        id,
        nonce,
        ciphertext,
    })
}
