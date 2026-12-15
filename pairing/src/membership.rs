use crate::{PairingError, PeerIdentity};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};

pub const MAX_DEVICES: usize = 5;
const MEMBERSHIP_DOMAIN: &str = "vpg-membership-1";
const ENTRY_HASH_DOMAIN: &str = "vpg-membership-hash-1";

type Writer = Encoder<Vec<u8>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub id: [u8; 16],
    pub vault: [u8; 16],
    pub administrator: PeerIdentity,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub peer: PeerIdentity,
    pub name: String,
    pub transcript_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Fields {
    Genesis {
        vault: [u8; 16],
        admin: PeerIdentity,
        envelope_hash: [u8; 32],
    },
    Grant(Grant),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    group: [u8; 16],
    index: u8,
    previous_hash: [u8; 32],
    fields: Fields,
    signature: [u8; 64],
}

impl Entry {
    fn encode_body(&self, writer: &mut Writer) {
        writer
            .array(5)
            .unwrap()
            .bytes(&self.group)
            .unwrap()
            .u8(self.index)
            .unwrap()
            .bytes(&self.previous_hash)
            .unwrap();
        match &self.fields {
            Fields::Genesis {
                vault,
                admin,
                envelope_hash,
            } => {
                writer
                    .u8(0)
                    .unwrap()
                    .array(5)
                    .unwrap()
                    .bytes(vault)
                    .unwrap();
                write_peer(writer, admin);
                writer.bytes(envelope_hash).unwrap();
            }
            Fields::Grant(grant) => {
                writer.u8(1).unwrap().array(5).unwrap();
                write_peer(writer, &grant.peer);
                writer
                    .str(&grant.name)
                    .unwrap()
                    .bytes(&grant.transcript_hash)
                    .unwrap();
            }
        }
    }

    fn signature_input(&self) -> Vec<u8> {
        let mut writer = Encoder::new(Vec::new());
        writer.array(2).unwrap().str(MEMBERSHIP_DOMAIN).unwrap();
        self.encode_body(&mut writer);
        writer.into_writer()
    }

    fn hash(&self) -> [u8; 32] {
        let mut writer = Encoder::new(Vec::new());
        writer.array(2).unwrap().str(ENTRY_HASH_DOMAIN).unwrap();
        self.encode(&mut writer);
        Sha256::digest(writer.into_writer()).into()
    }

    pub(crate) fn encode(&self, writer: &mut Writer) {
        writer.array(2).unwrap();
        self.encode_body(writer);
        writer.bytes(&self.signature).unwrap();
    }

    pub(crate) fn decode(reader: &mut Decoder<'_>) -> Result<Self, PairingError> {
        array(reader, 2)?;
        array(reader, 5)?;
        let group = bytes(reader)?;
        let index = reader.u8().map_err(invalid)?;
        let previous_hash = bytes(reader)?;
        let kind = reader.u8().map_err(invalid)?;
        array(reader, 5)?;
        let fields = match kind {
            0 => Fields::Genesis {
                vault: bytes(reader)?,
                admin: read_peer(reader)?,
                envelope_hash: bytes(reader)?,
            },
            1 => Fields::Grant(Grant {
                peer: read_peer(reader)?,
                name: read_name(reader)?.to_owned(),
                transcript_hash: bytes(reader)?,
            }),
            _ => return Err(PairingError::Invalid),
        };
        Ok(Self {
            group,
            index,
            previous_hash,
            fields,
            signature: bytes(reader)?,
        })
    }

    pub fn verify_grant(&self, group: &Group, expected: &Grant) -> Result<(), PairingError> {
        if self.group != group.id
            || self.index == 0
            || usize::from(self.index) >= MAX_DEVICES
            || self.fields != Fields::Grant(expected.clone())
        {
            return Err(PairingError::Unauthorized);
        }
        self.verify(group.administrator.signing_key)
    }

    fn verify(&self, key: [u8; 32]) -> Result<(), PairingError> {
        VerifyingKey::from_bytes(&key)
            .and_then(|key| {
                key.verify_strict(
                    &self.signature_input(),
                    &Signature::from_bytes(&self.signature),
                )
            })
            .map_err(|_| PairingError::Unauthorized)
    }
}

#[derive(Clone)]
pub struct Membership {
    group: Group,
    entries: Vec<Entry>,
}

impl Membership {
    pub fn encode_chain(&self) -> Vec<u8> {
        let mut writer = Encoder::new(Vec::new());
        writer.array(self.entries.len() as u64).unwrap();
        for entry in &self.entries {
            entry.encode(&mut writer);
        }
        writer.into_writer()
    }

    pub fn decode_chain(group: &Group, input: &[u8]) -> Result<Self, PairingError> {
        let mut reader = Decoder::new(input);
        let count = reader
            .array()
            .map_err(invalid)?
            .ok_or(PairingError::Invalid)?;
        if count > MAX_DEVICES as u64 {
            return Err(PairingError::Invalid);
        }
        let entries = (0..count)
            .map(|_| Entry::decode(&mut reader))
            .collect::<Result<Vec<_>, _>>()?;
        let chain = Self::validate(group.clone(), entries)?;
        if chain.encode_chain() != input {
            return Err(PairingError::Invalid);
        }
        Ok(chain)
    }

    pub fn create(
        group: Group,
        envelope_hash: [u8; 32],
        key: &SigningKey,
    ) -> Result<Self, PairingError> {
        let fields = Fields::Genesis {
            vault: group.vault,
            admin: group.administrator,
            envelope_hash,
        };
        let mut membership = Self {
            group,
            entries: Vec::new(),
        };
        let entry = membership.sign(fields, key)?;
        membership.entries.push(entry);
        Ok(membership)
    }

    pub fn validate(group: Group, entries: Vec<Entry>) -> Result<Self, PairingError> {
        if entries.is_empty() || entries.len() > MAX_DEVICES {
            return Err(PairingError::Invalid);
        }
        let mut membership = Self {
            group,
            entries: Vec::with_capacity(entries.len()),
        };
        for entry in entries {
            if entry.group != membership.group.id
                || usize::from(entry.index) != membership.entries.len()
                || entry.previous_hash != membership.previous_hash()
            {
                return Err(PairingError::Unauthorized);
            }
            entry.verify(membership.group.administrator.signing_key)?;
            match &entry.fields {
                Fields::Genesis { vault, admin, .. }
                    if entry.index == 0
                        && *vault == membership.group.vault
                        && *admin == membership.group.administrator => {}
                Fields::Grant(grant) if entry.index > 0 => membership.check_grant(grant)?,
                _ => return Err(PairingError::Unauthorized),
            }
            membership.entries.push(entry);
        }
        Ok(membership)
    }

    pub fn group(&self) -> &Group {
        &self.group
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn grants(&self) -> impl Iterator<Item = &Grant> {
        self.entries.iter().filter_map(|entry| match &entry.fields {
            Fields::Grant(grant) => Some(grant),
            _ => None,
        })
    }

    pub(crate) fn authorized_peer(&self, id: [u8; 16], index: u8) -> Option<PeerIdentity> {
        let entries = self.entries.get(..=usize::from(index))?;
        if self.group.administrator.id == id {
            return Some(self.group.administrator);
        }
        entries.iter().find_map(|entry| match &entry.fields {
            Fields::Grant(grant) if grant.peer.id == id => Some(grant.peer),
            _ => None,
        })
    }

    pub fn tip(&self) -> (u8, [u8; 32]) {
        (
            self.entries.last().expect("verified genesis").index,
            self.previous_hash(),
        )
    }

    pub fn contains_tip(&self, (index, hash): (u8, [u8; 32])) -> bool {
        self.entries
            .get(usize::from(index))
            .is_some_and(|entry| entry.hash() == hash)
    }

    pub fn envelope_hash(&self) -> [u8; 32] {
        let Fields::Genesis { envelope_hash, .. } = self.entries[0].fields else {
            unreachable!("verified genesis");
        };
        envelope_hash
    }

    pub fn propose_grant(&self, grant: Grant, key: &SigningKey) -> Result<Self, PairingError> {
        self.check_grant(&grant)?;
        let entry = self.sign(Fields::Grant(grant), key)?;
        let mut next = self.clone();
        next.entries.push(entry);
        Ok(next)
    }

    fn check_grant(&self, grant: &Grant) -> Result<(), PairingError> {
        if self.entries.len() >= MAX_DEVICES {
            return Err(PairingError::Busy);
        }
        validate_name(&grant.name)?;
        VerifyingKey::from_bytes(&grant.peer.signing_key).map_err(invalid)?;
        let duplicate = |peer: PeerIdentity| {
            peer.id == grant.peer.id
                || peer.tls_spki == grant.peer.tls_spki
                || peer.signing_key == grant.peer.signing_key
        };
        if duplicate(self.group.administrator)
            || self.grants().any(|entry| {
                duplicate(entry.peer) || entry.transcript_hash == grant.transcript_hash
            })
        {
            return Err(PairingError::Unauthorized);
        }
        Ok(())
    }

    fn sign(&self, fields: Fields, key: &SigningKey) -> Result<Entry, PairingError> {
        if key.verifying_key().to_bytes() != self.group.administrator.signing_key {
            return Err(PairingError::Unauthorized);
        }
        let mut entry = Entry {
            group: self.group.id,
            index: self.entries.len() as u8,
            previous_hash: self.previous_hash(),
            fields,
            signature: [0; 64],
        };
        entry.signature = key.sign(&entry.signature_input()).to_bytes();
        Ok(entry)
    }

    fn previous_hash(&self) -> [u8; 32] {
        self.entries.last().map_or([0; 32], Entry::hash)
    }
}

pub fn envelope_hash(header: &[u8], wrapped_key: &[u8]) -> [u8; 32] {
    let mut writer = Encoder::new(Vec::new());
    writer
        .array(3)
        .unwrap()
        .str("vpg-envelope-1")
        .unwrap()
        .bytes(header)
        .unwrap()
        .bytes(wrapped_key)
        .unwrap();
    Sha256::digest(writer.into_writer()).into()
}

pub(crate) fn write_peer(writer: &mut Writer, peer: &PeerIdentity) {
    writer
        .bytes(&peer.id)
        .unwrap()
        .bytes(&peer.tls_spki)
        .unwrap()
        .bytes(&peer.signing_key)
        .unwrap();
}

pub(crate) fn read_peer(reader: &mut Decoder<'_>) -> Result<PeerIdentity, PairingError> {
    Ok(PeerIdentity {
        id: bytes(reader)?,
        tls_spki: bytes(reader)?,
        signing_key: bytes(reader)?,
    })
}

pub(crate) fn array(reader: &mut Decoder<'_>, count: u64) -> Result<(), PairingError> {
    if reader.array().map_err(invalid)? != Some(count) {
        return Err(PairingError::Invalid);
    }
    Ok(())
}

pub(crate) fn bytes<const N: usize>(reader: &mut Decoder<'_>) -> Result<[u8; N], PairingError> {
    reader.bytes().map_err(invalid)?.try_into().map_err(invalid)
}

pub(crate) fn read_name<'a>(reader: &mut Decoder<'a>) -> Result<&'a str, PairingError> {
    let name = reader.str().map_err(invalid)?;
    validate_name(name)?;
    Ok(name)
}

pub(crate) fn validate_name(name: &str) -> Result<(), PairingError> {
    if name.is_empty() || name.len() > 80 || name.chars().any(char::is_control) {
        return Err(PairingError::Invalid);
    }
    Ok(())
}

pub(crate) fn invalid<T>(_: T) -> PairingError {
    PairingError::Invalid
}
