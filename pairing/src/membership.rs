use crate::{PairingError, PeerIdentity};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};

pub const MAX_DEVICES: usize = 5;
pub const MAX_LIFETIME_DEVICES: usize = 64;
pub const MAX_MEMBERSHIP_ENTRIES: usize = 2 * MAX_LIFETIME_DEVICES - 1;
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
pub struct Revoke {
    pub device: [u8; 16],
    pub cutoff_counter: u64,
    pub cutoff_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Fields {
    Genesis {
        vault: [u8; 16],
        admin: PeerIdentity,
        envelope_hash: [u8; 32],
    },
    Grant(Grant),
    Revoke(Revoke),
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
            Fields::Revoke(revoke) => {
                writer
                    .u8(2)
                    .unwrap()
                    .array(3)
                    .unwrap()
                    .bytes(&revoke.device)
                    .unwrap()
                    .u64(revoke.cutoff_counter)
                    .unwrap()
                    .bytes(&revoke.cutoff_hash)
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
        let fields = match kind {
            0 => {
                array(reader, 5)?;
                Fields::Genesis {
                    vault: bytes(reader)?,
                    admin: read_peer(reader)?,
                    envelope_hash: bytes(reader)?,
                }
            }
            1 => {
                array(reader, 5)?;
                Fields::Grant(Grant {
                    peer: read_peer(reader)?,
                    name: read_name(reader)?.to_owned(),
                    transcript_hash: bytes(reader)?,
                })
            }
            2 => {
                array(reader, 3)?;
                Fields::Revoke(Revoke {
                    device: bytes(reader)?,
                    cutoff_counter: reader.u64().map_err(invalid)?,
                    cutoff_hash: bytes(reader)?,
                })
            }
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
            || usize::from(self.index) >= MAX_MEMBERSHIP_ENTRIES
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
        if count > MAX_MEMBERSHIP_ENTRIES as u64 {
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
        if entries.is_empty() || entries.len() > MAX_MEMBERSHIP_ENTRIES {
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
                Fields::Revoke(revoke) if entry.index > 0 => membership.check_revoke(revoke)?,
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

    pub fn active_grants(&self) -> impl Iterator<Item = &Grant> {
        self.grants()
            .filter(|grant| self.revocation(grant.peer.id).is_none())
    }

    pub fn revocations(&self) -> impl Iterator<Item = &Revoke> {
        self.entries.iter().filter_map(|entry| match &entry.fields {
            Fields::Revoke(revoke) => Some(revoke),
            _ => None,
        })
    }

    pub fn revocation(&self, device: [u8; 16]) -> Option<&Revoke> {
        self.revocations().find(|revoke| revoke.device == device)
    }

    pub(crate) fn authorized_peer(&self, id: [u8; 16], index: u8) -> Option<PeerIdentity> {
        let entries = self.entries.get(..=usize::from(index))?;
        if self.group.administrator.id == id {
            return Some(self.group.administrator);
        }
        entries
            .iter()
            .rev()
            .find_map(|entry| match &entry.fields {
                Fields::Grant(grant) if grant.peer.id == id => Some(Some(grant.peer)),
                Fields::Revoke(revoke) if revoke.device == id => Some(None),
                _ => None,
            })
            .flatten()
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

    pub fn propose_revoke(&self, revoke: Revoke, key: &SigningKey) -> Result<Self, PairingError> {
        self.check_revoke(&revoke)?;
        let mut next = self.clone();
        next.entries.push(self.sign(Fields::Revoke(revoke), key)?);
        Ok(next)
    }

    fn check_revoke(&self, revoke: &Revoke) -> Result<(), PairingError> {
        if revoke.cutoff_counter > crate::history::MAX_CHANGES as u64
            || (revoke.cutoff_counter == 0) != (revoke.cutoff_hash == [0; 32])
            || !self
                .active_grants()
                .any(|grant| grant.peer.id == revoke.device)
        {
            return Err(PairingError::Unauthorized);
        }
        Ok(())
    }

    fn check_grant(&self, grant: &Grant) -> Result<(), PairingError> {
        self.check_new_peer(grant.peer)?;
        validate_name(&grant.name)?;
        if self
            .grants()
            .any(|entry| entry.transcript_hash == grant.transcript_hash)
        {
            return Err(PairingError::Unauthorized);
        }
        Ok(())
    }

    pub(crate) fn check_new_peer(&self, candidate: PeerIdentity) -> Result<(), PairingError> {
        VerifyingKey::from_bytes(&candidate.signing_key).map_err(invalid)?;
        let matches = |peer: PeerIdentity| {
            peer.id == candidate.id
                || peer.tls_spki == candidate.tls_spki
                || peer.signing_key == candidate.signing_key
        };
        if matches(self.group.administrator) || self.grants().any(|grant| matches(grant.peer)) {
            return Err(PairingError::Unauthorized);
        }
        if self.active_grants().count() + 1 >= MAX_DEVICES
            || self.grants().count() + 1 >= MAX_LIFETIME_DEVICES
        {
            return Err(PairingError::Busy);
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

#[cfg(test)]
mod removal_tests {
    use super::*;

    #[test]
    fn decodes_signed_removal_and_keeps_the_historical_grant() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let group = Group {
            id: [2; 16],
            vault: [3; 16],
            administrator: PeerIdentity {
                id: [4; 16],
                tls_spki: [5; 32],
                signing_key: key.verifying_key().to_bytes(),
            },
        };
        let peer = PeerIdentity {
            id: [6; 16],
            tls_spki: [7; 32],
            signing_key: SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes(),
        };
        let grant = Grant {
            peer,
            name: "Phone".to_owned(),
            transcript_hash: [9; 32],
        };
        let membership = Membership::create(group.clone(), [10; 32], &key)
            .unwrap()
            .propose_grant(grant.clone(), &key)
            .unwrap();
        let mut body = Encoder::new(Vec::new());
        body.array(5)
            .unwrap()
            .bytes(&group.id)
            .unwrap()
            .u8(2)
            .unwrap()
            .bytes(&membership.tip().1)
            .unwrap()
            .u8(2)
            .unwrap()
            .array(3)
            .unwrap()
            .bytes(&peer.id)
            .unwrap()
            .u64(5)
            .unwrap()
            .bytes(&[11; 32])
            .unwrap();
        let mut signature_input = Encoder::new(Vec::new());
        signature_input
            .array(2)
            .unwrap()
            .str("vpg-membership-1")
            .unwrap();
        signature_input.writer_mut().extend(body.writer());
        let signature = key.sign(signature_input.writer());
        let mut chain = Encoder::new(Vec::new());
        chain.array(3).unwrap();
        for entry in membership.entries() {
            entry.encode(&mut chain);
        }
        chain.array(2).unwrap();
        chain.writer_mut().extend(body.into_writer());
        chain.bytes(&signature.to_bytes()).unwrap();

        let removed = Membership::decode_chain(&group, chain.writer()).unwrap();
        assert_eq!(removed.grants().next(), Some(&grant));
        assert_eq!(removed.authorized_peer(peer.id, 1), Some(peer));
        assert_eq!(removed.authorized_peer(peer.id, 2), None);
    }
}
