use crate::{
    invitation::is_local_endpoint,
    membership::{array, bytes, invalid, read_name, read_peer, write_peer},
    Entry, Grant, Group, Membership, PairingError, PeerIdentity, TlsIdentity,
    MAX_MEMBERSHIP_ENTRIES,
};
use ed25519_dalek::SigningKey;
use minicbor::{Decoder, Encoder};
use std::net::SocketAddr;
use zeroize::Zeroizing;

const MAX_STATE_BYTES: usize = 48 * 1024;
const MAX_DATE_MS: u64 = 8_640_000_000_000_000;
type Writer = Encoder<Vec<u8>>;

pub struct DeviceKeys {
    id: [u8; 16],
    tls: TlsIdentity,
    signing: SigningKey,
}

impl DeviceKeys {
    pub fn generate() -> Result<Self, PairingError> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::getrandom(seed.as_mut()).map_err(|_| PairingError::Entropy)?;
        Ok(Self {
            id: identifier()?,
            tls: TlsIdentity::generate()?,
            signing: SigningKey::from_bytes(&seed),
        })
    }

    pub fn peer(&self) -> PeerIdentity {
        PeerIdentity {
            id: self.id,
            tls_spki: self.tls.spki(),
            signing_key: self.signing.verifying_key().to_bytes(),
        }
    }

    pub fn tls(&self) -> &TlsIdentity {
        &self.tls
    }

    pub fn signing(&self) -> &SigningKey {
        &self.signing
    }

    fn encode(&self, writer: &mut Writer) {
        let seed = Zeroizing::new(self.signing.to_bytes());
        writer
            .array(4)
            .unwrap()
            .bytes(&self.id)
            .unwrap()
            .bytes(self.tls.certificate_der())
            .unwrap()
            .bytes(self.tls.private_key_der())
            .unwrap()
            .bytes(seed.as_ref())
            .unwrap();
    }

    fn decode(reader: &mut Decoder<'_>) -> Result<Self, PairingError> {
        array(reader, 4)?;
        let id = bytes(reader)?;
        let cert = reader.bytes().map_err(invalid)?.to_vec();
        let key = Zeroizing::new(reader.bytes().map_err(invalid)?.to_vec());
        let seed = Zeroizing::new(bytes(reader)?);
        Ok(Self {
            id,
            tls: TlsIdentity::from_der(cert, key)?,
            signing: SigningKey::from_bytes(&seed),
        })
    }
}

pub struct AdministratorState {
    keys: DeviceKeys,
    endpoint: SocketAddr,
    membership: Membership,
    paired_at: Vec<Option<u64>>,
    transfer_pending: bool,
}

impl AdministratorState {
    pub fn create(
        vault: [u8; 16],
        envelope: [u8; 32],
        endpoint: SocketAddr,
    ) -> Result<Self, PairingError> {
        if !is_local_endpoint(endpoint) {
            return Err(PairingError::Invalid);
        }
        let keys = DeviceKeys::generate()?;
        let group = Group {
            id: identifier()?,
            vault,
            administrator: keys.peer(),
        };
        let membership = Membership::create(group, envelope, keys.signing())?;
        Ok(Self {
            keys,
            endpoint,
            membership,
            paired_at: Vec::new(),
            transfer_pending: false,
        })
    }

    pub fn keys(&self) -> &DeviceKeys {
        &self.keys
    }

    pub fn into_keys(self) -> DeviceKeys {
        self.keys
    }
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }
    pub fn membership(&self) -> &Membership {
        &self.membership
    }

    pub fn paired_at(&self) -> &[Option<u64>] {
        &self.paired_at
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, PairingError> {
        self.encode_with_dates(&self.membership, &self.paired_at)
    }

    pub fn transfer_pending(&self) -> bool {
        self.transfer_pending
    }

    /// Persist the candidate grant and the local pairing time together.
    pub fn encode_with_dates(
        &self,
        membership: &Membership,
        paired_at: &[Option<u64>],
    ) -> Result<Zeroizing<Vec<u8>>, PairingError> {
        self.encode_with_transfer_intent(membership, paired_at, self.transfer_pending)
    }

    /// Record the user's approval to prepare the vault in the same Keychain
    /// write as the grant, so lock or focus changes cannot lose that approval.
    pub fn encode_with_transfer_intent(
        &self,
        membership: &Membership,
        paired_at: &[Option<u64>],
        transfer_pending: bool,
    ) -> Result<Zeroizing<Vec<u8>>, PairingError> {
        if membership.group() != self.membership.group()
            || !membership.entries().starts_with(self.membership.entries())
            || (transfer_pending && membership.grants().next().is_none())
            || paired_at.len() != membership.grants().count()
            || !paired_at.starts_with(&self.paired_at)
            || paired_at.iter().flatten().any(|date| *date > MAX_DATE_MS)
        {
            return Err(PairingError::Invalid);
        }
        Ok(self.encode_fields(membership, Some(paired_at), transfer_pending))
    }

    fn encode_fields(
        &self,
        membership: &Membership,
        paired_at: Option<&[Option<u64>]>,
        transfer_pending: bool,
    ) -> Zeroizing<Vec<u8>> {
        let mut writer = Encoder::new(Vec::new());
        let version = if transfer_pending {
            3
        } else if paired_at.is_some() {
            2
        } else {
            1
        };
        writer
            .array(u64::from(version) + 5)
            .unwrap()
            .u8(version)
            .unwrap()
            .u8(0)
            .unwrap()
            .str(&self.endpoint.to_string())
            .unwrap();
        self.keys.encode(&mut writer);
        write_group(&mut writer, membership.group());
        writer.array(membership.entries().len() as u64).unwrap();
        for entry in membership.entries() {
            entry.encode(&mut writer);
        }
        if let Some(dates) = paired_at {
            writer.array(dates.len() as u64).unwrap();
            for date in dates {
                match date {
                    Some(date) => {
                        writer.u64(*date).unwrap();
                    }
                    None => {
                        writer.null().unwrap();
                    }
                }
            }
        }
        if transfer_pending {
            writer.bool(true).unwrap();
        }
        Zeroizing::new(writer.into_writer())
    }

    pub fn decode(
        protected: &[u8],
        vault: [u8; 16],
        envelope: [u8; 32],
    ) -> Result<Self, PairingError> {
        if protected.len() > MAX_STATE_BYTES {
            return Err(PairingError::Invalid);
        }
        let mut reader = Decoder::new(protected);
        let length = reader.array().map_err(invalid)?;
        let version = reader.u8().map_err(invalid)?;
        if !matches!(
            (length, version),
            (Some(6), 1) | (Some(7), 2) | (Some(8), 3)
        ) || reader.u8().map_err(invalid)? != 0
        {
            return Err(PairingError::Invalid);
        }
        let endpoint = read_endpoint(&mut reader)?;
        let keys = DeviceKeys::decode(&mut reader)?;
        let group = read_group(&mut reader)?;
        let count = reader
            .array()
            .map_err(invalid)?
            .ok_or(PairingError::Invalid)?;
        if !(1..=MAX_MEMBERSHIP_ENTRIES as u64).contains(&count)
            || group.vault != vault
            || group.administrator != keys.peer()
        {
            return Err(PairingError::Unauthorized);
        }
        let entries = (0..count)
            .map(|_| Entry::decode(&mut reader))
            .collect::<Result<_, _>>()?;
        let membership = Membership::validate(group, entries)?;
        if membership.envelope_hash() != envelope {
            return Err(PairingError::Unauthorized);
        }
        let grant_count = membership.grants().count();
        let paired_at = if version == 1 {
            vec![None; grant_count]
        } else {
            array(&mut reader, grant_count as u64)?;
            (0..grant_count)
                .map(|_| {
                    if reader.datatype().map_err(invalid)? == minicbor::data::Type::Null {
                        reader.null().map_err(invalid)?;
                        Ok(None)
                    } else {
                        reader.u64().map(Some).map_err(invalid)
                    }
                })
                .collect::<Result<_, _>>()?
        };
        let transfer_pending = version == 3 && reader.bool().map_err(invalid)?;
        let state = Self {
            keys,
            endpoint,
            membership,
            paired_at,
            transfer_pending,
        };
        let canonical = if version == 1 {
            state.encode_fields(&state.membership, None, false)
        } else {
            state.encode()?
        };
        if protected != canonical.as_slice() {
            return Err(PairingError::Invalid);
        }
        Ok(state)
    }
}

pub struct PhoneState {
    pub keys: DeviceKeys,
    pub endpoint: SocketAddr,
    pub group: Group,
    pub grant: Grant,
    pub verified: bool,
    pub tip: Option<(u8, [u8; 32])>,
}

impl PhoneState {
    /// Persist before sending approval, then persist again when the signed
    /// grant or matching membership chain has been verified.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, PairingError> {
        Self::encode_fields(
            &self.keys,
            self.endpoint,
            &self.group,
            &self.grant,
            self.verified,
            self.tip,
        )
    }

    pub fn encode_approval(
        keys: &DeviceKeys,
        endpoint: SocketAddr,
        group: &Group,
        grant: &Grant,
    ) -> Result<Zeroizing<Vec<u8>>, PairingError> {
        Self::encode_fields(keys, endpoint, group, grant, false, None)
    }

    fn encode_fields(
        keys: &DeviceKeys,
        endpoint: SocketAddr,
        group: &Group,
        grant: &Grant,
        verified: bool,
        tip: Option<(u8, [u8; 32])>,
    ) -> Result<Zeroizing<Vec<u8>>, PairingError> {
        if keys.peer() != grant.peer || !is_local_endpoint(endpoint) {
            return Err(PairingError::Unauthorized);
        }
        let mut writer = Encoder::new(Vec::new());
        writer
            .array(9)
            .unwrap()
            .u8(1)
            .unwrap()
            .u8(1)
            .unwrap()
            .str(&endpoint.to_string())
            .unwrap();
        keys.encode(&mut writer);
        write_group(&mut writer, group);
        writer
            .str(&grant.name)
            .unwrap()
            .bytes(&grant.transcript_hash)
            .unwrap()
            .bool(verified)
            .unwrap();
        match tip {
            Some((index, hash)) => {
                writer
                    .array(2)
                    .unwrap()
                    .u8(index)
                    .unwrap()
                    .bytes(&hash)
                    .unwrap();
            }
            None => {
                writer.null().unwrap();
            }
        }
        Ok(Zeroizing::new(writer.into_writer()))
    }

    pub fn decode(protected: &[u8]) -> Result<Self, PairingError> {
        let (state, removal) = Self::decode_with_removal(protected)?;
        if removal.is_some() {
            return Err(PairingError::Removed);
        }
        Ok(state)
    }

    /// Persist the signed removal proof together with the exact local pairing.
    pub fn encode_removed(
        &self,
        membership: &Membership,
    ) -> Result<Zeroizing<Vec<u8>>, PairingError> {
        if membership.group() != &self.group
            || !membership.grants().any(|grant| grant == &self.grant)
            || membership.revocation(self.grant.peer.id).is_none()
            || self.tip.is_some_and(|tip| !membership.contains_tip(tip))
        {
            return Err(PairingError::Unauthorized);
        }
        let mut writer = Encoder::new(Vec::new());
        writer.array(4).unwrap().u8(2).unwrap().u8(1).unwrap();
        writer.bytes(&self.encode()?).unwrap();
        writer.bytes(&membership.encode_chain()).unwrap();
        Ok(Zeroizing::new(writer.into_writer()))
    }

    pub fn decode_with_removal(
        protected: &[u8],
    ) -> Result<(Self, Option<Membership>), PairingError> {
        if protected.len() > MAX_STATE_BYTES {
            return Err(PairingError::Invalid);
        }
        let mut reader = Decoder::new(protected);
        if reader.array().map_err(invalid)? != Some(4) {
            return Ok((Self::decode_pairing(protected)?, None));
        }
        if reader.u8().map_err(invalid)? != 2 || reader.u8().map_err(invalid)? != 1 {
            return Err(PairingError::Invalid);
        }
        let state = Self::decode_pairing(reader.bytes().map_err(invalid)?)?;
        let membership = Membership::decode_chain(&state.group, reader.bytes().map_err(invalid)?)?;
        if state.encode_removed(&membership)?.as_slice() != protected {
            return Err(PairingError::Invalid);
        }
        Ok((state, Some(membership)))
    }

    fn decode_pairing(protected: &[u8]) -> Result<Self, PairingError> {
        let mut reader = state_reader(protected, 1, 9)?;
        let endpoint = read_endpoint(&mut reader)?;
        let keys = DeviceKeys::decode(&mut reader)?;
        let group = read_group(&mut reader)?;
        let name = read_name(&mut reader)?.to_owned();
        let transcript_hash = bytes(&mut reader)?;
        let verified = reader.bool().map_err(invalid)?;
        let tip = if reader.datatype().map_err(invalid)? == minicbor::data::Type::Null {
            reader.null().map_err(invalid)?;
            None
        } else {
            array(&mut reader, 2)?;
            let index = reader.u8().map_err(invalid)?;
            if !verified || index == 0 || usize::from(index) >= MAX_MEMBERSHIP_ENTRIES {
                return Err(PairingError::Invalid);
            }
            Some((index, bytes(&mut reader)?))
        };
        let grant = Grant {
            peer: keys.peer(),
            name,
            transcript_hash,
        };
        let state = Self {
            keys,
            endpoint,
            group,
            grant,
            verified,
            tip,
        };
        if protected != state.encode()?.as_slice() {
            return Err(PairingError::Invalid);
        }
        Ok(state)
    }
}

fn state_reader(protected: &[u8], kind: u8, count: u64) -> Result<Decoder<'_>, PairingError> {
    if protected.len() > MAX_STATE_BYTES {
        return Err(PairingError::Invalid);
    }
    let mut reader = Decoder::new(protected);
    array(&mut reader, count)?;
    if reader.u8().map_err(invalid)? != 1 || reader.u8().map_err(invalid)? != kind {
        return Err(PairingError::Invalid);
    }
    Ok(reader)
}

fn write_group(writer: &mut Writer, group: &Group) {
    writer
        .array(5)
        .unwrap()
        .bytes(&group.id)
        .unwrap()
        .bytes(&group.vault)
        .unwrap();
    write_peer(writer, &group.administrator);
}

fn read_group(reader: &mut Decoder<'_>) -> Result<Group, PairingError> {
    array(reader, 5)?;
    Ok(Group {
        id: bytes(reader)?,
        vault: bytes(reader)?,
        administrator: read_peer(reader)?,
    })
}

fn read_endpoint(reader: &mut Decoder<'_>) -> Result<SocketAddr, PairingError> {
    let endpoint = reader.str().map_err(invalid)?.parse().map_err(invalid)?;
    if !is_local_endpoint(endpoint) {
        return Err(PairingError::Invalid);
    }
    Ok(endpoint)
}

fn identifier() -> Result<[u8; 16], PairingError> {
    let mut id = [0; 16];
    getrandom::getrandom(&mut id).map_err(|_| PairingError::Entropy)?;
    Ok(id)
}

#[cfg(test)]
mod administrator_tests {
    use super::*;

    #[test]
    fn pairing_dates_round_trip_and_legacy_grants_have_no_date() {
        let vault = [1; 16];
        let envelope = [2; 32];
        let state =
            AdministratorState::create(vault, envelope, "192.168.0.5:39012".parse().unwrap())
                .unwrap();
        let phone = DeviceKeys::generate().unwrap();
        let grant = Grant {
            peer: phone.peer(),
            name: "Example Phone".to_owned(),
            transcript_hash: [3; 32],
        };
        let membership = state
            .membership()
            .propose_grant(grant.clone(), state.keys().signing())
            .unwrap();
        let legacy = state.encode_fields(&membership, None, false);
        let restored = AdministratorState::decode(&legacy, vault, envelope).unwrap();
        assert_eq!(restored.membership().grants().next(), Some(&grant));
        assert_eq!(restored.paired_at(), &[None]);

        let paired_at = Some(1_800_000_000_000);
        let updated = state.encode_with_dates(&membership, &[paired_at]).unwrap();
        let reopened = AdministratorState::decode(&updated, vault, envelope).unwrap();
        assert_eq!(reopened.membership().tip(), restored.membership().tip());
        assert_eq!(reopened.paired_at(), &[paired_at]);
        assert_eq!(reopened.encode().unwrap().as_slice(), updated.as_slice());
        assert!(!restored.transfer_pending());
        assert!(!reopened.transfer_pending());
        let pending = state
            .encode_with_transfer_intent(&membership, &[paired_at], true)
            .unwrap();
        let pending = AdministratorState::decode(&pending, vault, envelope).unwrap();
        assert!(pending.transfer_pending());
        assert_eq!(pending.membership().grants().next(), Some(&grant));
        let finished = pending
            .encode_with_transfer_intent(&membership, &[paired_at], false)
            .unwrap();
        assert!(!AdministratorState::decode(&finished, vault, envelope)
            .unwrap()
            .transfer_pending());
        assert!(state
            .encode_with_transfer_intent(state.membership(), &[], true)
            .is_err());
        assert!(state.encode_with_dates(&membership, &[]).is_err());
    }
}
