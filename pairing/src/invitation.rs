use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use minicbor::{Decoder, Encoder};
use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const PREFIX: &str = "vpgpair1:";
const MAX_QR_LENGTH: usize = 1024;
const INVITATION_LIFETIME: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingError {
    Invalid,
    Unauthorized,
    Expired,
    Busy,
    AlreadyPaired,
    Removed,
    RemovalStorageUnavailable,
    Entropy,
    MissingDependency,
    Reconciliation,
    Transport,
}

impl std::fmt::Display for PairingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for PairingError {}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PeerIdentity {
    pub id: [u8; 16],
    pub tls_spki: [u8; 32],
    pub signing_key: [u8; 32],
}

enum State {
    Displayed,
    Reserved(PeerIdentity),
    Inactive,
}

pub struct Invitation {
    pub group: [u8; 16],
    pub vault: [u8; 16],
    pub mac: PeerIdentity,
    pub endpoint: SocketAddr,
    pub id: [u8; 16],
    secret: Zeroizing<[u8; 32]>,
    expires: Option<Instant>,
    state: State,
}

impl Invitation {
    pub fn new(
        group: [u8; 16],
        vault: [u8; 16],
        mac: PeerIdentity,
        endpoint: SocketAddr,
        now: Instant,
    ) -> Result<Self, PairingError> {
        if !is_local_endpoint(endpoint) {
            return Err(PairingError::Invalid);
        }
        let mut id = [0; 16];
        let mut secret = Zeroizing::new([0; 32]);
        getrandom::getrandom(&mut id).map_err(|_| PairingError::Entropy)?;
        getrandom::getrandom(secret.as_mut()).map_err(|_| PairingError::Entropy)?;
        Ok(Self {
            group,
            vault,
            mac,
            endpoint,
            id,
            secret,
            expires: Some(now + INVITATION_LIFETIME),
            state: State::Displayed,
        })
    }

    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    pub fn qr(&self) -> Result<Zeroizing<String>, PairingError> {
        if matches!(self.state, State::Inactive) {
            return Err(PairingError::Unauthorized);
        }
        let bytes = self.canonical()?;
        let mut qr = Zeroizing::new(String::from(PREFIX));
        URL_SAFE_NO_PAD.encode_string(&*bytes, &mut qr);
        Ok(qr)
    }

    pub fn parse(qr: &str) -> Result<Self, PairingError> {
        if qr.len() > MAX_QR_LENGTH {
            return Err(PairingError::Invalid);
        }
        let text = qr.strip_prefix(PREFIX).ok_or(PairingError::Invalid)?;
        let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(text).map_err(invalid)?);
        let mut reader = Decoder::new(&bytes);
        if reader.array().map_err(invalid)? != Some(10) || reader.u8().map_err(invalid)? != 1 {
            return Err(PairingError::Invalid);
        }
        let group = bytes_field(&mut reader)?;
        let vault = bytes_field(&mut reader)?;
        let mac = PeerIdentity {
            id: bytes_field(&mut reader)?,
            tls_spki: bytes_field(&mut reader)?,
            signing_key: bytes_field(&mut reader)?,
        };
        let ip: IpAddr = reader.str().map_err(invalid)?.parse().map_err(invalid)?;
        let endpoint = SocketAddr::new(ip, reader.u16().map_err(invalid)?);
        let id = bytes_field(&mut reader)?;
        let secret = Zeroizing::new(bytes_field(&mut reader)?);
        let invitation = Self {
            group,
            vault,
            mac,
            endpoint,
            id,
            secret,
            expires: None,
            state: State::Displayed,
        };
        if !is_local_endpoint(endpoint)
            || reader.position() != bytes.len()
            || invitation.canonical()?.as_slice() != bytes.as_slice()
        {
            return Err(PairingError::Invalid);
        }
        Ok(invitation)
    }

    pub fn reserve(
        &mut self,
        secret: [u8; 32],
        phone: PeerIdentity,
        now: Instant,
    ) -> Result<(), PairingError> {
        let secret = Zeroizing::new(secret);
        if !bool::from(self.secret.ct_eq(secret.as_ref()))
            || phone.id == self.mac.id
            || phone.tls_spki == self.mac.tls_spki
            || phone.signing_key == self.mac.signing_key
        {
            return Err(PairingError::Unauthorized);
        }
        self.check_time(now)?;
        match self.state {
            State::Displayed => {
                self.state = State::Reserved(phone);
                Ok(())
            }
            State::Reserved(_) => Err(PairingError::Busy),
            State::Inactive => Err(PairingError::Unauthorized),
        }
    }

    /// The caller must commit the grant before returning success to the phone.
    /// A failed commit burns the invitation.
    pub fn consume(&mut self, phone: PeerIdentity, now: Instant) -> Result<(), PairingError> {
        self.check_time(now)?;
        if !matches!(self.state, State::Reserved(peer) if phone == peer) {
            return Err(PairingError::Unauthorized);
        }
        self.cancel();
        Ok(())
    }

    pub fn cancel(&mut self) {
        self.state = State::Inactive;
        self.secret.zeroize();
    }

    fn check_time(&mut self, now: Instant) -> Result<(), PairingError> {
        if !self.expires.is_some_and(|expires| now < expires) {
            self.cancel();
            return Err(PairingError::Expired);
        }
        Ok(())
    }

    fn canonical(&self) -> Result<Zeroizing<Vec<u8>>, PairingError> {
        let mut encoder = Encoder::new(Vec::new());
        encoder
            .array(10)
            .map_err(invalid)?
            .u8(1)
            .map_err(invalid)?
            .bytes(&self.group)
            .map_err(invalid)?
            .bytes(&self.vault)
            .map_err(invalid)?
            .bytes(&self.mac.id)
            .map_err(invalid)?
            .bytes(&self.mac.tls_spki)
            .map_err(invalid)?
            .bytes(&self.mac.signing_key)
            .map_err(invalid)?
            .str(&self.endpoint.ip().to_string())
            .map_err(invalid)?
            .u16(self.endpoint.port())
            .map_err(invalid)?
            .bytes(&self.id)
            .map_err(invalid)?
            .bytes(self.secret.as_ref())
            .map_err(invalid)?;
        Ok(Zeroizing::new(encoder.into_writer()))
    }
}

fn bytes_field<const N: usize>(reader: &mut Decoder<'_>) -> Result<[u8; N], PairingError> {
    reader.bytes().map_err(invalid)?.try_into().map_err(invalid)
}

pub(crate) fn is_local_endpoint(endpoint: SocketAddr) -> bool {
    endpoint.port() != 0
        && match endpoint.ip() {
            IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
        }
}

fn invalid<T>(_: T) -> PairingError {
    PairingError::Invalid
}
