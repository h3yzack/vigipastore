use crate::{
    bootstrap_hash, wire::MAX_CHUNK, Channel, Message, PairingError, TlsMode, TransferOffer,
};

use sha2::Digest;
use std::io::{self, Read};

impl TransferOffer {
    pub fn for_package(package: &[u8]) -> Result<Self, PairingError> {
        if package.is_empty() || package.len() > crate::MAX_BOOTSTRAP_BYTES {
            return Err(PairingError::Invalid);
        }
        let mut id = [0; 16];
        getrandom::getrandom(&mut id).map_err(|_| PairingError::Entropy)?;
        Ok(Self {
            id,
            length: package.len() as u64,
            hash: bootstrap_hash(package),
        })
    }

    pub fn matches_package(&self, package: &[u8]) -> bool {
        package.len() as u64 == self.length && bootstrap_hash(package) == self.hash
    }

    pub fn verify_reader(&self, input: impl Read) -> io::Result<bool> {
        if self.length == 0 || self.length > crate::MAX_BOOTSTRAP_BYTES as u64 {
            return Ok(false);
        }
        let mut input = input.take(self.length + 1);
        let mut hash = crate::bootstrap::bootstrap_hasher(self.length);
        let mut buffer = [0u8; MAX_CHUNK];
        let mut length = 0;
        loop {
            let count = input.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            length += count as u64;
            hash.update(&buffer[..count]);
        }
        let hash: [u8; 32] = hash.finalize().into();
        Ok(length == self.length && hash == self.hash)
    }
}

/// Serve a pinned offer after the caller has completed membership agreement.
pub fn send_first_transfer(
    channel: &mut Channel,
    offer: TransferOffer,
    package: &[u8],
    mut check_authorized: impl FnMut() -> Result<(), PairingError>,
) -> Result<(), PairingError> {
    if channel.mode() != TlsMode::Reconnect || !offer.matches_package(package) {
        return Err(PairingError::Unauthorized);
    }
    check_authorized()?;
    let request = Message::read(channel)?;
    send_requested_transfer(channel, request, offer, package, check_authorized)
}

pub fn send_requested_transfer(
    channel: &mut Channel,
    request: Message,
    offer: TransferOffer,
    package: &[u8],
    mut check_authorized: impl FnMut() -> Result<(), PairingError>,
) -> Result<(), PairingError> {
    if channel.mode() != TlsMode::Reconnect || package.len() as u64 != offer.length {
        return Err(PairingError::Unauthorized);
    }
    check_authorized()?;
    let Message::TransferRequest { id, offset } = request else {
        return Err(PairingError::Invalid);
    };
    if offset > offer.length || id.is_some_and(|id| id != offer.id) {
        Message::Error(6).write(channel)?;
        return Err(PairingError::Expired);
    }
    Message::TransferOffer(offer).write(channel)?;
    let mut offset = offset as usize;
    for bytes in package[offset..].chunks(MAX_CHUNK) {
        check_authorized()?;
        Message::TransferChunk {
            id: offer.id,
            offset: offset as u64,
            bytes: bytes.to_vec(),
        }
        .write(channel)?;
        offset += bytes.len();
    }
    Ok(())
}

/// Receive the offered encrypted bytes into private staging. The caller
/// records offsets only after durable writes and verifies the package hash.
pub fn receive_first_transfer(
    channel: &mut Channel,
    resume: Option<(TransferOffer, u64)>,
    mut stage: impl FnMut(TransferOffer, u64, &[u8]) -> Result<(), PairingError>,
) -> Result<TransferOffer, PairingError> {
    if channel.mode() != TlsMode::Reconnect {
        return Err(PairingError::Unauthorized);
    }
    let mut offset = resume.map_or(0, |(_, offset)| offset);
    Message::TransferRequest {
        id: resume.map(|(offer, _)| offer.id),
        offset,
    }
    .write(channel)?;
    let offer = match Message::read(channel)? {
        Message::TransferOffer(offer) => offer,
        Message::Error(6) => return Err(PairingError::Expired),
        Message::Error(5) => return Err(PairingError::Busy),
        _ => return Err(PairingError::Invalid),
    };
    if resume.is_some_and(|(expected, _)| expected != offer) || offset > offer.length {
        return Err(PairingError::Expired);
    }
    while offset < offer.length {
        let Message::TransferChunk {
            id,
            offset: actual,
            bytes,
        } = Message::read(channel)?
        else {
            return Err(PairingError::Invalid);
        };
        if id != offer.id || actual != offset || bytes.len() as u64 > offer.length - offset {
            return Err(PairingError::Invalid);
        }
        stage(offer, offset, &bytes)?;
        offset += bytes.len() as u64;
    }
    Ok(offer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TlsIdentity;
    use std::net::TcpListener;

    #[test]
    fn streamed_hash_matches_canonical_encoding_across_length_boundaries() {
        for length in [1, 23, 24, 255, 256, 65535, 65536, 65537] {
            let package = vec![7; length];
            let mut canonical = minicbor::Encoder::new(Vec::new());
            canonical
                .array(2)
                .unwrap()
                .str("vpg-bootstrap-1")
                .unwrap()
                .bytes(&package)
                .unwrap();
            let offer = TransferOffer::for_package(&package).unwrap();
            assert_eq!(
                offer.hash.as_slice(),
                &<[u8; 32]>::from(sha2::Sha256::digest(canonical.into_writer()))
            );
            assert!(offer.verify_reader(package.as_slice()).unwrap());
            assert!(!offer.verify_reader(&package[..length - 1]).unwrap());
        }
    }

    #[test]
    fn rejected_offer_and_interrupted_transfer_resume_at_the_saved_offset() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let admin = TlsIdentity::generate().unwrap();
        let phone = TlsIdentity::generate().unwrap();
        let package = vec![9u8; MAX_CHUNK + 17];
        let offer = TransferOffer::for_package(&package).unwrap();
        std::thread::scope(|threads| {
            let server = threads.spawn(|| {
                for _ in 0..3 {
                    let (stream, _) = listener.accept().unwrap();
                    let mut channel =
                        Channel::accept(stream, &admin, false, vec![phone.spki()]).unwrap();
                    let _ = send_first_transfer(&mut channel, offer, &package, || Ok(()));
                }
            });
            let connect =
                || Channel::connect(endpoint, TlsMode::Reconnect, &phone, admin.spki()).unwrap();
            let mut stale = offer;
            stale.id[0] ^= 1;
            assert_eq!(
                receive_first_transfer(&mut connect(), Some((stale, 0)), |_, _, _| panic!(
                    "stale offer wrote data"
                )),
                Err(PairingError::Expired)
            );

            let mut staged = Vec::new();
            let mut first = connect();
            assert_eq!(
                receive_first_transfer(&mut first, None, |received, offset, bytes| {
                    assert_eq!(received, offer);
                    assert_eq!(offset, 0);
                    staged.extend_from_slice(bytes);
                    Err(PairingError::Transport)
                }),
                Err(PairingError::Transport)
            );
            drop(first);
            assert_eq!(staged.len(), MAX_CHUNK);
            let received = receive_first_transfer(
                &mut connect(),
                Some((offer, staged.len() as u64)),
                |_, offset, bytes| {
                    assert_eq!(offset, staged.len() as u64);
                    staged.extend_from_slice(bytes);
                    Ok(())
                },
            )
            .unwrap();
            assert!(received.matches_package(&staged));
            assert_eq!(staged, package);
            server.join().unwrap();
        });
    }
}
