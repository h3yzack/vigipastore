use crate::{
    membership::{array, bytes, invalid, read_name, read_peer, write_peer},
    Entry, PairingError, PeerIdentity, Transcript, MAX_LIFETIME_DEVICES, MAX_MEMBERSHIP_ENTRIES,
};
use minicbor::{Decoder, Encoder};
use std::io::{Read, Write};
use zeroize::Zeroizing;

pub(crate) const MAX_FRAME: usize = 2 * 1024 * 1024;
pub(crate) const MAX_BATCH: u8 = 64;
pub(crate) const MAX_CHUNK: usize = 65536;
pub(crate) const MAX_MEMBERSHIP_BATCH: usize = 64;
pub(crate) const ALREADY_PAIRED: u8 = 10;

pub struct PairHello {
    pub invitation: [u8; 16],
    pub secret: Zeroizing<[u8; 32]>,
    pub peer: PeerIdentity,
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub origin: [u8; 16],
    pub counter: u64,
    pub hash: [u8; 32],
}

#[derive(PartialEq, Eq)]
pub struct SyncHello {
    pub group: [u8; 16],
    pub vault: [u8; 16],
    pub index: u8,
    pub membership_hash: [u8; 32],
    pub envelope_hash: [u8; 32],
    pub cursors: Vec<Cursor>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferOffer {
    pub id: [u8; 16],
    pub length: u64,
    pub hash: [u8; 32],
}

pub enum Message {
    PairHello(PairHello),
    ProvenPairHello {
        hello: PairHello,
        proof: [u8; 64],
    },
    Challenge {
        body: Vec<u8>,
        signature: [u8; 64],
    },
    Approval {
        hash: [u8; 32],
        signature: [u8; 64],
    },
    Result {
        hash: [u8; 32],
        grant: Entry,
    },
    SyncHello(SyncHello),
    Membership {
        first_index: u8,
        entries: Vec<Entry>,
    },
    ChangeRequest {
        origin: [u8; 16],
        first: u64,
        max_count: u8,
    },
    ChangeBatch {
        origin: [u8; 16],
        first: u64,
        entries: Vec<Vec<u8>>,
    },
    DurableAck(Cursor),
    TransferOffer(TransferOffer),
    TransferChunk {
        id: [u8; 16],
        offset: u64,
        bytes: Vec<u8>,
    },
    TransferRequest {
        id: Option<[u8; 16]>,
        offset: u64,
    },
    TransferAck {
        id: [u8; 16],
        hash: [u8; 32],
    },
    Error(u8),
}

impl Message {
    pub fn challenge(transcript: &Transcript, signature: [u8; 64]) -> Self {
        Self::Challenge {
            body: transcript.body(),
            signature,
        }
    }

    pub fn verify_challenge(&self, transcript: &Transcript) -> Result<(), PairingError> {
        match self {
            Self::Challenge { body, signature } if *body == transcript.body() => {
                transcript.verify_challenge(*signature)
            }
            _ => Err(PairingError::Unauthorized),
        }
    }

    pub fn write(&self, writer: &mut impl Write) -> Result<(), PairingError> {
        let message = self.encode();
        if message.len() > MAX_FRAME {
            return Err(PairingError::Invalid);
        }
        writer
            .write_all(&(message.len() as u32).to_be_bytes())
            .map_err(transport)?;
        writer.write_all(&message).map_err(transport)?;
        writer.flush().map_err(transport)
    }

    pub fn read(reader: &mut impl Read) -> Result<Self, PairingError> {
        let mut length = [0; 4];
        reader.read_exact(&mut length).map_err(transport)?;
        let length = u32::from_be_bytes(length) as usize;
        if !(1..=MAX_FRAME).contains(&length) {
            return Err(PairingError::Invalid);
        }
        let mut frame = Zeroizing::new(vec![0; length]);
        reader.read_exact(&mut frame).map_err(transport)?;
        Self::decode(&frame)
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut writer = Encoder::new(Vec::new());
        writer.array(3).unwrap().u8(1).unwrap();
        match self {
            Self::PairHello(hello) => {
                writer.u8(1).unwrap().array(6).unwrap();
                write_pair_hello(&mut writer, hello);
            }
            Self::ProvenPairHello { hello, proof } => {
                writer.u8(5).unwrap().array(7).unwrap();
                write_pair_hello(&mut writer, hello);
                writer.bytes(proof).unwrap();
            }
            Self::Challenge { body, signature } => {
                writer.u8(2).unwrap().array(2).unwrap();
                writer.writer_mut().extend_from_slice(body);
                writer.bytes(signature).unwrap();
            }
            Self::Approval { hash, signature } => {
                writer
                    .u8(3)
                    .unwrap()
                    .array(2)
                    .unwrap()
                    .bytes(hash)
                    .unwrap()
                    .bytes(signature)
                    .unwrap();
            }
            Self::Result { hash, grant } => {
                writer.u8(4).unwrap().array(2).unwrap().bytes(hash).unwrap();
                grant.encode(&mut writer);
            }
            Self::SyncHello(hello) => {
                writer
                    .u8(10)
                    .unwrap()
                    .array(6)
                    .unwrap()
                    .bytes(&hello.group)
                    .unwrap()
                    .bytes(&hello.vault)
                    .unwrap()
                    .u8(hello.index)
                    .unwrap()
                    .bytes(&hello.membership_hash)
                    .unwrap()
                    .bytes(&hello.envelope_hash)
                    .unwrap()
                    .array(hello.cursors.len() as u64)
                    .unwrap();
                for cursor in &hello.cursors {
                    write_cursor(&mut writer, cursor);
                }
            }
            Self::Membership {
                first_index,
                entries,
            } => {
                writer
                    .u8(11)
                    .unwrap()
                    .array(2)
                    .unwrap()
                    .u8(*first_index)
                    .unwrap()
                    .array(entries.len() as u64)
                    .unwrap();
                for entry in entries {
                    entry.encode(&mut writer);
                }
            }
            Self::ChangeRequest {
                origin,
                first,
                max_count,
            } => {
                writer
                    .u8(12)
                    .unwrap()
                    .array(3)
                    .unwrap()
                    .bytes(origin)
                    .unwrap()
                    .u64(*first)
                    .unwrap()
                    .u8(*max_count)
                    .unwrap();
            }
            Self::ChangeBatch {
                origin,
                first,
                entries,
            } => {
                writer
                    .u8(13)
                    .unwrap()
                    .array(3)
                    .unwrap()
                    .bytes(origin)
                    .unwrap()
                    .u64(*first)
                    .unwrap()
                    .array(entries.len() as u64)
                    .unwrap();
                for entry in entries {
                    writer.writer_mut().extend_from_slice(entry);
                }
            }
            Self::DurableAck(cursor) => {
                writer.u8(14).unwrap();
                write_cursor(&mut writer, cursor);
            }
            Self::TransferOffer(offer) => {
                writer
                    .u8(15)
                    .unwrap()
                    .array(3)
                    .unwrap()
                    .bytes(&offer.id)
                    .unwrap()
                    .u64(offer.length)
                    .unwrap()
                    .bytes(&offer.hash)
                    .unwrap();
            }
            Self::TransferChunk { id, offset, bytes } => {
                writer
                    .u8(16)
                    .unwrap()
                    .array(3)
                    .unwrap()
                    .bytes(id)
                    .unwrap()
                    .u64(*offset)
                    .unwrap()
                    .bytes(bytes)
                    .unwrap();
            }
            Self::TransferRequest { id, offset } => {
                writer.u8(17).unwrap().array(2).unwrap();
                match id {
                    Some(id) => {
                        writer.bytes(id).unwrap();
                    }
                    None => {
                        writer.null().unwrap();
                    }
                }
                writer.u64(*offset).unwrap();
            }
            Self::TransferAck { id, hash } => {
                writer
                    .u8(18)
                    .unwrap()
                    .array(2)
                    .unwrap()
                    .bytes(id)
                    .unwrap()
                    .bytes(hash)
                    .unwrap();
            }
            Self::Error(code) => {
                writer.u8(19).unwrap().array(1).unwrap().u8(*code).unwrap();
            }
        }
        Zeroizing::new(writer.into_writer())
    }

    fn decode(frame: &[u8]) -> Result<Self, PairingError> {
        let mut reader = Decoder::new(frame);
        array(&mut reader, 3)?;
        if reader.u8().map_err(invalid)? != 1 {
            return Err(PairingError::Invalid);
        }
        let message = match reader.u8().map_err(invalid)? {
            1 => {
                array(&mut reader, 6)?;
                Self::PairHello(read_pair_hello(&mut reader)?)
            }
            2 => {
                array(&mut reader, 2)?;
                let start = reader.position();
                array(&mut reader, 11)?;
                let group = bytes::<16>(&mut reader)?;
                let vault = bytes::<16>(&mut reader)?;
                let invitation = bytes::<16>(&mut reader)?;
                let mac = read_peer(&mut reader)?;
                let phone = read_peer(&mut reader)?;
                let name = read_name(&mut reader)?;
                let exporter = bytes::<32>(&mut reader)?;
                let mut body = Encoder::new(Vec::new());
                body.array(11)
                    .unwrap()
                    .bytes(&group)
                    .unwrap()
                    .bytes(&vault)
                    .unwrap()
                    .bytes(&invitation)
                    .unwrap();
                write_peer(&mut body, &mac);
                write_peer(&mut body, &phone);
                body.str(name).unwrap().bytes(&exporter).unwrap();
                let body = body.into_writer();
                if frame[start..reader.position()] != body {
                    return Err(PairingError::Invalid);
                }
                Self::Challenge {
                    body,
                    signature: bytes(&mut reader)?,
                }
            }
            3 => {
                array(&mut reader, 2)?;
                Self::Approval {
                    hash: bytes(&mut reader)?,
                    signature: bytes(&mut reader)?,
                }
            }
            4 => {
                array(&mut reader, 2)?;
                Self::Result {
                    hash: bytes(&mut reader)?,
                    grant: Entry::decode(&mut reader)?,
                }
            }
            5 => {
                array(&mut reader, 7)?;
                Self::ProvenPairHello {
                    hello: read_pair_hello(&mut reader)?,
                    proof: bytes(&mut reader)?,
                }
            }
            10 => {
                array(&mut reader, 6)?;
                let hello = SyncHello {
                    group: bytes(&mut reader)?,
                    vault: bytes(&mut reader)?,
                    index: reader.u8().map_err(invalid)?,
                    membership_hash: bytes(&mut reader)?,
                    envelope_hash: bytes(&mut reader)?,
                    cursors: read_cursors(&mut reader)?,
                };
                if usize::from(hello.index) >= MAX_MEMBERSHIP_ENTRIES {
                    return Err(PairingError::Invalid);
                }
                Self::SyncHello(hello)
            }
            11 => {
                array(&mut reader, 2)?;
                let first_index = reader.u8().map_err(invalid)?;
                let count = reader
                    .array()
                    .map_err(invalid)?
                    .and_then(|count| usize::try_from(count).ok())
                    .ok_or(PairingError::Invalid)?;
                if !(1..=MAX_MEMBERSHIP_BATCH).contains(&count)
                    || count > MAX_MEMBERSHIP_ENTRIES.saturating_sub(usize::from(first_index))
                {
                    return Err(PairingError::Invalid);
                }
                let entries = (0..count)
                    .map(|_| Entry::decode(&mut reader))
                    .collect::<Result<_, _>>()?;
                Self::Membership {
                    first_index,
                    entries,
                }
            }
            12 => {
                array(&mut reader, 3)?;
                let origin = bytes(&mut reader)?;
                let first = counter(&mut reader)?;
                let max_count = reader.u8().map_err(invalid)?;
                if !(1..=MAX_BATCH).contains(&max_count) {
                    return Err(PairingError::Invalid);
                }
                Self::ChangeRequest {
                    origin,
                    first,
                    max_count,
                }
            }
            13 => {
                array(&mut reader, 3)?;
                let origin = bytes(&mut reader)?;
                let first = counter(&mut reader)?;
                let count = reader
                    .array()
                    .map_err(invalid)?
                    .ok_or(PairingError::Invalid)?;
                if !(1..=u64::from(MAX_BATCH)).contains(&count)
                    || first + count - 1 > crate::history::MAX_CHANGES as u64
                {
                    return Err(PairingError::Invalid);
                }
                let mut entries = Vec::with_capacity(count as usize);
                for offset in 0..count {
                    let entry = crate::history::read_change_bytes(&mut reader)?;
                    if crate::history::change_dependencies(entry)?.0 != (origin, first + offset) {
                        return Err(PairingError::Invalid);
                    }
                    entries.push(entry.to_vec());
                }
                Self::ChangeBatch {
                    origin,
                    first,
                    entries,
                }
            }
            14 => Self::DurableAck(read_cursor(&mut reader)?),
            15 => {
                array(&mut reader, 3)?;
                let id = bytes(&mut reader)?;
                let length = transfer_offset(&mut reader)?;
                if length == 0 {
                    return Err(PairingError::Invalid);
                }
                Self::TransferOffer(TransferOffer {
                    id,
                    length,
                    hash: bytes(&mut reader)?,
                })
            }
            16 => {
                array(&mut reader, 3)?;
                let id = bytes(&mut reader)?;
                let offset = transfer_offset(&mut reader)?;
                let bytes = reader.bytes().map_err(invalid)?;
                if !(1..=MAX_CHUNK).contains(&bytes.len()) {
                    return Err(PairingError::Invalid);
                }
                Self::TransferChunk {
                    id,
                    offset,
                    bytes: bytes.to_vec(),
                }
            }
            17 => {
                array(&mut reader, 2)?;
                let id = if reader.datatype().map_err(invalid)? == minicbor::data::Type::Null {
                    reader.null().map_err(invalid)?;
                    None
                } else {
                    Some(bytes(&mut reader)?)
                };
                let offset = transfer_offset(&mut reader)?;
                if id.is_none() && offset != 0 {
                    return Err(PairingError::Invalid);
                }
                Self::TransferRequest { id, offset }
            }
            18 => {
                array(&mut reader, 2)?;
                Self::TransferAck {
                    id: bytes(&mut reader)?,
                    hash: bytes(&mut reader)?,
                }
            }
            19 => {
                array(&mut reader, 1)?;
                let code = reader.u8().map_err(invalid)?;
                if !(1..=ALREADY_PAIRED).contains(&code) {
                    return Err(PairingError::Invalid);
                }
                Self::Error(code)
            }
            _ => return Err(PairingError::Invalid),
        };
        if reader.position() != frame.len() || frame != message.encode().as_slice() {
            return Err(PairingError::Invalid);
        }
        Ok(message)
    }
}

fn write_pair_hello(writer: &mut Encoder<Vec<u8>>, hello: &PairHello) {
    writer
        .bytes(&hello.invitation)
        .unwrap()
        .bytes(hello.secret.as_ref())
        .unwrap();
    write_peer(writer, &hello.peer);
    writer.str(&hello.name).unwrap();
}

fn read_pair_hello(reader: &mut Decoder<'_>) -> Result<PairHello, PairingError> {
    Ok(PairHello {
        invitation: bytes(reader)?,
        secret: Zeroizing::new(bytes(reader)?),
        peer: read_peer(reader)?,
        name: read_name(reader)?.to_owned(),
    })
}

fn write_cursor(writer: &mut Encoder<Vec<u8>>, cursor: &Cursor) {
    writer
        .array(3)
        .unwrap()
        .bytes(&cursor.origin)
        .unwrap()
        .u64(cursor.counter)
        .unwrap()
        .bytes(&cursor.hash)
        .unwrap();
}

fn counter(reader: &mut Decoder<'_>) -> Result<u64, PairingError> {
    let value = reader.u64().map_err(invalid)?;
    if !(1..=crate::history::MAX_CHANGES as u64).contains(&value) {
        return Err(PairingError::Invalid);
    }
    Ok(value)
}

fn read_cursor(reader: &mut Decoder<'_>) -> Result<Cursor, PairingError> {
    array(reader, 3)?;
    Ok(Cursor {
        origin: bytes(reader)?,
        counter: counter(reader)?,
        hash: bytes(reader)?,
    })
}

fn read_cursors(reader: &mut Decoder<'_>) -> Result<Vec<Cursor>, PairingError> {
    let count = reader
        .array()
        .map_err(invalid)?
        .ok_or(PairingError::Invalid)?;
    if count > MAX_LIFETIME_DEVICES as u64 {
        return Err(PairingError::Invalid);
    }
    let mut cursors = Vec::with_capacity(count as usize);
    let mut total = 0;
    for _ in 0..count {
        let cursor = read_cursor(reader)?;
        total += cursor.counter;
        if total > crate::history::MAX_CHANGES as u64
            || cursors
                .last()
                .is_some_and(|c: &Cursor| c.origin >= cursor.origin)
        {
            return Err(PairingError::Invalid);
        }
        cursors.push(cursor);
    }
    Ok(cursors)
}

fn transfer_offset(reader: &mut Decoder<'_>) -> Result<u64, PairingError> {
    let value = reader.u64().map_err(invalid)?;
    if value > crate::MAX_BOOTSTRAP_BYTES as u64 {
        return Err(PairingError::Invalid);
    }
    Ok(value)
}

fn transport(_: std::io::Error) -> PairingError {
    PairingError::Transport
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_sync_ranges_and_duplicate_cursors() {
        for (first, max_count) in [(0, 1), (1, 0), (1, 65), (100001, 1)] {
            let request = Message::ChangeRequest {
                origin: [9; 16],
                first,
                max_count,
            };
            assert!(Message::decode(&request.encode()).is_err());
        }
        let cursor = Cursor {
            origin: [1; 16],
            counter: 1,
            hash: [2; 32],
        };
        let hello = Message::SyncHello(SyncHello {
            group: [3; 16],
            vault: [4; 16],
            index: 1,
            membership_hash: [5; 32],
            envelope_hash: [6; 32],
            cursors: vec![cursor, cursor],
        });
        assert!(Message::decode(&hello.encode()).is_err());
        for entries in [vec![], vec![vec![0x80]], vec![vec![0x80]; 65]] {
            let batch = Message::ChangeBatch {
                origin: cursor.origin,
                first: 1,
                entries,
            };
            assert!(Message::decode(&batch.encode()).is_err());
        }
    }

    #[test]
    fn rejects_oversized_noncanonical_and_trailing_frames() {
        let mut large = ((MAX_FRAME + 1) as u32).to_be_bytes().as_slice().to_vec();
        assert!(matches!(
            Message::read(&mut large.as_slice()),
            Err(PairingError::Invalid)
        ));
        large.clear();
        let valid = [0x83, 0x01, 0x13, 0x81, 0x01];
        assert!(matches!(Message::decode(&valid), Ok(Message::Error(1))));
        assert!(Message::decode(&[0x83, 0x18, 0x01, 0x13, 0x81, 0x01]).is_err());
        let trailing: Vec<_> = valid.into_iter().chain([0x00]).collect();
        assert!(Message::decode(&trailing).is_err());
    }
}
