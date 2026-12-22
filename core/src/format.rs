use crate::{Error, Result};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const MAX_PLAINTEXT: usize = 1_048_576;
pub(crate) const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 16;
pub(crate) const MAX_RECORDS: usize = 100_000;
pub(crate) const MAX_BACKUP: usize = 268_435_456;
pub(crate) const MAX_TIMESTAMP_MS: u64 = 253_402_300_799_999;
const MAX_MANIFEST: usize = 28 + 48 * MAX_RECORDS;

/// Explicit parameters are mandatory. There is no unmeasured creation default.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    pub fn validate(&self) -> Result<()> {
        if !(19_456..=262_144).contains(&self.memory_kib)
            || !(2..=10).contains(&self.iterations)
            || !(1..=4).contains(&self.parallelism)
        {
            return Err(Error::ResourceLimit);
        }
        argon2::Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|_| Error::InvalidFormat)?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct Header([u8; 96]);

impl Header {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; 96] = bytes.try_into().map_err(|_| Error::InvalidFormat)?;
        if &bytes[..8] != b"VPGVLT02" {
            return Err(if &bytes[..6] == b"VPGVLT" {
                Error::UnsupportedFormat
            } else {
                Error::InvalidFormat
            });
        }
        if bytes[84..] != [0; 12] {
            return Err(Error::InvalidFormat);
        }
        if bytes[8..10] != [0, 2] {
            return Err(Error::UnsupportedFormat);
        }
        for offset in [10, 12, 14] {
            if bytes[offset..offset + 2] != [0, 1] {
                return Err(Error::UnsupportedFormat);
            }
        }
        let header = Self(bytes);
        header.params().validate()?;
        Ok(header)
    }

    pub fn as_bytes(&self) -> &[u8; 96] {
        &self.0
    }

    pub fn vault_id(&self) -> [u8; 16] {
        self.0[16..32].try_into().expect("fixed header field")
    }

    pub fn params(&self) -> KdfParams {
        KdfParams {
            memory_kib: read_u32(&self.0[48..52]),
            iterations: read_u32(&self.0[52..56]),
            parallelism: read_u32(&self.0[56..60]),
        }
    }
}

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes.try_into().expect("bounded four-byte field"))
}

/// Encrypted database row. Construction and use both validate lengths because
/// callers may modify the public ciphertext between operations.
#[derive(Clone)]
pub struct EncryptedRecord {
    pub id: [u8; 16],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

impl EncryptedRecord {
    pub(crate) fn as_row(&self) -> EncryptedRow<'_> {
        (&self.id, &self.nonce, &self.ciphertext)
    }

    pub fn parse(id: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Result<Self> {
        let id = id.try_into().map_err(|_| Error::InvalidFormat)?;
        let nonce = nonce.try_into().map_err(|_| Error::InvalidFormat)?;
        validate_ciphertext(ciphertext.len())?;
        let mut output = Vec::new();
        output
            .try_reserve_exact(ciphertext.len())
            .map_err(|_| Error::ResourceLimit)?;
        output.extend_from_slice(ciphertext);
        Ok(Self {
            id,
            nonce,
            ciphertext: output,
        })
    }
}

pub(crate) fn validate_ciphertext(len: usize) -> Result<()> {
    if len > MAX_CIPHERTEXT {
        return Err(Error::ResourceLimit);
    }
    if len < 16 {
        return Err(Error::InvalidFormat);
    }
    Ok(())
}

/// The locally observed date associated with a saved password.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PasswordDate {
    TrackedSince(u64),
    Updated(u64),
}

impl PasswordDate {
    pub fn timestamp(self) -> u64 {
        match self {
            Self::TrackedSince(at) | Self::Updated(at) => at,
        }
    }

    fn parse(value: &serde_json::Value) -> Result<Self> {
        let parts = value.as_array().ok_or(Error::InvalidFormat)?;
        let [kind, at] = parts.as_slice() else {
            return Err(Error::InvalidFormat);
        };
        let at = at.as_u64().ok_or(Error::InvalidFormat)?;
        match kind.as_u64() {
            Some(0) => Ok(Self::TrackedSince(at)),
            Some(1) => Ok(Self::Updated(at)),
            _ => Err(Error::InvalidFormat),
        }
    }
}

/// Plaintext owned by the caller. Drop wipes owned strings on a best-effort
/// basis; external copies, allocator/OS copies and crash dumps are not covered.
#[derive(Clone)]
pub struct Record {
    pub created_at: u64,
    pub modified_at: u64,
    pub password_date: Option<PasswordDate>,
    pub login: String,
    pub notes: String,
    pub password: String,
    pub tags: Vec<String>,
    pub title: String,
    pub website: String,
}

impl std::fmt::Debug for Record {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Record([REDACTED])")
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        self.created_at.zeroize();
        self.modified_at.zeroize();
        if let Some(PasswordDate::TrackedSince(at) | PasswordDate::Updated(at)) =
            &mut self.password_date
        {
            at.zeroize();
        }
        self.login.zeroize();
        self.notes.zeroize();
        self.password.zeroize();
        self.tags.zeroize();
        self.title.zeroize();
        self.website.zeroize();
    }
}

// Parser-owned strings also need cleanup on rejection, before a Record exists.
struct JsonInput(serde_json::Value);
impl Drop for JsonInput {
    fn drop(&mut self) {
        fn wipe(value: serde_json::Value) {
            match value {
                serde_json::Value::String(mut text) => text.zeroize(),
                serde_json::Value::Array(items) => items.into_iter().for_each(wipe),
                serde_json::Value::Object(items) => {
                    for (mut key, value) in items {
                        key.zeroize();
                        wipe(value);
                    }
                }
                _ => {}
            }
        }
        wipe(std::mem::take(&mut self.0));
    }
}

impl Record {
    pub fn saved_password_date(&self) -> Option<PasswordDate> {
        if self.password.is_empty() {
            return None;
        }
        self.password_date.or_else(|| {
            (self.created_at != 0).then_some(PasswordDate::TrackedSince(self.created_at))
        })
    }

    pub(crate) fn same_content(&self, other: &Self) -> bool {
        self.title == other.title
            && self.login == other.login
            && self.password == other.password
            && self.website == other.website
            && self.notes == other.notes
            && self.tags == other.tags
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PLAINTEXT {
            return Err(Error::ResourceLimit);
        }
        // Bound nesting before the JSON library allocates containers. Delimiters
        // inside strings are not containers; the JSON parser checks all syntax.
        let (mut depth, mut in_string, mut escaped) = (0u32, false, false);
        for &byte in bytes {
            if in_string {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    in_string = false;
                }
            } else {
                match byte {
                    b'"' => in_string = true,
                    b'{' | b'[' => {
                        depth += 1;
                        if depth > 2 {
                            return Err(Error::InvalidFormat);
                        }
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1).ok_or(Error::InvalidFormat)?;
                    }
                    _ => {}
                }
            }
        }
        let mut input = JsonInput(serde_json::from_slice(bytes).map_err(|_| Error::InvalidFormat)?);
        let obj = input.0.as_object_mut().ok_or(Error::InvalidFormat)?;
        if obj.len() != 8 + usize::from(obj.contains_key("password_date")) {
            return Err(Error::InvalidFormat);
        }
        let mut output = Self {
            created_at: obj
                .get("created_at")
                .and_then(|v| v.as_u64())
                .ok_or(Error::InvalidFormat)?,
            modified_at: obj
                .get("modified_at")
                .and_then(|v| v.as_u64())
                .ok_or(Error::InvalidFormat)?,
            password_date: obj
                .get("password_date")
                .map(PasswordDate::parse)
                .transpose()?,
            login: String::new(),
            notes: String::new(),
            password: String::new(),
            tags: Vec::new(),
            title: String::new(),
            website: String::new(),
        };
        // Move strings into their wiping owner, including on a subsequent error.
        for (name, target) in [
            ("login", &mut output.login),
            ("notes", &mut output.notes),
            ("password", &mut output.password),
            ("title", &mut output.title),
            ("website", &mut output.website),
        ] {
            let value = obj.get_mut(name).ok_or(Error::InvalidFormat)?;
            if !value.is_string() {
                return Err(Error::InvalidFormat);
            }
            if let serde_json::Value::String(text) = value.take() {
                *target = text;
            }
        }
        let tags = obj
            .get_mut("tags")
            .and_then(|v| v.as_array_mut())
            .ok_or(Error::InvalidFormat)?;
        if tags.len() > 128 {
            return Err(Error::ResourceLimit);
        }
        output
            .tags
            .try_reserve_exact(tags.len())
            .map_err(|_| Error::ResourceLimit)?;
        for value in tags {
            if !value.is_string() {
                return Err(Error::InvalidFormat);
            }
            if let serde_json::Value::String(text) = value.take() {
                output.tags.push(text);
            }
        }
        // Equality rejects duplicate keys, redundant escapes, whitespace, wrong
        // property order and all other noncanonical encodings, without trusting
        // the library's duplicate-key or map-order behavior.
        if output.canonical_bytes()?.as_slice() != bytes {
            return Err(Error::InvalidFormat);
        }
        Ok(output)
    }

    pub fn canonical_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        if self.created_at > MAX_TIMESTAMP_MS
            || self.modified_at > MAX_TIMESTAMP_MS
            || self
                .password_date
                .is_some_and(|date| self.password.is_empty() || date.timestamp() > MAX_TIMESTAMP_MS)
        {
            return Err(Error::InvalidFormat);
        }
        if self.title.is_empty() {
            return Err(Error::InvalidFormat);
        }
        if self.tags.len() > 128 {
            return Err(Error::ResourceLimit);
        }
        // Fixed ASCII keys and bounded exact integer milliseconds use JCS-compatible
        // decimal encoding; arbitrary float formatting and key sorting are not needed.
        let mut length = 0usize;
        let mut measure = |bytes: &[u8]| -> Result<()> {
            length = length
                .checked_add(bytes.len())
                .ok_or(Error::ResourceLimit)?;
            if length > MAX_PLAINTEXT {
                return Err(Error::ResourceLimit);
            }
            Ok(())
        };
        self.write_canonical(&mut measure)?;
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(length)
            .map_err(|_| Error::ResourceLimit)?;
        self.write_canonical(&mut |part| {
            bytes.extend_from_slice(part);
            Ok(())
        })?;
        Ok(bytes)
    }

    fn write_canonical(&self, write: &mut impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        write(b"{\"created_at\":")?;
        write(self.created_at.to_string().as_bytes())?;
        write(b",\"login\":")?;
        write_string(&self.login, write)?;
        write(b",\"modified_at\":")?;
        write(self.modified_at.to_string().as_bytes())?;
        write(b",\"notes\":")?;
        write_string(&self.notes, write)?;
        write(b",\"password\":")?;
        write_string(&self.password, write)?;
        if let Some(date) = self.password_date {
            write(match date {
                PasswordDate::TrackedSince(_) => b",\"password_date\":[0,",
                PasswordDate::Updated(_) => b",\"password_date\":[1,",
            })?;
            write(date.timestamp().to_string().as_bytes())?;
            write(b"]")?;
        }
        write(b",\"tags\":[")?;
        for (i, tag) in self.tags.iter().enumerate() {
            if i != 0 {
                write(b",")?;
            }
            write_string(tag, write)?;
        }
        write(b"],\"title\":")?;
        write_string(&self.title, write)?;
        write(b",\"website\":")?;
        write_string(&self.website, write)?;
        write(b"}")
    }
}

fn write_string(text: &str, write: &mut impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    write(b"\"")?;
    let hex = b"0123456789abcdef";
    let mut start = 0;
    for (i, byte) in text.bytes().enumerate() {
        let escape: Option<&[u8]> = match byte {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            8 => Some(b"\\b"),
            9 => Some(b"\\t"),
            10 => Some(b"\\n"),
            12 => Some(b"\\f"),
            13 => Some(b"\\r"),
            0..=31 => Some(&[]),
            _ => None,
        };
        if let Some(escape) = escape {
            write(&text.as_bytes()[start..i])?;
            if escape.is_empty() {
                write(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    hex[(byte / 16) as usize],
                    hex[(byte % 16) as usize],
                ])?;
            } else {
                write(escape)?;
            }
            start = i + 1;
        }
    }
    write(&text.as_bytes()[start..])?;
    write(b"\"")
}

#[derive(Clone)]
pub struct Inventory {
    pub(crate) manifest: Vec<u8>,
    pub(crate) tag: [u8; 32],
}

impl Inventory {
    pub fn parse(manifest: &[u8], tag: &[u8]) -> Result<Self> {
        if manifest.len() > MAX_MANIFEST {
            return Err(Error::ResourceLimit);
        }
        if manifest.len() < 28 || &manifest[..8] != b"VPGMAN02" {
            return Err(Error::InvalidFormat);
        }
        let count = read_u32(&manifest[24..28]) as usize;
        if count > MAX_RECORDS {
            return Err(Error::ResourceLimit);
        }
        if manifest.len() != 28 + 48 * count {
            return Err(Error::InvalidFormat);
        }
        let tag = tag.try_into().map_err(|_| Error::InvalidFormat)?;
        let mut previous: Option<&[u8]> = None;
        for entry in manifest[28..].as_chunks::<48>().0 {
            if previous.is_some_and(|id| id >= &entry[..16]) {
                return Err(Error::InvalidFormat);
            }
            previous = Some(&entry[..16]);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(manifest.len())
            .map_err(|_| Error::ResourceLimit)?;
        bytes.extend_from_slice(manifest);
        Ok(Self {
            manifest: bytes,
            tag,
        })
    }

    pub fn manifest(&self) -> &[u8] {
        &self.manifest
    }
    pub fn tag(&self) -> &[u8; 32] {
        &self.tag
    }
}

pub(crate) fn manifest_checked(
    vault_id: &[u8; 16],
    records: &[EncryptedRecord],
    check: &mut impl FnMut() -> Result<()>,
) -> Result<Vec<u8>> {
    manifest_rows_checked(vault_id, records.iter().map(EncryptedRecord::as_row), check)
}

pub(crate) type EncryptedRow<'a> = (&'a [u8; 16], &'a [u8; 24], &'a [u8]);

pub(crate) fn manifest_rows_checked<'a>(
    vault_id: &[u8; 16],
    rows: impl ExactSizeIterator<Item = EncryptedRow<'a>>,
    check: &mut impl FnMut() -> Result<()>,
) -> Result<Vec<u8>> {
    let count = rows.len();
    if count > MAX_RECORDS {
        return Err(Error::ResourceLimit);
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(28 + 48 * count)
        .map_err(|_| Error::ResourceLimit)?;
    output.extend_from_slice(b"VPGMAN02");
    output.extend_from_slice(vault_id);
    output.extend_from_slice(&(count as u32).to_be_bytes());
    let mut size = 284usize;
    let mut previous = None;
    for (id, nonce, ciphertext) in rows {
        check()?;
        validate_ciphertext(ciphertext.len())?;
        size = size
            .checked_add(92 + ciphertext.len())
            .ok_or(Error::ResourceLimit)?;
        if size > MAX_BACKUP {
            return Err(Error::ResourceLimit);
        }
        if previous.is_some_and(|previous| previous >= id) {
            return Err(Error::InvalidFormat);
        }
        let mut hash = Sha256::new();
        hash.update(id);
        hash.update(nonce);
        hash.update((ciphertext.len() as u32).to_be_bytes());
        hash.update(ciphertext);
        output.extend_from_slice(id);
        output.extend_from_slice(&hash.finalize());
        previous = Some(id);
    }
    Ok(output)
}
