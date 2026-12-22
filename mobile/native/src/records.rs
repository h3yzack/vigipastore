use super::MobileVault;
use vigipastore_core::{Error, Record, StoredRecord, Vault};
use zeroize::Zeroizing;

#[derive(uniffi::Record)]
pub struct RecordInput {
    pub title: String,
    pub login: String,
    pub password: String,
    pub website: String,
    pub notes: String,
    pub tags: Vec<String>,
}

impl From<Record> for RecordInput {
    fn from(mut record: Record) -> Self {
        Self {
            title: std::mem::take(&mut record.title),
            login: std::mem::take(&mut record.login),
            password: std::mem::take(&mut record.password),
            website: std::mem::take(&mut record.website),
            notes: std::mem::take(&mut record.notes),
            tags: std::mem::take(&mut record.tags),
        }
    }
}

impl From<RecordInput> for Record {
    fn from(fields: RecordInput) -> Self {
        Self {
            title: fields.title,
            login: fields.login,
            password: fields.password,
            website: fields.website,
            notes: fields.notes,
            tags: fields.tags,
            created_at: 0,
            modified_at: 0,
            password_date: None,
        }
    }
}

#[derive(uniffi::Record)]
pub struct RecordSummary {
    pub id: String,
    pub title: String,
    pub login: String,
}

#[derive(uniffi::Record)]
pub struct RecordDetails {
    pub id: String,
    pub fields: RecordInput,
    pub created_at: i64,
    pub modified_at: i64,
}

#[derive(Debug, uniffi::Error)]
pub enum RecordFailure {
    Locked,
    Interrupted,
    Busy,
    InvalidInput,
    NotFound,
    LimitExceeded,
    Unavailable,
}

impl std::fmt::Display for RecordFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for RecordFailure {}

impl From<Error> for RecordFailure {
    fn from(error: Error) -> Self {
        match error {
            Error::Locked => Self::Locked,
            Error::Cancelled => Self::Interrupted,
            Error::Busy => Self::Busy,
            Error::InvalidFormat => Self::InvalidInput,
            Error::ResourceLimit => Self::LimitExceeded,
            Error::NotFound => Self::NotFound,
            _ => Self::Unavailable,
        }
    }
}

pub(super) fn encode_id(id: [u8; 16]) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn decode_id(id: &str) -> Result<[u8; 16], RecordFailure> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(RecordFailure::InvalidInput);
    }
    let mut bytes = [0; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&id[index * 2..index * 2 + 2], 16)
            .map_err(|_| RecordFailure::InvalidInput)?;
    }
    Ok(bytes)
}

#[uniffi::export]
impl MobileVault {
    pub fn list_records(&self, query: String) -> Result<Vec<RecordSummary>, RecordFailure> {
        let query = Zeroizing::new(query);
        self.with_records(|vault| {
            let mut rows: Vec<_> = vault
                .search(&query)?
                .into_iter()
                .map(|mut row| RecordSummary {
                    id: encode_id(row.id),
                    title: std::mem::take(&mut row.record.title),
                    login: std::mem::take(&mut row.record.login),
                })
                .collect();
            rows.sort_unstable_by(|a, b| a.title.cmp(&b.title).then(a.id.cmp(&b.id)));
            Ok(rows)
        })
    }

    pub fn read_record(&self, id: String) -> Result<RecordDetails, RecordFailure> {
        self.with_records(|vault| {
            let StoredRecord { record, .. } = vault.record(decode_id(&id)?)?;
            Ok(RecordDetails {
                id,
                created_at: record.created_at as i64,
                modified_at: record.modified_at as i64,
                fields: record.into(),
            })
        })
    }

    pub fn save_record(
        &self,
        id: Option<String>,
        fields: RecordInput,
    ) -> Result<String, RecordFailure> {
        let record = Record::from(fields);
        self.with_records(|vault| {
            if let Some(id) = id {
                vault.update_record(decode_id(&id)?, &record)?;
                Ok(id)
            } else {
                Ok(encode_id(vault.create_record(&record)?))
            }
        })
    }

    pub fn delete_record(&self, id: String) -> Result<(), RecordFailure> {
        self.with_records(|vault| Ok(vault.delete_record(decode_id(&id)?)?))
    }

    pub fn credential(&self, id: String, password: bool) -> Result<String, RecordFailure> {
        self.with_records(|vault| {
            let mut row = vault.record(decode_id(&id)?)?;
            Ok(std::mem::take(if password {
                &mut row.record.password
            } else {
                &mut row.record.login
            }))
        })
    }
}

impl MobileVault {
    pub(super) fn with_records<T>(
        &self,
        operation: impl FnOnce(&mut Vault) -> Result<T, RecordFailure>,
    ) -> Result<T, RecordFailure> {
        self.with_records_at(None, operation)
    }

    pub(super) fn with_records_at<T>(
        &self,
        expected: Option<u64>,
        operation: impl FnOnce(&mut Vault) -> Result<T, RecordFailure>,
    ) -> Result<T, RecordFailure> {
        // Serialize foreground actions with individual sync transactions only.
        // Lock still reaches the cancellation token without waiting on SQLite.
        let _records = self.records.lock().unwrap();
        let (generation, mut vault) = {
            let mut session = self.session.lock().unwrap();
            if expected.is_some_and(|generation| generation != session.generation) {
                return Err(RecordFailure::Interrupted);
            }
            if session.working {
                return Err(RecordFailure::Busy);
            }
            let mut vault = session.vault.take().ok_or(RecordFailure::Locked)?;
            if session.is_disconnected() {
                vault.preserve_disconnected_vault();
            }
            session.cancellation = Some(vault.cancellation_token());
            session.working = true;
            (session.generation, vault)
        };
        let result = operation(&mut vault);
        let mut session = self.session.lock().unwrap();
        session.working = false;
        session.cancellation = None;
        if session.generation != generation {
            return Err(RecordFailure::Interrupted);
        }
        session.activate(vault);
        result
    }
}
