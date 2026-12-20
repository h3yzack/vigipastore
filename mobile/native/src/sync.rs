use super::{
    pairing::{removal_stage, MobilePairing, PairingStage, ProtectedPairingStorage},
    records::{decode_id, encode_id},
    MobileVault, RecordFailure, RecordInput,
};
use std::sync::Arc;
use vigipastore_core::{Error, Vault};
use vigipastore_pairing::{sync_on_phone, ChangeId, Cursor, PairingError, PhoneState, SyncBackend};
use zeroize::Zeroizing;

#[derive(uniffi::Record)]
pub struct MobileSyncStatus {
    pub pending: u64,
    pub conflicts: Vec<String>,
    pub last_success: Option<u64>,
    pub recovery_required: bool,
}

#[derive(uniffi::Record)]
pub struct MobileVersion {
    pub head: String,
    pub modified_at: Option<u64>,
    pub fields: Option<RecordInput>,
}

// Keep counters as strings through JavaScript, including values above 2^53.
pub(crate) fn head_id((origin, counter): ChangeId) -> String {
    format!("{}:{counter}", encode_id(origin))
}

pub(crate) fn parse_head(value: &str) -> Result<ChangeId, RecordFailure> {
    let (id, counter) = value.split_once(':').ok_or(RecordFailure::InvalidInput)?;
    let change = (
        decode_id(id)?,
        counter.parse().map_err(|_| RecordFailure::InvalidInput)?,
    );
    if change.1 == 0 || change.1 > i64::MAX as u64 || head_id(change) != value {
        return Err(RecordFailure::InvalidInput);
    }
    Ok(change)
}

#[uniffi::export]
impl MobileVault {
    pub fn sync_status(&self) -> Result<Option<MobileSyncStatus>, RecordFailure> {
        self.with_records(|vault| match vault.sync_status() {
            Ok(status) => Ok(Some(MobileSyncStatus {
                pending: status.pending,
                conflicts: status.conflicts.into_iter().map(encode_id).collect(),
                last_success: status.last_success,
                recovery_required: status.recovery_required,
            })),
            Err(Error::UnsupportedFormat) => Ok(None),
            Err(error) => Err(error.into()),
        })
    }

    pub fn sync_conflict(&self, id: String) -> Result<Vec<MobileVersion>, RecordFailure> {
        self.with_records(|vault| {
            Ok(vault
                .sync_conflict(decode_id(&id)?)?
                .into_iter()
                .map(|version| MobileVersion {
                    head: head_id(version.change),
                    modified_at: version.record.as_ref().map(|record| record.modified_at),
                    fields: version.record.map(Into::into),
                })
                .collect())
        })
    }

    pub fn resolve_conflict(
        &self,
        id: String,
        heads: Vec<String>,
        selected: String,
    ) -> Result<bool, RecordFailure> {
        if !(2..=64).contains(&heads.len()) {
            return Err(RecordFailure::InvalidInput);
        }
        let expected = heads
            .iter()
            .map(|head| parse_head(head))
            .collect::<Result<Vec<_>, _>>()?;
        let selected = parse_head(&selected)?;
        if !expected.contains(&selected) {
            return Err(RecordFailure::InvalidInput);
        }
        self.with_records(
            |vault| match vault.sync_resolve(decode_id(&id)?, &expected, selected) {
                Ok(()) => Ok(true),
                Err(Error::ConflictChanged | Error::NotFound) => Ok(false),
                Err(error) => Err(error.into()),
            },
        )
    }
}

struct Backend<'a> {
    vault: &'a MobileVault,
    generation: u64,
    peer: [u8; 16],
}

impl Backend<'_> {
    fn transact<T>(
        &self,
        action: impl FnOnce(&mut Vault) -> vigipastore_core::Result<T>,
    ) -> Result<T, PairingError> {
        self.vault
            .with_records_at(Some(self.generation), |vault| Ok(action(vault)?))
            .map_err(|failure| match failure {
                RecordFailure::Busy => PairingError::Busy,
                RecordFailure::Interrupted | RecordFailure::Locked => PairingError::Unauthorized,
                _ => PairingError::Reconciliation,
            })
    }
}

impl SyncBackend for Backend<'_> {
    fn cursors(&mut self) -> Result<Vec<Cursor>, PairingError> {
        self.transact(|vault| vault.sync_cursors())
    }
    fn known_hash(&mut self, origin: [u8; 16], counter: u64) -> Result<[u8; 32], PairingError> {
        self.transact(|vault| vault.sync_hash(origin, counter))
    }
    fn read_range(
        &mut self,
        origin: [u8; 16],
        first: u64,
        max_count: u8,
    ) -> Result<Vec<Vec<u8>>, PairingError> {
        self.transact(|vault| vault.sync_read(origin, first, max_count))
    }
    fn commit(&mut self, entries: &[Vec<u8>]) -> Result<usize, PairingError> {
        self.transact(|vault| vault.sync_receive(entries))
    }
    fn acknowledge(&mut self, cursor: Cursor) -> Result<(), PairingError> {
        self.transact(|vault| vault.sync_ack(self.peer, cursor))
    }
    fn revoked_offset(&mut self, origin: [u8; 16]) -> Result<u64, PairingError> {
        self.transact(|vault| vault.sync_revoked_offset(origin))
    }
    fn stage_revoked(
        &mut self,
        origin: [u8; 16],
        first: u64,
        entries: &[Vec<u8>],
    ) -> Result<(), PairingError> {
        self.transact(|vault| vault.sync_stage_revoked(origin, first, entries))
    }
}

#[derive(uniffi::Enum)]
pub enum SyncOutcome {
    Ok,
    Removed,
    RemovalStorageUnavailable,
    Offline,
    Busy,
    Review,
}

#[uniffi::export]
impl MobilePairing {
    pub fn sync_now(
        &self,
        generation: u64,
        vault: Arc<MobileVault>,
        bytes: Vec<u8>,
        storage: Box<dyn ProtectedPairingStorage>,
    ) -> SyncOutcome {
        let bytes = Zeroizing::new(bytes);
        let vault_generation = vault.session.lock().unwrap().generation;
        if !self.begin(generation) {
            return SyncOutcome::Busy;
        }
        let result = (|| {
            let (mut state, evidence) = PhoneState::decode_with_removal(&bytes)?;
            let vault_id = state.group.vault;
            if evidence.is_some() {
                vault.disconnect(vault_id, true);
                return Err(PairingError::Removed);
            }
            if let Some(saved) = vault.seen_removal(vault_id) {
                return Err(if saved {
                    PairingError::Removed
                } else {
                    PairingError::RemovalStorageUnavailable
                });
            }
            if !state.verified || state.tip.is_none() {
                return Err(PairingError::Unauthorized);
            }
            let peer = state.group.administrator.id;
            let mut backend = Backend {
                vault: &vault,
                generation: vault_generation,
                peer,
            };
            backend.transact(|vault| vault.sync_status().map(|_| ()))?;
            let (mut channel, membership) =
                self.authorized_channel(generation, &mut state, &*storage, |saved| {
                    vault.disconnect(vault_id, saved);
                })?;
            backend.transact(|vault| vault.sync_membership(&membership))?;
            sync_on_phone(&mut channel, &membership, &mut backend)?;
            backend.transact(|vault| vault.sync_finished(peer))
        })();
        if self.finish(
            generation,
            result.is_ok(),
            PairingStage::Connected,
            removal_stage(&result).unwrap_or(PairingStage::Failed),
        ) {
            return SyncOutcome::Ok;
        }
        match result {
            Err(PairingError::Removed) => SyncOutcome::Removed,
            Err(PairingError::RemovalStorageUnavailable) => SyncOutcome::RemovalStorageUnavailable,
            Err(PairingError::Transport | PairingError::Expired) => SyncOutcome::Offline,
            Err(PairingError::Busy) => SyncOutcome::Busy,
            _ => SyncOutcome::Review,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn heads_survive_js_without_counter_rounding() {
        let head = ([0xab; 16], i64::MAX as u64);
        assert_eq!(parse_head(&head_id(head)).unwrap(), head);
        for counter in ["0", "01", "+1", "9223372036854775808", "1:2"] {
            assert!(parse_head(&format!("{}:{counter}", encode_id(head.0))).is_err());
        }
    }
    #[test]
    fn stale_backend_cannot_act_on_a_new_session() {
        let vault = MobileVault::new(String::new());
        let backend = Backend {
            vault: &vault,
            generation: 0,
            peer: [0; 16],
        };
        vault.lock();
        assert!(matches!(
            vault.with_records_at(Some(backend.generation), |_| Ok(())),
            Err(RecordFailure::Interrupted)
        ));
    }
}
