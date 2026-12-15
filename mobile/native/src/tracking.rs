use vigipastore_core::{Error, Result, TrackingCheckpoint, Vault};
use vigipastore_pairing::PhoneState;

#[derive(Debug, uniffi::Error)]
pub enum CheckpointFailure {
    Unavailable,
}

impl std::fmt::Display for CheckpointFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("protected checkpoint unavailable")
    }
}

impl std::error::Error for CheckpointFailure {}

#[uniffi::export(callback_interface)]
pub trait ProtectedCheckpoint: Send + Sync {
    fn load(&self) -> std::result::Result<Option<Vec<u8>>, CheckpointFailure>;
    fn save(&self, bytes: Vec<u8>) -> bool;
}

pub(super) struct Checkpoint(pub(super) Box<dyn ProtectedCheckpoint>);

impl TrackingCheckpoint for Checkpoint {
    fn load(&self) -> Result<Option<Vec<u8>>> {
        self.0.load().map_err(|_| Error::Io)
    }

    fn save(&self, checkpoint: &[u8]) -> Result<()> {
        if self.0.save(checkpoint.to_vec()) {
            Ok(())
        } else {
            Err(Error::Io)
        }
    }
}

pub(super) fn enable_local_edits(
    vault: &mut Vault,
    state: PhoneState,
    checkpoint: Box<dyn ProtectedCheckpoint>,
) {
    // Core authenticates the transferred history against this identity or
    // checks the protected prefix before accepting a legacy database.
    let checkpoint = Checkpoint(checkpoint);
    if state.verified && state.tip.is_some() {
        let _ = vault.enable_local_tracking(&state.group, state.keys, Box::new(checkpoint));
    } else {
        let _ = vault.guard_missing_tracking_identity(&checkpoint);
    }
}

pub(super) fn guard_missing_identity(vault: &mut Vault, checkpoint: Box<dyn ProtectedCheckpoint>) {
    let _ = vault.guard_missing_tracking_identity(&Checkpoint(checkpoint));
}
