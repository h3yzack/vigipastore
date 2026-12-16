use super::Run;
use crate::controller::{hex, id, Controller};
use serde_json::{json, Value};
use std::sync::Arc;
use tauri::Emitter;
use vigipastore_core::Vault;
use vigipastore_pairing::{
    sync_on_mac, ChangeId, Channel, Cursor, Membership, PairingError, SyncBackend, SyncHello,
};

pub(super) fn status(controller: &Controller, epoch: u64, state: &str) -> Result<Value, String> {
    let summary = controller.with_sync(epoch, Vault::sync_status)?;
    let conflicts: Vec<_> = summary.conflicts.iter().map(hex).collect();
    Ok(
        json!({"state":state,"pending":summary.pending,"lastSuccess":summary.last_success,"conflicts":conflicts,"recoveryRequired":summary.recovery_required}),
    )
}

// Counters stay decimal strings across IPC so JavaScript never rounds a head.
fn parse_head(value: &str) -> Result<ChangeId, String> {
    let (origin, n) = value.split_once(':').ok_or("InvalidFormat")?;
    Ok((id(origin)?, n.parse().map_err(|_| "InvalidFormat")?))
}

pub(super) fn conflict(controller: &Controller, epoch: u64, record: &str) -> Result<Value, String> {
    let record = id(record)?;
    let versions = controller.with_sync(epoch, |v| v.sync_conflict(record))?;
    let versions:Vec<_>=versions.into_iter().map(|version|{
        let (origin,n)=version.change;
        let record=version.record.map(|r|json!({"title":r.title,"login":r.login,"password":r.password,"website":r.website,"notes":r.notes,"tags":r.tags,"modifiedAt":r.modified_at}));
        json!({"head":format!("{}:{n}",hex(&origin)),"record":record})
    }).collect();
    Ok(json!({"versions":versions}))
}

pub(super) fn resolve(
    controller: &Controller,
    epoch: u64,
    record: &str,
    heads: &[String],
    selected: &str,
) -> Result<(), String> {
    let record = id(record)?;
    let heads = heads
        .iter()
        .map(|head| parse_head(head))
        .collect::<Result<Vec<_>, _>>()?;
    let selected = parse_head(selected)?;
    controller.with_sync(epoch, |v| v.sync_resolve(record, &heads, selected))
}

impl Run {
    pub(super) fn start_sync(
        self: &Arc<Self>,
        mut channel: Channel,
        membership: Membership,
        hello: SyncHello,
        generation: u64,
    ) -> Result<(), PairingError> {
        let peer = membership
            .active_grants()
            .find(|grant| grant.peer.tls_spki == channel.peer_spki())
            .ok_or(PairingError::Unauthorized)?
            .peer
            .id;
        {
            let mut control = self.control.lock().map_err(|_| PairingError::Transport)?;
            if !self.active(&control)
                || !self.valid_generation(generation)
                || !control.transfer_ready
                || control.syncing.contains_key(&peer)
                || control.syncing.len() >= 4
            {
                return Err(PairingError::Unauthorized);
            }
            let socket = control.socket.take().ok_or(PairingError::Transport)?;
            control.syncing.insert(peer, socket);
            control.waiting = false;
        }
        let run = Arc::clone(self);
        std::thread::spawn(move || {
            let mut backend = Backend {
                run: &run,
                peer,
                generation,
            };
            let result = backend
                .access(|v| v.sync_membership(&membership))
                .and_then(|_| sync_on_mac(&mut channel, &membership, hello, &mut backend))
                .and_then(|_| backend.access(|v| v.sync_finished(peer)));
            let mut control = run.control.lock().unwrap();
            if !run.valid_generation(generation) {
                return;
            }
            control.syncing.remove(&peer);
            control.sync_error = match result {
                Ok(()) => None,
                Err(PairingError::Reconciliation) => Some("reconciliation"),
                Err(_) => Some("error"),
            };
        });
        Ok(())
    }
}

struct Backend<'a> {
    run: &'a Run,
    peer: [u8; 16],
    generation: u64,
}
impl Backend<'_> {
    fn access<T>(
        &self,
        op: impl FnOnce(&Vault) -> vigipastore_core::Result<T>,
    ) -> Result<T, PairingError> {
        self.run
            .controller
            .with_sync(self.run.epoch, |vault| {
                if !self.run.valid_generation(self.generation) {
                    return Err(vigipastore_core::Error::Cancelled);
                }
                op(vault)
            })
            .map_err(|e| match e.as_str() {
                "Cancelled" | "Locked" => PairingError::Unauthorized,
                "IntegrityFailed" => PairingError::Reconciliation,
                _ => PairingError::Transport,
            })
    }
}

impl SyncBackend for Backend<'_> {
    fn revoked_offset(&mut self, origin: [u8; 16]) -> Result<u64, PairingError> {
        self.access(|v| v.sync_revoked_offset(origin))
    }
    fn stage_revoked(
        &mut self,
        origin: [u8; 16],
        first: u64,
        entries: &[Vec<u8>],
    ) -> Result<(), PairingError> {
        self.access(|v| v.sync_stage_revoked(origin, first, entries))
    }
    fn cursors(&mut self) -> Result<Vec<Cursor>, PairingError> {
        self.access(Vault::sync_cursors)
    }
    fn known_hash(&mut self, origin: [u8; 16], counter: u64) -> Result<[u8; 32], PairingError> {
        self.access(|v| v.sync_hash(origin, counter))
    }
    fn read_range(
        &mut self,
        origin: [u8; 16],
        first: u64,
        max_count: u8,
    ) -> Result<Vec<Vec<u8>>, PairingError> {
        self.access(|v| v.sync_read(origin, first, max_count))
    }
    fn commit(&mut self, entries: &[Vec<u8>]) -> Result<usize, PairingError> {
        let count = self.access(|v| v.sync_receive(entries))?;
        if count > 0 {
            let _ = self.run.app.emit("vault-synced", ());
        }
        Ok(count)
    }
    fn acknowledge(&mut self, cursor: Cursor) -> Result<(), PairingError> {
        self.access(|v| v.sync_ack(self.peer, cursor))
    }
}
