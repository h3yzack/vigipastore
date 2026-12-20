mod sync;
use crate::{
    controller::{hex, id, Controller, Gate},
    protected::{account_id, load_administrator, ADMINISTRATOR_SERVICE},
};
use qrcode::{render::svg, QrCode};
use security_framework::os::macos::keychain::SecKeychain;
use security_framework::passwords::set_generic_password;
use serde::Deserialize;
use serde_json::{json, Value};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tauri::Emitter;
use vigipastore_pairing::{
    bootstrap_with_membership, enroll_on_mac, send_requested_transfer, serve_membership,
    AdministratorState, Channel, Enrollment, Invitation, Membership, Message, PairingError, Revoke,
    TlsMode, TransferOffer, MAX_DEVICES, MAX_LIFETIME_DEVICES,
};
use zeroize::Zeroizing;

const INVITATION_TIME: Duration = Duration::from_secs(120);

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Action {
    Status,
    SyncNow,
    Conflict {
        id: String,
    },
    Resolve {
        id: String,
        heads: Vec<String>,
        selected: String,
    },
    Start {
        interface: String,
    },
    Approve {
        code: String,
    },
    Remove {
        id: String,
    },
    Cancel,
    PrepareTransfer,
    RevealRecoveryBackup,
}

pub(crate) struct Pairing {
    app: tauri::AppHandle,
    running: Mutex<Option<Arc<Run>>>,
    foreground: AtomicBool,
    transfer_offer: Arc<Mutex<Option<TransferOffer>>>,
    membership_transition: Arc<Mutex<()>>,
}

struct Run {
    app: tauri::AppHandle,
    controller: Arc<Controller>,
    gate: Arc<Gate>,
    epoch: u64,
    control: Mutex<Control>,
    wake: Condvar,
    transfer_offer: Arc<Mutex<Option<TransferOffer>>>,
    membership_transition: Arc<Mutex<()>>,
    generation: AtomicU64,
}

#[derive(Default)]
struct Control {
    stopped: bool,
    start_requested: bool,
    socket: Option<TcpStream>,
    syncing: HashMap<[u8; 16], TcpStream>,
    sync_error: Option<&'static str>,
    network_ready: bool,
    waiting: bool,
    invitation: Option<Invite>,
    devices: Vec<PairedDevice>,
    lifetime_full: bool,
    transfer_ready: bool,
    prepare_requested: bool,
    transfer_preparing: bool,
    removal: Option<Removal>,
    error: Option<&'static str>,
}

struct PairedDevice {
    id: [u8; 16],
    name: String,
    paired_at: Option<u64>,
}

impl PairedDevice {
    fn status(&self) -> Value {
        json!({"id":hex(&self.id),"name":self.name,"pairedAt":self.paired_at})
    }
}

fn paired_devices(membership: &Membership, paired_at: &[Option<u64>]) -> Vec<PairedDevice> {
    membership
        .grants()
        .zip(paired_at)
        .filter(|(grant, _)| membership.revocation(grant.peer.id).is_none())
        .map(|(grant, date)| PairedDevice {
            id: grant.peer.id,
            name: grant.name.clone(),
            paired_at: *date,
        })
        .collect()
}

struct Removal {
    device: [u8; 16],
    done: mpsc::Sender<Result<(), String>>,
}

struct Invite {
    expires: Instant,
    phase: Phase,
}

enum Phase {
    Queued {
        invitation: Box<Invitation>,
        qr: Zeroizing<String>,
    },
    Waiting {
        qr: Zeroizing<String>,
    },
    Confirm {
        code: String,
        phone: String,
    },
    Approved,
}

impl Pairing {
    pub(crate) fn new(app: tauri::AppHandle) -> Self {
        Self {
            app,
            running: Mutex::default(),
            foreground: AtomicBool::default(),
            transfer_offer: Arc::default(),
            membership_transition: Arc::default(),
        }
    }

    pub(crate) fn foreground(&self, foreground: bool) {
        self.foreground.store(foreground, Ordering::SeqCst);
        if !foreground {
            self.stop();
        }
    }

    pub(crate) fn stop(&self) {
        if let Some(run) = self.running.lock().unwrap().take() {
            run.stop();
        }
    }

    pub(crate) fn with_membership_transition<T>(
        &self,
        action: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let _transition = self
            .membership_transition
            .lock()
            .map_err(|_| "PairingUnavailable")?;
        action()
    }

    pub(crate) fn resume(&self, controller: &Arc<Controller>) {
        let epoch = controller.gate.epoch();
        if controller.gate.is_unlocked() {
            let _ = self.open(controller, epoch, None);
        }
    }

    pub(crate) fn apply(
        &self,
        controller: &Arc<Controller>,
        epoch: u64,
        action: Action,
    ) -> Result<Value, String> {
        match &action {
            Action::Conflict { id } => return sync::conflict(controller, epoch, id),
            Action::Resolve {
                id,
                heads,
                selected,
            } => {
                sync::resolve(controller, epoch, id, heads, selected)?;
                return Ok(Value::Null);
            }
            _ => {}
        }
        let run = match action {
            Action::Start { ref interface } => self.open(controller, epoch, Some(interface))?,
            _ => self.open(controller, epoch, None)?,
        };
        let Some(run) = run else {
            if matches!(action, Action::Remove { .. }) {
                return Err("DeviceNotFound".into());
            }
            return Ok(json!({"devices":[],"interfaces":interfaces()}));
        };
        let recovery_directory = if matches!(action, Action::RevealRecoveryBackup) {
            Some(controller.transfer_recovery_directory(epoch)?)
        } else {
            None
        };
        let mut control = run.control.lock().map_err(|_| "PairingUnavailable")?;
        if !run.active(&control) {
            return Err("Locked".into());
        }
        match action {
            Action::Remove { id: device } => {
                let device = id(&device)?;
                if !control.devices.iter().any(|listed| listed.id == device) {
                    return Err("DeviceNotFound".into());
                }
                if control.removal.is_some() {
                    return Err("PairingBusy".into());
                }
                let (done, result) = mpsc::channel();
                control.removal = Some(Removal { device, done });
                run.invalidate_sessions(&mut control);
                drop(control);
                result.recv().map_err(|_| "PairingUnavailable")??;
                control = run.control.lock().map_err(|_| "PairingUnavailable")?;
                if !run.active(&control) {
                    return Err("Locked".into());
                }
            }
            Action::Start { .. } => {}
            Action::Approve { code } => {
                let invite = control.invitation.as_mut().ok_or("PairingExpired")?;
                if invite.expires <= Instant::now()
                    || !matches!(&invite.phase, Phase::Confirm { code: expected, .. } if expected == &code)
                {
                    return Err("PairingExpired".into());
                }
                invite.phase = Phase::Approved;
                run.wake.notify_all();
            }
            Action::Cancel if control.invitation.is_some() || control.start_requested => {
                run.cancel_invitation(&mut control);
            }
            Action::Cancel => {}
            Action::Status => {}
            Action::Conflict { .. } | Action::Resolve { .. } => unreachable!(),
            Action::SyncNow => {
                if !control.network_ready {
                    return Err("NetworkUnavailable".into());
                }
                if !control.transfer_ready || control.devices.is_empty() {
                    return Err("PairingUnavailable".into());
                }
                control.waiting = true;
                control.sync_error = None;
            }
            Action::PrepareTransfer if control.devices.is_empty() => {
                return Err("PairingUnavailable".into());
            }
            Action::PrepareTransfer => control.queue_transfer(),
            Action::RevealRecoveryBackup => {
                let directory = recovery_directory.ok_or("RecoveryBackupUnavailable")?;
                if !control.transfer_ready
                    || !directory
                        .symlink_metadata()
                        .is_ok_and(|metadata| metadata.is_dir())
                {
                    return Err("RecoveryBackupUnavailable".into());
                }
                std::process::Command::new("/usr/bin/open")
                    .arg(directory)
                    .spawn()
                    .map_err(|_| "RecoveryBackupUnavailable")?;
            }
        }
        let mut status = control.status();
        if control.transfer_ready {
            let state = if !control.network_ready {
                "offline"
            } else if !control.syncing.is_empty() {
                "syncing"
            } else if let Some(error) = control.sync_error {
                error
            } else if control.waiting {
                "waiting"
            } else {
                "ready"
            };
            drop(control);
            status["sync"] = sync::status(controller, epoch, state)?;
        }
        Ok(status)
    }

    fn open(
        &self,
        controller: &Arc<Controller>,
        epoch: u64,
        selected: Option<&str>,
    ) -> Result<Option<Arc<Run>>, String> {
        let mut running = self.running.lock().map_err(|_| "PairingUnavailable")?;
        if !self.foreground.load(Ordering::SeqCst) {
            return Err("PairingUnavailable".into());
        }
        if !controller.gate.valid(epoch) || !controller.gate.is_unlocked() {
            return Err("Locked".into());
        }
        if controller.tracking_issue().is_some() {
            return Err("TrackingUnavailable".into());
        }
        if let Some(run) = running.as_ref().filter(|run| {
            run.epoch == epoch && run.control.lock().is_ok_and(|control| run.active(&control))
        }) {
            if selected.is_some() {
                run.request_invitation()?;
            }
            return Ok(Some(Arc::clone(run)));
        }
        let _transition = self
            .membership_transition
            .lock()
            .map_err(|_| "PairingUnavailable")?;
        let (vault, envelope) = controller.pairing_descriptor(epoch)?;
        let account = account_id(&vault);
        let saved = load_administrator(vault, envelope).map_err(|error| match error {
            vigipastore_core::Error::Io => "SecureStorageUnavailable",
            _ => "PairingUnavailable",
        })?;
        let transfer_ready = controller.transfer_ready(epoch)?;
        let (state, membership, paired_at, listener) = if let Some(state) = saved {
            let (membership, paired_at) =
                reconcile_membership(controller, epoch, &state, &account, transfer_ready)?;
            let listener = listen_on_saved_network(state.endpoint());
            if listener.is_none() && selected.is_some() {
                return Err("NetworkUnavailable".into());
            }
            (state, membership, paired_at, listener)
        } else {
            let Some(selected) = selected else {
                return Ok(None);
            };
            if !interfaces().iter().any(|addr| addr == selected) {
                return Err("NetworkUnavailable".into());
            }
            let ip = selected
                .parse::<IpAddr>()
                .map_err(|_| "NetworkUnavailable")?;
            let listener = bind(SocketAddr::new(ip, 0))?;
            let endpoint = listener.local_addr().map_err(|_| "NetworkUnavailable")?;
            let state = AdministratorState::create(vault, envelope, endpoint)
                .map_err(|_| "PairingUnavailable")?;
            let bytes = state.encode().map_err(|_| "PairingUnavailable")?;
            controller.with_standalone_pairing_descriptor(
                epoch,
                |current_vault, current_envelope| {
                    if (current_vault, current_envelope) != (vault, envelope) {
                        return Err("PairingUnavailable".into());
                    }
                    if load_administrator(vault, envelope)
                        .map_err(|_| "SecureStorageUnavailable")?
                        .is_some()
                    {
                        return Err("PairingBusy".into());
                    }
                    SecKeychain::default()
                        .and_then(|keychain| {
                            keychain.add_generic_password(ADMINISTRATOR_SERVICE, &account, &bytes)
                        })
                        .map_err(|_| "SecureStorageUnavailable".into())
                },
            )?;
            let membership = state.membership().clone();
            (state, membership, Vec::new(), Some(listener))
        };
        if !self.foreground.load(Ordering::SeqCst)
            || !controller.gate.valid(epoch)
            || !controller.gate.is_unlocked()
        {
            return Err("Locked".into());
        }
        let mut control = Control {
            transfer_ready,
            network_ready: listener.is_some(),
            lifetime_full: membership.grants().count() + 1 >= MAX_LIFETIME_DEVICES,
            devices: paired_devices(&membership, &paired_at),
            ..Control::default()
        };
        if state.transfer_pending() && !control.transfer_ready && !control.devices.is_empty() {
            control.queue_transfer();
        } else if selected.is_some() {
            control.prepare_invitation(&state)?;
        }
        let run = Arc::new(Run {
            app: self.app.clone(),
            controller: Arc::clone(controller),
            gate: Arc::clone(&controller.gate),
            epoch,
            control: Mutex::new(control),
            wake: Condvar::new(),
            transfer_offer: Arc::clone(&self.transfer_offer),
            membership_transition: Arc::clone(&self.membership_transition),
            generation: AtomicU64::new(0),
        });
        *running = Some(Arc::clone(&run));
        let worker = Arc::clone(&run);
        thread::spawn(move || {
            worker.listen(state, membership, paired_at, listener, account);
            worker.stop();
        });
        Ok(Some(run))
    }
}

fn clear_transfer_intent(
    state: &AdministratorState,
    membership: &Membership,
    dates: &[Option<u64>],
    account: &str,
) -> bool {
    save_administrator(state, membership, dates, false, account).is_ok()
}

fn save_administrator(
    state: &AdministratorState,
    membership: &Membership,
    dates: &[Option<u64>],
    transfer_pending: bool,
    account: &str,
) -> Result<(), String> {
    let bytes = state
        .encode_with_transfer_intent(membership, dates, transfer_pending)
        .map_err(|_| "PairingUnavailable")?;
    set_generic_password(ADMINISTRATOR_SERVICE, account, &bytes)
        .map_err(|_| "SecureStorageUnavailable".into())
}

fn reconcile_membership(
    controller: &Controller,
    epoch: u64,
    state: &AdministratorState,
    account: &str,
    transfer_ready: bool,
) -> Result<(Membership, Vec<Option<u64>>), String> {
    let protected = state.membership();
    let mut dates = state.paired_at().to_vec();
    if !transfer_ready {
        return Ok((protected.clone(), dates));
    }
    let durable = controller.with_sync(epoch, |vault| vault.sync_current_membership())?;
    match membership_source(protected, &durable)? {
        MembershipSource::Identical => Ok((durable, dates)),
        MembershipSource::Database => {
            dates.resize(durable.grants().count(), None);
            save_administrator(state, &durable, &dates, false, account)?;
            Ok((durable, dates))
        }
        MembershipSource::Keychain => {
            controller.with_sync(epoch, |vault| vault.sync_membership(protected))?;
            Ok((protected.clone(), dates))
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum MembershipSource {
    Identical,
    Database,
    Keychain,
}

fn membership_source(
    protected: &Membership,
    durable: &Membership,
) -> Result<MembershipSource, String> {
    if durable.group() != protected.group() {
        return Err("TrackingUnavailable".into());
    }
    if durable.tip() == protected.tip() {
        return Ok(MembershipSource::Identical);
    }
    if durable.contains_tip(protected.tip()) {
        return Ok(MembershipSource::Database);
    }
    // Older versions persist grants in the Keychain before the first sync.
    // A removal must already be durable before it can appear in the Keychain.
    if protected.contains_tip(durable.tip())
        && protected.revocations().count() == durable.revocations().count()
    {
        return Ok(MembershipSource::Keychain);
    }
    Err("TrackingUnavailable".into())
}

impl Control {
    fn queue_transfer(&mut self) {
        if !self.transfer_ready && !self.transfer_preparing {
            self.prepare_requested = true;
            self.transfer_preparing = true;
            self.error = None;
        }
    }

    fn prepare_invitation(&mut self, state: &AdministratorState) -> Result<(), String> {
        if self.invitation.is_some() {
            return Err("PairingBusy".into());
        }
        self.check_enrollment_capacity()?;
        let group = state.membership().group();
        let now = Instant::now();
        let invitation = Invitation::new(
            group.id,
            group.vault,
            group.administrator,
            state.endpoint(),
            now,
        )
        .map_err(|_| "PairingUnavailable")?;
        let secret = invitation.qr().map_err(|_| "PairingUnavailable")?;
        let qr = QrCode::new(secret.as_bytes()).map_err(|_| "PairingUnavailable")?;
        let qr = Zeroizing::new(qr.render::<svg::Color>().min_dimensions(256, 256).build());
        self.invitation = Some(Invite {
            expires: now + INVITATION_TIME,
            phase: Phase::Queued {
                invitation: Box::new(invitation),
                qr,
            },
        });
        self.error = None;
        Ok(())
    }

    fn check_enrollment_capacity(&self) -> Result<(), String> {
        if self.devices.len() + 1 >= MAX_DEVICES {
            return Err("DeviceLimit".into());
        }
        if self.lifetime_full {
            return Err("DeviceHistoryLimit".into());
        }
        Ok(())
    }

    fn status(&self) -> Value {
        let devices: Vec<_> = self.devices.iter().map(PairedDevice::status).collect();
        let invitation = self.invitation.as_ref().map(|invite| {
            let seconds = invite
                .expires
                .saturating_duration_since(Instant::now())
                .as_secs();
            match &invite.phase {
                Phase::Queued { qr, .. } | Phase::Waiting { qr } => {
                    json!({"phase":"qr","qr":qr.as_str(),"seconds":seconds})
                }
                Phase::Confirm { code, phone } => {
                    json!({"phase":"confirm","code":code,"phone":phone,"seconds":seconds})
                }
                Phase::Approved => json!({"phase":"approved","seconds":seconds}),
            }
        });
        let error = self
            .error
            .or((!self.network_ready).then_some("NetworkUnavailable"));
        json!({"devices":devices,"interfaces":[],"ready":self.network_ready,"transferReady":self.transfer_ready,"transferPreparing":self.transfer_preparing,"invitation":invitation,"error":error})
    }
}

impl Run {
    fn active(&self, control: &Control) -> bool {
        !control.stopped && self.gate.valid(self.epoch) && self.gate.is_unlocked()
    }

    fn valid_generation(&self, generation: u64) -> bool {
        self.generation.load(Ordering::SeqCst) == generation
            && self.gate.valid(self.epoch)
            && self.gate.is_unlocked()
    }

    fn invalidate_sessions(&self, control: &mut Control) {
        // Closing sockets interrupts network I/O. The generation also
        // prevents cancelled workers waiting on the vault lock from writing.
        self.cancel_invitation(control);
        self.invalidate_sync_sessions(control);
    }

    fn invalidate_sync_sessions(&self, control: &mut Control) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        for socket in control.syncing.drain().map(|(_, socket)| socket) {
            let _ = socket.shutdown(Shutdown::Both);
        }
        control.sync_error = None;
        control.waiting = false;
    }

    fn stop(&self) {
        let mut control = self.control.lock().unwrap();
        control.stopped = true;
        control.removal = None;
        self.invalidate_sessions(&mut control);
    }

    fn cancel_invitation(&self, control: &mut Control) {
        control.invitation = None;
        control.start_requested = false;
        if let Some(socket) = control.socket.take() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        self.wake.notify_all();
    }

    fn request_invitation(&self) -> Result<(), String> {
        let mut control = self.control.lock().map_err(|_| "PairingUnavailable")?;
        if !self.active(&control) {
            return Err("Locked".into());
        }
        if !control.network_ready {
            return Err("NetworkUnavailable".into());
        }
        if control.invitation.is_some()
            || control.start_requested
            || control.transfer_preparing
            || control.removal.is_some()
        {
            return Err("PairingBusy".into());
        }
        control.check_enrollment_capacity()?;
        control.start_requested = true;
        control.error = None;
        self.wake.notify_all();
        Ok(())
    }

    fn remove_device(
        &self,
        administrator: &AdministratorState,
        membership: &Membership,
        dates: &[Option<u64>],
        account: &str,
        device: [u8; 16],
        transfer_pending: bool,
    ) -> Result<(Membership, bool), String> {
        let _transition = self
            .membership_transition
            .lock()
            .map_err(|_| "PairingUnavailable")?;
        if !self
            .control
            .lock()
            .is_ok_and(|control| self.active(&control))
        {
            return Err("Locked".into());
        }
        *self
            .transfer_offer
            .lock()
            .map_err(|_| "PairingUnavailable")? = None;
        // Preparation may have committed as the removal request cancelled
        // its worker. Read the actual database state under the vault lock.
        let ready = self.controller.transfer_ready(self.epoch)?;
        if membership.revocation(device).is_some() {
            return Ok((membership.clone(), ready));
        }
        let next = if ready {
            self.controller
                .with_sync(self.epoch, |vault| vault.sync_revoke(membership, device))?
        } else {
            membership
                .propose_revoke(
                    Revoke {
                        device,
                        cutoff_counter: 0,
                        cutoff_hash: [0; 32],
                    },
                    administrator.keys().signing(),
                )
                .map_err(|_| "RemovalFailed")?
        };
        let pending = transfer_pending && !ready && next.active_grants().next().is_some();
        save_administrator(administrator, &next, dates, pending, account)?;
        Ok((next, ready))
    }

    fn listen(
        self: &Arc<Self>,
        state: AdministratorState,
        mut membership: Membership,
        mut paired_at: Vec<Option<u64>>,
        listener: Option<TcpListener>,
        account: String,
    ) {
        let state = Arc::new(state);
        let mut preparation = None;
        let mut offer = None;
        let mut listener = listener.zip(saved_network(state.endpoint()));
        let mut next_bind = Instant::now();
        let mut transfer_pending = state.transfer_pending();
        let mut enrollment = None;
        let mut handshakes: VecDeque<(Instant, IpAddr)> = VecDeque::new();
        loop {
            let removal = {
                let mut control = self.control.lock().unwrap();
                if !self.active(&control) {
                    return;
                }
                control.removal.take()
            };
            if let Some(Removal { device, done }) = removal {
                offer = None;
                let result = self.remove_device(
                    &state,
                    &membership,
                    &paired_at,
                    &account,
                    device,
                    transfer_pending,
                );
                let mut control = self.control.lock().unwrap();
                match result {
                    Ok((next, ready)) => {
                        membership = next;
                        transfer_pending &= !ready && membership.active_grants().next().is_some();
                        control.transfer_ready = ready;
                        control.devices = paired_devices(&membership, &paired_at);
                        if !transfer_pending {
                            control.prepare_requested = false;
                            control.transfer_preparing = preparation.is_some();
                        }
                        control.error = None;
                        drop(control);
                        if ready {
                            let _ = self.app.emit("vault-synced", self.epoch);
                        }
                        let _ = done.send(Ok(()));
                    }
                    Err(error) => {
                        // SQLite may have committed before a checkpoint or
                        // Keychain write failed. Reopen from durable state.
                        control.stopped = true;
                        let _ = done.send(Err(error));
                        return;
                    }
                }
            }
            {
                let mut control = self.control.lock().unwrap();
                if !self.active(&control) {
                    return;
                }
                if control.removal.is_some() {
                    continue;
                }
                if let Some(receive) = &preparation {
                    match mpsc::Receiver::<Result<(), String>>::try_recv(receive) {
                        Ok(Ok(())) => {
                            transfer_pending =
                                !clear_transfer_intent(&state, &membership, &paired_at, &account);
                            control.transfer_ready = true;
                            control.transfer_preparing = false;
                            preparation = None;
                        }
                        Ok(Err(error)) if error == "Cancelled" || error == "Locked" => {
                            control.transfer_preparing = false;
                            preparation = None;
                            if transfer_pending && !control.devices.is_empty() {
                                control.queue_transfer();
                            }
                        }
                        Ok(Err(error)) if error == "UnresolvedConflicts" => {
                            transfer_pending =
                                !clear_transfer_intent(&state, &membership, &paired_at, &account);
                            control.error = Some("UnresolvedConflicts");
                            control.transfer_preparing = false;
                            preparation = None;
                        }
                        Ok(Err(_)) | Err(mpsc::TryRecvError::Disconnected) => {
                            transfer_pending =
                                !clear_transfer_intent(&state, &membership, &paired_at, &account);
                            control.error = Some("TransferPreparationFailed");
                            control.transfer_preparing = false;
                            preparation = None;
                        }
                        Err(mpsc::TryRecvError::Empty) => {}
                    }
                }
                if std::mem::take(&mut control.prepare_requested) {
                    transfer_pending = transfer_pending
                        || state
                            .encode_with_transfer_intent(&membership, &paired_at, true)
                            .is_ok_and(|bytes| {
                                set_generic_password(ADMINISTRATOR_SERVICE, &account, &bytes)
                                    .is_ok()
                            });
                    if !transfer_pending {
                        control.transfer_preparing = false;
                        control.error = Some("SecureStorageUnavailable");
                        continue;
                    }
                    let (send, receive) = mpsc::channel();
                    preparation = Some(receive);
                    let run = Arc::clone(self);
                    let state = Arc::clone(&state);
                    let membership = membership.clone();
                    let generation = self.generation.load(Ordering::SeqCst);
                    thread::spawn(move || {
                        let prepared = run.controller.prepare_transfer(
                            run.epoch,
                            &membership,
                            state.keys(),
                            || run.valid_generation(generation),
                        );
                        if prepared.is_ok() {
                            let _ = run.app.emit("vault-prepared", run.epoch);
                        }
                        let _ = send.send(prepared);
                    });
                }
                if std::mem::take(&mut control.start_requested)
                    && control.prepare_invitation(&state).is_err()
                {
                    control.error = Some("PairingUnavailable");
                }
                if let Some(invite) = &mut control.invitation {
                    if invite.expires <= Instant::now() {
                        self.cancel_invitation(&mut control);
                        control.error = Some("PairingExpired");
                        enrollment = None;
                    } else if matches!(invite.phase, Phase::Queued { .. }) {
                        if let Phase::Queued { invitation, qr } =
                            std::mem::replace(&mut invite.phase, Phase::Approved)
                        {
                            invite.phase = Phase::Waiting { qr };
                            enrollment = Some(Enrollment::new(*invitation));
                        }
                    }
                } else {
                    enrollment = None;
                }
            }
            if self.controller.tracking_issue().is_some() {
                return;
            }
            if next_bind <= Instant::now() {
                let network = saved_network(state.endpoint());
                listener = match (listener, network) {
                    (Some((socket, _)), Some(network)) => Some((socket, network)),
                    (None, Some(network)) => {
                        bind(state.endpoint()).ok().map(|socket| (socket, network))
                    }
                    (_, None) => None,
                };
                self.control.lock().unwrap().network_ready = listener.is_some();
                next_bind = Instant::now() + Duration::from_secs(1);
            }
            let Some((socket, network)) = listener.as_ref() else {
                thread::sleep(Duration::from_millis(50));
                continue;
            };
            let (tcp, from) = match socket.accept() {
                Ok(connection) => connection,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
                Err(_) => return,
            };
            if !matches!(from.ip(), IpAddr::V4(peer) if trusted_address(from.ip()) && (peer.to_bits() & network.netmask.to_bits()) == (network.ip.to_bits() & network.netmask.to_bits()))
            {
                continue;
            }
            let now = Instant::now();
            handshakes.retain(|(at, _)| now.duration_since(*at) < Duration::from_secs(60));
            if handshakes.len() >= 16
                || handshakes.iter().filter(|(_, ip)| *ip == from.ip()).count() >= 4
            {
                continue;
            }
            handshakes.push_back((now, from.ip()));
            let generation = {
                let mut control = self.control.lock().unwrap();
                if !self.active(&control) {
                    return;
                }
                if control.removal.is_some() {
                    continue;
                }
                let Ok(socket) = tcp.try_clone() else {
                    continue;
                };
                control.socket = Some(socket);
                self.generation.load(Ordering::SeqCst)
            };
            let pins = membership
                .grants()
                .map(|grant| grant.peer.tls_spki)
                .collect();
            if let Ok(mut channel) =
                Channel::accept(tcp, state.keys().tls(), enrollment.is_some(), pins)
            {
                match channel.mode() {
                    TlsMode::Pair => {
                        if let Some(attempt) = &mut enrollment {
                            let result = enroll_on_mac(
                                &mut channel,
                                attempt,
                                state.keys().signing(),
                                &mut membership,
                                |name, code| self.confirm(name, code),
                                |candidate| {
                                    let _transition = self
                                        .membership_transition
                                        .lock()
                                        .map_err(|_| PairingError::Transport)?;
                                    let mut control =
                                        self.control.lock().map_err(|_| PairingError::Transport)?;
                                    if !self.active(&control)
                                        || !self.valid_generation(generation)
                                        || self.controller.tracking_issue().is_some()
                                        || !control.invitation.as_ref().is_some_and(|invite| {
                                            matches!(invite.phase, Phase::Approved)
                                                && invite.expires > Instant::now()
                                        })
                                    {
                                        return Err(PairingError::Unauthorized);
                                    }
                                    let mut dates = paired_at.clone();
                                    dates.push(
                                        SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(
                                            |elapsed| u64::try_from(elapsed.as_millis()).ok(),
                                        ),
                                    );
                                    save_administrator(
                                        &state,
                                        candidate,
                                        &dates,
                                        !control.transfer_ready,
                                        &account,
                                    )
                                    .map_err(|_| PairingError::Transport)?;
                                    self.invalidate_sync_sessions(&mut control);
                                    paired_at = dates;
                                    transfer_pending = !control.transfer_ready;
                                    Ok(())
                                },
                            );
                            let mut control = self.control.lock().unwrap();
                            // Future status must reflect a committed grant even if
                            // the socket dropped before the result reached Android.
                            let devices = paired_devices(&membership, &paired_at);
                            if result.is_ok()
                                || matches!(result, Err(PairingError::AlreadyPaired))
                                || devices.len() != control.devices.len()
                                || !matches!(
                                    control.invitation.as_ref().map(|i| &i.phase),
                                    Some(Phase::Waiting { .. })
                                )
                            {
                                control.invitation = None;
                                if result.is_err() && devices.len() == control.devices.len() {
                                    control.error = Some(match result {
                                        Err(PairingError::AlreadyPaired) => "AlreadyPaired",
                                        _ => "PairingInterrupted",
                                    });
                                }
                                if devices.len() != control.devices.len() {
                                    offer = None;
                                    control.queue_transfer();
                                }
                                control.lifetime_full =
                                    membership.grants().count() + 1 >= MAX_LIFETIME_DEVICES;
                                control.devices = devices;
                            }
                        }
                    }
                    TlsMode::Reconnect => {
                        if serve_membership(&mut channel, &membership).is_ok() {
                            let _ = (|| -> Result<(), PairingError> {
                                let request = Message::read(&mut channel)?;
                                if let Message::SyncHello(hello) = request {
                                    return self.start_sync(
                                        channel,
                                        membership.clone(),
                                        hello,
                                        generation,
                                    );
                                }
                                if let Message::TransferAck { id, hash } = request {
                                    return if offer.is_some_and(|current: TransferOffer| {
                                        current.id == id && current.hash == hash
                                    }) {
                                        Ok(())
                                    } else {
                                        Err(PairingError::Expired)
                                    };
                                }
                                if !matches!(request, Message::TransferRequest { .. }) {
                                    return Err(PairingError::Invalid);
                                }
                                let Ok(Some(verified)) =
                                    self.controller.transfer_package(self.epoch)
                                else {
                                    return Message::Error(5).write(&mut channel);
                                };
                                let package = bootstrap_with_membership(&verified, &membership)?
                                    .unwrap_or(verified);
                                let current = {
                                    let mut cached = self
                                        .transfer_offer
                                        .lock()
                                        .map_err(|_| PairingError::Transport)?;
                                    match *cached {
                                        Some(saved) if saved.matches_package(&package) => saved,
                                        _ => {
                                            let fresh = TransferOffer::for_package(&package)?;
                                            *cached = Some(fresh);
                                            fresh
                                        }
                                    }
                                };
                                offer = Some(current);
                                send_requested_transfer(
                                    &mut channel,
                                    request,
                                    current,
                                    &package,
                                    || {
                                        if self.valid_generation(generation)
                                            && self.controller.tracking_issue().is_none()
                                        {
                                            Ok(())
                                        } else {
                                            Err(PairingError::Unauthorized)
                                        }
                                    },
                                )
                            })();
                        }
                    }
                }
            }
            self.control.lock().unwrap().socket = None;
        }
    }

    fn confirm(&self, phone: &str, code: &str) -> Result<(), PairingError> {
        let mut control = self.control.lock().unwrap();
        let invite = control
            .invitation
            .as_mut()
            .ok_or(PairingError::Unauthorized)?;
        invite.phase = Phase::Confirm {
            phone: phone.to_owned(),
            code: code.to_owned(),
        };
        let deadline = invite.expires;
        while self.active(&control) && deadline > Instant::now() {
            match control.invitation.as_ref().map(|invite| &invite.phase) {
                Some(Phase::Approved) => return Ok(()),
                Some(Phase::Confirm { .. }) => (),
                _ => break,
            }
            (control, _) = self
                .wake
                .wait_timeout(control, Duration::from_millis(200))
                .unwrap();
        }
        Err(PairingError::Unauthorized)
    }
}

fn saved_network(endpoint: SocketAddr) -> Option<if_addrs::Ifv4Addr> {
    local_networks()
        .into_iter()
        .find(|network| IpAddr::V4(network.ip) == endpoint.ip())
}

fn listen_on_saved_network(endpoint: SocketAddr) -> Option<TcpListener> {
    saved_network(endpoint)?;
    bind(endpoint).ok()
}

fn bind(endpoint: SocketAddr) -> Result<TcpListener, String> {
    (|| -> std::io::Result<TcpListener> {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_reuse_address(true)?;
        socket.bind(&endpoint.into())?;
        socket.listen(8)?;
        socket.set_nonblocking(true)?;
        Ok(socket.into())
    })()
    .map_err(|_| "NetworkUnavailable".into())
}

fn local_networks() -> Vec<if_addrs::Ifv4Addr> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|interface| {
            interface.name.starts_with("en")
                && interface.is_oper_up()
                && !interface.is_p2p()
                && trusted_address(interface.ip())
        })
        .filter_map(|interface| match interface.addr {
            if_addrs::IfAddr::V4(network) => Some(network),
            _ => None,
        })
        .collect()
}

fn interfaces() -> Vec<String> {
    let mut addresses: Vec<_> = local_networks()
        .iter()
        .map(|network| network.ip.to_string())
        .collect();
    addresses.sort();
    addresses.dedup();
    addresses
}

fn trusted_address(address: IpAddr) -> bool {
    matches!(address, IpAddr::V4(ip) if ip.is_private() || ip.is_link_local())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigipastore_pairing::{DeviceKeys, Grant};

    #[test]
    fn reconcile_requires_durable_removals_and_preserves_peer_dates() {
        let admin =
            AdministratorState::create([1; 16], [2; 32], "192.168.1.2:1234".parse().unwrap())
                .unwrap();
        let genesis = admin.membership();
        let sign = admin.keys().signing();
        let grant = |tag| Grant {
            peer: DeviceKeys::generate().unwrap().peer(),
            name: "Same model".into(),
            transcript_hash: [tag; 32],
        };
        let first = grant(3);
        let second = grant(4);
        let pair = genesis
            .propose_grant(first.clone(), sign)
            .unwrap()
            .propose_grant(second.clone(), sign)
            .unwrap();
        let removed = pair
            .propose_revoke(
                Revoke {
                    device: first.peer.id,
                    cutoff_counter: 0,
                    cutoff_hash: [0; 32],
                },
                sign,
            )
            .unwrap();

        assert_eq!(
            membership_source(&pair, genesis).unwrap(),
            MembershipSource::Keychain
        );
        assert_eq!(
            membership_source(&pair, &removed).unwrap(),
            MembershipSource::Database
        );
        assert!(membership_source(&removed, &pair).is_err());
        let fork = genesis.propose_grant(second.clone(), sign).unwrap();
        assert!(membership_source(&pair, &fork).is_err());
        let devices = paired_devices(&removed, &[Some(1), Some(2)]);
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].id, second.peer.id);
        assert_eq!(devices[0].paired_at, Some(2));
    }
}
