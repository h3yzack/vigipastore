mod sync;
use crate::{
    controller::{Controller, Gate},
    protected::{account_id, load_administrator, ADMINISTRATOR_SERVICE},
};
use qrcode::{render::svg, QrCode};
use security_framework::os::macos::keychain::SecKeychain;
use security_framework::passwords::set_generic_password;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tauri::Emitter;
use vigipastore_pairing::{
    bootstrap_with_membership, enroll_on_mac, send_requested_transfer, serve_membership,
    AdministratorState, Channel, Enrollment, Invitation, Membership, Message, PairingError,
    TlsMode, TransferOffer, MAX_DEVICES,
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
    Cancel,
    PrepareTransfer,
    RevealRecoveryBackup,
}

pub(crate) struct Pairing {
    app: tauri::AppHandle,
    running: Mutex<Option<Arc<Run>>>,
    foreground: AtomicBool,
    transfer_offer: Arc<Mutex<Option<TransferOffer>>>,
}

struct Run {
    app: tauri::AppHandle,
    controller: Arc<Controller>,
    gate: Arc<Gate>,
    epoch: u64,
    control: Mutex<Control>,
    wake: Condvar,
    transfer_offer: Arc<Mutex<Option<TransferOffer>>>,
}

#[derive(Default)]
struct Control {
    stopped: bool,
    start_requested: bool,
    socket: Option<TcpStream>,
    syncing: HashMap<[u8; 16], TcpStream>,
    sync_error: Option<&'static str>,
    waiting: bool,
    invitation: Option<Invite>,
    devices: Vec<PairedDevice>,
    transfer_ready: bool,
    prepare_requested: bool,
    transfer_preparing: bool,
    error: Option<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PairedDevice {
    name: String,
    paired_at: Option<u64>,
}

fn paired_devices(membership: &Membership, paired_at: &[Option<u64>]) -> Vec<PairedDevice> {
    membership
        .grants()
        .zip(paired_at)
        .map(|(grant, date)| PairedDevice {
            name: grant.name.clone(),
            paired_at: *date,
        })
        .collect()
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
            let mut control = run.control.lock().unwrap();
            control.stopped = true;
            for socket in control.syncing.values() {
                let _ = socket.shutdown(Shutdown::Both);
            }
            run.cancel_invitation(&mut control);
        }
    }

    pub(crate) fn resume(&self, controller: &Arc<Controller>) {
        let epoch = controller.gate.epoch();
        if controller.gate.is_unlocked() {
            // A previous foreground worker can still own the port for a
            // moment while its cancelled socket unwinds.
            for _ in 0..5 {
                if !self.foreground.load(Ordering::SeqCst) || !controller.gate.valid(epoch) {
                    break;
                }
                if !self
                    .open(controller, epoch, None)
                    .is_err_and(|error| error == "NetworkUnavailable")
                {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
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
            Action::Status => match self.open(controller, epoch, None) {
                Err(e) if e == "NetworkUnavailable" => {
                    let mut status = json!({"devices":[],"interfaces":[],"error":e});
                    if controller.transfer_ready(epoch)? {
                        status["sync"] = sync::status(controller, epoch, "offline")?;
                    }
                    return Ok(status);
                }
                other => other?,
            },
            _ => self.open(controller, epoch, None)?,
        };
        let Some(run) = run else {
            return Ok(json!({"devices":[],"interfaces":interfaces()}));
        };
        let mut control = run.control.lock().map_err(|_| "PairingUnavailable")?;
        if !run.active(&control) {
            return Err("Locked".into());
        }
        match action {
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
                if !control.transfer_ready {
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
                let directory = controller.transfer_recovery_directory();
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
            let state = if !control.syncing.is_empty() {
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
        if let Some(run) = running.as_ref().filter(|run| run.epoch == epoch) {
            if selected.is_some() {
                run.request_invitation()?;
            }
            return Ok(Some(Arc::clone(run)));
        }
        let (vault, envelope) = controller.pairing_descriptor(epoch)?;
        let account = account_id(&vault);
        let saved = load_administrator(vault, envelope).map_err(|error| match error {
            vigipastore_core::Error::Io => "SecureStorageUnavailable",
            _ => "PairingUnavailable",
        })?;
        let (state, listener) = if let Some(state) = saved {
            if !interfaces()
                .iter()
                .any(|addr| addr == &state.endpoint().ip().to_string())
            {
                return Err("NetworkUnavailable".into());
            }
            let listener = bind(state.endpoint())?;
            (state, listener)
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
            SecKeychain::default()
                .and_then(|keychain| {
                    keychain.add_generic_password(ADMINISTRATOR_SERVICE, &account, &bytes)
                })
                .map_err(|_| "SecureStorageUnavailable")?;
            (state, listener)
        };
        if !self.foreground.load(Ordering::SeqCst)
            || !controller.gate.valid(epoch)
            || !controller.gate.is_unlocked()
        {
            return Err("Locked".into());
        }
        let mut control = Control {
            transfer_ready: controller.transfer_ready(epoch)?,
            devices: paired_devices(state.membership(), state.paired_at()),
            ..Control::default()
        };
        if state.transfer_pending() && !control.transfer_ready {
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
        });
        *running = Some(Arc::clone(&run));
        let worker = Arc::clone(&run);
        thread::spawn(move || worker.listen(state, listener, account));
        Ok(Some(run))
    }
}

fn clear_transfer_intent(
    state: &AdministratorState,
    membership: &Membership,
    dates: &[Option<u64>],
    account: &str,
) -> bool {
    state
        .encode_with_transfer_intent(membership, dates, false)
        .is_ok_and(|bytes| set_generic_password(ADMINISTRATOR_SERVICE, account, &bytes).is_ok())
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
        if self.devices.len() + 1 >= MAX_DEVICES {
            return Err("DeviceLimit".into());
        }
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

    fn status(&self) -> Value {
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
        json!({"devices":self.devices,"interfaces":[],"ready":true,"transferReady":self.transfer_ready,"transferPreparing":self.transfer_preparing,"invitation":invitation,"error":self.error})
    }
}

impl Run {
    fn active(&self, control: &Control) -> bool {
        !control.stopped && self.gate.valid(self.epoch) && self.gate.is_unlocked()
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
        if control.invitation.is_some() || control.start_requested || control.transfer_preparing {
            return Err("PairingBusy".into());
        }
        if control.devices.len() + 1 >= MAX_DEVICES {
            return Err("DeviceLimit".into());
        }
        control.start_requested = true;
        control.error = None;
        self.wake.notify_all();
        Ok(())
    }

    fn listen(self: &Arc<Self>, state: AdministratorState, listener: TcpListener, account: String) {
        let state = Arc::new(state);
        let mut preparation = None;
        let mut offer = None;
        let Some(network) = local_networks()
            .into_iter()
            .find(|network| IpAddr::V4(network.ip) == state.endpoint().ip())
        else {
            return;
        };
        let mut membership = state.membership().clone();
        let mut paired_at = state.paired_at().to_vec();
        let mut transfer_pending = state.transfer_pending();
        let mut enrollment = None;
        let mut handshakes: VecDeque<(Instant, IpAddr)> = VecDeque::new();
        loop {
            {
                let mut control = self.control.lock().unwrap();
                if !self.active(&control) {
                    return;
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
                    thread::spawn(move || {
                        let prepared = run.controller.prepare_transfer(
                            run.epoch,
                            &membership,
                            state.keys(),
                            || run.control.lock().is_ok_and(|control| run.active(&control)),
                        );
                        if prepared.is_ok() {
                            let _ = run.app.emit("vault-prepared", ());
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
            let (tcp, from) = match listener.accept() {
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
            {
                let mut control = self.control.lock().unwrap();
                if !self.active(&control) {
                    return;
                }
                control.socket = tcp.try_clone().ok();
            }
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
                                    let control =
                                        self.control.lock().map_err(|_| PairingError::Transport)?;
                                    if !self.active(&control)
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
                                    set_generic_password(
                                        ADMINISTRATOR_SERVICE,
                                        &account,
                                        &state.encode_with_transfer_intent(
                                            candidate,
                                            &dates,
                                            !control.transfer_ready,
                                        )?,
                                    )
                                    .map_err(|_| PairingError::Transport)?;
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
                                || devices.len() != control.devices.len()
                                || !matches!(
                                    control.invitation.as_ref().map(|i| &i.phase),
                                    Some(Phase::Waiting { .. })
                                )
                            {
                                control.invitation = None;
                                if result.is_err() && devices.len() == control.devices.len() {
                                    control.error = Some("PairingInterrupted");
                                }
                                if devices.len() != control.devices.len() {
                                    offer = None;
                                    control.queue_transfer();
                                }
                                control.devices = devices;
                            }
                        }
                    }
                    TlsMode::Reconnect => {
                        if serve_membership(&mut channel, &membership).is_ok() {
                            let _ = (|| -> Result<(), PairingError> {
                                let request = Message::read(&mut channel)?;
                                if let Message::SyncHello(hello) = request {
                                    return self.start_sync(channel, membership.clone(), hello);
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
                                        let control = self
                                            .control
                                            .lock()
                                            .map_err(|_| PairingError::Transport)?;
                                        if self.active(&control)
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
