use crate::controller::{Controller, Gate};
use qrcode::{render::svg, QrCode};
use security_framework::os::macos::keychain::SecKeychain;
use security_framework::passwords::{get_generic_password, set_generic_password};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::VecDeque,
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use vigipastore_pairing::{
    enroll_on_mac, serve_membership, AdministratorState, Channel, Enrollment, Invitation,
    Membership, PairingError, TlsMode, MAX_DEVICES,
};
use zeroize::Zeroizing;

const SERVICE: &str = "org.vigipastore.desktop.lan-pairing.v1";
const INVITATION_TIME: Duration = Duration::from_secs(120);

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Action {
    Status,
    Start { interface: String },
    Approve { code: String },
    Cancel,
}

#[derive(Default)]
pub(crate) struct Pairing {
    running: Mutex<Option<Arc<Run>>>,
    foreground: AtomicBool,
}

struct Run {
    gate: Arc<Gate>,
    epoch: u64,
    control: Mutex<Control>,
    wake: Condvar,
}

#[derive(Default)]
struct Control {
    stopped: bool,
    start_requested: bool,
    socket: Option<TcpStream>,
    invitation: Option<Invite>,
    devices: Vec<PairedDevice>,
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
            run.cancel_invitation(&mut control);
        }
    }

    pub(crate) fn resume(&self, controller: &Controller) {
        let epoch = controller.gate.epoch();
        if let Ok(descriptor) = controller.pairing_descriptor(epoch) {
            // A previous foreground worker can still own the port for a
            // moment while its cancelled socket unwinds.
            for _ in 0..5 {
                if !self.foreground.load(Ordering::SeqCst) || !controller.gate.valid(epoch) {
                    break;
                }
                if !self
                    .open(controller, epoch, descriptor, None)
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
        controller: &Controller,
        epoch: u64,
        action: Action,
    ) -> Result<Value, String> {
        let descriptor = controller.pairing_descriptor(epoch)?;
        let run = match action {
            Action::Start { ref interface } => {
                self.open(controller, epoch, descriptor, Some(interface))?
            }
            _ => self.open(controller, epoch, descriptor, None)?,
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
            Action::Cancel => run.cancel_invitation(&mut control),
            Action::Status => {}
        }
        Ok(control.status())
    }

    fn open(
        &self,
        controller: &Controller,
        epoch: u64,
        (vault, envelope): ([u8; 16], [u8; 32]),
        selected: Option<&str>,
    ) -> Result<Option<Arc<Run>>, String> {
        let mut running = self.running.lock().map_err(|_| "PairingUnavailable")?;
        if !self.foreground.load(Ordering::SeqCst) {
            return Err("PairingUnavailable".into());
        }
        if let Some(run) = running.as_ref().filter(|run| run.epoch == epoch) {
            if selected.is_some() {
                run.request_invitation()?;
            }
            return Ok(Some(Arc::clone(run)));
        }
        let account: String = vault.iter().map(|byte| format!("{byte:02x}")).collect();
        let saved = match get_generic_password(SERVICE, &account) {
            Ok(bytes) => Some(Zeroizing::new(bytes)),
            Err(error) if error.code() == -25300 => None, // errSecItemNotFound
            Err(_) => return Err("SecureStorageUnavailable".into()),
        };
        let (state, listener) = if let Some(saved) = saved {
            let state = AdministratorState::decode(&saved, vault, envelope)
                .map_err(|_| "PairingUnavailable")?;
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
                .and_then(|keychain| keychain.add_generic_password(SERVICE, &account, &bytes))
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
            devices: paired_devices(state.membership(), state.paired_at()),
            ..Control::default()
        };
        if selected.is_some() {
            control.prepare_invitation(&state)?;
        }
        let run = Arc::new(Run {
            gate: Arc::clone(&controller.gate),
            epoch,
            control: Mutex::new(control),
            wake: Condvar::new(),
        });
        *running = Some(Arc::clone(&run));
        let worker = Arc::clone(&run);
        thread::spawn(move || worker.listen(state, listener, account));
        Ok(Some(run))
    }
}

impl Control {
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
        json!({"devices":self.devices,"interfaces":[],"ready":true,"invitation":invitation,"error":self.error})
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
        if control.invitation.is_some() || control.start_requested {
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

    fn listen(&self, state: AdministratorState, listener: TcpListener, account: String) {
        let Some(network) = local_networks()
            .into_iter()
            .find(|network| IpAddr::V4(network.ip) == state.endpoint().ip())
        else {
            return;
        };
        let mut membership = state.membership().clone();
        let mut paired_at = state.paired_at().to_vec();
        let mut enrollment = None;
        let mut handshakes: VecDeque<(Instant, IpAddr)> = VecDeque::new();
        loop {
            {
                let mut control = self.control.lock().unwrap();
                if !self.active(&control) {
                    return;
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
                                        SERVICE,
                                        &account,
                                        &state.encode_with_dates(candidate, &dates)?,
                                    )
                                    .map_err(|_| PairingError::Transport)?;
                                    paired_at = dates;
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
                                control.devices = devices;
                            }
                        }
                    }
                    TlsMode::Reconnect => {
                        let _ = serve_membership(&mut channel, &membership);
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
