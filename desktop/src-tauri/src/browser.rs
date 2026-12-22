mod transport;

use crate::controller::{valid_origin, Controller};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub use transport::native_host;

const HOST: &str = "org.vigipastore.desktop";
const SETUP_TTL: Duration = Duration::from_secs(120);
const FILL_TTL: Duration = Duration::from_secs(30);
type TokenHash = [u8; 32];

fn extension_origin() -> Option<String> {
    let id = if cfg!(vigipastore_development_profile) {
        include_str!("browser/development-extension-id").trim()
    } else {
        option_env!("VIGIPASTORE_CHROME_EXTENSION_ID")?
    };
    (id.len() == 32 && id.bytes().all(|byte| (b'a'..=b'p').contains(&byte)))
        .then(|| format!("chrome-extension://{id}/"))
}

fn token_hash(token: &str) -> Option<TokenHash> {
    (token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| Sha256::digest(token.as_bytes()).into())
}

fn random_hex<const N: usize>() -> Result<String, &'static str> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(&mut *bytes).map_err(|_| "BrowserUnavailable")?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn confirmation_code() -> Result<String, &'static str> {
    // Reject the partial range before reduction so the displayed code is uniform.
    loop {
        let mut bytes = [0; 4];
        getrandom::fill(&mut bytes).map_err(|_| "BrowserUnavailable")?;
        let number = u32::from_le_bytes(bytes);
        if number < 4_294_000_000 {
            let digits = format!("{:06}", number % 1_000_000);
            return Ok(format!("{} {}", &digits[..3], &digits[3..]));
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DesktopAction {
    Status,
    Setup,
    Approve { code: String },
    Cancel,
    Disconnect,
}

#[derive(Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Target {
    tab: i32,
    document: String,
    origin: String,
}
impl Target {
    fn valid(&self) -> bool {
        self.tab >= 0
            && !self.document.is_empty()
            && self.document.len() <= 128
            && self.origin.len() <= 512
            && valid_origin(&self.origin)
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Connect {
        token: String,
    },
    Status {
        token: String,
    },
    Matches {
        token: String,
        target: Target,
    },
    Fill {
        token: String,
        target: Target,
        batch: String,
        record: String,
    },
}

impl Drop for Request {
    fn drop(&mut self) {
        match self {
            Self::Connect { token }
            | Self::Status { token }
            | Self::Matches { token, .. }
            | Self::Fill { token, .. } => token.zeroize(),
        }
    }
}

struct Pending {
    epoch: u64,
    code: String,
    token: TokenHash,
}

struct Batch {
    epoch: u64,
    expires: Instant,
    target: Target,
    id: String,
    records: Vec<String>,
}

#[derive(Default)]
struct Session {
    token: Option<TokenHash>,
    armed_until: Option<Instant>,
    pending: Option<Pending>,
    batch: Option<Batch>,
    listening: bool,
}

pub(crate) struct Browser {
    session: Mutex<Session>,
    auth_path: PathBuf,
    controller: Arc<Controller>,
}

fn verified_file(path: &Path, size: u64) -> io::Result<Option<File>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && metadata.len() <= size => File::open(path).map(Some),
        Ok(_) => Err(io::ErrorKind::InvalidData.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn load_token(path: &Path) -> io::Result<Option<TokenHash>> {
    let Some(file) = verified_file(path, 32)? else {
        return Ok(None);
    };
    if file.metadata()?.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut bytes = Vec::new();
    file.take(33).read_to_end(&mut bytes)?;
    Ok(Some(bytes.try_into().map_err(|_| {
        io::Error::from(io::ErrorKind::InvalidData)
    })?))
}

fn register() -> io::Result<()> {
    let origin = extension_origin().ok_or(io::ErrorKind::Unsupported)?;
    let executable = std::env::current_exe()?.canonicalize()?;
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or(io::ErrorKind::NotFound)?;
    let default_dir = home.join("Library/Application Support/Google/Chrome/NativeMessagingHosts");
    let directory = if cfg!(vigipastore_development_profile) {
        std::env::var_os("VIGIPASTORE_DEV_CHROME_HOST_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or(default_dir)
    } else {
        default_dir
    };
    fs::create_dir_all(&directory)?;
    let path = directory.join(format!("{HOST}.json"));
    let existing = verified_file(&path, 4096)?;
    if let Some(file) = existing.as_ref() {
        let previous: Value = serde_json::from_reader(file.take(4097))?;
        if previous["name"] != HOST
            || previous["type"] != "stdio"
            || previous["allowed_origins"] != json!([origin])
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
    }
    let mut staged = tempfile::NamedTempFile::new_in(&directory)?;
    serde_json::to_writer(
        &mut staged,
        &json!({
            "name": HOST,
            "description": "VigiPastore Chrome autofill",
            "path": executable,
            "type": "stdio",
            "allowed_origins": [origin],
        }),
    )?;
    staged.as_file().sync_all()?;
    if existing.is_some() {
        staged.persist(path)?;
    } else {
        staged.persist_noclobber(path)?;
    }
    Ok(())
}

impl Browser {
    pub(crate) fn new(controller: Arc<Controller>, directory: &Path) -> Option<Arc<Self>> {
        extension_origin()?;
        let auth_path = directory.join("chrome-autofill-approval");
        let token = load_token(&auth_path).ok()?;
        let browser = Arc::new(Self {
            controller,
            auth_path,
            session: Mutex::new(Session {
                token,
                ..Session::default()
            }),
        });
        if token.is_some() {
            let mut session = browser.session.lock().ok()?;
            browser.start(&mut session).ok()?;
        }
        Some(browser)
    }

    fn start(self: &Arc<Self>, session: &mut Session) -> Result<(), &'static str> {
        if !session.listening {
            let listener = transport::listen().map_err(|_| "BrowserUnavailable")?;
            let browser = Arc::clone(self);
            std::thread::Builder::new()
                .name("chrome-autofill".into())
                .spawn(move || {
                    for stream in listener.incoming() {
                        let Ok(stream) = stream else { break };
                        browser.serve(stream);
                    }
                })
                .map_err(|_| "BrowserUnavailable")?;
            session.listening = true;
        }
        Ok(())
    }

    pub(crate) fn clear_session(&self) {
        if let Ok(mut state) = self.session.lock() {
            state.armed_until = None;
            state.pending = None;
            state.batch = None;
        }
    }

    pub(crate) fn desktop(
        self: &Arc<Self>,
        action: DesktopAction,
        epoch: u64,
    ) -> Result<Value, &'static str> {
        let mut state = self.session.lock().map_err(|_| "BrowserUnavailable")?;
        if !self.controller.browser_unlocked(epoch) {
            return Err("Locked");
        }
        self.expire(&mut state);
        match action {
            DesktopAction::Status => {}
            DesktopAction::Setup => {
                if state.token.is_some() {
                    return Err("BrowserAlreadyConnected");
                }
                self.start(&mut state)?;
                register().map_err(|_| "BrowserSetupFailed")?;
                state.armed_until = Some(Instant::now() + SETUP_TTL);
                state.pending = None;
            }
            DesktopAction::Approve { code } => {
                let pending = state
                    .pending
                    .as_ref()
                    .filter(|p| p.epoch == epoch && p.code == code)
                    .ok_or("BrowserRequestExpired")?;
                let parent = self.auth_path.parent().ok_or("BrowserUnavailable")?;
                let mut staged =
                    tempfile::NamedTempFile::new_in(parent).map_err(|_| "BrowserSaveFailed")?;
                staged
                    .write_all(&pending.token)
                    .map_err(|_| "BrowserSaveFailed")?;
                staged
                    .as_file()
                    .sync_all()
                    .map_err(|_| "BrowserSaveFailed")?;
                self.controller
                    .with_browser_transition(epoch, || staged.persist_noclobber(&self.auth_path))
                    .map_err(|_| "Locked")?
                    .map_err(|_| "BrowserSaveFailed")?;
                state.token = Some(pending.token);
                state.pending = None;
                state.armed_until = None;
            }
            DesktopAction::Cancel => {
                state.pending = None;
                state.armed_until = None;
            }
            DesktopAction::Disconnect => {
                if state.token.is_some() {
                    match fs::remove_file(&self.auth_path) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(_) => return Err("BrowserSaveFailed"),
                    }
                    state.token = None;
                }
                state.pending = None;
                state.armed_until = None;
                state.batch = None;
            }
        }
        if !self.controller.browser_unlocked(epoch) {
            return Err("Locked");
        }
        Ok(json!({
            "available": true,
            "connected": state.token.is_some(),
            "accepting": state.armed_until.is_some(),
            "code": state.pending.as_ref().map(|pending| &pending.code),
        }))
    }

    fn expire(&self, state: &mut Session) {
        let now = Instant::now();
        if state.armed_until.is_some_and(|until| now >= until) {
            state.armed_until = None;
            state.pending = None;
        }
        if state.batch.as_ref().is_some_and(|batch| {
            batch.expires <= now || !self.controller.browser_unlocked(batch.epoch)
        }) {
            state.batch = None;
        }
    }

    fn serve(&self, mut stream: UnixStream) {
        if !transport::same_user(&stream) || transport::configure(&stream).is_err() {
            return;
        }
        let Ok(frame) = transport::read_frame(&mut stream) else {
            return;
        };
        let Ok(request) = serde_json::from_slice::<Request>(&frame) else {
            return;
        };
        let Ok(mut state) = self.session.lock() else {
            return;
        };
        self.expire(&mut state);
        let epoch = self.controller.gate.epoch();
        let reply = match self.handle(&mut state, &request, epoch, &mut stream) {
            Ok(Some(reply)) => reply,
            Ok(None) => return,
            Err(error) => json!({"state":error}),
        };
        if matches!(reply["state"].as_str(), Some("ready" | "matches")) {
            if self
                .controller
                .with_browser_transition(epoch, || write_json(&mut stream, &reply))
                .is_err()
            {
                let _ = write_json(&mut stream, &json!({"state":"locked"}));
            }
        } else {
            let _ = write_json(&mut stream, &reply);
        }
    }

    fn handle(
        &self,
        state: &mut Session,
        request: &Request,
        epoch: u64,
        stream: &mut UnixStream,
    ) -> Result<Option<Value>, &'static str> {
        let token = match request {
            Request::Connect { token }
            | Request::Status { token }
            | Request::Matches { token, .. }
            | Request::Fill { token, .. } => token,
        };
        let hash = token_hash(token).ok_or("disconnected")?;
        let authorized = state
            .token
            .as_ref()
            .is_some_and(|token| bool::from(token.ct_eq(&hash)));
        if !self.controller.browser_unlocked(epoch) {
            return Err("locked");
        }
        let pending = state.pending.as_ref().filter(|p| p.epoch == epoch);
        let reply = match request {
            Request::Status { .. } if authorized => json!({"state":"ready","epoch":epoch}),
            Request::Status { .. } if pending.is_some_and(|p| bool::from(p.token.ct_eq(&hash))) => {
                json!({"state":"pending","code":pending.map(|p| &p.code)})
            }
            Request::Connect { .. } if state.token.is_none() && state.armed_until.is_some() => {
                if let Some(pending) = pending {
                    if !bool::from(pending.token.ct_eq(&hash)) {
                        return Err("connection_pending");
                    }
                } else {
                    state.pending = Some(Pending {
                        epoch,
                        code: confirmation_code().map_err(|_| "unavailable")?,
                        token: hash,
                    });
                }
                json!({"state":"pending","code":state.pending.as_ref().map(|p| &p.code)})
            }
            Request::Matches { target, .. } if authorized && target.valid() => {
                let (vault_name, rows) = self
                    .controller
                    .browser_matches(epoch, &target.origin)
                    .map_err(|e| {
                        if e == "Locked" {
                            "locked"
                        } else {
                            "unavailable"
                        }
                    })?;
                let id = random_hex::<16>().map_err(|_| "unavailable")?;
                state.batch = Some(Batch {
                    epoch,
                    expires: Instant::now() + FILL_TTL,
                    target: target.clone(),
                    id: id.clone(),
                    records: rows.iter().map(|row| row.id.clone()).collect(),
                });
                json!({"state":"matches","batch":id,"epoch":epoch,"vaultName":vault_name,"rows": rows.into_iter().map(|row| {
                    json!({"id":row.id,"title":row.title,"login":row.login})
                }).collect::<Vec<_>>()})
            }
            Request::Fill {
                target,
                batch,
                record,
                ..
            } if authorized => {
                let grant = state.batch.take().ok_or("expired")?;
                if &grant.id != batch
                    || &grant.target != target
                    || grant.epoch != epoch
                    || !grant.records.contains(record)
                {
                    return Err("expired");
                }
                #[derive(Serialize)]
                struct Login<'a> {
                    state: &'static str,
                    login: &'a str,
                    password: &'a str,
                }
                self.controller
                    .with_browser_login(epoch, &target.origin, record, |login, password| {
                        write_json(
                            stream,
                            &Login {
                                state: "filled",
                                login,
                                password,
                            },
                        )
                    })
                    .map_err(|e| if e == "Locked" { "locked" } else { "expired" })?
                    .map_err(|_| "unavailable")?;
                return Ok(None);
            }
            _ => return Err("disconnected"),
        };
        Ok(Some(reply))
    }
}

fn write_json(stream: &mut UnixStream, response: &impl Serialize) -> io::Result<()> {
    let frame = Zeroizing::new(serde_json::to_vec(response)?);
    transport::write_frame(stream, &frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::Operation;
    use vigipastore_core::{KdfParams, Record, Vault};

    const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER_TOKEN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const SITE: &str = "https://accounts.example.test";

    fn send(browser: &Browser, value: Value) -> Value {
        let (mut client, server) = UnixStream::pair().unwrap();
        transport::write_frame(&mut client, &serde_json::to_vec(&value).unwrap()).unwrap();
        browser.serve(server);
        serde_json::from_slice(&transport::read_frame(&mut client).unwrap()).unwrap()
    }

    #[test]
    fn chrome_can_only_redeem_a_current_matching_login_once() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.sqlite");
        let mut vault = Vault::create(
            &path,
            b"synthetic master password",
            KdfParams {
                memory_kib: 19456,
                iterations: 2,
                parallelism: 1,
            },
        )
        .unwrap();
        vault
            .create_record(&Record {
                title: "Sample login".into(),
                login: "alex@example.test".into(),
                password: "synthetic website password".into(),
                website: format!("{SITE}/sign-in"),
                notes: "private example note".into(),
                tags: vec![],
                created_at: 1,
                modified_at: 1,
                password_date: None,
            })
            .unwrap();
        drop(vault);
        let controller = Arc::new(Controller::new(path));
        controller
            .apply(
                0,
                Operation::Unlock {
                    password: "synthetic master password".into(),
                },
                None,
            )
            .unwrap();
        let auth_path = directory.path().join("chrome-autofill-approval");
        let browser = Arc::new(Browser {
            controller,
            auth_path: auth_path.clone(),
            session: Mutex::new(Session {
                armed_until: Some(Instant::now() + SETUP_TTL),
                ..Session::default()
            }),
        });
        let target = json!({"tab": 1, "document":"sample document", "origin":SITE});
        let matches = |token, target: &Value| {
            send(
                &browser,
                json!({"kind":"matches","token":token,"target":target}),
            )
        };
        assert_eq!(matches(TOKEN, &target)["state"], "disconnected");
        let pending = send(&browser, json!({"kind":"connect","token":TOKEN}));
        assert_eq!(pending["state"], "pending");
        assert_eq!(
            send(&browser, json!({"kind":"connect","token":OTHER_TOKEN}))["state"],
            "connection_pending"
        );
        assert_eq!(matches(TOKEN, &target)["state"], "disconnected");
        let code = pending["code"].as_str().unwrap();
        assert_eq!(
            browser.desktop(
                DesktopAction::Approve {
                    code: "wrong".into()
                },
                0
            ),
            Err("BrowserRequestExpired"),
        );
        assert_eq!(
            browser
                .desktop(DesktopAction::Approve { code: code.into() }, 0)
                .unwrap()["connected"],
            true
        );
        assert_eq!(load_token(&auth_path).unwrap(), token_hash(TOKEN));
        assert_eq!(matches(OTHER_TOKEN, &target)["state"], "disconnected");

        for origin in [
            "https://example.test",
            "https://other.accounts.example.test",
            "https://accounts.example.test:444",
        ] {
            let result = matches(
                TOKEN,
                &json!({"tab":1,"document":"sample document","origin":origin}),
            );
            assert_eq!(result["rows"], json!([]));
        }
        assert_eq!(
            matches(
                TOKEN,
                &json!({"tab":1,"document":"sample document","origin":"http://accounts.example.test"})
            )["state"],
            "disconnected",
        );
        let rows = matches(TOKEN, &target);
        assert_eq!(rows["rows"].as_array().unwrap().len(), 1);
        assert_eq!(rows["rows"][0]["login"], "alex@example.test");
        assert!(!rows.to_string().contains("synthetic website password"));
        assert!(!rows.to_string().contains("private example note"));
        let fill = |rows: &Value, target: &Value| {
            send(
                &browser,
                json!({
                    "kind":"fill", "token":TOKEN, "target":target, "batch":rows["batch"],
                    "record":rows["rows"][0]["id"],
                }),
            )
        };
        assert_eq!(
            fill(
                &rows,
                &json!({"tab":1,"document":"next document","origin":SITE})
            )["state"],
            "expired"
        );
        let rows = matches(TOKEN, &target);
        assert_eq!(
            fill(&rows, &target),
            json!({"state":"filled","login":"alex@example.test","password":"synthetic website password"})
        );
        assert_eq!(fill(&rows, &target)["state"], "expired");

        let rows = matches(TOKEN, &target);
        browser.controller.lock();
        browser.clear_session();
        assert_eq!(fill(&rows, &target)["state"], "locked");
        browser
            .controller
            .apply(
                1,
                Operation::Unlock {
                    password: "synthetic master password".into(),
                },
                None,
            )
            .unwrap();
        assert_eq!(fill(&rows, &target)["state"], "expired");
        browser.desktop(DesktopAction::Disconnect, 1).unwrap();
        assert_eq!(load_token(&auth_path).unwrap(), None);
        assert_eq!(matches(TOKEN, &target)["state"], "disconnected");
    }
}
