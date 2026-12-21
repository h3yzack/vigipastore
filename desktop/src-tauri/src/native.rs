use crate::{
    clipboard::CopiedSecret,
    controller::{now, Controller, Operation},
};
use serde_json::Value;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tauri::{Emitter, Listener, Manager, State};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

fn touch_id_enabled_in_build() -> bool {
    cfg!(all(
        target_os = "macos",
        vigipastore_development_profile,
        feature = "development-touch-id"
    ))
}

struct Clipboard {
    native: arboard::Clipboard,
    copied: Option<CopiedSecret>,
}
impl Clipboard {
    fn cleanup(&mut self, force: bool) {
        let Some(copied) = &self.copied else {
            return;
        };
        if !force && !copied.due(now()) {
            return;
        }
        if let Ok(current) = self.native.get_text() {
            let current = Zeroizing::new(current);
            if copied.should_clear(&current, if force { u64::MAX } else { now() }) {
                let _ = self.native.clear();
            }
        }
        self.copied = None;
    }
}
struct Desktop {
    controller: Arc<Controller>,
    #[cfg(target_os = "macos")]
    pairing: crate::pairing::Pairing,
    #[cfg(target_os = "macos")]
    browser: Option<Arc<crate::browser::Browser>>,
    #[cfg(target_os = "macos")]
    touch_id_operation: Mutex<()>,
    clipboard: Mutex<Option<Clipboard>>,
}
fn lock(app: &tauri::AppHandle) {
    lock_if_current(app, None);
}
fn lock_if_current(app: &tauri::AppHandle, expected: Option<u64>) {
    if let Some(epoch) = lock_session(app, expected) {
        let _ = app.emit("vault-locked", epoch);
    }
}
fn lock_session(app: &tauri::AppHandle, expected: Option<u64>) -> Option<u64> {
    let state = app.try_state::<Arc<Desktop>>()?;
    let epoch = state.controller.lock_at(expected)?;
    if state.controller.gate.epoch() == epoch {
        clear_locked_resources(&state);
    }
    Some(epoch)
}
fn clear_locked_resources(state: &Desktop) {
    #[cfg(target_os = "macos")]
    state.pairing.stop();
    #[cfg(target_os = "macos")]
    if let Some(browser) = &state.browser {
        browser.clear_session();
    }
    if let Ok(mut clipboard) = state.clipboard.lock() {
        if let Some(c) = clipboard.as_mut() {
            c.cleanup(true);
        }
    }
}
#[tauri::command]
fn lock_now(app: tauri::AppHandle) {
    lock(&app);
}
#[tauri::command]
fn activity(app: tauri::AppHandle) {
    let state = app.state::<Arc<Desktop>>();
    let epoch = state.controller.gate.epoch();
    if state.controller.gate.has_session() {
        if state.controller.gate.expired() {
            lock_if_current(&app, Some(epoch));
        } else {
            state.controller.gate.touch();
        }
    }
}
#[tauri::command]
async fn request(
    app: tauri::AppHandle,
    state: State<'_, Arc<Desktop>>,
    epoch: u64,
    operation: Operation,
) -> Result<Value, String> {
    let state = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        if matches!(operation, Operation::Status {}) {
            let mut status = state.controller.status();
            status["browserAutofillSupported"] = serde_json::json!(cfg!(target_os = "macos"));
            status["touchIdEnabledInBuild"] = serde_json::json!(touch_id_enabled_in_build());
            return Ok(status);
        }
        if !state.controller.gate.valid(epoch) {
            return Err("Locked".into());
        }
        let path = match &operation {
            Operation::Export { .. } => app
                .dialog()
                .file()
                .set_title("Export encrypted backup")
                .set_file_name("vigipastore-backup.vpgbackup")
                .blocking_save_file(),
            Operation::CsvPreview {} => app
                .dialog()
                .file()
                .set_title("Choose CSV file")
                .add_filter("CSV files", &["csv"])
                .blocking_pick_file(),
            Operation::PickVault { .. } => app
                .dialog()
                .file()
                .set_title("Open VigiPastore vault")
                .blocking_pick_file(),
            Operation::Recover { .. } => app
                .dialog()
                .file()
                .set_title("Open encrypted backup")
                .blocking_pick_file(),
            _ => None,
        }
        .and_then(|p| p.into_path().ok());
        if let Operation::Copy { id, field } = operation {
            let secret = state.controller.secret(epoch, id, field)?;
            let mut guard = state.clipboard.lock().map_err(|_| "Busy")?;
            let clipboard = guard.as_mut().ok_or("ClipboardUnavailable")?;
            if !state.controller.gate.valid(epoch) {
                return Err("Locked".into());
            }
            clipboard
                .native
                .set_text(secret.as_str())
                .map_err(|_| "ClipboardUnavailable")?;
            clipboard.copied = Some(CopiedSecret::new(&secret, now()));
            if !state.controller.gate.valid(epoch) {
                clipboard.cleanup(true);
                return Err("Locked".into());
            }
            return Ok(Value::Null);
        }
        #[cfg(target_os = "macos")]
        let starts_session = matches!(
            operation,
            Operation::Create { .. }
                | Operation::Unlock { .. }
                | Operation::SwitchVault { .. }
                | Operation::CreateVault { .. }
        );
        let changes_vault = matches!(
            operation,
            Operation::SwitchVault { .. } | Operation::CreateVault { .. }
        );
        let changes_password = matches!(operation, Operation::ChangeMasterPassword { .. });
        #[cfg(target_os = "macos")]
        let prior_touch_id = (changes_password && touch_id_enabled_in_build())
            .then(|| state.controller.current_touch_enrollment())
            .flatten();
        #[cfg(target_os = "macos")]
        let checks_membership =
            changes_password || matches!(operation, Operation::CsvCommit { .. });
        let apply = || {
            if changes_vault {
                state
                    .controller
                    .handoff(epoch, operation, || clear_locked_resources(&state))
            } else {
                state.controller.apply(epoch, operation, path)
            }
        };
        #[cfg(target_os = "macos")]
        let result = if checks_membership {
            state.pairing.with_membership_transition(apply)
        } else {
            apply()
        };
        #[cfg(not(target_os = "macos"))]
        let result = apply();
        if changes_password && result.is_ok() {
            clear_locked_resources(&state);
            #[cfg(target_os = "macos")]
            if let Some(prior) = prior_touch_id {
                // The previous credential cannot unlock the new password envelope even if removal fails.
                let _ = prior.revoke(&crate::touch_id::Keychain);
            }
        }
        #[cfg(target_os = "macos")]
        if starts_session
            && result.is_ok()
            && app
                .get_webview_window("main")
                .is_some_and(|window| window.is_focused().unwrap_or(false))
        {
            state.pairing.resume(&state.controller);
        }
        if result.as_ref().is_err_and(|e| e == "Locked") {
            lock_if_current(&app, Some(epoch));
        }
        result
    })
    .await
    .map_err(|_| "OperationFailed".to_owned())?
}
#[tauri::command]
async fn pairing_request(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<Desktop>>,
    epoch: u64,
    action: Value,
) -> Result<Value, String> {
    #[cfg(target_os = "macos")]
    {
        let action = serde_json::from_value(action).map_err(|_| "PairingUnavailable")?;
        let state = Arc::clone(&state);
        tauri::async_runtime::spawn_blocking(move || {
            if !window.is_focused().unwrap_or(false) {
                return Err("PairingUnavailable".into());
            }
            state.pairing.apply(&state.controller, epoch, action)
        })
        .await
        .map_err(|_| "PairingUnavailable".to_owned())?
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (window, state, epoch, action);
        Err("PairingUnsupported".into())
    }
}

#[cfg(target_os = "macos")]
#[tauri::command]
async fn browser_request(
    state: State<'_, Arc<Desktop>>,
    epoch: u64,
    action: crate::browser::DesktopAction,
) -> Result<Value, String> {
    let Some(browser) = state.browser.clone() else {
        return Ok(serde_json::json!({"available":false}));
    };
    tauri::async_runtime::spawn_blocking(move || browser.desktop(action, epoch))
        .await
        .map_err(|_| "BrowserUnavailable".to_owned())?
        .map_err(str::to_owned)
}

#[cfg(not(target_os = "macos"))]
#[tauri::command]
fn browser_request() -> Value {
    serde_json::json!({"available":false})
}

#[cfg(target_os = "macos")]
#[tauri::command]
async fn touch_id_request(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    state: State<'_, Arc<Desktop>>,
    epoch: u64,
    action: crate::touch_id::Action,
) -> Result<Value, String> {
    use crate::touch_id::{Action, Keychain};

    if !touch_id_enabled_in_build() {
        return Err("TouchIdUnavailable".into());
    }

    let state = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        if let Action::Status { id } = &action {
            return Ok(state.controller.touch_id_status(id.as_deref(), &Keychain));
        }
        if !window.is_focused().unwrap_or(false) {
            return Err("TouchIdUnavailable".into());
        }
        let _operation = state.touch_id_operation.try_lock().map_err(|_| "Busy")?;
        match action {
            Action::Status { .. } => unreachable!("status handled before the operation guard"),
            Action::Enable { password } => {
                state
                    .controller
                    .enable_touch_id(epoch, password.as_bytes(), &Keychain)?;
            }
            Action::Disable {} => {
                state.controller.disable_touch_id(epoch, &Keychain)?;
            }
            Action::Unlock { id } => {
                state
                    .controller
                    .unlock_with_touch_id(epoch, id.as_deref(), &Keychain, || {
                        clear_locked_resources(&state)
                    })?;
                if app
                    .get_webview_window("main")
                    .is_some_and(|window| window.is_focused().unwrap_or(false))
                {
                    state.pairing.resume(&state.controller);
                }
            }
        }
        Ok(Value::Null)
    })
    .await
    .map_err(|_| "TouchIdUnavailable".to_owned())?
}

#[cfg(not(target_os = "macos"))]
#[tauri::command]
fn touch_id_request() -> Value {
    serde_json::json!({"supported":false,"available":false,"enabled":false})
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_idlemonitor::init())
        .setup(|app| {
            let directory = crate::controller::data_directory(
                app.path().app_local_data_dir()?,
                std::env::var_os("VIGIPASTORE_DEV_DATA_DIR").map(std::path::PathBuf::from),
            );
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&directory)?;
            let clipboard = arboard::Clipboard::new().ok().map(|native| Clipboard {
                native,
                copied: None,
            });
            let controller = Arc::new(Controller::with_catalog(directory.clone())?);
            app.manage(Arc::new(Desktop {
                #[cfg(target_os = "macos")]
                browser: crate::browser::Browser::new(Arc::clone(&controller), &directory),
                controller,
                #[cfg(target_os = "macos")]
                touch_id_operation: Mutex::new(()),
                clipboard: Mutex::new(clipboard),
                #[cfg(target_os = "macos")]
                pairing: crate::pairing::Pairing::new(app.handle().clone()),
            }));
            for event in ["system:lock", "system:suspend", "system:resume"] {
                let handle = app.handle().clone();
                app.listen(event, move |_| lock(&handle));
            }
            tauri::WebviewWindowBuilder::from_config(app, &app.config().app.windows[0])?
                .on_navigation(|url| {
                    (url.scheme() == "tauri" && url.host_str() == Some("localhost"))
                        || (url.scheme() == "http" && url.host_str() == Some("tauri.localhost"))
                        || (cfg!(debug_assertions)
                            && url.scheme() == "http"
                            && url.host_str() == Some("127.0.0.1")
                            && url.port() == Some(1420))
                })
                .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny)
                .build()?;
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                let mut previous = now();
                loop {
                    std::thread::sleep(Duration::from_millis(500));
                    let current = now();
                    let state = handle.state::<Arc<Desktop>>();
                    let epoch = state.controller.gate.epoch();
                    if state.controller.gate.has_session()
                        && (state.controller.gate.expired()
                            || current.checked_sub(previous).is_none_or(|gap| gap > 5))
                    {
                        lock_if_current(&handle, Some(epoch));
                    }
                    state.controller.purge_locked();
                    if let Ok(mut clipboard) = state.clipboard.lock() {
                        if let Some(c) = clipboard.as_mut() {
                            c.cleanup(false);
                        }
                    }
                    previous = current;
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            #[cfg(target_os = "macos")]
            if let tauri::WindowEvent::Focused(focused) = event {
                if let Some(state) = window.app_handle().try_state::<Arc<Desktop>>() {
                    state.pairing.foreground(*focused);
                    if *focused {
                        let state = Arc::clone(&state);
                        tauri::async_runtime::spawn_blocking(move || {
                            state.pairing.resume(&state.controller)
                        });
                    }
                }
            }
            if matches!(
                event,
                tauri::WindowEvent::CloseRequested { .. } | tauri::WindowEvent::Destroyed
            ) {
                lock(window.app_handle());
            }
        })
        .invoke_handler(tauri::generate_handler![
            request,
            lock_now,
            activity,
            pairing_request,
            browser_request,
            touch_id_request
        ])
        .run(tauri::generate_context!())
        .expect("unable to start desktop application");
}

#[cfg(test)]
mod tests {
    use super::touch_id_enabled_in_build;

    #[cfg(not(feature = "development-touch-id"))]
    #[test]
    fn touch_id_requires_an_explicit_opt_in() {
        assert!(!touch_id_enabled_in_build());
    }

    #[test]
    #[ignore = "run in the release profile with development-touch-id enabled"]
    #[allow(clippy::assertions_on_constants)]
    fn release_touch_id_is_disabled_even_with_development_feature() {
        assert!(cfg!(feature = "development-touch-id"));
        assert!(!touch_id_enabled_in_build());
    }
}
