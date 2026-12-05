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
    controller: Controller,
    clipboard: Mutex<Option<Clipboard>>,
}
fn lock(app: &tauri::AppHandle) {
    let Some(state) = app.try_state::<Arc<Desktop>>() else {
        return;
    };
    state.controller.lock();
    if let Ok(mut clipboard) = state.clipboard.lock() {
        if let Some(c) = clipboard.as_mut() {
            c.cleanup(true);
        }
    }
    let _ = app.emit("vault-locked", state.controller.gate.epoch());
}
#[tauri::command]
fn lock_now(app: tauri::AppHandle) {
    lock(&app);
}
#[tauri::command]
fn activity(app: tauri::AppHandle) {
    let state = app.state::<Arc<Desktop>>();
    if state.controller.gate.has_session() {
        if state.controller.gate.expired() {
            lock(&app);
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
            return Ok(state.controller.status());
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
            Operation::Recover { .. } => app
                .dialog()
                .file()
                .set_title("Open encrypted backup")
                .blocking_pick_file(),
            Operation::RecoveryCreate {} => app
                .dialog()
                .file()
                .set_title("Create separate recovered vault")
                .set_file_name("vigipastore-recovered.sqlite")
                .blocking_save_file(),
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
        let result = state.controller.apply(epoch, operation, path);
        if result.as_ref().is_err_and(|e| e == "Locked") {
            lock(&app);
        }
        result
    })
    .await
    .map_err(|_| "OperationFailed".to_owned())?
}
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_idlemonitor::init())
        .setup(|app| {
            let directory = if crate::controller::creation_enabled() {
                std::env::var_os("VIGIPASTORE_DEV_DATA_DIR")
                    .map(std::path::PathBuf::from)
                    .unwrap_or(app.path().app_local_data_dir()?)
            } else {
                app.path().app_local_data_dir()?
            };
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
            app.manage(Arc::new(Desktop {
                controller: Controller::new(directory.join("vault.sqlite")),
                clipboard: Mutex::new(clipboard),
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
                    if state.controller.gate.has_session()
                        && (state.controller.gate.expired()
                            || current.checked_sub(previous).is_none_or(|gap| gap > 5))
                    {
                        lock(&handle);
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
            if matches!(
                event,
                tauri::WindowEvent::CloseRequested { .. } | tauri::WindowEvent::Destroyed
            ) {
                lock(window.app_handle());
            }
        })
        .invoke_handler(tauri::generate_handler![request, lock_now, activity])
        .run(tauri::generate_context!())
        .expect("unable to start desktop application");
}
