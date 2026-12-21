#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
fn main() {
    #[cfg(target_os = "macos")]
    if let Some(origin) = std::env::args()
        .nth(1)
        .filter(|arg| arg.starts_with("chrome-extension://"))
    {
        vigipastore_desktop::native_host(&origin);
        return;
    }
    vigipastore_desktop::run();
}
