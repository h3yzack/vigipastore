fn main() {
    #[cfg(feature = "native")]
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&["request", "lock_now", "activity"]),
    ))
    .expect("desktop configuration invalid");
}
