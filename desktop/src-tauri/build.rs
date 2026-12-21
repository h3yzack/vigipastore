fn main() {
    println!("cargo:rerun-if-env-changed=VIGIPASTORE_CHROME_EXTENSION_ID");
    println!("cargo:rustc-check-cfg=cfg(vigipastore_development_profile)");
    if std::env::var("PROFILE").as_deref() == Ok("debug") {
        println!("cargo:rustc-cfg=vigipastore_development_profile");
    }
    #[cfg(feature = "native")]
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "request",
            "lock_now",
            "activity",
            "pairing_request",
            "browser_request",
        ]),
    ))
    .expect("desktop configuration invalid");
}
