fn main() {
    println!("cargo:rerun-if-env-changed=VIGIPASTORE_CHROME_EXTENSION_ID");
    #[cfg(all(feature = "native", target_os = "macos"))]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=src/touch_id.m");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=Security");
        cc::Build::new()
            .file("src/touch_id.m")
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .compile("vigipastore_touch_id");
    }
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
            "touch_id_request",
        ]),
    ))
    .expect("desktop configuration invalid");
}
