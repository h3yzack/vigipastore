mod clipboard;
mod controller;
mod csv_import;
#[cfg(feature = "native")]
mod native;
mod vault_catalog;
#[cfg(feature = "native")]
pub use native::run;

#[cfg(all(feature = "native", target_os = "macos"))]
mod pairing;
#[cfg(all(feature = "native", target_os = "macos"))]
mod protected;

#[cfg(all(feature = "native", target_os = "macos"))]
mod browser;
#[cfg(all(feature = "native", target_os = "macos"))]
pub use browser::native_host;

#[cfg(all(feature = "native", target_os = "macos"))]
mod touch_id;
