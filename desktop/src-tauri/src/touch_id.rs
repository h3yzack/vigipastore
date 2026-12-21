use serde::Deserialize;
use std::ffi::{c_char, c_int, CString};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Action {
    Status {
        id: Option<String>,
    },
    Enable {
        #[serde(deserialize_with = "crate::controller::deserialize_secret")]
        password: Zeroizing<String>,
    },
    Disable {},
    Unlock {
        id: Option<String>,
    },
}

pub(crate) trait Storage {
    fn supported(&self) -> bool;
    fn available(&self) -> bool;
    fn store(&self, account: &str, key: &[u8; 32]) -> Result<(), String>;
    fn load(&self, account: &str) -> Result<Zeroizing<[u8; 32]>, String>;
    fn delete(&self, account: &str) -> Result<(), String>;
}

pub(crate) struct Keychain;

unsafe extern "C" {
    fn vpg_touch_id_supported() -> c_int;
    fn vpg_touch_id_available() -> c_int;
    fn vpg_touch_id_store(account: *const c_char, credential: *const u8) -> c_int;
    fn vpg_touch_id_load(account: *const c_char, credential: *mut u8) -> c_int;
    fn vpg_touch_id_delete(account: *const c_char) -> c_int;
}

fn result(code: c_int) -> Result<(), String> {
    match code {
        0 => Ok(()),
        1 => Err("TouchIdUnavailable".into()),
        2 => Err("TouchIdCancelled".into()),
        4 => Err("TouchIdEnrollmentInvalid".into()),
        _ => Err("TouchIdFailed".into()),
    }
}

fn account_name(account: &str) -> Result<CString, String> {
    CString::new(account).map_err(|_| "TouchIdUnavailable".into())
}

impl Storage for Keychain {
    fn supported(&self) -> bool {
        // The native probe operates on the running executable's signing identity.
        unsafe { vpg_touch_id_supported() != 0 }
    }

    fn available(&self) -> bool {
        // The native probe checks the current macOS Touch ID policy.
        unsafe { vpg_touch_id_available() != 0 }
    }

    fn store(&self, account: &str, key: &[u8; 32]) -> Result<(), String> {
        let name = account_name(account)?;
        // Both buffers remain live during this synchronous operation.
        result(unsafe { vpg_touch_id_store(name.as_ptr(), key.as_ptr()) })
    }

    fn load(&self, account: &str) -> Result<Zeroizing<[u8; 32]>, String> {
        let name = account_name(account)?;
        let mut key = Zeroizing::new([0; 32]);
        // The native bridge writes exactly 32 bytes into this buffer on success.
        result(unsafe { vpg_touch_id_load(name.as_ptr(), key.as_mut_ptr()) })?;
        Ok(key)
    }

    fn delete(&self, account: &str) -> Result<(), String> {
        let name = account_name(account)?;
        // The account string remains live until the Keychain query completes.
        result(unsafe { vpg_touch_id_delete(name.as_ptr()) })
    }
}
