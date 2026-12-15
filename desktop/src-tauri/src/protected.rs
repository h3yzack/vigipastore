use security_framework::passwords::{get_generic_password, set_generic_password};
use vigipastore_core::{Error, Result, TrackingCheckpoint};
use vigipastore_pairing::AdministratorState;
use zeroize::Zeroizing;

pub(crate) const ADMINISTRATOR_SERVICE: &str = "org.vigipastore.desktop.lan-pairing.v1";
const CHECKPOINT_SERVICE: &str = "org.vigipastore.desktop.tracking-checkpoint.v1";
const ITEM_NOT_FOUND: i32 = -25300;

pub(crate) fn load_administrator(
    vault: [u8; 16],
    envelope: [u8; 32],
) -> Result<Option<AdministratorState>> {
    password(ADMINISTRATOR_SERVICE, &account_id(&vault))?
        .map(|saved| {
            AdministratorState::decode(&Zeroizing::new(saved), vault, envelope)
                .map_err(|_| Error::IntegrityFailed)
        })
        .transpose()
}

pub(crate) fn account_id(id: &[u8; 16]) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn password(service: &str, account: &str) -> Result<Option<Vec<u8>>> {
    match get_generic_password(service, account) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.code() == ITEM_NOT_FOUND => Ok(None),
        Err(_) => Err(Error::Io),
    }
}

pub(crate) type LoadCheckpoint = fn(&str) -> Result<Option<Vec<u8>>>;

pub(crate) fn load_checkpoint(account: &str) -> Result<Option<Vec<u8>>> {
    password(CHECKPOINT_SERVICE, account)
}

pub(crate) struct KeychainCheckpoint {
    account: String,
    load: LoadCheckpoint,
}

impl KeychainCheckpoint {
    pub(crate) fn new(vault: [u8; 16], load: LoadCheckpoint) -> Self {
        Self {
            account: account_id(&vault),
            load,
        }
    }
}

impl TrackingCheckpoint for KeychainCheckpoint {
    fn load(&self) -> Result<Option<Vec<u8>>> {
        (self.load)(&self.account)
    }

    fn save(&self, checkpoint: &[u8]) -> Result<()> {
        set_generic_password(CHECKPOINT_SERVICE, &self.account, checkpoint).map_err(|_| Error::Io)
    }
}
