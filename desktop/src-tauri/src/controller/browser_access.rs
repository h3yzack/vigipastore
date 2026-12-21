use super::{error, hex, Controller, Result};
use zeroize::Zeroizing;

fn origin(value: &str) -> Option<String> {
    let url = url::Url::parse(value).ok()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.host_str().is_none()
    {
        return None;
    }
    Some(url.origin().ascii_serialization())
}

pub(crate) fn valid_origin(value: &str) -> bool {
    origin(value).as_deref() == Some(value)
}

pub(crate) struct BrowserLogin {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) login: String,
}

impl Controller {
    pub(crate) fn browser_unlocked(&self, epoch: u64) -> bool {
        self.gate.is_unlocked() && self.gate.valid(epoch)
    }

    pub(crate) fn browser_matches(
        &self,
        epoch: u64,
        site: &str,
    ) -> Result<(String, Vec<BrowserLogin>)> {
        if !valid_origin(site) {
            return Err("InvalidSite".into());
        }
        let _handoff = self.handoff.try_read().map_err(|_| "Busy")?;
        let data = self.data.try_lock().map_err(|_| "Busy")?;
        if !self.browser_unlocked(epoch) {
            return Err("Locked".into());
        }
        let name = data
            .entry()
            .map_or("My vault", |entry| entry.name.as_str())
            .to_owned();
        let records = data
            .vault
            .as_ref()
            .ok_or("Locked")?
            .records()
            .map_err(error)?;
        if !self.browser_unlocked(epoch) {
            return Err("Locked".into());
        }
        let rows = records
            .into_iter()
            .filter(|row| origin(&row.record.website).as_deref() == Some(site))
            .take(20)
            .map(|row| BrowserLogin {
                id: hex(&row.id),
                title: row.record.title.chars().take(100).collect(),
                login: row.record.login.chars().take(150).collect(),
            })
            .collect();
        Ok((name, rows))
    }

    pub(crate) fn with_browser_transition<T>(
        &self,
        epoch: u64,
        publish: impl FnOnce() -> T,
    ) -> Result<T> {
        let _transition = self.gate.transition.lock().map_err(|_| "Busy")?;
        if !self.browser_unlocked(epoch) {
            return Err("Locked".into());
        }
        Ok(publish())
    }

    pub(crate) fn with_browser_login<T>(
        &self,
        epoch: u64,
        site: &str,
        id: &str,
        publish: impl FnOnce(&str, &str) -> T,
    ) -> Result<T> {
        if !valid_origin(site) {
            return Err("InvalidSite".into());
        }
        let _handoff = self.handoff.try_read().map_err(|_| "Busy")?;
        let data = self.data.try_lock().map_err(|_| "Busy")?;
        if !self.browser_unlocked(epoch) {
            return Err("Locked".into());
        }
        let row = data
            .vault
            .as_ref()
            .ok_or("Locked")?
            .record(super::id(id)?)
            .map_err(error)?;
        if origin(&row.record.website).as_deref() != Some(site) {
            return Err("InvalidSite".into());
        }
        let login = Zeroizing::new(row.record.login.clone());
        let password = Zeroizing::new(row.record.password.clone());
        if login.is_empty() || password.is_empty() || login.len() + password.len() > 8_000 {
            return Err("UnsupportedLogin".into());
        }
        self.with_browser_transition(epoch, || publish(&login, &password))
    }
}
