use super::{hex, Controller, Data, Result, MAX_DESKTOP_TIMESTAMP_MS};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const DAY_MS: u64 = 86_400_000;
const MAX_PREFERENCE_BYTES: u64 = 128;
const UNAVAILABLE: &str = "BackupReminderUnavailable";

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Preference {
    days: u8,
    enabled_at: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Reminder {
    days: u8,
    due_at: Option<u64>,
}

fn supported(days: u8) -> bool {
    matches!(days, 0 | 7 | 14 | 30)
}

impl Preference {
    fn reminder(&self, last_export: Option<u64>) -> Reminder {
        let due_at = self.enabled_at.map(|enabled_at| {
            (last_export.unwrap_or(enabled_at) + u64::from(self.days) * DAY_MS)
                .min(MAX_DESKTOP_TIMESTAMP_MS)
        });
        Reminder {
            days: self.days,
            due_at,
        }
    }
}

fn preference_path(data: &Data) -> Result<PathBuf> {
    let vault = data.vault.as_ref().ok_or("Locked")?;
    let id = Controller::vault_identity(vault)?;
    Ok(data
        .metadata_directory()
        .join(format!("backup-reminder-{}", hex(&id))))
}

fn read(path: &Path) -> Result<(Preference, bool)> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((Preference::default(), false));
        }
        Ok(metadata) if metadata.is_file() && metadata.len() <= MAX_PREFERENCE_BYTES => {}
        _ => return Err(UNAVAILABLE.into()),
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_PREFERENCE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|_| UNAVAILABLE)?;
    if bytes.len() as u64 > MAX_PREFERENCE_BYTES {
        return Err(UNAVAILABLE.into());
    }
    let preference: Preference = serde_json::from_slice(&bytes).map_err(|_| UNAVAILABLE)?;
    if !supported(preference.days)
        || (preference.days == 0) != preference.enabled_at.is_none()
        || preference
            .enabled_at
            .is_some_and(|time| !(1..=MAX_DESKTOP_TIMESTAMP_MS).contains(&time))
    {
        return Err(UNAVAILABLE.into());
    }
    Ok((preference, true))
}

pub(super) fn status(data: &Data, last_export: Option<u64>) -> Result<Reminder> {
    let (preference, _) = read(&preference_path(data)?)?;
    Ok(preference.reminder(data.unrecorded_backup_export.or(last_export)))
}

impl Controller {
    pub(super) fn set_backup_reminder(&self, epoch: u64, data: &Data, days: u8) -> Result<()> {
        if !self.gate.is_unlocked() {
            return Err("Locked".into());
        }
        if !supported(days) {
            return Err("InvalidConfiguration".into());
        }
        let path = preference_path(data)?;
        let (current, exists) = read(&path)?;
        if days == current.days {
            return Ok(());
        }
        let enabled_at = if days == 0 {
            None
        } else {
            Some(match current.enabled_at {
                Some(time) => time,
                None => super::desktop_timestamp().ok_or("ClockUnavailable")?,
            })
        };
        let preference = Preference { days, enabled_at };
        let bytes = serde_json::to_vec(&preference).map_err(|_| UNAVAILABLE)?;
        let mut staged =
            tempfile::NamedTempFile::new_in(data.metadata_directory()).map_err(|_| UNAVAILABLE)?;
        staged.write_all(&bytes).map_err(|_| UNAVAILABLE)?;
        staged.as_file().sync_all().map_err(|_| UNAVAILABLE)?;

        let _transition = self.gate.transition.lock().map_err(|_| "Busy")?;
        if !self.gate.valid(epoch) || !self.gate.is_unlocked() {
            return Err("Locked".into());
        }
        if exists {
            staged.persist(&path).map_err(|_| UNAVAILABLE)?;
        } else {
            staged.persist_noclobber(&path).map_err(|_| UNAVAILABLE)?;
        }
        Ok(())
    }
}
