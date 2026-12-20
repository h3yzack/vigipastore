use super::{error, Controller, Data, Result};
use crate::csv_import::{self, Draft, MAX_ROWS};
use serde_json::{json, Value};
use std::path::Path;
use vigipastore_core::{Error, Record, Vault};

impl Controller {
    pub(super) fn check_csv_import(&self, vault: &Vault) -> Result<()> {
        if vault.is_locked() {
            return Err("Locked".into());
        }
        if vault.has_transfer_history() {
            return Err("CsvSyncUnavailable".into());
        }
        if self.tracking_issue().is_some() {
            return Err("CsvImportUnavailable".into());
        }
        #[cfg(all(feature = "native", target_os = "macos"))]
        self.check_pairing_setup(vault.authenticated_envelope().map_err(error)?)
            .map_err(|failure| {
                if failure == Error::UnsupportedFormat {
                    "CsvSyncUnavailable".to_owned()
                } else {
                    "CsvImportUnavailable".to_owned()
                }
            })?;
        Ok(())
    }

    pub(super) fn preview_csv(
        &self,
        epoch: u64,
        data: &mut Data,
        path: Option<&Path>,
    ) -> Result<Value> {
        let path = path.ok_or("Cancelled")?;
        data.csv_draft = None;
        self.check_csv_import(data.vault.as_ref().ok_or("Locked")?)?;
        let parsed = csv_import::open(path, || self.gate.valid(epoch)).map_err(str::to_owned)?;
        let id = data
            .csv_draft_sequence
            .checked_add(1)
            .ok_or("ResourceLimit")?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("Selected CSV");
        let response = json!({
            "draft": id,
            "fileName": csv_import::preview_text(name),
            "rows": parsed.preview,
        });
        data.csv_draft_sequence = id;
        data.csv_draft = Some(Draft {
            id,
            epoch,
            rows: parsed.records,
        });
        Ok(response)
    }

    pub(super) fn commit_csv(
        &self,
        epoch: u64,
        data: &mut Data,
        id: u64,
        mut rows: Vec<usize>,
    ) -> Result<Value> {
        self.check_csv_import(data.vault.as_ref().ok_or("Locked")?)?;
        if rows.is_empty() || rows.len() > MAX_ROWS {
            return Err("InvalidCsvSelection".into());
        }
        let draft = data
            .csv_draft
            .as_ref()
            .filter(|draft| draft.id == id && draft.epoch == epoch)
            .ok_or("CsvReviewExpired")?;
        rows.sort_unstable();
        if rows.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("InvalidCsvSelection".into());
        }
        let selected: Vec<&Record> = rows
            .iter()
            .map(|row| {
                draft
                    .rows
                    .binary_search_by_key(row, |(number, _)| *number)
                    .map(|index| &draft.rows[index].1)
                    .map_err(|_| "InvalidCsvSelection")
            })
            .collect::<std::result::Result<_, _>>()?;
        let vault = data.vault.as_mut().ok_or("Locked")?;
        let count = vault
            .add_records_with_commit_guard(selected.into_iter(), || {
                let transition = self.gate.transition.lock().map_err(|_| Error::Busy)?;
                if !self.gate.valid(epoch) || !self.gate.is_unlocked() {
                    return Err(Error::Cancelled);
                }
                Ok(transition)
            })
            .map_err(error)?;
        data.csv_draft = None;
        Ok(json!(count))
    }
}
