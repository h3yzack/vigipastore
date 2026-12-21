use super::{error, hex, Controller, Data, Result};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{BufWriter, Read, Write},
    path::{Path, PathBuf},
};

pub(super) type Favorites = BTreeSet<[u8; 16]>;
const HEADER: &[u8] = b"VPGFAV1\0";
const MAX_FAVORITES: usize = 100_000;
const MAX_BYTES: usize = HEADER.len() + MAX_FAVORITES * 16;
const UNAVAILABLE: &str = "FavoritesUnavailable";

impl Data {
    fn favorites_path(&self) -> Result<PathBuf> {
        let vault = self.vault.as_ref().ok_or("Locked")?;
        let identity = Controller::vault_identity(vault)?;
        Ok(self
            .metadata_directory()
            .join(format!("favorites-{}", hex(&identity))))
    }

    pub(super) fn favorites(&mut self) -> Result<&Favorites> {
        if self.favorites.is_none() {
            self.favorites = Some(read_favorites(&self.favorites_path()?)?);
        }
        self.favorites
            .as_ref()
            .ok_or_else(|| UNAVAILABLE.to_owned())
    }
}

impl Controller {
    pub(super) fn set_favorite(
        &self,
        epoch: u64,
        data: &mut Data,
        record_id: [u8; 16],
        favorite: bool,
    ) -> Result<()> {
        if !self.gate.is_unlocked() {
            return Err("Locked".into());
        }
        let path = data.favorites_path()?;
        data.vault
            .as_ref()
            .ok_or("Locked")?
            .record(record_id)
            .map_err(error)?;
        let mut favorites = data.favorites()?.clone();
        let changed = if favorite {
            favorites.insert(record_id)
        } else {
            favorites.remove(&record_id)
        };
        if !changed {
            return Ok(());
        }
        if favorites.len() > MAX_FAVORITES {
            let records = data
                .vault
                .as_ref()
                .ok_or("Locked")?
                .records()
                .map_err(error)?;
            let present: Favorites = records.into_iter().map(|row| row.id).collect();
            favorites.retain(|id| present.contains(id));
            if favorites.len() > MAX_FAVORITES {
                return Err("ResourceLimit".into());
            }
        }

        let mut file = stage_favorites(data.metadata_directory(), &favorites)?;
        file.as_file_mut().sync_all().map_err(|_| UNAVAILABLE)?;
        let _transition = self.gate.transition.lock().map_err(|_| "Busy")?;
        if !self.gate.valid(epoch) || !self.gate.is_unlocked() {
            return Err("Locked".into());
        }
        file.persist(path).map_err(|_| UNAVAILABLE)?;
        data.favorites = Some(favorites);
        Ok(())
    }
}

fn read_favorites(path: &Path) -> Result<Favorites> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && metadata.len() <= MAX_BYTES as u64 => {}
        Err(failure) if failure.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Favorites::new())
        }
        _ => return Err(UNAVAILABLE.into()),
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take((MAX_BYTES + 1) as u64).read_to_end(&mut bytes))
        .map_err(|_| UNAVAILABLE)?;
    let records = bytes
        .strip_prefix(HEADER)
        .filter(|records| records.len() <= MAX_FAVORITES * 16 && records.len().is_multiple_of(16))
        .ok_or(UNAVAILABLE)?;
    let favorites: Favorites = records.as_chunks::<16>().0.iter().copied().collect();
    if favorites.len() * 16 != records.len() {
        return Err(UNAVAILABLE.into());
    }
    Ok(favorites)
}

fn stage_favorites(directory: &Path, favorites: &Favorites) -> Result<tempfile::NamedTempFile> {
    let mut file = tempfile::NamedTempFile::new_in(directory).map_err(|_| UNAVAILABLE)?;
    {
        let mut writer = BufWriter::new(&mut file);
        writer.write_all(HEADER).map_err(|_| UNAVAILABLE)?;
        for id in favorites {
            writer.write_all(id).map_err(|_| UNAVAILABLE)?;
        }
        writer.flush().map_err(|_| UNAVAILABLE)?;
    }
    Ok(file)
}
