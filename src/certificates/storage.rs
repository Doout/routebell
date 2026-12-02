pub(super) use crate::storage::{read_json, save_json, write_json};
use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use std::{fs::File, io::ErrorKind, path::Path};

// A single rename commits both certificate and key. A reader sees one entire generation.
pub(super) fn read_identities<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match File::open(path) {
        Ok(file) => serde_json::from_reader(std::io::BufReader::new(file))
            .map_err(|e| {
                anyhow::anyhow!(
                    "invalid certificate data at line {}, column {}",
                    e.line(),
                    e.column()
                )
            })
            .map(Some),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("opening {}", path.display())),
    }
}
