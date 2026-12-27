//! Almacén de baselines por nombre: validación estricta del nombre, lectura,
//! escritura atómica y listado ordenado. Réplica de
//! `src/security/baseline-store.ts` de v1.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::baseline::{BaselineError, load_baseline, save_baseline};
use crate::store_paths::{StorePathError, is_valid_baseline_name, safe_join};
use crate::types::{Baseline, BaselineHost, ModuleId, PrivilegeLevel, Profile};
use crate::util::{WarnCallback, parse_timestamp_millis};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BaselineSummary {
    pub name: String,
    pub created_at: String,
    pub host: BaselineHost,
    pub profile: Profile,
    pub modules: Vec<ModuleId>,
    pub privilege: PrivilegeLevel,
}

#[derive(Debug, Error)]
pub enum BaselineStoreError {
    #[error("Nombre de baseline inválido")]
    InvalidName,
    #[error(transparent)]
    Path(#[from] StorePathError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Baseline(#[from] BaselineError),
}

pub struct BaselineStore {
    dir: PathBuf,
    warn: WarnCallback,
}

impl BaselineStore {
    pub fn new(dir: impl Into<PathBuf>, warn: WarnCallback) -> Self {
        let dir = dir.into();
        let dir = if dir.is_absolute() {
            dir
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(&dir))
                .unwrap_or(dir)
        };
        Self { dir, warn }
    }

    pub fn directory(&self) -> &Path {
        &self.dir
    }

    pub fn path_for(&self, name: &str) -> Result<PathBuf, BaselineStoreError> {
        if !is_valid_baseline_name(name) {
            return Err(BaselineStoreError::InvalidName);
        }
        let base = self.dir.to_string_lossy();
        Ok(safe_join(&base, name, ".json")?)
    }

    pub fn exists(&self, name: &str) -> Result<bool, BaselineStoreError> {
        let path = self.path_for(name)?;
        match fs::metadata(path) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(BaselineStoreError::Io(error)),
        }
    }

    pub fn list(&self) -> Result<Vec<BaselineSummary>, BaselineStoreError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(BaselineStoreError::Io(error)),
        };

        let mut summaries = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    self.warn.as_ref()(&format!("No se pudo leer baseline: {error}"));
                    continue;
                }
            };
            let file_name = entry.file_name();
            let Some(file_name) = file_name.to_str() else {
                continue;
            };
            let Some(name) = file_name.strip_suffix(".json") else {
                continue;
            };
            if !is_valid_baseline_name(name) {
                continue;
            }
            match load_baseline(&entry.path()) {
                Ok(baseline) => summaries.push(BaselineSummary {
                    name: name.to_string(),
                    created_at: baseline.created_at,
                    host: baseline.host,
                    profile: baseline.profile,
                    modules: baseline.modules,
                    privilege: baseline.privilege,
                }),
                Err(error) => {
                    self.warn.as_ref()(&format!("Baseline inválido ({file_name}): {error}"));
                }
            }
        }

        summaries.sort_by(|left, right| {
            timestamp_sort_key(&right.created_at).cmp(&timestamp_sort_key(&left.created_at))
        });
        Ok(summaries)
    }

    pub fn read(&self, name: &str) -> Result<Baseline, BaselineStoreError> {
        let path = self.path_for(name)?;
        Ok(load_baseline(&path)?)
    }

    pub fn save(&self, name: &str, baseline: &Baseline) -> Result<(), BaselineStoreError> {
        let path = self.path_for(name)?;
        save_baseline(&path, baseline)?;
        Ok(())
    }
}

fn timestamp_sort_key(value: &str) -> i64 {
    parse_timestamp_millis(value).unwrap_or(i64::MIN)
}
