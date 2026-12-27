//! Esquema de baseline v2, migración desde v1 y persistencia atómica.
//! Réplica de `src/security/baseline.ts` de v1.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::Value;
use thiserror::Error;

use crate::fsutil::write_atomic;
use crate::profiles::profile_modules;
use crate::types::{Baseline, BaselineHost, ModuleId, PrivilegeLevel, ScanResult};
use crate::util::{js_string, parse_timestamp_millis};

pub const BASELINE_SCHEMA_VERSION: u32 = 2;

const MODULES: &[ModuleId] = &[
    ModuleId::Processes,
    ModuleId::Network,
    ModuleId::Persistence,
    ModuleId::Integrity,
    ModuleId::Surface,
];

#[derive(Debug, Error)]
pub enum BaselineError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("Baseline inválido ({path}): {errors}")]
    Invalid { path: String, errors: String },
}

pub fn create_baseline(result: &ScanResult) -> Baseline {
    Baseline {
        schema_version: BASELINE_SCHEMA_VERSION,
        created_at: result.report.timestamp.clone(),
        host: BaselineHost {
            name: result.report.host.name.clone(),
            user: result.report.host.user.clone(),
        },
        profile: result.report.profile,
        modules: profile_modules(result.report.profile).to_vec(),
        privilege: if result.report.elevation.used {
            PrivilegeLevel::Elevated
        } else {
            PrivilegeLevel::Standard
        },
        processes: result.snapshot.processes.clone(),
        listening: result.snapshot.listening.clone(),
        persistence: result.snapshot.persistence.clone(),
        integrity: result.snapshot.integrity.clone(),
        surface: result.snapshot.surface.clone(),
    }
}

pub fn default_baseline_path(host_name: &str, cwd: &Path) -> PathBuf {
    let base = if cwd.is_absolute() {
        cwd.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|directory| directory.join(cwd))
            .unwrap_or_else(|_| cwd.to_path_buf())
    };
    base.join("baselines").join(format!("{host_name}.json"))
}

/// Migra un baseline v1 a v2 en memoria; el archivo no se reescribe hasta el
/// próximo `save`.
pub fn migrate_baseline(value: &Value) -> Value {
    let Some(object) = value.as_object() else {
        return value.clone();
    };
    let is_v1 = object.get("schemaVersion").and_then(Value::as_f64) == Some(1.0);
    if !is_v1 {
        return value.clone();
    }

    let profile = object.get("profile").and_then(Value::as_str) == Some("quick");
    let modules: Vec<&str> = if profile {
        vec!["processes", "network"]
    } else {
        vec!["processes", "network", "persistence"]
    };

    let mut migrated = object.clone();
    migrated.insert("schemaVersion".to_string(), Value::from(2));
    migrated.insert(
        "modules".to_string(),
        Value::Array(modules.into_iter().map(Value::from).collect()),
    );
    migrated.insert("privilege".to_string(), Value::from("standard"));
    migrated.insert("integrity".to_string(), Value::Array(Vec::new()));
    migrated.insert("surface".to_string(), Value::Array(Vec::new()));
    Value::Object(migrated)
}

pub fn validate_baseline(value: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(object) = value.as_object() else {
        return vec!["el baseline debe ser un objeto".to_string()];
    };

    if object.get("schemaVersion").and_then(Value::as_f64)
        != Some(f64::from(BASELINE_SCHEMA_VERSION))
    {
        errors.push(format!("schemaVersion debe ser {BASELINE_SCHEMA_VERSION}"));
    }
    let created_ok = object
        .get("createdAt")
        .and_then(Value::as_str)
        .is_some_and(|value| parse_timestamp_millis(value).is_some());
    if !created_ok {
        errors.push("createdAt debe ser una fecha ISO válida".to_string());
    }
    match object.get("host") {
        Some(Value::Object(host)) => {
            if !matches!(host.get("name"), Some(Value::String(_))) {
                errors.push("host.name debe ser string".to_string());
            }
            if !matches!(host.get("user"), Some(Value::String(_))) {
                errors.push("host.user debe ser string".to_string());
            }
        }
        _ => errors.push("host es obligatorio".to_string()),
    }
    if !matches!(
        object.get("profile").and_then(Value::as_str),
        Some("quick") | Some("full")
    ) {
        errors.push("profile debe ser quick o full".to_string());
    }
    if !matches!(
        object.get("privilege").and_then(Value::as_str),
        Some("standard") | Some("elevated")
    ) {
        errors.push("privilege debe ser standard o elevated".to_string());
    }
    match object.get("modules") {
        Some(Value::Array(modules)) => {
            for module in modules {
                let name = js_string(module);
                if !MODULES.iter().any(|candidate| candidate.as_str() == name) {
                    errors.push(format!("módulo inválido en modules: {name}"));
                }
            }
        }
        _ => errors.push("modules debe ser un array".to_string()),
    }

    for field in [
        "processes",
        "listening",
        "persistence",
        "integrity",
        "surface",
    ] {
        if !matches!(object.get(field), Some(Value::Array(_))) {
            errors.push(format!("{field} debe ser un array"));
        }
    }
    if let Some(Value::Array(items)) = object.get("integrity") {
        for (index, item) in items.iter().enumerate() {
            let valid = item.as_object().is_some_and(|entry| {
                matches!(entry.get("key"), Some(Value::String(_)))
                    && matches!(entry.get("path"), Some(Value::String(_)))
            });
            if !valid {
                errors.push(format!("integrity[{index}] debe tener key y path"));
            }
        }
    }
    if let Some(Value::Array(items)) = object.get("surface") {
        for (index, item) in items.iter().enumerate() {
            let valid = item.as_object().is_some_and(|entry| {
                matches!(entry.get("key"), Some(Value::String(_)))
                    && matches!(entry.get("kind"), Some(Value::String(_)))
            });
            if !valid {
                errors.push(format!("surface[{index}] debe tener key y kind"));
            }
        }
    }

    errors
}

pub fn save_baseline(file_path: &Path, baseline: &Baseline) -> Result<(), BaselineError> {
    let mut text = serde_json::to_string_pretty(baseline)?;
    text.push('\n');
    write_atomic(file_path, text.as_bytes())?;
    Ok(())
}

pub fn load_baseline(file_path: &Path) -> Result<Baseline, BaselineError> {
    let text = fs::read_to_string(file_path)?;
    let parsed: Value = serde_json::from_str(&text)?;
    let migrated = migrate_baseline(&parsed);
    let errors = validate_baseline(&migrated);
    if !errors.is_empty() {
        return Err(BaselineError::Invalid {
            path: file_path.display().to_string(),
            errors: errors.join("; "),
        });
    }
    serde_json::from_value(migrated).map_err(|error| BaselineError::Invalid {
        path: file_path.display().to_string(),
        errors: error.to_string(),
    })
}
