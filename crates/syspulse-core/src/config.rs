//! Parsing de configuración por entorno con la misma semántica que
//! `src/config.ts` de v1, sin `PORT`/`HOST`/tokens (no hay servidor HTTP).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::error::ConfigError;

pub type EnvMap = HashMap<String, String>;

/// Límite de entero seguro de JavaScript (`Number.MAX_SAFE_INTEGER`).
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
pub const DEFAULT_METRICS_TTL_MS: u64 = 1_000;
pub const DEFAULT_AUDIT_MAX_BYTES: u64 = 5 * 1024 * 1024;
pub const DEFAULT_AUDIT_MAX_FILES: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidPolicy {
    /// La variable inválida es un error de configuración.
    Error,
    /// La variable inválida se ignora y se usa el fallback (con warning).
    Fallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvIntOptions {
    pub fallback: u64,
    pub min: u64,
    pub max: Option<u64>,
    pub invalid: InvalidPolicy,
}

/// Equivalente a `envInt()` de v1: acepta solo `^-?\d+$` tras recortar
/// espacios y exige que el valor quede dentro del rango indicado.
pub fn env_int(
    env: &EnvMap,
    name: &str,
    options: EnvIntOptions,
    warn: &mut dyn FnMut(&str),
) -> Result<u64, ConfigError> {
    let Some(raw) = env.get(name) else {
        return Ok(options.fallback);
    };

    let value = raw.trim();
    let max = options.max.unwrap_or(MAX_SAFE_INTEGER);
    let range = match options.max {
        Some(limit) => format!("entre {} y {}", options.min, limit),
        None => format!("mayor o igual a {}", options.min),
    };
    let message = format!("{name} inválido: {raw:?} (esperado entero {range})");

    let digits = value.strip_prefix('-').unwrap_or(value);
    let syntax_ok = !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());
    if syntax_ok
        && !value.starts_with('-')
        && let Ok(parsed) = value.parse::<u64>()
        && parsed >= options.min
        && parsed <= max
    {
        return Ok(parsed);
    }

    match options.invalid {
        InvalidPolicy::Fallback => {
            warn(&format!(
                "{name} inválido ({raw}); se usa {}",
                options.fallback
            ));
            Ok(options.fallback)
        }
        InvalidPolicy::Error => Err(ConfigError::new(name, message)),
    }
}

/// TTL de la caché de métricas (`SYSPULSE_METRICS_TTL_MS`, default 1000 ms).
pub fn load_metrics_ttl_ms(env: &EnvMap) -> Result<u64, ConfigError> {
    let mut noop = |_: &str| {};
    env_int(
        env,
        "SYSPULSE_METRICS_TTL_MS",
        EnvIntOptions {
            fallback: DEFAULT_METRICS_TTL_MS,
            min: 0,
            max: None,
            invalid: InvalidPolicy::Error,
        },
        &mut noop,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditLogSettings {
    pub max_bytes: u64,
    pub max_files: u32,
}

/// Límites de rotación del log de auditoría; valores inválidos usan el
/// default y emiten un warning (misma política que v1).
pub fn load_audit_settings(env: &EnvMap, warn: &mut dyn FnMut(&str)) -> AuditLogSettings {
    let max_bytes = env_int(
        env,
        "SYSPULSE_AUDIT_MAX_BYTES",
        EnvIntOptions {
            fallback: DEFAULT_AUDIT_MAX_BYTES,
            min: 0,
            max: None,
            invalid: InvalidPolicy::Fallback,
        },
        warn,
    )
    .unwrap_or(DEFAULT_AUDIT_MAX_BYTES);
    let max_files = env_int(
        env,
        "SYSPULSE_AUDIT_MAX_FILES",
        EnvIntOptions {
            fallback: u64::from(DEFAULT_AUDIT_MAX_FILES),
            min: 0,
            max: None,
            invalid: InvalidPolicy::Fallback,
        },
        warn,
    )
    .unwrap_or(u64::from(DEFAULT_AUDIT_MAX_FILES));

    AuditLogSettings {
        max_bytes,
        max_files: u32::try_from(max_files).unwrap_or(u32::MAX),
    }
}

/// Ruta del log de auditoría: `SYSPULSE_AUDIT_LOG` si está definida y no vacía
/// (resuelta contra el directorio actual), o `<data_dir>/logs/audit.log`.
pub fn resolve_audit_log_path(env: &EnvMap, default_data_dir: &Path) -> PathBuf {
    match env.get("SYSPULSE_AUDIT_LOG") {
        Some(value) if !value.is_empty() => {
            let candidate = Path::new(value);
            if candidate.is_absolute() {
                candidate.to_path_buf()
            } else {
                std::env::current_dir()
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .join(candidate)
            }
        }
        _ => default_data_dir.join("logs").join("audit.log"),
    }
}
