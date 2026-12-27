//! Lock atómico entre procesos para trabajos de seguridad.
//!
//! Réplica de `src/security/process-lock.ts` de v1: archivo `security.lock`
//! con metadata v1, creación exclusiva (`create_new` + `sync_all`), reclamo de
//! locks stale bajo un guard (`.reclaim`) y liberación segura por token.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::UNIX_EPOCH;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::util::{WarnCallback, default_warn, parse_timestamp_millis};

pub const DEFAULT_STALE_MS: u64 = 5 * 60_000;
pub const DEFAULT_GUARD_STALE_MS: u64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LockMode {
    Scan,
    Baseline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessLockMetadata {
    pub version: u32,
    pub pid: u32,
    pub started_at: String,
    pub owner: String,
    pub mode: LockMode,
    pub command: String,
    /// Identifica esta adquisición para no borrar un lock ajeno al liberar.
    pub token: String,
}

/// Consulta de existencia de un PID. Un error de permisos debe tratarse como
/// proceso vivo (conservador): nunca se roba un lock de un proceso que existe.
pub trait PidLiveness: Send + Sync {
    fn is_alive(&self, pid: u32) -> bool;
}

/// Implementación por defecto conservadora: sin información del SO se asume
/// que el PID sigue vivo, por lo que un lock con PID nunca se reclama.
#[derive(Debug, Default, Clone, Copy)]
pub struct ConservativeLiveness;

impl PidLiveness for ConservativeLiveness {
    fn is_alive(&self, pid: u32) -> bool {
        pid > 0
    }
}

#[derive(Clone)]
pub struct ProcessLockConfig {
    pub owner: String,
    pub pid: u32,
    pub liveness: Arc<dyn PidLiveness>,
    pub stale_after_ms: u64,
    pub guard_stale_ms: u64,
    pub now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
    pub warn: WarnCallback,
}

impl ProcessLockConfig {
    pub fn new(liveness: Arc<dyn PidLiveness>) -> Self {
        Self {
            owner: default_owner(),
            pid: std::process::id(),
            liveness,
            stale_after_ms: DEFAULT_STALE_MS,
            guard_stale_ms: DEFAULT_GUARD_STALE_MS,
            now_ms: Arc::new(|| Utc::now().timestamp_millis()),
            warn: default_warn(),
        }
    }

    /// Configuración conservadora: asume vivos todos los PIDs.
    pub fn conservative() -> Self {
        Self::new(Arc::new(ConservativeLiveness))
    }

    pub fn with_owner(mut self, owner: impl Into<String>) -> Self {
        self.owner = owner.into();
        self
    }

    pub fn with_pid(mut self, pid: u32) -> Self {
        self.pid = pid;
        self
    }

    pub fn with_stale_after_ms(mut self, stale_after_ms: u64) -> Self {
        self.stale_after_ms = stale_after_ms;
        self
    }

    pub fn with_guard_stale_ms(mut self, guard_stale_ms: u64) -> Self {
        self.guard_stale_ms = guard_stale_ms;
        self
    }

    pub fn with_now_ms(mut self, now_ms: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.now_ms = now_ms;
        self
    }

    pub fn with_warn(mut self, warn: WarnCallback) -> Self {
        self.warn = warn;
        self
    }
}

pub struct ProcessLock {
    path: PathBuf,
    metadata: ProcessLockMetadata,
    warn: WarnCallback,
    released: AtomicBool,
}

impl std::fmt::Debug for ProcessLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessLock")
            .field("path", &self.path)
            .field("metadata", &self.metadata)
            .field("released", &self.released)
            .finish()
    }
}

impl ProcessLock {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn metadata(&self) -> &ProcessLockMetadata {
        &self.metadata
    }

    /// Libera el lock solo si el archivo todavía tiene nuestro `token`.
    pub fn release(&self) -> Result<(), String> {
        if self.released.swap(true, Ordering::SeqCst) {
            return Ok(());
        }

        let raw = match fs::read_to_string(&self.path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                self.reset_released();
                return Err(format!(
                    "No se pudo leer el lock para liberarlo ({}): {error}",
                    self.path.display()
                ));
            }
        };

        let current = parse_metadata(&raw);
        if current
            .as_ref()
            .is_none_or(|current| current.token != self.metadata.token)
        {
            self.warn.as_ref()(&format!(
                "El lock cambió de dueño; no se borra (ruta: {}, pid esperado: {}, pid actual: {})",
                self.path.display(),
                self.metadata.pid,
                current
                    .as_ref()
                    .map(|metadata| metadata.pid.to_string())
                    .unwrap_or_else(|| "null".to_string())
            ));
            return Ok(());
        }

        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => {
                self.reset_released();
                Err(format!(
                    "No se pudo borrar el lock ({}): {error}",
                    self.path.display()
                ))
            }
        }
    }

    fn reset_released(&self) {
        self.released.store(false, Ordering::SeqCst);
    }
}

impl Drop for ProcessLock {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            self.warn.as_ref()(&format!("No se pudo liberar el lock al finalizar: {error}"));
        }
    }
}

#[derive(Debug)]
pub enum AcquireLockResult {
    Acquired(ProcessLock),
    Busy { holder: Option<ProcessLockMetadata> },
    Error(String),
}

struct LockSnapshot {
    metadata: Option<ProcessLockMetadata>,
    mtime_ms: i64,
    is_file: bool,
}

enum CreateResult {
    Ok,
    Exists,
    Error(String),
}

enum ReclaimResult {
    Reclaimed,
    Busy,
    Error(String),
}

fn default_owner() -> String {
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .ok()
        .filter(|value| !value.is_empty());
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    match user {
        Some(user) => format!("{user}@{host}"),
        None => format!("pid-{}@{host}", std::process::id()),
    }
}

fn format_timestamp_ms(value: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(value)
        .unwrap_or_else(Utc::now)
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn parse_metadata(raw: &str) -> Option<ProcessLockMetadata> {
    let metadata: ProcessLockMetadata = serde_json::from_str(raw).ok()?;
    if metadata.version != 1 {
        return None;
    }
    if metadata.pid == 0 {
        return None;
    }
    parse_timestamp_millis(&metadata.started_at)?;
    if metadata.owner.is_empty() || metadata.command.is_empty() || metadata.token.is_empty() {
        return None;
    }
    Some(metadata)
}

fn mtime_ms(metadata: &fs::Metadata) -> i64 {
    metadata
        .modified()
        .ok()
        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |duration| duration.as_millis() as i64)
}

fn read_snapshot(lock_path: &Path) -> Result<Option<LockSnapshot>, String> {
    let info = match fs::metadata(lock_path) {
        Ok(info) => info,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "No se pudo consultar el lock ({}): {error}",
                lock_path.display()
            ));
        }
    };

    if !info.is_file() {
        return Ok(Some(LockSnapshot {
            metadata: None,
            mtime_ms: mtime_ms(&info),
            is_file: false,
        }));
    }

    let raw = match fs::read_to_string(lock_path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "No se pudo leer el lock ({}): {error}",
                lock_path.display()
            ));
        }
    };

    Ok(Some(LockSnapshot {
        metadata: parse_metadata(&raw),
        mtime_ms: mtime_ms(&info),
        is_file: true,
    }))
}

fn decide_stale(
    snapshot: &LockSnapshot,
    is_alive: &dyn Fn(u32) -> bool,
    stale_after_ms: u64,
    now_ms: i64,
) -> (bool, Option<ProcessLockMetadata>) {
    if let Some(metadata) = &snapshot.metadata {
        let alive = is_alive(metadata.pid);
        // Un lock con PID vivo nunca se roba, aunque sea viejo.
        return (!alive, Some(metadata.clone()));
    }

    let age_ms = now_ms - snapshot.mtime_ms;
    (age_ms >= stale_after_ms as i64, None)
}

fn try_create(lock_path: &Path, metadata: &ProcessLockMetadata) -> CreateResult {
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(lock_path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return CreateResult::Exists;
        }
        Err(error) => {
            return CreateResult::Error(format!(
                "No se pudo crear el lock ({}): {error}",
                lock_path.display()
            ));
        }
    };

    let serialized = match serde_json::to_string(metadata) {
        Ok(json) => json,
        Err(error) => {
            drop(file);
            let _ = fs::remove_file(lock_path);
            return CreateResult::Error(format!("No se pudo serializar el lock: {error}"));
        }
    };

    let write_result = file
        .write_all(format!("{serialized}\n").as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);

    if let Err(error) = write_result {
        let _ = fs::remove_file(lock_path);
        return CreateResult::Error(format!(
            "No se pudo escribir el lock ({}): {error}",
            lock_path.display()
        ));
    }
    CreateResult::Ok
}

fn acquire_guard(
    guard_path: &Path,
    guard_stale_ms: u64,
    now_ms: &(dyn Fn() -> i64 + Send + Sync),
    warn: &WarnCallback,
) -> Result<bool, String> {
    for _ in 0..2 {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(guard_path)
        {
            Ok(_) => return Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(format!(
                    "No se pudo crear el guard de reclaim ({}): {error}",
                    guard_path.display()
                ));
            }
        }

        match fs::metadata(guard_path) {
            Ok(info) => {
                let age_ms = now_ms() - mtime_ms(&info);
                if age_ms < guard_stale_ms as i64 {
                    return Ok(false);
                }
                match fs::remove_file(guard_path) {
                    Ok(()) => {
                        warn.as_ref()(&format!(
                            "Guard de reclaim stale eliminado (ruta: {}, edad: {age_ms} ms)",
                            guard_path.display()
                        ));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(format!(
                            "No se pudo eliminar el guard stale ({}): {error}",
                            guard_path.display()
                        ));
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "No se pudo consultar el guard ({}): {error}",
                    guard_path.display()
                ));
            }
        }
    }
    Ok(false)
}

fn reclaim_stale(
    lock_path: &Path,
    is_alive: &dyn Fn(u32) -> bool,
    config: &ProcessLockConfig,
) -> ReclaimResult {
    let guard_path = guard_path_for(lock_path);
    let mut has_guard = false;

    let result = (|| -> Result<ReclaimResult, String> {
        has_guard = acquire_guard(
            &guard_path,
            config.guard_stale_ms,
            config.now_ms.as_ref(),
            &config.warn,
        )?;
        if !has_guard {
            return Ok(ReclaimResult::Busy);
        }

        // Revalidar bajo el guard: otro proceso pudo reemplazar el lock.
        let Some(current) = read_snapshot(lock_path)? else {
            return Ok(ReclaimResult::Reclaimed);
        };
        if !current.is_file {
            return Err(format!(
                "La ruta del lock no es un archivo: {}",
                lock_path.display()
            ));
        }

        let (stale, _) = decide_stale(&current, is_alive, config.stale_after_ms, (config.now_ms)());
        if !stale {
            return Ok(ReclaimResult::Busy);
        }

        let stale_path = stale_path_for(lock_path, config.pid);
        match fs::rename(lock_path, &stale_path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ReclaimResult::Reclaimed);
            }
            Err(error) => {
                return Err(format!(
                    "No se pudo renombrar el lock stale ({}): {error}",
                    lock_path.display()
                ));
            }
        }

        if let Err(error) = fs::remove_file(&stale_path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            // En Windows un antivirus puede retener el archivo renombrado.
            config.warn.as_ref()(&format!(
                "No se pudo borrar el lock stale renombrado; se continúa (ruta: {}, error: {error})",
                stale_path.display()
            ));
        }
        Ok(ReclaimResult::Reclaimed)
    })();

    if has_guard {
        let _ = fs::remove_file(&guard_path);
    }

    match result {
        Ok(outcome) => outcome,
        Err(error) => ReclaimResult::Error(error),
    }
}

fn guard_path_for(lock_path: &Path) -> PathBuf {
    let mut name = lock_path.as_os_str().to_os_string();
    name.push(".reclaim");
    PathBuf::from(name)
}

fn stale_path_for(lock_path: &Path, pid: u32) -> PathBuf {
    let mut name = lock_path.as_os_str().to_os_string();
    name.push(format!(".stale-{pid}-{}", Uuid::new_v4()));
    PathBuf::from(name)
}

pub fn acquire_process_lock(
    lock_path: &Path,
    mode: LockMode,
    command: &str,
    config: &ProcessLockConfig,
) -> AcquireLockResult {
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(error) = fs::create_dir_all(parent)
    {
        return AcquireLockResult::Error(format!(
            "No se pudo crear el directorio del lock ({}): {error}",
            parent.display()
        ));
    }

    let is_alive = |pid: u32| config.liveness.is_alive(pid);

    for _ in 0..3 {
        let metadata = ProcessLockMetadata {
            version: 1,
            pid: config.pid,
            started_at: format_timestamp_ms((config.now_ms)()),
            owner: config.owner.clone(),
            mode,
            command: command.to_string(),
            token: Uuid::new_v4().to_string(),
        };

        match try_create(lock_path, &metadata) {
            CreateResult::Ok => {
                return AcquireLockResult::Acquired(ProcessLock {
                    path: lock_path.to_path_buf(),
                    metadata,
                    warn: Arc::clone(&config.warn),
                    released: AtomicBool::new(false),
                });
            }
            CreateResult::Error(error) => return AcquireLockResult::Error(error),
            CreateResult::Exists => {}
        }

        let snapshot = match read_snapshot(lock_path) {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => continue,
            Err(error) => return AcquireLockResult::Error(error),
        };
        if !snapshot.is_file {
            return AcquireLockResult::Error(format!(
                "La ruta del lock no es un archivo: {}",
                lock_path.display()
            ));
        }

        let (stale, holder) = decide_stale(
            &snapshot,
            &is_alive,
            config.stale_after_ms,
            (config.now_ms)(),
        );
        if !stale {
            return AcquireLockResult::Busy { holder };
        }

        match reclaim_stale(lock_path, &is_alive, config) {
            ReclaimResult::Reclaimed => {}
            ReclaimResult::Busy => return AcquireLockResult::Busy { holder },
            ReclaimResult::Error(error) => return AcquireLockResult::Error(error),
        }
    }

    AcquireLockResult::Busy { holder: None }
}
