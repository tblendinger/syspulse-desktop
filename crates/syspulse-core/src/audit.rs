//! Auditoría de intentos de terminación (JSON Lines, paridad con
//! `src/audit.ts` de v1). En escritorio `origin` siempre es `null` porque no
//! existe un par remoto.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::error::AuditError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditResult {
    Killed,
    Unauthorized,
    Forbidden,
    NotFound,
    Invalid,
    Error,
    MethodNotAllowed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditPhase {
    #[serde(rename = "attempt")]
    Attempt,
    #[serde(rename = "result")]
    Outcome,
}

/// Entrada JSONL con las mismas claves y orden que v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub schema_version: u8,
    /// ISO-8601 del momento del evento.
    pub timestamp: String,
    /// Correlaciona el intento con su resultado.
    pub request_id: String,
    pub action: String,
    /// PID ya validado, o null si no se pudo interpretar.
    pub pid: Option<u64>,
    /// Valor crudo del parámetro (presente en toda la ruta de kill).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_pid: Option<String>,
    /// Nombre del proceso, si está disponible.
    pub name: Option<String>,
    /// Motivo del rechazo o código del error.
    pub reason: Option<String>,
    /// IP del cliente que originó el intento; en escritorio siempre `null`.
    pub origin: Option<String>,
    pub phase: AuditPhase,
    pub result: Option<AuditResult>,
    pub status: Option<u16>,
}

impl AuditEntry {
    pub fn attempt(
        request_id: String,
        timestamp: String,
        pid: Option<u64>,
        raw_pid: Option<String>,
    ) -> Self {
        Self {
            schema_version: 1,
            timestamp,
            request_id,
            action: "kill".to_string(),
            pid,
            raw_pid,
            name: None,
            reason: None,
            origin: None,
            phase: AuditPhase::Attempt,
            result: None,
            status: None,
        }
    }

    pub fn result(
        request_id: String,
        timestamp: String,
        pid: Option<u64>,
        raw_pid: Option<String>,
        result: AuditResult,
        status: u16,
    ) -> Self {
        Self {
            schema_version: 1,
            timestamp,
            request_id,
            action: "kill".to_string(),
            pid,
            raw_pid,
            name: None,
            reason: None,
            origin: None,
            phase: AuditPhase::Outcome,
            result: Some(result),
            status: Some(status),
        }
    }

    pub fn with_name(mut self, name: Option<String>) -> Self {
        self.name = name;
        self
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

pub trait AuditSink: Send + Sync {
    fn record(&self, entry: &AuditEntry) -> Result<(), AuditError>;
}

/// Sink en memoria para tests.
#[derive(Default)]
pub struct MemoryAuditSink {
    entries: Mutex<Vec<AuditEntry>>,
}

impl MemoryAuditSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn entries(&self) -> Vec<AuditEntry> {
        self.entries
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
    }
}

impl AuditSink for MemoryAuditSink {
    fn record(&self, entry: &AuditEntry) -> Result<(), AuditError> {
        self.entries
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(entry.clone());
        Ok(())
    }
}

/// Escribe JSON Lines, serializa escrituras con un mutex y rota por tamaño y
/// retención. Un fallo de escritura se propaga sin envenenar la cola.
pub struct FileAuditSink {
    file_path: PathBuf,
    max_bytes: u64,
    max_files: u32,
    write_lock: Mutex<()>,
}

impl FileAuditSink {
    /// `max_bytes == 0` o `max_files == 0` desactivan la rotación.
    pub fn new(file_path: impl Into<PathBuf>, max_bytes: u64, max_files: u32) -> Self {
        Self {
            file_path: file_path.into(),
            max_bytes,
            max_files,
            write_lock: Mutex::new(()),
        }
    }

    pub fn file_path(&self) -> &Path {
        &self.file_path
    }

    fn rotated_path(&self, index: u32) -> PathBuf {
        let mut name = self.file_path.clone().into_os_string();
        name.push(format!(".{index}"));
        PathBuf::from(name)
    }

    fn append_line(&self, line: &str) -> Result<(), AuditError> {
        if let Some(parent) = self.file_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|error| {
                AuditError::new(format!(
                    "No se pudo crear el directorio de auditoría {}: {error}",
                    parent.display()
                ))
            })?;
        }
        self.rotate_if_needed(line.len() as u64)?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file_path)
            .map_err(|error| {
                AuditError::new(format!(
                    "No se pudo abrir el log de auditoría {}: {error}",
                    self.file_path.display()
                ))
            })?;
        file.write_all(line.as_bytes()).map_err(|error| {
            AuditError::new(format!(
                "No se pudo escribir el log de auditoría {}: {error}",
                self.file_path.display()
            ))
        })
    }

    fn rotate_if_needed(&self, incoming_bytes: u64) -> Result<(), AuditError> {
        if self.max_bytes == 0 || self.max_files == 0 {
            return Ok(());
        }
        let size = match fs::metadata(&self.file_path) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(AuditError::new(format!(
                    "No se pudo leer el tamaño del log de auditoría {}: {error}",
                    self.file_path.display()
                )));
            }
        };
        if size.saturating_add(incoming_bytes) <= self.max_bytes {
            return Ok(());
        }
        if let Err(error) = self.do_rotate() {
            // En Windows un antivirus puede retener el archivo: no perder la entrada.
            tracing::warn!(
                path = %self.file_path.display(),
                error = %error,
                "No se pudo rotar el log de auditoría; se continúa"
            );
        }
        Ok(())
    }

    fn do_rotate(&self) -> io::Result<()> {
        let oldest = self.rotated_path(self.max_files);
        match fs::remove_file(&oldest) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        for index in (1..self.max_files).rev() {
            let from = self.rotated_path(index);
            let to = self.rotated_path(index + 1);
            match fs::rename(&from, &to) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        match fs::rename(&self.file_path, self.rotated_path(1)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }
}

impl AuditSink for FileAuditSink {
    fn record(&self, entry: &AuditEntry) -> Result<(), AuditError> {
        let mut line = serde_json::to_string(entry).map_err(|error| {
            AuditError::new(format!("No se pudo serializar la auditoría: {error}"))
        })?;
        line.push('\n');
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.append_line(&line)
    }
}
