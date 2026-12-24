use std::fmt;

use serde::{Deserialize, Serialize};

use crate::contracts::MetricsIssue;

/// Error total de recolección: fallaron las cuatro fuentes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsUnavailable {
    pub issues: Vec<MetricsIssue>,
}

impl MetricsUnavailable {
    pub fn new(issues: Vec<MetricsIssue>) -> Self {
        Self { issues }
    }
}

impl fmt::Display for MetricsUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("No se pudo recolectar ninguna métrica")
    }
}

impl std::error::Error for MetricsUnavailable {}

/// Variable de entorno inválida (mismo criterio que `ConfigError` de v1).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ConfigError {
    pub variable: String,
    pub message: String,
}

impl ConfigError {
    pub fn new(variable: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            variable: variable.into(),
            message: message.into(),
        }
    }
}

/// Fallo al persistir una entrada de auditoría.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct AuditError {
    pub message: String,
}

impl AuditError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Fallo del adaptador de procesos del sistema operativo.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ControlError {
    /// Código corto que se guarda como `reason` en la auditoría.
    pub code: String,
    pub message: String,
}

impl ControlError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}
