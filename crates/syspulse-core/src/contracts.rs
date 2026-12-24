//! Contrato JSON del payload de métricas (paridad con `src/types.ts` de v1).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CpuMetrics {
    /// Uso total de CPU, 0-100.
    pub usage: f64,
    /// Uso por núcleo, 0-100.
    pub cores: Vec<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryMetrics {
    /// Bytes totales de RAM.
    pub total: u64,
    /// Bytes en uso.
    pub used: u64,
    /// Bytes disponibles.
    pub free: u64,
    /// Porcentaje en uso, 0-100.
    pub usage: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskMetrics {
    /// Sistema de archivos o unidad, por ejemplo "C:".
    pub fs: String,
    /// Bytes totales.
    pub size: u64,
    /// Bytes en uso.
    pub used: u64,
    /// Porcentaje en uso, 0-100.
    pub usage: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    /// Porcentaje de CPU.
    pub cpu: f64,
    /// Porcentaje de RAM.
    pub mem: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MetricsSourceId {
    Cpu,
    Memory,
    Disks,
    Processes,
}

impl MetricsSourceId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Memory => "memory",
            Self::Disks => "disks",
            Self::Processes => "processes",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsIssue {
    pub source: MetricsSourceId,
    /// Mensaje seguro; el detalle crudo va al log.
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    /// ISO-8601 del momento de la medición.
    pub timestamp: String,
    pub cpu: CpuMetrics,
    pub memory: MemoryMetrics,
    pub disks: Vec<DiskMetrics>,
    /// Hasta 10 procesos, ordenados por consumo de CPU + RAM.
    pub processes: Vec<ProcessInfo>,
    /// true si falló al menos una fuente pero el payload sigue siendo utilizable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial: Option<bool>,
    /// Fuentes fallidas; solo presente cuando partial es true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issues: Option<Vec<MetricsIssue>>,
}
