//! Almacén de reportes de escaneo: resumen `.meta.json`, reporte JSON completo,
//! caché del último resumen y poda por antigüedad. Réplica de
//! `src/security/report-store.ts` de v1 adaptada a Rust.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::fsutil::write_atomic;
use crate::schema::{SchemaError, assert_scan_report};
use crate::store_paths::{StorePathError, is_valid_report_id, safe_join};
use crate::types::{CoverageStatus, ElevationInfo, ModuleId, Profile, ScanReport, Severity};
use crate::util::{WarnCallback, parse_timestamp_millis};

const DEFAULT_MAX_REPORTS: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SeverityCounts {
    pub critica: usize,
    pub alta: usize,
    pub media: usize,
    pub baja: usize,
    pub info: usize,
}

impl SeverityCounts {
    fn increment(&mut self, severity: Severity) {
        match severity {
            Severity::Critica => self.critica += 1,
            Severity::Alta => self.alta += 1,
            Severity::Media => self.media += 1,
            Severity::Baja => self.baja += 1,
            Severity::Info => self.info += 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageSummary {
    pub module: ModuleId,
    pub status: CoverageStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportSummary {
    pub id: String,
    pub timestamp: String,
    pub profile: Profile,
    pub host: String,
    pub user: String,
    pub duration_ms: u64,
    pub findings: usize,
    pub by_severity: SeverityCounts,
    pub coverage: Vec<CoverageSummary>,
    pub elevation: ElevationInfo,
    pub has_diff: bool,
}

pub fn summarize_report(report: &ScanReport) -> ReportSummary {
    let mut by_severity = SeverityCounts::default();
    for finding in &report.findings {
        by_severity.increment(finding.severity);
    }

    ReportSummary {
        id: report.scan_id.clone(),
        timestamp: report.timestamp.clone(),
        profile: report.profile,
        host: report.host.name.clone(),
        user: report.host.user.clone(),
        duration_ms: report.duration_ms,
        findings: report.findings.len(),
        by_severity,
        coverage: report
            .coverage
            .iter()
            .map(|entry| CoverageSummary {
                module: entry.module,
                status: entry.status,
            })
            .collect(),
        elevation: report.elevation.clone(),
        has_diff: report.diff.is_some(),
    }
}

/// `SYSPULSE_MAX_REPORTS`: vacío/ausente → 100; `0`/`off`/`none` → sin poda;
/// entero positivo válido → límite; cualquier otro valor → warning y 100.
pub fn parse_max_reports(value: Option<&str>, warn: &WarnCallback) -> Option<usize> {
    let Some(raw) = value else {
        return Some(DEFAULT_MAX_REPORTS);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(DEFAULT_MAX_REPORTS);
    }
    let lowered = trimmed.to_lowercase();
    if matches!(lowered.as_str(), "0" | "off" | "none") {
        return None;
    }
    if trimmed.bytes().all(|byte| byte.is_ascii_digit())
        && let Ok(parsed) = trimmed.parse::<usize>()
    {
        return if parsed == 0 { None } else { Some(parsed) };
    }
    warn.as_ref()("SYSPULSE_MAX_REPORTS inválido; se usa 100");
    Some(DEFAULT_MAX_REPORTS)
}

fn max_reports_from_env(warn: &WarnCallback) -> Option<usize> {
    match std::env::var("SYSPULSE_MAX_REPORTS") {
        Ok(value) => parse_max_reports(Some(value.as_str()), warn),
        Err(std::env::VarError::NotPresent) => parse_max_reports(None, warn),
        Err(std::env::VarError::NotUnicode(_)) => {
            warn.as_ref()("SYSPULSE_MAX_REPORTS inválido; se usa 100");
            Some(DEFAULT_MAX_REPORTS)
        }
    }
}

#[derive(Debug, Error)]
pub enum ReportStoreError {
    #[error("ID de reporte inválido")]
    InvalidId,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Schema(#[from] SchemaError),
    #[error(transparent)]
    Path(#[from] StorePathError),
}

pub struct ReportStore {
    dir: PathBuf,
    max_reports: Option<usize>,
    warn: WarnCallback,
    /// `None` = aún no consultado; `Some(None)` = sin reportes cargados.
    last_summary_cache: Mutex<Option<Option<ReportSummary>>>,
}

impl ReportStore {
    /// Crea el store leyendo `SYSPULSE_MAX_REPORTS`.
    pub fn new(dir: impl Into<PathBuf>, warn: WarnCallback) -> Self {
        let max_reports = max_reports_from_env(&warn);
        Self::with_max_reports(dir, max_reports, warn)
    }

    /// Crea el store con límite explícito; `None` desactiva la poda.
    pub fn with_max_reports(
        dir: impl Into<PathBuf>,
        max_reports: Option<usize>,
        warn: WarnCallback,
    ) -> Self {
        let dir = dir.into();
        let dir = if dir.is_absolute() {
            dir
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(&dir))
                .unwrap_or(dir)
        };
        Self {
            dir,
            max_reports,
            warn,
            last_summary_cache: Mutex::new(None),
        }
    }

    pub fn directory(&self) -> &Path {
        &self.dir
    }

    pub fn max_reports(&self) -> Option<usize> {
        self.max_reports
    }

    fn file_for(&self, id: &str, extension: &str) -> Result<PathBuf, ReportStoreError> {
        if !is_valid_report_id(id) {
            return Err(ReportStoreError::InvalidId);
        }
        let base = self.dir.to_string_lossy();
        Ok(safe_join(&base, id, extension)?)
    }

    pub fn save(&self, report: &ScanReport) -> Result<ReportSummary, ReportStoreError> {
        let summary = summarize_report(report);
        let report_path = self.file_for(&report.scan_id, ".json")?;
        let meta_path = self.file_for(&report.scan_id, ".meta.json")?;

        let mut report_text = serde_json::to_string_pretty(report)?;
        report_text.push('\n');
        write_atomic(&report_path, report_text.as_bytes())?;

        let mut meta_text = serde_json::to_string_pretty(&summary)?;
        meta_text.push('\n');
        write_atomic(&meta_path, meta_text.as_bytes())?;

        // Solo se actualiza una caché ya cargada: si nunca se consultó, la
        // primera lectura va a disco y ve todos los reportes existentes.
        {
            let mut cache = self
                .last_summary_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(slot) = cache.as_mut() {
                match slot {
                    None => *slot = Some(summary.clone()),
                    Some(current) => {
                        if timestamp_gte(&summary.timestamp, &current.timestamp) {
                            *slot = Some(summary.clone());
                        }
                    }
                }
            }
        }

        self.prune_reports();
        Ok(summary)
    }

    fn prune_reports(&self) {
        let Some(max_reports) = self.max_reports else {
            return;
        };
        if max_reports == 0 {
            return;
        }

        let mut summaries = match self.read_all_summaries() {
            Ok(summaries) => summaries,
            Err(error) => {
                self.warn.as_ref()(&format!("No se pudo podar reportes antiguos: {error}"));
                return;
            }
        };
        if summaries.len() <= max_reports {
            return;
        }

        summaries.sort_by(|left, right| {
            timestamp_sort_key(&right.timestamp).cmp(&timestamp_sort_key(&left.timestamp))
        });
        let kept: Vec<ReportSummary> = summaries.iter().take(max_reports).cloned().collect();
        let kept_ids: HashSet<String> = kept.iter().map(|summary| summary.id.clone()).collect();

        for summary in summaries.iter().skip(max_reports) {
            for extension in [".json", ".meta.json"] {
                let path = match self.file_for(&summary.id, extension) {
                    Ok(path) => path,
                    Err(error) => {
                        self.warn.as_ref()(&format!(
                            "No se pudo eliminar reporte antiguo ({}): {error}",
                            summary.id
                        ));
                        continue;
                    }
                };
                if let Err(error) = fs::remove_file(&path)
                    && error.kind() != io::ErrorKind::NotFound
                {
                    self.warn.as_ref()(&format!(
                        "No se pudo eliminar reporte antiguo ({}, {}): {error}",
                        summary.id, extension
                    ));
                }
            }
        }

        let mut cache = self
            .last_summary_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(Some(current)) = cache.as_ref()
            && !kept_ids.contains(&current.id)
        {
            *cache = Some(kept.first().cloned());
        }
    }

    /// Último reporte con caché en memoria para no reescanear la carpeta en cada poll.
    pub fn last_summary(&self) -> Result<Option<ReportSummary>, ReportStoreError> {
        {
            let cache = self
                .last_summary_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(value) = cache.as_ref() {
                return Ok(value.clone());
            }
        }

        let first = self.list(1)?.into_iter().next();
        let mut cache = self
            .last_summary_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cache.is_none() {
            *cache = Some(first);
        }
        Ok(cache.as_ref().and_then(|slot| slot.clone()))
    }

    fn read_all_summaries(&self) -> Result<Vec<ReportSummary>, ReportStoreError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(ReportStoreError::Io(error)),
        };

        let mut summaries = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    self.warn.as_ref()(&format!("No se pudo leer el metadata: {error}"));
                    continue;
                }
            };
            let file_name = entry.file_name();
            let Some(file_name) = file_name.to_str() else {
                continue;
            };
            if !file_name.ends_with(".meta.json") {
                continue;
            }

            let raw = match fs::read_to_string(entry.path()) {
                Ok(raw) => raw,
                Err(error) => {
                    self.warn.as_ref()(&format!(
                        "No se pudo leer el metadata ({file_name}): {error}"
                    ));
                    continue;
                }
            };
            let parsed: Value = match serde_json::from_str(&raw) {
                Ok(parsed) => parsed,
                Err(error) => {
                    self.warn.as_ref()(&format!(
                        "No se pudo leer el metadata ({file_name}): {error}"
                    ));
                    continue;
                }
            };
            let id = parsed
                .as_object()
                .and_then(|object| object.get("id"))
                .and_then(Value::as_str);
            let Some(_id) = id.filter(|id| is_valid_report_id(id)) else {
                self.warn.as_ref()(&format!(
                    "Metadata de reporte ignorada: id inválido ({file_name})"
                ));
                continue;
            };
            match serde_json::from_value::<ReportSummary>(parsed) {
                Ok(summary) => summaries.push(summary),
                Err(error) => {
                    self.warn.as_ref()(&format!(
                        "No se pudo leer el metadata ({file_name}): {error}"
                    ));
                }
            }
        }
        Ok(summaries)
    }

    pub fn list(&self, limit: usize) -> Result<Vec<ReportSummary>, ReportStoreError> {
        let safe_limit = limit.clamp(1, 100);
        let mut summaries = self.read_all_summaries()?;
        summaries.sort_by(|left, right| {
            timestamp_sort_key(&right.timestamp).cmp(&timestamp_sort_key(&left.timestamp))
        });
        summaries.truncate(safe_limit);
        Ok(summaries)
    }

    pub fn read(&self, id: &str) -> Result<ScanReport, ReportStoreError> {
        let path = self.file_for(id, ".json")?;
        let raw = fs::read_to_string(path)?;
        let parsed: Value = serde_json::from_str(&raw)?;
        assert_scan_report(&parsed)?;
        let report: ScanReport = serde_json::from_value(parsed)?;
        Ok(report)
    }

    pub fn read_text(&self, id: &str) -> Result<String, ReportStoreError> {
        let path = self.file_for(id, ".json")?;
        Ok(fs::read_to_string(path)?)
    }
}

fn timestamp_sort_key(value: &str) -> i64 {
    parse_timestamp_millis(value).unwrap_or(i64::MIN)
}

fn timestamp_gte(candidate: &str, current: &str) -> bool {
    match (
        parse_timestamp_millis(candidate),
        parse_timestamp_millis(current),
    ) {
        (Some(left), Some(right)) => left >= right,
        _ => false,
    }
}
