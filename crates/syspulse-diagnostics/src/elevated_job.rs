//! Contratos y ejecución del trabajo elevado (`_elevated`) del Hito 3.
//!
//! Port de `src/security/elevated-job.ts` de v1: el proceso elevado solo puede
//! recolectar los módulos permitidos (`processes` y `persistence`), con un
//! techo de ejecución acotado, y la salida se valida y mezcla de forma
//! determinista con la evidencia del proceso estándar.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::collectors::Collector;
use crate::collectors::persistence::PersistenceCollector;
use crate::collectors::processes::ProcessesCollector;
use crate::runner::{CancelReason, CancelToken, CommandRunner};
use crate::store_paths::is_valid_report_id;
use crate::types::{
    CollectorContext, CoverageEntry, HostInfo, ModuleId, PersistenceEntry, ProcessInfo,
};
use crate::util::iso_now_millis;

/// Módulos que requieren elevación para ampliar su cobertura.
pub const ELEVATED_MODULES: [ModuleId; 2] = [ModuleId::Processes, ModuleId::Persistence];

/// Versión del contrato JSON de `job.json` / `out.json`.
pub const ELEVATED_JOB_VERSION: u32 = 1;

/// Techo interno para no dejar vivo al subproceso elevado (180 s).
pub const ELEVATED_JOB_TIMEOUT_MS: u64 = 180_000;

/// Código `ERROR_CANCELLED` que devuelve Windows cuando el usuario rechaza UAC.
pub const UAC_CANCELLED_CODE: u32 = 1223;

const CANCEL_POLL_MS: u64 = 5;

/// Solicitud que consume el subproceso elevado (`job.json`). Compatible con
/// `ElevatedJob` de v1; `timeoutMs` es opcional y solo puede acortar el techo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElevatedJobRequest {
    pub version: u32,
    pub scan_id: String,
    pub modules: Vec<ModuleId>,
    #[serde(default)]
    pub requested_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// Crea una solicitud con la forma JSON de v1 (`version`, `scanId`, `modules`,
/// `requestedAt`) sin `timeoutMs`, de modo que el padre use el techo de 180 s.
pub fn create_elevated_job(
    scan_id: impl Into<String>,
    modules: Vec<ModuleId>,
) -> ElevatedJobRequest {
    ElevatedJobRequest {
        version: ELEVATED_JOB_VERSION,
        scan_id: scan_id.into(),
        modules,
        requested_at: iso_now_millis(),
        timeout_ms: None,
    }
}

/// Valida estrictamente la solicitud: scanId UUID canónico (sin path
/// traversal) y solo módulos permitidos para elevación.
pub fn validate_elevated_job(job: &ElevatedJobRequest) -> Vec<String> {
    let mut errors = Vec::new();
    if job.version != ELEVATED_JOB_VERSION {
        errors.push("version debe ser 1".to_string());
    }
    if job.scan_id.is_empty() {
        errors.push("scanId es obligatorio".to_string());
    } else if !is_valid_report_id(&job.scan_id) {
        errors.push("scanId debe ser un UUID válido".to_string());
    }
    for module in &job.modules {
        if !ELEVATED_MODULES.contains(module) {
            errors.push(format!(
                "módulo no permitido en elevación: {}",
                module.as_str()
            ));
        }
    }
    if job.timeout_ms == Some(0) {
        errors.push("timeoutMs debe ser mayor que 0".to_string());
    }
    errors
}

/// Parsea y valida un `job.json`. Devuelve el error con el prefijo `Job
/// inválido` igual que v1 cuando el JSON o la validación fallan.
pub fn parse_elevated_job(json: &str) -> Result<ElevatedJobRequest, String> {
    let job: ElevatedJobRequest =
        serde_json::from_str(json).map_err(|error| format!("Job inválido: {error}"))?;
    let errors = validate_elevated_job(&job);
    if errors.is_empty() {
        Ok(job)
    } else {
        Err(format!("Job inválido: {}", errors.join("; ")))
    }
}

/// Resultado que escribe el subproceso elevado (`out.json`). Replica
/// `ElevatedOutput` de v1 campo a campo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElevatedJobResult {
    pub version: u32,
    pub scan_id: String,
    pub ok: bool,
    pub finished_at: String,
    pub elevated: bool,
    pub processes: Vec<ProcessInfo>,
    pub persistence: Vec<PersistenceEntry>,
    pub coverage: Vec<CoverageEntry>,
    pub error: Option<String>,
}

/// Valida la forma de la salida elevada antes de confiar en sus datos.
pub fn validate_elevated_result(result: &ElevatedJobResult) -> Vec<String> {
    let mut errors = Vec::new();
    if result.version != ELEVATED_JOB_VERSION {
        errors.push("version debe ser 1".to_string());
    }
    if result.scan_id.is_empty() {
        errors.push("scanId es obligatorio".to_string());
    }
    errors
}

/// Datos que el padre mezcla en el escaneo cuando la elevación fue aceptada.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElevatedPayload {
    pub processes: Vec<ProcessInfo>,
    pub persistence: Vec<PersistenceEntry>,
    pub coverage: Vec<CoverageEntry>,
}

impl ElevatedJobResult {
    /// Valida la salida, verifica que corresponda al `scanId` actual y que el
    /// subproceso haya terminado bien. Equivale a `readElevatedOutput` de v1.
    pub fn into_payload(self, expected_scan_id: &str) -> Result<ElevatedPayload, String> {
        let errors = validate_elevated_result(&self);
        if !errors.is_empty() {
            return Err(format!("Salida elevada inválida: {}", errors.join("; ")));
        }
        if self.scan_id != expected_scan_id {
            return Err("La salida elevada no corresponde al scanId actual".to_string());
        }
        if !self.ok {
            return Err(self
                .error
                .unwrap_or_else(|| "El subproceso elevado reportó un error".to_string()));
        }
        Ok(ElevatedPayload {
            processes: self.processes,
            persistence: self.persistence,
            coverage: self.coverage,
        })
    }
}

/// Errores clasificados de la elevación. El motor los usa como motivo legible
/// y nunca mezcla salida parcial cuando la elevación falla.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ElevationError {
    #[error("Elevación UAC rechazada por el usuario (código {code})")]
    Denied { code: u32 },
    #[error("La elevación excedió el tiempo máximo de espera ({timeout_ms} ms)")]
    Timeout { timeout_ms: u64 },
    #[error("Salida elevada inválida: {0}")]
    InvalidOutput(String),
    #[error("La elevación falló: {0}")]
    Failed(String),
    #[error("Elevación no disponible en esta plataforma")]
    Unsupported,
}

impl ElevationError {
    /// Rechazo UAC con el código estándar 1223 (`ERROR_CANCELLED`).
    pub fn denied() -> Self {
        Self::Denied {
            code: UAC_CANCELLED_CODE,
        }
    }

    pub fn timed_out(timeout_ms: u64) -> Self {
        Self::Timeout { timeout_ms }
    }
}

/// Proveedor de elevación inyectable en `EngineOptions`. El adaptador real
/// (3C-2) lanza el subproceso `--elevated-job`; en tests se simula.
pub trait ElevationProvider: Send + Sync {
    fn elevate(
        &self,
        request: &ElevatedJobRequest,
        cancel: Option<&CancelToken>,
    ) -> Result<ElevatedPayload, ElevationError>;
}

/// Procesos por PID: los datos del proceso elevado reemplazan a los del
/// proceso estándar para el mismo PID, conservando el orden de inserción.
pub fn merge_processes(base: Vec<ProcessInfo>, extra: Vec<ProcessInfo>) -> Vec<ProcessInfo> {
    let mut merged: Vec<ProcessInfo> = Vec::with_capacity(base.len() + extra.len());
    let mut positions = std::collections::HashMap::new();
    for process in base {
        positions.insert(process.pid, merged.len());
        merged.push(process);
    }
    for process in extra {
        if let Some(&index) = positions.get(&process.pid) {
            merged[index] = process;
        } else {
            positions.insert(process.pid, merged.len());
            merged.push(process);
        }
    }
    merged
}

fn persistence_key(entry: &PersistenceEntry) -> String {
    format!("{}:{}:{}", entry.kind.as_str(), entry.location, entry.name).to_lowercase()
}

/// Persistencia por `tipo:ubicación:nombre` en minúsculas, igual que v1.
pub fn merge_persistence(
    base: Vec<PersistenceEntry>,
    extra: Vec<PersistenceEntry>,
) -> Vec<PersistenceEntry> {
    let mut merged: Vec<PersistenceEntry> = Vec::with_capacity(base.len() + extra.len());
    let mut positions = std::collections::HashMap::new();
    for entry in base {
        positions.insert(persistence_key(&entry), merged.len());
        merged.push(entry);
    }
    for entry in extra {
        let key = persistence_key(&entry);
        if let Some(&index) = positions.get(&key) {
            merged[index] = entry;
        } else {
            positions.insert(key, merged.len());
            merged.push(entry);
        }
    }
    merged
}

/// Cobertura por módulo: las entradas elevadas reemplazan a las estándar del
/// mismo módulo o se agregan al final.
pub fn merge_coverage(base: Vec<CoverageEntry>, extra: Vec<CoverageEntry>) -> Vec<CoverageEntry> {
    let mut merged = base;
    for entry in extra {
        if let Some(index) = merged
            .iter()
            .position(|candidate| candidate.module == entry.module)
        {
            merged[index] = entry;
        } else {
            merged.push(entry);
        }
    }
    merged
}

fn effective_timeout_ms(request: &ElevatedJobRequest) -> u64 {
    request
        .timeout_ms
        .unwrap_or(ELEVATED_JOB_TIMEOUT_MS)
        .clamp(1, ELEVATED_JOB_TIMEOUT_MS)
}

fn cancelled_message(cancel: Option<&CancelToken>) -> String {
    match cancel.and_then(CancelToken::reason) {
        Some(CancelReason::GlobalTimeout) => "Timeout interno de _elevated".to_string(),
        _ => "Operación cancelada".to_string(),
    }
}

fn cancelled_result(
    request: &ElevatedJobRequest,
    cancel: Option<&CancelToken>,
) -> ElevatedJobResult {
    ElevatedJobResult {
        version: ELEVATED_JOB_VERSION,
        scan_id: request.scan_id.clone(),
        ok: false,
        finished_at: iso_now_millis(),
        elevated: true,
        processes: Vec::new(),
        persistence: Vec::new(),
        coverage: Vec::new(),
        error: Some(cancelled_message(cancel)),
    }
}

struct TimeoutWatcher {
    done: Arc<AtomicBool>,
}

impl Drop for TimeoutWatcher {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
    }
}

fn spawn_timeout_watcher(
    timeout_ms: u64,
    external: Option<CancelToken>,
    timeout_token: CancelToken,
) -> (TimeoutWatcher, Arc<AtomicBool>) {
    let done = Arc::new(AtomicBool::new(false));
    let timed_out = Arc::new(AtomicBool::new(false));
    let thread_done = Arc::clone(&done);
    let thread_timed_out = Arc::clone(&timed_out);
    thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            if thread_done.load(Ordering::Acquire) {
                return;
            }
            if let Some(token) = &external
                && token.is_cancelled()
            {
                timeout_token.cancel(token.reason().unwrap_or(CancelReason::User));
                return;
            }
            if Instant::now() >= deadline {
                thread_timed_out.store(true, Ordering::Release);
                timeout_token.cancel(CancelReason::GlobalTimeout);
                return;
            }
            thread::sleep(Duration::from_millis(CANCEL_POLL_MS));
        }
    });
    (TimeoutWatcher { done }, timed_out)
}

fn collect_elevated<T, C: Collector<T>>(
    collector: &C,
    context: &CollectorContext<'_>,
    coverage: &mut Vec<CoverageEntry>,
) -> Vec<T> {
    let result = collector.collect(context);
    coverage.push(result.coverage);
    result.items
}

/// Ejecuta el trabajo elevado en modo headless (lógica fija, solo módulos
/// permitidos) y devuelve la salida que el binario debe escribir en `out.json`.
pub fn ejecutar_elevated_job_headless(
    request: &ElevatedJobRequest,
    runner: &dyn CommandRunner,
    host: &HostInfo,
    cancel: Option<CancelToken>,
) -> ElevatedJobResult {
    let errors = validate_elevated_job(request);
    if !errors.is_empty() {
        return ElevatedJobResult {
            version: ELEVATED_JOB_VERSION,
            scan_id: request.scan_id.clone(),
            ok: false,
            finished_at: iso_now_millis(),
            elevated: true,
            processes: Vec::new(),
            persistence: Vec::new(),
            coverage: Vec::new(),
            error: Some(format!("Job inválido: {}", errors.join("; "))),
        };
    }
    if cancel.as_ref().is_some_and(|token| token.is_cancelled()) {
        return cancelled_result(request, cancel.as_ref());
    }

    let timeout_ms = effective_timeout_ms(request);
    let timeout_token = CancelToken::new();
    let (watcher, timed_out) =
        spawn_timeout_watcher(timeout_ms, cancel.clone(), timeout_token.clone());
    let context = CollectorContext {
        runner,
        platform: host.platform.as_str(),
        host,
        known_processes: &[],
        known_persistence: &[],
        elevated: true,
        cancel: Some(timeout_token.clone()),
    };

    let mut coverage: Vec<CoverageEntry> = Vec::new();
    let mut processes: Vec<ProcessInfo> = Vec::new();
    if request.modules.contains(&ModuleId::Processes) && !timeout_token.is_cancelled() {
        processes = collect_elevated(&ProcessesCollector, &context, &mut coverage);
    }
    let mut persistence: Vec<PersistenceEntry> = Vec::new();
    if request.modules.contains(&ModuleId::Persistence) && !timeout_token.is_cancelled() {
        persistence = collect_elevated(&PersistenceCollector, &context, &mut coverage);
    }

    let aborted = timeout_token.is_cancelled();
    drop(watcher);
    let error = if timed_out.load(Ordering::Acquire) {
        Some(format!("Timeout interno de _elevated ({timeout_ms}ms)"))
    } else if aborted {
        Some(cancelled_message(cancel.as_ref()))
    } else {
        None
    };

    ElevatedJobResult {
        version: ELEVATED_JOB_VERSION,
        scan_id: request.scan_id.clone(),
        ok: !aborted,
        finished_at: iso_now_millis(),
        elevated: true,
        processes,
        persistence,
        coverage,
        error,
    }
}
