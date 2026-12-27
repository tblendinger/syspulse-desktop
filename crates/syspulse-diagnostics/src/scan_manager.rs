//! Gestor de trabajos de seguridad: single-flight en proceso, cancelación
//! cooperativa, timeout global y persistencia de baseline/reporte.
//!
//! Réplica de `src/security/scan-manager.ts` de v1: single-flight en proceso,
//! lock entre procesos (`security.lock`), cancelación cooperativa, timeout
//! global y persistencia de baseline/reporte.

use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::baseline::create_baseline;
use crate::baseline_store::{BaselineStore, BaselineStoreError};
use crate::engine::{EngineOptions, run_scan};
use crate::process_lock::{
    AcquireLockResult, LockMode, ProcessLock, ProcessLockConfig, ProcessLockMetadata,
    acquire_process_lock,
};
use crate::report_store::ReportStore;
use crate::runner::{CancelReason, CancelToken, CommandRunner};
use crate::types::{Baseline, HostInfo, Profile, ScanResult};
use crate::util::{WarnCallback, default_warn};

pub const QUICK_TIMEOUT_MS: u64 = 3 * 60_000;
pub const FULL_TIMEOUT_MS: u64 = 5 * 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecurityJobKind {
    Scan,
    Baseline,
}

impl SecurityJobKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            SecurityJobKind::Scan => "scan",
            SecurityJobKind::Baseline => "baseline",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecurityJobStatus {
    Running,
    Cancelling,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityJob {
    pub id: String,
    pub kind: SecurityJobKind,
    pub profile: Profile,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub status: SecurityJobStatus,
    pub error: Option<String>,
    pub report_id: Option<String>,
    pub baseline_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StartJobRequest {
    pub kind: SecurityJobKind,
    pub profile: Profile,
    pub baseline: Option<Baseline>,
    pub baseline_path: Option<String>,
    pub baseline_name: Option<String>,
    pub elevate: bool,
    pub overwrite: bool,
}

impl StartJobRequest {
    pub fn scan(profile: Profile) -> Self {
        Self {
            kind: SecurityJobKind::Scan,
            profile,
            baseline: None,
            baseline_path: None,
            baseline_name: None,
            elevate: false,
            overwrite: false,
        }
    }

    pub fn baseline(profile: Profile, name: impl Into<String>) -> Self {
        Self {
            kind: SecurityJobKind::Baseline,
            profile,
            baseline: None,
            baseline_path: None,
            baseline_name: Some(name.into()),
            elevate: false,
            overwrite: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartJobResult {
    Accepted(SecurityJob),
    Busy { running_id: String },
    BaselineExists { name: String },
}

impl StartJobResult {
    pub fn is_accepted(&self) -> bool {
        matches!(self, StartJobResult::Accepted(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanStatus {
    pub running: bool,
    pub job: Option<SecurityJob>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanTimeouts {
    pub quick_ms: u64,
    pub full_ms: u64,
}

impl Default for ScanTimeouts {
    fn default() -> Self {
        Self {
            quick_ms: QUICK_TIMEOUT_MS,
            full_ms: FULL_TIMEOUT_MS,
        }
    }
}

impl ScanTimeouts {
    pub const fn for_profile(self, profile: Profile) -> u64 {
        match profile {
            Profile::Quick => self.quick_ms,
            Profile::Full => self.full_ms,
        }
    }
}

/// Datos que el executor necesita para armar un `EngineOptions` o, en tests,
/// devolver un `ScanResult` fijo.
#[derive(Clone)]
pub struct ScanExecutionRequest {
    pub job_id: String,
    pub profile: Profile,
    pub baseline: Option<Baseline>,
    pub baseline_path: Option<String>,
    pub elevate: bool,
    pub cancel: CancelToken,
    pub now: Arc<dyn Fn() -> i64 + Send + Sync>,
}

pub type ScanExecutor =
    Arc<dyn Fn(ScanExecutionRequest) -> Result<ScanResult, String> + Send + Sync>;

fn build_engine_executor(
    runner: Arc<dyn CommandRunner>,
    host: HostInfo,
    platform: String,
    elevation: Option<Arc<dyn crate::elevated_job::ElevationProvider>>,
) -> ScanExecutor {
    Arc::new(move |request: ScanExecutionRequest| {
        let mut options = EngineOptions::new(runner.as_ref(), &host, &platform);
        options.profile = request.profile;
        options.baseline = request.baseline.as_ref();
        options.baseline_path = request.baseline_path.as_deref();
        options.scan_id = Some(request.job_id.as_str());
        options.elevate = request.elevate;
        options.elevation = elevation.as_deref();
        options.cancel = Some(request.cancel.clone());
        options.clock = Some(request.now.as_ref());
        run_scan(&options).map_err(|error| error.to_string())
    })
}

/// Ejecutor por defecto sobre `run_scan`: captura el runner y el host del
/// adaptador de plataforma y completa `EngineOptions` con cada solicitud.
pub fn engine_executor(
    runner: Arc<dyn CommandRunner>,
    host: HostInfo,
    platform: impl Into<String>,
) -> ScanExecutor {
    build_engine_executor(runner, host, platform.into(), None)
}

/// Variante de `engine_executor` con proveedor de elevación UAC inyectado
/// (el adaptador real vive en el shell Tauri).
pub fn engine_executor_with_elevation(
    runner: Arc<dyn CommandRunner>,
    host: HostInfo,
    platform: impl Into<String>,
    elevation: Arc<dyn crate::elevated_job::ElevationProvider>,
) -> ScanExecutor {
    build_engine_executor(runner, host, platform.into(), Some(elevation))
}

#[derive(Clone)]
pub struct ScanLockOptions {
    pub path: PathBuf,
    pub config: ProcessLockConfig,
}

pub struct ScanManagerOptions {
    pub execute: ScanExecutor,
    pub now: Arc<dyn Fn() -> i64 + Send + Sync>,
    pub timeouts: ScanTimeouts,
    pub warn: WarnCallback,
    pub lock: Option<ScanLockOptions>,
}

impl ScanManagerOptions {
    pub fn new(execute: ScanExecutor) -> Self {
        Self {
            execute,
            now: Arc::new(|| Utc::now().timestamp_millis()),
            timeouts: ScanTimeouts::default(),
            warn: default_warn(),
            lock: None,
        }
    }

    pub fn with_process_lock(
        mut self,
        path: impl Into<PathBuf>,
        config: ProcessLockConfig,
    ) -> Self {
        self.lock = Some(ScanLockOptions {
            path: path.into(),
            config,
        });
        self
    }

    pub fn with_now(mut self, now: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.now = now;
        self
    }

    pub fn with_timeouts(mut self, timeouts: ScanTimeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    pub fn with_warn(mut self, warn: WarnCallback) -> Self {
        self.warn = warn;
        self
    }
}

#[derive(Debug, Error)]
pub enum ScanManagerError {
    #[error(transparent)]
    BaselineStore(#[from] BaselineStoreError),
    #[error("Ya hay otro proceso ejecutando un trabajo de seguridad")]
    Locked { holder: Option<ProcessLockMetadata> },
    #[error("No se pudo adquirir el lock entre procesos: {0}")]
    Lock(String),
}

struct ActiveJob {
    job: SecurityJob,
    cancel: CancelToken,
    abort_message: Option<String>,
}

#[derive(Default)]
struct ManagerState {
    active: Option<ActiveJob>,
    last_job: Option<SecurityJob>,
}

enum JobOutcome {
    Completed { report_id: String },
    Failed(String),
    Cancelled,
}

#[derive(Clone)]
pub struct ScanManager {
    report_store: Arc<ReportStore>,
    baseline_store: Arc<BaselineStore>,
    execute: ScanExecutor,
    now: Arc<dyn Fn() -> i64 + Send + Sync>,
    timeouts: ScanTimeouts,
    warn: WarnCallback,
    lock: Option<ScanLockOptions>,
    state: Arc<Mutex<ManagerState>>,
}

impl ScanManager {
    pub fn new(
        report_store: impl Into<Arc<ReportStore>>,
        baseline_store: impl Into<Arc<BaselineStore>>,
        options: ScanManagerOptions,
    ) -> Self {
        Self {
            report_store: report_store.into(),
            baseline_store: baseline_store.into(),
            execute: options.execute,
            now: options.now,
            timeouts: options.timeouts,
            warn: options.warn,
            lock: options.lock,
            state: Arc::new(Mutex::new(ManagerState::default())),
        }
    }

    pub fn get_status(&self) -> ScanStatus {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let running = state.active.is_some();
        let job = state
            .active
            .as_ref()
            .map(|active| active.job.clone())
            .or_else(|| state.last_job.clone());
        ScanStatus { running, job }
    }

    /// Pasa el job a `cancelling` y aborta los subprocesos; el paso a
    /// `cancelled` ocurre recién cuando el executor termina.
    pub fn cancel(&self) -> Option<SecurityJob> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let active = state.active.as_mut()?;
        if active.job.status == SecurityJobStatus::Cancelling {
            return Some(active.job.clone());
        }
        if active.job.status != SecurityJobStatus::Running {
            return None;
        }

        active.job.status = SecurityJobStatus::Cancelling;
        active.job.error = Some("Cancelación solicitada por el usuario".to_string());
        active.abort_message = Some("Cancelado por el usuario".to_string());
        active.cancel.cancel(CancelReason::User);
        Some(active.job.clone())
    }

    pub fn start(&self, request: StartJobRequest) -> Result<StartJobResult, ScanManagerError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(active) = state.active.as_ref() {
            return Ok(StartJobResult::Busy {
                running_id: active.job.id.clone(),
            });
        }

        if request.kind == SecurityJobKind::Baseline
            && let Some(name) = request.baseline_name.as_deref()
            && !request.overwrite
            && self.baseline_store.exists(name)?
        {
            return Ok(StartJobResult::BaselineExists {
                name: name.to_string(),
            });
        }

        let lock = match &self.lock {
            Some(lock_options) => {
                let mode = match request.kind {
                    SecurityJobKind::Scan => LockMode::Scan,
                    SecurityJobKind::Baseline => LockMode::Baseline,
                };
                match acquire_process_lock(
                    &lock_options.path,
                    mode,
                    request.kind.as_str(),
                    &lock_options.config,
                ) {
                    AcquireLockResult::Acquired(lock) => Some(lock),
                    AcquireLockResult::Busy { holder } => {
                        return Err(ScanManagerError::Locked { holder });
                    }
                    AcquireLockResult::Error(message) => {
                        return Err(ScanManagerError::Lock(message));
                    }
                }
            }
            None => None,
        };

        let job = SecurityJob {
            id: Uuid::new_v4().to_string(),
            kind: request.kind,
            profile: request.profile,
            started_at: format_timestamp_ms((self.now)()),
            finished_at: None,
            status: SecurityJobStatus::Running,
            error: None,
            report_id: None,
            baseline_name: request.baseline_name.clone(),
        };

        let cancel = CancelToken::new();
        let timeout_ms = self.timeouts.for_profile(request.profile);
        let finished = Arc::new((Mutex::new(false), Condvar::new()));

        state.active = Some(ActiveJob {
            job: job.clone(),
            cancel: cancel.clone(),
            abort_message: None,
        });
        state.last_job = Some(job.clone());
        drop(state);

        let job_id = job.id.clone();
        {
            let timeout_state = Arc::clone(&self.state);
            let timeout_job_id = job_id.clone();
            let timeout_warn = Arc::clone(&self.warn);
            let finished = Arc::clone(&finished);
            thread::spawn(move || {
                let (lock, cvar) = &*finished;
                let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let (guard, _) = cvar
                    .wait_timeout_while(guard, Duration::from_millis(timeout_ms), |done| !*done)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if *guard {
                    return;
                }
                drop(guard);

                let message = format!(
                    "Timeout global de seguridad ({})",
                    format_timeout(timeout_ms)
                );
                let fired = {
                    let mut state = timeout_state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if let Some(active) = state.active.as_mut()
                        && active.job.id == timeout_job_id
                        && active.job.status == SecurityJobStatus::Running
                    {
                        active.abort_message = Some(message);
                        active.cancel.cancel(CancelReason::GlobalTimeout);
                        true
                    } else {
                        false
                    }
                };
                if fired {
                    timeout_warn.as_ref()(&format!(
                        "Job {timeout_job_id} excedió el timeout; abortando subprocesos ({timeout_ms} ms)"
                    ));
                }
            });
        }

        {
            let worker = self.clone();
            let worker_job_id = job_id;
            let worker_cancel = cancel;
            let worker_finished = Arc::clone(&finished);
            thread::spawn(move || {
                worker.run_job(request, worker_job_id, worker_cancel, worker_finished, lock);
            });
        }

        Ok(StartJobResult::Accepted(job))
    }

    fn run_job(
        &self,
        request: StartJobRequest,
        job_id: String,
        cancel: CancelToken,
        finished: Arc<(Mutex<bool>, Condvar)>,
        _lock: Option<ProcessLock>,
    ) {
        let execution = ScanExecutionRequest {
            job_id: job_id.clone(),
            profile: request.profile,
            baseline: request.baseline.clone(),
            baseline_path: request.baseline_path.clone(),
            elevate: request.elevate,
            cancel: cancel.clone(),
            now: Arc::clone(&self.now),
        };
        let result = (self.execute)(execution);

        let early: Option<JobOutcome> = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match state
                .active
                .as_mut()
                .filter(|active| active.job.id == job_id)
            {
                Some(active)
                    if matches!(
                        active.job.status,
                        SecurityJobStatus::Cancelling | SecurityJobStatus::Cancelled
                    ) =>
                {
                    Some(JobOutcome::Cancelled)
                }
                Some(active) if active.cancel.is_cancelled() => {
                    let message = active
                        .abort_message
                        .clone()
                        .unwrap_or_else(|| default_abort_message(active.cancel.reason()));
                    Some(JobOutcome::Failed(message))
                }
                Some(_) => None,
                None => Some(JobOutcome::Cancelled),
            }
        };

        let outcome = match early {
            Some(outcome) => outcome,
            None => match result {
                Ok(scan_result) => match self.persist(&request, &scan_result) {
                    Ok(report_id) => JobOutcome::Completed { report_id },
                    Err(message) => JobOutcome::Failed(message),
                },
                Err(message) => JobOutcome::Failed(message),
            },
        };

        self.finalize_job(&job_id, outcome, &finished);
    }

    fn persist(
        &self,
        request: &StartJobRequest,
        scan_result: &ScanResult,
    ) -> Result<String, String> {
        if request.kind == SecurityJobKind::Baseline
            && let Some(name) = request.baseline_name.as_deref()
        {
            let baseline = create_baseline(scan_result);
            self.baseline_store
                .save(name, &baseline)
                .map_err(|error| error_message(&error))?;
        }
        let summary = self
            .report_store
            .save(&scan_result.report)
            .map_err(|error| error_message(&error))?;
        Ok(summary.id)
    }

    fn finalize_job(
        &self,
        job_id: &str,
        outcome: JobOutcome,
        finished: &Arc<(Mutex<bool>, Condvar)>,
    ) {
        let finished_at = format_timestamp_ms((self.now)());
        let mut failure_message: Option<String> = None;
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(active) = state
                .active
                .as_mut()
                .filter(|active| active.job.id == job_id)
            {
                if active.job.status == SecurityJobStatus::Cancelling
                    || active.job.status == SecurityJobStatus::Cancelled
                    || matches!(outcome, JobOutcome::Cancelled)
                {
                    active.job.status = SecurityJobStatus::Cancelled;
                    active.job.error = Some("Cancelado por el usuario".to_string());
                } else {
                    match outcome {
                        JobOutcome::Completed { report_id } => {
                            active.job.status = SecurityJobStatus::Completed;
                            active.job.report_id = Some(report_id);
                        }
                        JobOutcome::Failed(message) => {
                            active.job.status = SecurityJobStatus::Failed;
                            active.job.error = Some(message.clone());
                            failure_message = Some(format!(
                                "Trabajo de seguridad falló ({}): {message}",
                                active.job.id
                            ));
                        }
                        JobOutcome::Cancelled => {}
                    }
                }
                active.job.finished_at = Some(finished_at);
                let done = active.job.clone();
                state.active = None;
                state.last_job = Some(done);
            }
        }

        {
            let (lock, cvar) = &**finished;
            let mut done = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            *done = true;
            cvar.notify_all();
        }

        if let Some(message) = failure_message {
            self.warn.as_ref()(&message);
        }
    }
}

fn format_timestamp_ms(value: i64) -> String {
    chrono::DateTime::<Utc>::from_timestamp_millis(value)
        .unwrap_or_else(Utc::now)
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn format_timeout(ms: u64) -> String {
    if ms >= 1000 {
        format!("{}s", (ms as f64 / 1000.0).round() as u64)
    } else {
        format!("{ms}ms")
    }
}

fn default_abort_message(reason: Option<CancelReason>) -> String {
    match reason {
        Some(CancelReason::GlobalTimeout) => "Timeout global de seguridad".to_string(),
        _ => "Cancelado por el usuario".to_string(),
    }
}

fn error_message(error: &dyn std::error::Error) -> String {
    error.to_string()
}
