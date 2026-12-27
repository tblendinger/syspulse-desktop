use std::path::PathBuf;
use std::sync::Arc;

use syspulse_core::audit::{AuditSink, FileAuditSink};
use syspulse_core::config::{
    DEFAULT_METRICS_TTL_MS, EnvMap, load_audit_settings, load_metrics_ttl_ms,
    resolve_audit_log_path,
};
use syspulse_core::kill::{KillService, Platform};
use syspulse_core::metrics::MetricsCollector;
use syspulse_diagnostics::baseline_store::BaselineStore;
use syspulse_diagnostics::elevated_job::ElevationProvider;
use syspulse_diagnostics::process_lock::ProcessLockConfig;
use syspulse_diagnostics::report_store::ReportStore;
use syspulse_diagnostics::scan_manager::{
    ScanManager, ScanManagerOptions, engine_executor_with_elevation,
};
use syspulse_diagnostics::util::WarnCallback;
use syspulse_platform::{
    CommandRunner, SysinfoMetricsSource, SysinfoProcessControl, SystemCommandRunner,
    SystemPidLiveness, get_host_info,
};
use tauri::App;

use crate::elevated::WindowsElevationProvider;
use crate::paths;

/// Estado compartido por los comandos Tauri. Construido una vez en `setup`.
pub struct AppState {
    pub metrics: Arc<MetricsCollector>,
    pub kills: Arc<KillService>,
    pub reports: Arc<ReportStore>,
    pub baselines: Arc<BaselineStore>,
    pub scans: ScanManager,
    pub data_dir: PathBuf,
}

impl AppState {
    pub fn initialize(app: &App) -> Result<Self, Box<dyn std::error::Error>> {
        let env: EnvMap = std::env::vars().collect();

        let (data_dir, path_warning) = paths::data_dir(app.handle());
        if let Some(message) = path_warning {
            tracing::error!("{message}");
        }

        let mut warn = |message: &str| tracing::warn!("{message}");
        let audit_settings = load_audit_settings(&env, &mut warn);
        let audit_path = resolve_audit_log_path(&env, &data_dir);
        let audit: Arc<dyn AuditSink> = Arc::new(FileAuditSink::new(
            audit_path,
            audit_settings.max_bytes,
            audit_settings.max_files,
        ));

        let ttl_ms = match load_metrics_ttl_ms(&env) {
            Ok(value) => value,
            Err(error) => {
                tracing::error!(
                    variable = %error.variable,
                    error = %error.message,
                    "Configuración inválida; se usa el TTL por defecto"
                );
                DEFAULT_METRICS_TTL_MS
            }
        };

        let source = SysinfoMetricsSource::new()
            .map_err(|error| -> Box<dyn std::error::Error> { error.into() })?;
        let metrics = Arc::new(MetricsCollector::with_default_clock(
            Arc::new(source),
            ttl_ms,
        ));

        let control = Arc::new(
            SysinfoProcessControl::new()
                .map_err(|error| -> Box<dyn std::error::Error> { error.into() })?,
        );
        let kills = Arc::new(KillService::with_defaults(
            control,
            audit,
            Platform::current(),
        ));

        let security_warn: WarnCallback = Arc::new(|message| tracing::warn!("{message}"));
        let reports = Arc::new(ReportStore::new(
            data_dir.join("reports"),
            Arc::clone(&security_warn),
        ));
        let baselines = Arc::new(BaselineStore::new(
            data_dir.join("baselines"),
            Arc::clone(&security_warn),
        ));
        let host = get_host_info();
        let platform = host.platform.clone();
        let runner: Arc<dyn CommandRunner> = Arc::new(SystemCommandRunner::new());
        let elevation: Arc<dyn ElevationProvider> =
            Arc::new(WindowsElevationProvider::new(data_dir.clone()));
        let execute = engine_executor_with_elevation(runner, host, platform, elevation);
        let lock_config = ProcessLockConfig::new(Arc::new(SystemPidLiveness))
            .with_warn(Arc::clone(&security_warn));
        let scans = ScanManager::new(
            Arc::clone(&reports),
            Arc::clone(&baselines),
            ScanManagerOptions::new(execute)
                .with_warn(security_warn)
                .with_process_lock(data_dir.join("security.lock"), lock_config),
        );

        Ok(Self {
            metrics,
            kills,
            reports,
            baselines,
            scans,
            data_dir: data_dir.clone(),
        })
    }
}
