use std::sync::Arc;

use syspulse_core::audit::{AuditSink, FileAuditSink};
use syspulse_core::config::{
    DEFAULT_METRICS_TTL_MS, EnvMap, load_audit_settings, load_metrics_ttl_ms,
    resolve_audit_log_path,
};
use syspulse_core::kill::{KillService, Platform};
use syspulse_core::metrics::MetricsCollector;
use syspulse_platform::{SysinfoMetricsSource, SysinfoProcessControl};
use tauri::App;

use crate::paths;

/// Estado compartido por los comandos Tauri. Construido una vez en `setup`.
pub struct AppState {
    pub metrics: Arc<MetricsCollector>,
    pub kills: Arc<KillService>,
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

        Ok(Self { metrics, kills })
    }
}
