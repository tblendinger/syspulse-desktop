//! Orquestación de un escaneo de seguridad. Port de `src/security/engine.ts`
//! de v1 adaptado al Hito 2: la elevación UAC real se implementa en el Hito 3,
//! por lo que `elevate = true` degrada explícitamente sin bloquear el escaneo.

use chrono::{SecondsFormat, Utc};
use thiserror::Error;
use uuid::Uuid;

use crate::collectors::Collector;
use crate::collectors::integrity::IntegrityCollector;
use crate::collectors::network::NetworkCollector;
use crate::collectors::persistence::PersistenceCollector;
use crate::collectors::processes::ProcessesCollector;
use crate::collectors::surface::SurfaceCollector;
use crate::coverage::partial_coverage;
use crate::diff::compare_baseline;
use crate::normalize::{
    normalize_integrity_entries, normalize_persistence_entries, normalize_ports,
    normalize_processes, normalize_surface_entries,
};
use crate::profiles::profile_modules;
use crate::rules::evaluate_rules;
use crate::runner::{CancelReason, CancelToken, CommandRunner};
use crate::schema::severity_rank;
use crate::types::{
    Baseline, CollectorContext, CoverageEntry, DiffResult, ElevationInfo, Finding, HostInfo,
    IntegrityEntry, ListeningPort, ModuleId, PersistenceEntry, PrivilegeLevel, ProcessInfo,
    Profile, RuleContext, ScanReport, ScanResult, ScanSnapshot, SurfaceEntry,
};

/// Módulos que en v1 requieren elevación para ampliar su cobertura.
const ELEVATED_MODULES: [ModuleId; 2] = [ModuleId::Processes, ModuleId::Persistence];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ScanError {
    #[error("Operación cancelada")]
    Cancelled,
    #[error("Timeout global de seguridad")]
    Timeout,
}

/// Opciones del motor. `clock` devuelve milisegundos UTC desde el epoch y
/// permite fijar `timestamp`, `durationMs` y `RuleContext.now_ms` en tests.
pub struct EngineOptions<'a> {
    pub profile: Profile,
    pub runner: &'a dyn CommandRunner,
    pub platform: &'a str,
    pub host: &'a HostInfo,
    pub baseline: Option<&'a Baseline>,
    pub baseline_path: Option<&'a str>,
    pub clock: Option<&'a dyn Fn() -> i64>,
    pub scan_id: Option<&'a str>,
    pub elevate: bool,
    pub cancel: Option<CancelToken>,
}

impl<'a> EngineOptions<'a> {
    pub fn new(runner: &'a dyn CommandRunner, host: &'a HostInfo, platform: &'a str) -> Self {
        Self {
            profile: Profile::Full,
            runner,
            platform,
            host,
            baseline: None,
            baseline_path: None,
            clock: None,
            scan_id: None,
            elevate: false,
            cancel: None,
        }
    }
}

fn now_ms(clock: Option<&dyn Fn() -> i64>) -> i64 {
    clock
        .map(|read| read())
        .unwrap_or_else(|| Utc::now().timestamp_millis())
}

fn format_timestamp_millis(value: i64) -> String {
    chrono::DateTime::<Utc>::from_timestamp_millis(value)
        .unwrap_or_else(Utc::now)
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Comprueba la cancelación y propaga el motivo sin ejecutar fallbacks.
fn check_cancelled(cancel: Option<&CancelToken>) -> Result<(), ScanError> {
    let Some(token) = cancel else {
        return Ok(());
    };
    if !token.is_cancelled() {
        return Ok(());
    }
    match token.reason() {
        Some(CancelReason::GlobalTimeout) => Err(ScanError::Timeout),
        _ => Err(ScanError::Cancelled),
    }
}

fn run_collector<T, C: Collector<T>>(
    collector: &C,
    context: &CollectorContext<'_>,
    coverage: &mut Vec<CoverageEntry>,
) -> Vec<T> {
    let result = collector.collect(context);
    coverage.push(result.coverage);
    result.items
}

fn apply_degraded_elevation(
    platform: &str,
    modules: &[ModuleId],
    elevation: &mut ElevationInfo,
    coverage: &mut Vec<CoverageEntry>,
) {
    let reason = if platform != "win32" {
        "Elevación solo disponible en Windows"
    } else {
        "Elevación UAC disponible en el Hito 3"
    };
    elevation.used = false;
    elevation.reason = Some(reason.to_string());

    for module in ELEVATED_MODULES {
        if !modules.contains(&module) {
            continue;
        }
        let detail = format!("Elevación no aplicada: {reason}");
        if let Some(entry) = coverage.iter_mut().find(|entry| entry.module == module) {
            entry.details.push(detail);
        } else {
            coverage.push(partial_coverage(
                module,
                "Elevación no aplicada",
                vec![reason.to_string()],
            ));
        }
    }
}

pub fn run_scan(options: &EngineOptions<'_>) -> Result<ScanResult, ScanError> {
    let clock = options.clock;
    let started_at = now_ms(clock);
    let profile = options.profile;
    let modules = profile_modules(profile);

    let mut coverage: Vec<CoverageEntry> = Vec::new();
    let mut elevation = ElevationInfo {
        requested: options.elevate,
        used: false,
        reason: None,
    };

    check_cancelled(options.cancel.as_ref())?;

    let processes: Vec<ProcessInfo> = if modules.contains(&ModuleId::Processes) {
        let context = CollectorContext {
            runner: options.runner,
            platform: options.platform,
            host: options.host,
            known_processes: &[],
            known_persistence: &[],
            elevated: false,
            cancel: options.cancel.clone(),
        };
        run_collector(&ProcessesCollector, &context, &mut coverage)
    } else {
        Vec::new()
    };
    check_cancelled(options.cancel.as_ref())?;

    let listening: Vec<ListeningPort> = if modules.contains(&ModuleId::Network) {
        let context = CollectorContext {
            runner: options.runner,
            platform: options.platform,
            host: options.host,
            known_processes: &processes,
            known_persistence: &[],
            elevated: false,
            cancel: options.cancel.clone(),
        };
        run_collector(&NetworkCollector, &context, &mut coverage)
    } else {
        Vec::new()
    };
    check_cancelled(options.cancel.as_ref())?;

    let persistence: Vec<PersistenceEntry> = if modules.contains(&ModuleId::Persistence) {
        let context = CollectorContext {
            runner: options.runner,
            platform: options.platform,
            host: options.host,
            known_processes: &[],
            known_persistence: &[],
            elevated: false,
            cancel: options.cancel.clone(),
        };
        run_collector(&PersistenceCollector, &context, &mut coverage)
    } else {
        Vec::new()
    };
    check_cancelled(options.cancel.as_ref())?;

    if elevation.requested {
        apply_degraded_elevation(options.platform, modules, &mut elevation, &mut coverage);
    }

    check_cancelled(options.cancel.as_ref())?;
    let integrity: Vec<IntegrityEntry> = if modules.contains(&ModuleId::Integrity) {
        let context = CollectorContext {
            runner: options.runner,
            platform: options.platform,
            host: options.host,
            known_processes: &processes,
            known_persistence: &persistence,
            elevated: false,
            cancel: options.cancel.clone(),
        };
        run_collector(&IntegrityCollector, &context, &mut coverage)
    } else {
        Vec::new()
    };
    check_cancelled(options.cancel.as_ref())?;

    let surface: Vec<SurfaceEntry> = if modules.contains(&ModuleId::Surface) {
        let context = CollectorContext {
            runner: options.runner,
            platform: options.platform,
            host: options.host,
            known_processes: &[],
            known_persistence: &[],
            elevated: false,
            cancel: options.cancel.clone(),
        };
        run_collector(&SurfaceCollector, &context, &mut coverage)
    } else {
        Vec::new()
    };
    check_cancelled(options.cancel.as_ref())?;

    let snapshot = ScanSnapshot {
        processes: normalize_processes(&processes),
        listening: normalize_ports(&listening),
        persistence: normalize_persistence_entries(&persistence),
        integrity: normalize_integrity_entries(&integrity),
        surface: normalize_surface_entries(&surface),
    };

    let diff: Option<DiffResult> = options.baseline.map(|baseline| {
        compare_baseline(
            baseline,
            &snapshot,
            options.baseline_path.unwrap_or("baseline.json"),
            profile,
            if elevation.used {
                PrivilegeLevel::Elevated
            } else {
                PrivilegeLevel::Standard
            },
        )
    });

    let finished_at = now_ms(clock);
    let rule_context = RuleContext {
        host: options.host,
        processes: &processes,
        listening: &listening,
        persistence: &persistence,
        integrity: &integrity,
        surface: &surface,
        baseline: options.baseline,
        diff: diff.as_ref(),
        now_ms: finished_at,
    };
    let mut findings: Vec<Finding> = evaluate_rules(&rule_context);
    findings.sort_by_key(|finding| severity_rank(finding.severity));

    let scan_id = options
        .scan_id
        .map(str::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let duration_ms = finished_at.saturating_sub(started_at).max(0) as u64;

    let report = ScanReport {
        schema_version: 1,
        scan_id,
        timestamp: format_timestamp_millis(finished_at),
        host: options.host.clone(),
        profile,
        elevation,
        duration_ms,
        coverage,
        findings,
        diff,
    };

    Ok(ScanResult { report, snapshot })
}
