//! Orquestación de un escaneo de seguridad. Port de `src/security/engine.ts`
//! de v1: con un `ElevationProvider` inyectado ejecuta la elevación real del
//! Hito 3; sin proveedor mantiene la degradación explícita del Hito 2.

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
use crate::elevated_job::{
    ELEVATED_MODULES, ElevationProvider, create_elevated_job, merge_coverage, merge_persistence,
    merge_processes,
};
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
    pub elevation: Option<&'a dyn ElevationProvider>,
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
            elevation: None,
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

fn mark_elevation_not_applied(
    modules: &[ModuleId],
    reason: &str,
    coverage: &mut Vec<CoverageEntry>,
) {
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

fn apply_elevation(
    options: &EngineOptions<'_>,
    modules: &[ModuleId],
    scan_id: &str,
    processes: &mut Vec<ProcessInfo>,
    persistence: &mut Vec<PersistenceEntry>,
    elevation: &mut ElevationInfo,
    coverage: &mut Vec<CoverageEntry>,
) {
    if options.platform != "win32" {
        let reason = "Elevación solo disponible en Windows";
        elevation.used = false;
        elevation.reason = Some(reason.to_string());
        mark_elevation_not_applied(modules, reason, coverage);
        return;
    }

    let Some(provider) = options.elevation else {
        let reason = "Elevación UAC disponible en el Hito 3";
        elevation.used = false;
        elevation.reason = Some(reason.to_string());
        mark_elevation_not_applied(modules, reason, coverage);
        return;
    };

    let requested_modules: Vec<ModuleId> = ELEVATED_MODULES
        .into_iter()
        .filter(|module| modules.contains(module))
        .collect();
    if requested_modules.is_empty() {
        return;
    }

    let request = create_elevated_job(scan_id, requested_modules);
    match provider.elevate(&request, options.cancel.as_ref()) {
        Ok(payload) => {
            *processes = merge_processes(std::mem::take(processes), payload.processes);
            *persistence = merge_persistence(std::mem::take(persistence), payload.persistence);
            *coverage = merge_coverage(std::mem::take(coverage), payload.coverage);
            elevation.used = true;
            elevation.reason = None;
        }
        Err(error) => {
            elevation.used = false;
            let reason = error.to_string();
            elevation.reason = Some(reason.clone());
            mark_elevation_not_applied(modules, &reason, coverage);
        }
    }
}

pub fn run_scan(options: &EngineOptions<'_>) -> Result<ScanResult, ScanError> {
    let clock = options.clock;
    let started_at = now_ms(clock);
    let profile = options.profile;
    let modules = profile_modules(profile);
    let scan_id = options
        .scan_id
        .map(str::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let mut coverage: Vec<CoverageEntry> = Vec::new();
    let mut elevation = ElevationInfo {
        requested: options.elevate,
        used: false,
        reason: None,
    };

    check_cancelled(options.cancel.as_ref())?;

    let mut processes: Vec<ProcessInfo> = if modules.contains(&ModuleId::Processes) {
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

    let mut persistence: Vec<PersistenceEntry> = if modules.contains(&ModuleId::Persistence) {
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
        apply_elevation(
            options,
            modules,
            &scan_id,
            &mut processes,
            &mut persistence,
            &mut elevation,
            &mut coverage,
        );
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
