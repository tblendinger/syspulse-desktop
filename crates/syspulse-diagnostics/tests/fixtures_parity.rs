//! Paridad de las 11 fixtures de v1: se leen desde `tests/fixtures/` y se
//! procesan con los colectores, normalizadores y baseline reales del crate.

use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};

use syspulse_diagnostics::baseline::{load_baseline, migrate_baseline, validate_baseline};
use syspulse_diagnostics::collectors::Collector;
use syspulse_diagnostics::collectors::integrity::IntegrityCollector;
use syspulse_diagnostics::collectors::network::NetworkCollector;
use syspulse_diagnostics::collectors::persistence::{PersistenceCollector, parse_persistence};
use syspulse_diagnostics::collectors::processes::{ProcessesCollector, parse_cim_processes};
use syspulse_diagnostics::collectors::surface::SurfaceCollector;
use syspulse_diagnostics::normalize::{
    normalize_integrity_entries_with, normalize_persistence_entries, normalize_ports,
    normalize_processes_with, normalize_surface_entries,
};
use syspulse_diagnostics::paths::PathResolver;
use syspulse_diagnostics::runner::CommandRunner;
use syspulse_diagnostics::types::{
    CollectorContext, CommandOptions, CommandResult, CoverageStatus, HostInfo, ModuleId,
    PersistenceEntry, PrivilegeLevel, ProcessInfo, Profile,
};

const FIXTURES: [&str; 11] = [
    "processes.json",
    "process-load.json",
    "tasklist.csv",
    "tcp.json",
    "udp.json",
    "netstat.txt",
    "persistence.json",
    "persistence-elevated.json",
    "integrity.json",
    "surface.json",
    "baseline-v1.json",
];

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
}

fn fixture(name: &str) -> String {
    let path = fixtures_dir().join(name);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("no se pudo leer {path:?}: {error}"))
}

fn identity(value: &str) -> String {
    value.to_string()
}

fn resolve() -> &'static PathResolver {
    &identity
}

fn host() -> HostInfo {
    HostInfo {
        name: "TEST".to_string(),
        user: "tester".to_string(),
        domain: Some("TEST".to_string()),
        platform: "win32".to_string(),
        release: "10.0.26100".to_string(),
    }
}

struct FixtureResponse {
    script_fragment: Option<&'static str>,
    file: Option<&'static str>,
    fixture: &'static str,
}

struct FixtureRunner {
    responses: Vec<FixtureResponse>,
}

impl FixtureRunner {
    fn new(responses: Vec<FixtureResponse>) -> Self {
        Self { responses }
    }

    fn script(fragment: &'static str, fixture: &'static str) -> FixtureResponse {
        FixtureResponse {
            script_fragment: Some(fragment),
            file: None,
            fixture,
        }
    }

    fn file(file: &'static str, fixture: &'static str) -> FixtureResponse {
        FixtureResponse {
            script_fragment: None,
            file: Some(file),
            fixture,
        }
    }
}

impl CommandRunner for FixtureRunner {
    fn run(&self, file: &str, args: &[String], _options: &CommandOptions) -> CommandResult {
        for response in &self.responses {
            let matched = match (response.script_fragment, response.file) {
                (Some(fragment), _) => args.iter().any(|arg| arg.contains(fragment)),
                (None, Some(expected)) => file == expected,
                (None, None) => false,
            };
            if matched {
                return CommandResult::success(fixture(response.fixture));
            }
        }
        CommandResult::failure(format!("sin fixture para {file}"))
    }
}

fn context<'a>(
    runner: &'a FixtureRunner,
    host: &'a HostInfo,
    known_processes: &'a [ProcessInfo],
    known_persistence: &'a [PersistenceEntry],
    elevated: bool,
) -> CollectorContext<'a> {
    CollectorContext {
        runner,
        platform: "win32",
        host,
        known_processes,
        known_persistence,
        elevated,
        cancel: None,
    }
}

#[test]
fn las_once_fixtures_estan_presentes() {
    for name in FIXTURES {
        let path = fixtures_dir().join(name);
        assert!(path.is_file(), "falta la fixture {name} en {path:?}");
    }
}

#[test]
fn fixtures_de_procesos_parsean_y_normalizan() {
    let host = host();
    let runner = FixtureRunner::new(vec![
        FixtureRunner::script("Win32_Process", "processes.json"),
        FixtureRunner::script("Get-Process", "process-load.json"),
    ]);
    let result = ProcessesCollector.collect(&context(&runner, &host, &[], &[], false));

    assert_eq!(result.items.len(), 3);
    let chrome = result
        .items
        .iter()
        .find(|process| process.pid == 200)
        .expect("chrome.exe");
    assert_eq!(chrome.cpu_seconds, Some(300.0));
    assert_eq!(chrome.working_set_bytes, Some(524_288_000));
    assert_eq!(chrome.parent_name.as_deref(), Some("svchost.exe"));

    let helper = result
        .items
        .iter()
        .find(|process| process.pid == 300)
        .expect("helper.exe");
    assert_eq!(helper.path, None);
    assert_eq!(helper.cpu_seconds, None);
    assert_eq!(result.coverage.status, CoverageStatus::Partial);

    let normalized = normalize_processes_with(&result.items, resolve());
    assert_eq!(normalized.len(), 3);
    assert!(
        normalized
            .iter()
            .any(|process| process.key.ends_with("svchost.exe"))
    );
    assert!(normalized.iter().any(|process| process.key == "helper.exe"));

    let tasklist_runner = FixtureRunner::new(vec![FixtureRunner::file("tasklist", "tasklist.csv")]);
    let fallback = ProcessesCollector.collect(&context(&tasklist_runner, &host, &[], &[], false));
    assert_eq!(fallback.items.len(), 2);
    assert_eq!(fallback.items[0].name, "svchost.exe");
    assert_eq!(fallback.items[0].pid, 100);
    assert_eq!(fallback.coverage.status, CoverageStatus::Partial);
    assert_eq!(
        normalize_processes_with(&fallback.items, resolve()).len(),
        2
    );
}

#[test]
fn fixtures_de_red_parsean_y_normalizan() {
    let host = host();
    let known = parse_cim_processes(&fixture("processes.json")).expect("procesos fixture");
    let runner = FixtureRunner::new(vec![
        FixtureRunner::script("Get-NetTCPConnection", "tcp.json"),
        FixtureRunner::script("Get-NetUDPEndpoint", "udp.json"),
    ]);
    let result = NetworkCollector.collect(&context(&runner, &host, &known, &[], false));

    assert_eq!(result.items.len(), 3);
    assert_eq!(result.coverage.status, CoverageStatus::Complete);
    assert!(
        result
            .items
            .iter()
            .any(|port| { port.port == 3389 && port.process.as_deref() == Some("svchost.exe") })
    );
    assert!(result.items.iter().any(|port| port.port == 5353));
    let normalized = normalize_ports(&result.items);
    assert_eq!(normalized.len(), 3);
    assert!(normalized.iter().any(|port| port.key == "tcp:0.0.0.0:3389"));

    let fallback_runner = FixtureRunner::new(vec![FixtureRunner::file("netstat", "netstat.txt")]);
    let fallback = NetworkCollector.collect(&context(&fallback_runner, &host, &known, &[], false));
    assert_eq!(fallback.items.len(), 3);
    assert_eq!(fallback.coverage.status, CoverageStatus::Partial);
    let normalized_fallback = normalize_ports(&fallback.items);
    assert_eq!(normalized_fallback.len(), 3);
    assert!(
        normalized_fallback
            .iter()
            .any(|port| port.key == "tcp:0.0.0.0:445")
    );
}

#[test]
fn fixtures_de_persistencia_parsean_y_normalizan() {
    let host = host();
    let runner = FixtureRunner::new(vec![FixtureRunner::script(
        "Get-ScheduledTask",
        "persistence.json",
    )]);
    let result = PersistenceCollector.collect(&context(&runner, &host, &[], &[], false));

    assert_eq!(result.items.len(), 4);
    assert_eq!(result.coverage.status, CoverageStatus::Partial);
    let normalized = normalize_persistence_entries(&result.items);
    assert_eq!(normalized.len(), 4);
    assert!(normalized.iter().any(|entry| {
        entry.key == r"registry-run:hkcu:\software\microsoft\windows\currentversion\run:onedrive"
    }));
    assert!(normalized.iter().any(|entry| {
        entry.kind == syspulse_diagnostics::types::PersistenceType::ScheduledTask
            && entry.name == "DisabledTask"
            && !entry.enabled
    }));

    let elevated_runner = FixtureRunner::new(vec![FixtureRunner::script(
        "Get-ScheduledTask",
        "persistence-elevated.json",
    )]);
    let elevated = PersistenceCollector.collect(&context(&elevated_runner, &host, &[], &[], true));
    assert_eq!(elevated.items.len(), 3);
    assert_eq!(elevated.coverage.status, CoverageStatus::Complete);
    let normalized_elevated = normalize_persistence_entries(&elevated.items);
    assert_eq!(normalized_elevated.len(), 3);
    assert!(normalized_elevated.iter().any(|entry| {
        entry.kind == syspulse_diagnostics::types::PersistenceType::Service
            && entry.name == "MySQL Server"
    }));
}

#[test]
fn fixtures_de_integridad_y_superficie_parsean_y_normalizan() {
    let host = host();
    let processes = parse_cim_processes(&fixture("processes.json")).expect("procesos fixture");
    let persistence = parse_persistence(&fixture("persistence.json"))
        .expect("persistencia fixture")
        .entries;

    let integrity_runner = FixtureRunner::new(vec![FixtureRunner::script(
        "Get-FileHash",
        "integrity.json",
    )]);
    let integrity = IntegrityCollector.collect(&context(
        &integrity_runner,
        &host,
        &processes,
        &persistence,
        false,
    ));
    assert_eq!(integrity.items.len(), 6);
    assert_eq!(integrity.coverage.status, CoverageStatus::Partial);
    let svchost = integrity
        .items
        .iter()
        .find(|entry| entry.path.ends_with("svchost.exe"))
        .expect("svchost.exe");
    assert!(svchost.exists);
    assert_eq!(
        svchost.sha256.as_deref(),
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
    let normalized_integrity = normalize_integrity_entries_with(&integrity.items, resolve());
    assert_eq!(normalized_integrity.len(), 6);

    let surface_runner = FixtureRunner::new(vec![FixtureRunner::script(
        "Get-NetFirewallProfile",
        "surface.json",
    )]);
    let surface = SurfaceCollector.collect(&context(
        &surface_runner,
        &host,
        &processes,
        &persistence,
        false,
    ));
    assert_eq!(surface.items.len(), 8);
    assert_eq!(surface.coverage.status, CoverageStatus::Partial);
    assert!(
        surface
            .coverage
            .details
            .iter()
            .any(|detail| detail.contains("Access is denied"))
    );
    let normalized_surface = normalize_surface_entries(&surface.items);
    assert_eq!(normalized_surface.len(), 8);
    assert_eq!(normalized_surface[0].key(), "defender");
    assert!(
        normalized_surface
            .iter()
            .any(|entry| entry.key() == "software:hklm:google chrome")
    );
}

#[test]
fn fixture_baseline_v1_migra_y_carga() {
    let path = fixtures_dir().join("baseline-v1.json");
    let text = fs::read_to_string(&path).expect("baseline-v1.json");
    let raw: Value = serde_json::from_str(&text).expect("json baseline v1");

    let migrated = migrate_baseline(&raw);
    assert!(validate_baseline(&migrated).is_empty());
    assert_eq!(migrated["schemaVersion"], json!(2));
    assert_eq!(
        migrated["modules"],
        json!(["processes", "network", "persistence"])
    );
    assert_eq!(migrated["privilege"], json!("standard"));
    assert_eq!(migrated["integrity"], json!([]));
    assert_eq!(migrated["surface"], json!([]));

    let baseline = load_baseline(&path).expect("baseline v1 migrado");
    assert_eq!(baseline.schema_version, 2);
    assert_eq!(baseline.created_at, "2026-12-01T00:00:00.000Z");
    assert_eq!(baseline.host.name, "TEST");
    assert_eq!(baseline.host.user, "tester");
    assert_eq!(baseline.profile, Profile::Full);
    assert_eq!(
        baseline.modules,
        vec![
            ModuleId::Processes,
            ModuleId::Network,
            ModuleId::Persistence
        ]
    );
    assert_eq!(baseline.privilege, PrivilegeLevel::Standard);
    assert!(baseline.processes.is_empty());
    assert!(baseline.listening.is_empty());
    assert!(baseline.persistence.is_empty());
    assert!(baseline.integrity.is_empty());
    assert!(baseline.surface.is_empty());
}
