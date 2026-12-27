use std::sync::Mutex;

use syspulse_diagnostics::collectors::integrity::{
    IntegrityCollector, build_integrity_targets, parse_integrity_output,
};
use syspulse_diagnostics::collectors::network::{
    NetworkCollector, parse_netstat, parse_socket_json,
};
use syspulse_diagnostics::collectors::persistence::{PersistenceCollector, parse_persistence};
use syspulse_diagnostics::collectors::processes::{
    ProcessesCollector, parse_cim_processes, parse_process_load, parse_tasklist,
};
use syspulse_diagnostics::collectors::surface::{
    SurfaceCollector, parse_surface, parse_surface_errors,
};
use syspulse_diagnostics::collectors::{Collector, run_powershell};
use syspulse_diagnostics::runner::{CancelReason, CancelToken, CommandRunner};
use syspulse_diagnostics::types::{
    CollectorContext, CollectorResult, CommandOptions, CommandResult, CoverageStatus, HostInfo,
    PersistenceEntry, PersistenceType, ProcessInfo, Protocol, SurfaceEntry,
};

const PROCESSES: &str = include_str!("../../../tests/fixtures/processes.json");
const PROCESS_LOAD: &str = include_str!("../../../tests/fixtures/process-load.json");
const TASKLIST: &str = include_str!("../../../tests/fixtures/tasklist.csv");
const TCP: &str = include_str!("../../../tests/fixtures/tcp.json");
const UDP: &str = include_str!("../../../tests/fixtures/udp.json");
const NETSTAT: &str = include_str!("../../../tests/fixtures/netstat.txt");
const PERSISTENCE: &str = include_str!("../../../tests/fixtures/persistence.json");
const PERSISTENCE_ELEVATED: &str =
    include_str!("../../../tests/fixtures/persistence-elevated.json");
const INTEGRITY: &str = include_str!("../../../tests/fixtures/integrity.json");
const SURFACE: &str = include_str!("../../../tests/fixtures/surface.json");

#[derive(Clone)]
enum Matcher {
    Script(&'static str),
    File(&'static str),
}

#[derive(Clone)]
struct FakeResponse {
    matcher: Matcher,
    result: CommandResult,
}

#[derive(Clone)]
struct Call {
    file: String,
    args: Vec<String>,
    options: CommandOptions,
}

struct FakeRunner {
    responses: Vec<FakeResponse>,
    calls: Mutex<Vec<Call>>,
}

impl FakeRunner {
    fn new(responses: Vec<FakeResponse>) -> Self {
        Self {
            responses,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn script(fragment: &'static str, result: CommandResult) -> FakeResponse {
        FakeResponse {
            matcher: Matcher::Script(fragment),
            result,
        }
    }

    fn file(name: &'static str, result: CommandResult) -> FakeResponse {
        FakeResponse {
            matcher: Matcher::File(name),
            result,
        }
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

impl CommandRunner for FakeRunner {
    fn run(&self, file: &str, args: &[String], options: &CommandOptions) -> CommandResult {
        self.calls.lock().unwrap().push(Call {
            file: file.to_string(),
            args: args.to_vec(),
            options: options.clone(),
        });
        for response in &self.responses {
            let matched = match &response.matcher {
                Matcher::Script(fragment) => {
                    args.iter().any(|argument| argument.contains(fragment))
                }
                Matcher::File(name) => file == *name,
            };
            if matched {
                return response.result.clone();
            }
        }
        CommandResult::failure(format!("sin respuesta para {file}"))
    }
}

fn ok(stdout: &str) -> CommandResult {
    CommandResult::success(stdout.to_string())
}

fn fail(stderr: &str) -> CommandResult {
    CommandResult::failure(stderr)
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

fn context<'a>(
    runner: &'a FakeRunner,
    host: &'a HostInfo,
    known_processes: &'a [ProcessInfo],
    known_persistence: &'a [PersistenceEntry],
    platform: &'a str,
    elevated: bool,
    cancel: Option<CancelToken>,
) -> CollectorContext<'a> {
    CollectorContext {
        runner,
        platform,
        host,
        known_processes,
        known_persistence,
        elevated,
        cancel,
    }
}

fn simple_context<'a>(runner: &'a FakeRunner, host: &'a HostInfo) -> CollectorContext<'a> {
    context(runner, host, &[], &[], "win32", false, None)
}

fn known_processes() -> Vec<ProcessInfo> {
    vec![
        ProcessInfo {
            pid: 100,
            parent_pid: 4,
            name: "svchost.exe".to_string(),
            path: Some(r"C:\Windows\System32\svchost.exe".to_string()),
            command_line: None,
            parent_name: Some("System".to_string()),
            cpu_seconds: None,
            working_set_bytes: None,
        },
        ProcessInfo {
            pid: 200,
            parent_pid: 100,
            name: "chrome.exe".to_string(),
            path: Some(r"C:\Program Files\Google\Chrome\chrome.exe".to_string()),
            command_line: None,
            parent_name: Some("svchost.exe".to_string()),
            cpu_seconds: None,
            working_set_bytes: None,
        },
    ]
}

fn assert_partial(result: &CollectorResult<impl Sized>, reason: &str) {
    assert_eq!(result.coverage.status, CoverageStatus::Partial);
    assert_eq!(result.coverage.reason.as_deref(), Some(reason));
}

#[test]
fn run_powershell_wraps_script_and_defaults_to_20s() {
    let runner = FakeRunner::new(vec![FakeRunner::script("Get-Demo", ok("hola"))]);
    let result = run_powershell(&runner, "Get-Demo", &CommandOptions::default());
    assert_eq!(result.exit_code, 0);
    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].file, "powershell.exe");
    let args = &calls[0].args;
    assert_eq!(
        &args[..5],
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command"
        ]
    );
    assert!(
        args[5].starts_with(
            "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $OutputEncoding=[System.Text.Encoding]::UTF8; "
        )
    );
    assert!(args[5].ends_with("Get-Demo"));
    assert_eq!(calls[0].options.timeout_ms, 20_000);
}

#[test]
fn processes_parse_cim_resolves_parent_and_marks_partial_without_path() {
    let runner = FakeRunner::new(vec![FakeRunner::script("Win32_Process", ok(PROCESSES))]);
    let host = host();
    let result = ProcessesCollector.collect(&simple_context(&runner, &host));

    assert_eq!(result.items.len(), 3);
    assert_eq!(
        result
            .items
            .iter()
            .find(|process| process.pid == 200)
            .unwrap()
            .parent_name
            .as_deref(),
        Some("svchost.exe")
    );
    assert_eq!(
        result
            .items
            .iter()
            .find(|process| process.pid == 300)
            .unwrap()
            .path,
        None
    );
    assert_eq!(result.coverage.status, CoverageStatus::Partial);
    assert!(result.coverage.details.join(" ").contains("sin ruta"));
}

#[test]
fn processes_parse_load_populates_cpu_and_memory() {
    let runner = FakeRunner::new(vec![
        FakeRunner::script("Win32_Process", ok(PROCESSES)),
        FakeRunner::script("Get-Process", ok(PROCESS_LOAD)),
    ]);
    let host = host();
    let result = ProcessesCollector.collect(&simple_context(&runner, &host));

    let chrome = result
        .items
        .iter()
        .find(|process| process.pid == 200)
        .unwrap();
    assert_eq!(chrome.cpu_seconds, Some(300.0));
    assert_eq!(chrome.working_set_bytes, Some(524_288_000));
    let helper = result
        .items
        .iter()
        .find(|process| process.pid == 300)
        .unwrap();
    assert_eq!(helper.cpu_seconds, None);
    assert_eq!(helper.working_set_bytes, None);
}

#[test]
fn processes_fallback_to_tasklist_when_cim_fails() {
    let runner = FakeRunner::new(vec![
        FakeRunner::script("Win32_Process", fail("denied")),
        FakeRunner::file("tasklist", ok(TASKLIST)),
    ]);
    let host = host();
    let result = ProcessesCollector.collect(&simple_context(&runner, &host));

    assert_eq!(result.items.len(), 2);
    assert_eq!(result.items[0].name, "svchost.exe");
    assert_eq!(result.items[0].pid, 100);
    assert!(result.items[0].path.is_none());
    assert_partial(&result, "Cobertura limitada por permisos de usuario");
    assert!(
        result
            .coverage
            .details
            .join(" ")
            .contains("Fallback a tasklist")
    );
}

#[test]
fn processes_tasklist_fallback_abort_skips_load_and_keeps_signal() {
    let token = CancelToken::new();
    let runner = FakeRunner::new(vec![
        FakeRunner::script("Win32_Process", fail("denied")),
        FakeRunner::file("tasklist", CommandResult::aborted()),
    ]);
    let host = host();
    let result = ProcessesCollector.collect(&context(
        &runner,
        &host,
        &[],
        &[],
        "win32",
        false,
        Some(token.clone()),
    ));

    assert!(result.items.is_empty());
    assert_partial(&result, "Cancelado");
    assert!(
        result
            .coverage
            .details
            .join(" ")
            .contains("tasklist cancelado")
    );
    let calls = runner.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].file, "tasklist");
    assert!(calls[0].options.cancel.is_some());
    assert!(calls[1].options.cancel.is_some());
    token.cancel(CancelReason::User);
    assert!(calls[0].options.cancel.as_ref().unwrap().is_cancelled());
}

#[test]
fn processes_primary_abort_does_not_run_fallback_or_load() {
    let runner = FakeRunner::new(vec![FakeRunner::script(
        "Win32_Process",
        CommandResult::aborted(),
    )]);
    let host = host();
    let result = ProcessesCollector.collect(&simple_context(&runner, &host));

    assert!(result.items.is_empty());
    assert_partial(&result, "Cancelado");
    assert!(
        result
            .coverage
            .details
            .join(" ")
            .contains("Recolección de procesos cancelada")
    );
    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].options.timeout_ms, 20_000);
}

#[test]
fn processes_load_abort_preserves_items_and_adds_partial_detail() {
    let runner = FakeRunner::new(vec![
        FakeRunner::script("Win32_Process", ok(PROCESSES)),
        FakeRunner::script("Get-Process", CommandResult::aborted()),
    ]);
    let host = host();
    let result = ProcessesCollector.collect(&simple_context(&runner, &host));

    assert_eq!(result.items.len(), 3);
    assert_eq!(result.coverage.status, CoverageStatus::Partial);
    assert!(
        result
            .coverage
            .details
            .join(" ")
            .contains("Consumo por proceso cancelado")
    );
}

#[test]
fn processes_load_timeout_and_invalid_output_are_partial_details() {
    let host = host();
    let timeout_runner = FakeRunner::new(vec![
        FakeRunner::script("Win32_Process", ok(PROCESSES)),
        FakeRunner::script("Get-Process", CommandResult::timed_out()),
    ]);
    let result = ProcessesCollector.collect(&simple_context(&timeout_runner, &host));
    assert_eq!(result.items.len(), 3);
    assert!(
        result
            .coverage
            .details
            .join(" ")
            .contains("Consumo por proceso: timeout")
    );

    let invalid_runner = FakeRunner::new(vec![
        FakeRunner::script("Win32_Process", ok(PROCESSES)),
        FakeRunner::script("Get-Process", ok("no-json")),
    ]);
    let result = ProcessesCollector.collect(&simple_context(&invalid_runner, &host));
    assert_eq!(result.items.len(), 3);
    assert!(
        result
            .coverage
            .details
            .join(" ")
            .contains("Consumo por proceso inválido")
    );
}

#[test]
fn processes_elevated_reports_protected_system_processes() {
    let runner = FakeRunner::new(vec![
        FakeRunner::script("Win32_Process", ok(PROCESSES)),
        FakeRunner::script("Get-Process", ok(PROCESS_LOAD)),
    ]);
    let host = host();
    let result =
        ProcessesCollector.collect(&context(&runner, &host, &[], &[], "win32", true, None));

    assert_partial(&result, "Procesos protegidos del sistema");
    let details = result.coverage.details.join(" ");
    assert!(details.contains("procesos protegidos del sistema (no accesibles vía CIM/WMI)"));
    assert!(!details.contains("sin elevación"));
}

#[test]
fn processes_invalid_cim_output_is_unavailable() {
    let runner = FakeRunner::new(vec![FakeRunner::script("Win32_Process", ok("no-json"))]);
    let host = host();
    let result = ProcessesCollector.collect(&simple_context(&runner, &host));

    assert!(result.items.is_empty());
    assert_eq!(result.coverage.status, CoverageStatus::Unavailable);
    assert_eq!(
        result.coverage.reason.as_deref(),
        Some("Salida de procesos inválida")
    );
    assert_eq!(runner.calls().len(), 1);
}

#[test]
fn processes_parsers_handle_empty_and_tasklist_edges() {
    assert!(parse_cim_processes("  ").unwrap().is_empty());
    assert!(parse_process_load("").unwrap().is_empty());
    assert!(parse_tasklist("").is_empty());
    let tasks = parse_tasklist("\"x.exe\",\"1\"\n\"bad\",\"0\"\n");
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].pid, 1);

    let processes = parse_cim_processes(
        r#"[{"ProcessId":5,"Name":""},{"ProcessId":0,"Name":"System Idle Process"},{"ProcessId":6,"ParentProcessId":0,"Name":"child.exe"}]"#,
    )
    .unwrap();
    assert_eq!(processes.len(), 2);
    assert_eq!(processes[0].name, "");
    let child = processes.iter().find(|process| process.pid == 6).unwrap();
    assert_eq!(child.parent_name.as_deref(), Some("System Idle Process"));
}

#[test]
fn network_parses_tcp_and_udp_and_resolves_process_names() {
    let runner = FakeRunner::new(vec![
        FakeRunner::script("Get-NetTCPConnection", ok(TCP)),
        FakeRunner::script("Get-NetUDPEndpoint", ok(UDP)),
    ]);
    let host = host();
    let processes = known_processes();
    let result = NetworkCollector.collect(&context(
        &runner,
        &host,
        &processes,
        &[],
        "win32",
        false,
        None,
    ));

    assert_eq!(result.items.len(), 3);
    assert_eq!(
        result
            .items
            .iter()
            .find(|port| port.port == 3389)
            .unwrap()
            .process
            .as_deref(),
        Some("svchost.exe")
    );
    assert_eq!(
        result
            .items
            .iter()
            .find(|port| port.protocol == Protocol::Udp)
            .unwrap()
            .port,
        5353
    );
    assert_eq!(result.coverage.status, CoverageStatus::Complete);
    assert_eq!(result.coverage.reason, None);
}

#[test]
fn network_falls_back_to_netstat_when_cmdlets_fail() {
    let runner = FakeRunner::new(vec![
        FakeRunner::script("Get-NetTCPConnection", fail("no cmdlet")),
        FakeRunner::script("Get-NetUDPEndpoint", fail("no cmdlet")),
        FakeRunner::file("netstat", ok(NETSTAT)),
    ]);
    let host = host();
    let processes = known_processes();
    let result = NetworkCollector.collect(&context(
        &runner,
        &host,
        &processes,
        &[],
        "win32",
        false,
        None,
    ));

    assert_eq!(result.items.len(), 3);
    assert!(
        result
            .items
            .iter()
            .any(|port| port.port == 445 && port.process.is_none())
    );
    assert_eq!(result.coverage.status, CoverageStatus::Partial);
    assert!(
        result
            .coverage
            .details
            .join(" ")
            .contains("Fallback a netstat")
    );
    assert_eq!(runner.calls().len(), 3);
}

#[test]
fn network_netstat_abort_without_items_returns_partial_cancelled() {
    let runner = FakeRunner::new(vec![
        FakeRunner::script("Get-NetTCPConnection", fail("no cmdlet")),
        FakeRunner::script("Get-NetUDPEndpoint", fail("no cmdlet")),
        FakeRunner::file("netstat", CommandResult::aborted()),
    ]);
    let host = host();
    let processes = known_processes();
    let result = NetworkCollector.collect(&context(
        &runner,
        &host,
        &processes,
        &[],
        "win32",
        false,
        None,
    ));

    assert!(result.items.is_empty());
    assert_partial(&result, "Cancelado");
    assert!(
        result
            .coverage
            .details
            .join(" ")
            .contains("netstat -ano cancelado")
    );
    assert_eq!(runner.calls().len(), 3);
}

#[test]
fn network_primary_abort_skips_later_commands() {
    let runner = FakeRunner::new(vec![FakeRunner::script(
        "Get-NetTCPConnection",
        CommandResult::aborted(),
    )]);
    let host = host();
    let result = NetworkCollector.collect(&simple_context(&runner, &host));

    assert!(result.items.is_empty());
    assert_partial(&result, "Cancelado");
    assert!(
        result
            .coverage
            .details
            .join(" ")
            .contains("Get-NetTCPConnection cancelado")
    );
    assert_eq!(runner.calls().len(), 1);
}

#[test]
fn network_udp_abort_preserves_tcp_and_skips_netstat() {
    let runner = FakeRunner::new(vec![
        FakeRunner::script("Get-NetTCPConnection", ok(TCP)),
        FakeRunner::script("Get-NetUDPEndpoint", CommandResult::aborted()),
    ]);
    let host = host();
    let processes = known_processes();
    let result = NetworkCollector.collect(&context(
        &runner,
        &host,
        &processes,
        &[],
        "win32",
        false,
        None,
    ));

    assert_eq!(result.items.len(), 2);
    assert_partial(&result, "Cancelado");
    assert!(
        result
            .coverage
            .details
            .join(" ")
            .contains("Get-NetUDPEndpoint cancelado")
    );
    assert_eq!(runner.calls().len(), 2);
}

#[test]
fn network_netstat_abort_with_existing_items_preserves_them() {
    let runner = FakeRunner::new(vec![
        FakeRunner::script("Get-NetTCPConnection", ok(TCP)),
        FakeRunner::script("Get-NetUDPEndpoint", fail("no udp")),
        FakeRunner::file("netstat", CommandResult::aborted()),
    ]);
    let host = host();
    let processes = known_processes();
    let result = NetworkCollector.collect(&context(
        &runner,
        &host,
        &processes,
        &[],
        "win32",
        false,
        None,
    ));

    assert_eq!(result.items.len(), 2);
    assert_partial(&result, "Cobertura limitada por permisos de usuario");
    assert!(
        result
            .coverage
            .details
            .join(" ")
            .contains("Fallback netstat -ano cancelado")
    );
}

#[test]
fn network_parsers_match_v1_cases() {
    let sockets = parse_socket_json(
        r#"[{"LocalAddress":"127.0.0.1","LocalPort":3000,"OwningProcess":200}]"#,
        Protocol::Tcp,
    )
    .unwrap();
    assert_eq!(sockets.len(), 1);
    assert!(parse_socket_json("", Protocol::Tcp).unwrap().is_empty());

    let rows = parse_netstat(NETSTAT);
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().any(|row| row.port == 445 && row.pid == 4));
}

#[test]
fn collectors_non_windows_return_unavailable_without_commands() {
    let runner = FakeRunner::new(Vec::new());
    let host = host();
    let processes = known_processes();
    let cases: Vec<CollectorResult<()>> = vec![
        ProcessesCollector
            .collect(&context(&runner, &host, &[], &[], "linux", false, None))
            .map_items(|_| Vec::new()),
        NetworkCollector
            .collect(&context(&runner, &host, &[], &[], "linux", false, None))
            .map_items(|_| Vec::new()),
        PersistenceCollector
            .collect(&context(&runner, &host, &[], &[], "linux", false, None))
            .map_items(|_| Vec::new()),
        IntegrityCollector
            .collect(&context(
                &runner,
                &host,
                &processes,
                &[],
                "linux",
                false,
                None,
            ))
            .map_items(|_| Vec::new()),
        SurfaceCollector
            .collect(&context(&runner, &host, &[], &[], "linux", false, None))
            .map_items(|_| Vec::new()),
    ];
    for result in cases {
        assert!(result.items.is_empty());
        assert_eq!(result.coverage.status, CoverageStatus::Unavailable);
        assert_eq!(
            result.coverage.reason.as_deref(),
            Some("Etapa 1 soporta solo Windows")
        );
    }
    assert!(runner.calls().is_empty());
}

trait MapItems<T> {
    fn map_items<U>(self, mapper: impl FnOnce(Vec<T>) -> Vec<U>) -> CollectorResult<U>;
}

impl<T> MapItems<T> for CollectorResult<T> {
    fn map_items<U>(self, mapper: impl FnOnce(Vec<T>) -> Vec<U>) -> CollectorResult<U> {
        CollectorResult {
            items: mapper(self.items),
            coverage: self.coverage,
        }
    }
}

#[test]
fn persistence_parses_registry_startup_and_tasks_with_partial_errors() {
    let runner = FakeRunner::new(vec![FakeRunner::script(
        "Get-ScheduledTask",
        ok(PERSISTENCE),
    )]);
    let host = host();
    let result = PersistenceCollector.collect(&simple_context(&runner, &host));

    assert_eq!(result.items.len(), 4);
    assert_eq!(
        result
            .items
            .iter()
            .filter(|item| item.kind == PersistenceType::ScheduledTask)
            .count(),
        2
    );
    assert!(
        !result
            .items
            .iter()
            .find(|item| item.name == "DisabledTask")
            .unwrap()
            .enabled
    );
    assert_partial(&result, "Cobertura limitada por permisos de usuario");
    assert!(
        result
            .coverage
            .details
            .join(" ")
            .contains("Access is denied")
    );
    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].options.timeout_ms, 30_000);
    assert!(!calls[0].args[5].contains("Win32_Service"));
}

#[test]
fn persistence_access_denied_command_does_not_abort_scan() {
    let runner = FakeRunner::new(vec![FakeRunner::script(
        "Get-ScheduledTask",
        fail("Access is denied."),
    )]);
    let host = host();
    let result = PersistenceCollector.collect(&simple_context(&runner, &host));

    assert!(result.items.is_empty());
    assert_partial(&result, "Cobertura limitada por permisos de usuario");
    assert!(
        result
            .coverage
            .details
            .join(" ")
            .contains("Access is denied.")
    );
}

#[test]
fn persistence_abort_and_timeout_are_reported() {
    let host = host();
    let aborted_runner = FakeRunner::new(vec![FakeRunner::script(
        "Get-ScheduledTask",
        CommandResult::aborted(),
    )]);
    let result = PersistenceCollector.collect(&simple_context(&aborted_runner, &host));
    assert_partial(&result, "Cancelado");
    assert_eq!(result.coverage.details, vec!["Recolección cancelada"]);

    let timeout_runner = FakeRunner::new(vec![FakeRunner::script(
        "Get-ScheduledTask",
        CommandResult::timed_out(),
    )]);
    let result = PersistenceCollector.collect(&simple_context(&timeout_runner, &host));
    assert_partial(&result, "Timeout de la recolección de persistencia");
    assert_eq!(
        result.coverage.details,
        vec!["PowerShell excedió el timeout"]
    );
}

#[test]
fn persistence_elevated_adds_hklm_and_services() {
    let runner = FakeRunner::new(vec![FakeRunner::script(
        "Get-ScheduledTask",
        ok(PERSISTENCE_ELEVATED),
    )]);
    let host = host();
    let result =
        PersistenceCollector.collect(&context(&runner, &host, &[], &[], "win32", true, None));

    let service = result
        .items
        .iter()
        .find(|item| item.kind == PersistenceType::Service)
        .unwrap();
    assert_eq!(service.name, "MySQL Server");
    assert!(service.enabled);
    assert!(
        result
            .items
            .iter()
            .any(|item| item.kind == PersistenceType::RegistryRun
                && item.location.starts_with("HKLM"))
    );
    assert!(
        !result
            .items
            .iter()
            .find(|item| item.name == "Disabled Service")
            .unwrap()
            .enabled
    );
    assert_eq!(result.coverage.status, CoverageStatus::Complete);
    let calls = runner.calls();
    assert!(calls[0].args[5].contains("Win32_Service"));
}

#[test]
fn persistence_parse_truncates_error_messages() {
    let long_message = "x".repeat(350);
    let payload = format!(r#"{{"errors":[{{"source":"tasks","message":"{long_message}"}}]}}"#);
    let parsed = parse_persistence(&payload).unwrap();
    assert!(parsed.entries.is_empty());
    assert_eq!(parsed.errors.len(), 1);
    let expected = format!("tasks: {}…", "x".repeat(300));
    assert_eq!(parsed.errors[0], expected);
}

#[test]
fn integrity_builds_sorted_deduplicated_targets_with_sources() {
    let processes = parse_cim_processes(PROCESSES).unwrap();
    let persistence = parse_persistence(PERSISTENCE).unwrap().entries;
    let targets = build_integrity_targets(&processes, &persistence);

    assert_eq!(targets.len(), 6);
    let keys: Vec<&str> = targets.iter().map(|target| target.key.as_str()).collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);

    let svchost = targets
        .iter()
        .find(|target| target.path.ends_with("svchost.exe"))
        .unwrap();
    assert_eq!(svchost.sources, vec!["process:100".to_string()]);

    let duplicate_processes = vec![
        ProcessInfo {
            pid: 1,
            parent_pid: 0,
            name: "a.exe".to_string(),
            path: Some(r"C:\A\app.exe".to_string()),
            command_line: None,
            parent_name: None,
            cpu_seconds: None,
            working_set_bytes: None,
        },
        ProcessInfo {
            pid: 2,
            parent_pid: 0,
            name: "a.exe".to_string(),
            path: Some(r"C:\A\APP.EXE".to_string()),
            command_line: None,
            parent_name: None,
            cpu_seconds: None,
            working_set_bytes: None,
        },
    ];
    let deduped = build_integrity_targets(&duplicate_processes, &[]);
    assert_eq!(deduped.len(), 1);
    assert_eq!(
        deduped[0].sources,
        vec!["process:1".to_string(), "process:2".to_string()]
    );
}

#[test]
fn integrity_parse_and_collect_with_fixture() {
    assert!(parse_integrity_output("").unwrap().is_empty());
    let parsed = parse_integrity_output(INTEGRITY).unwrap();
    assert_eq!(parsed.len(), 5);

    let processes = parse_cim_processes(PROCESSES).unwrap();
    let persistence = parse_persistence(PERSISTENCE).unwrap().entries;
    let all_targets = build_integrity_targets(&processes, &persistence);
    assert_eq!(all_targets.len(), 6);

    let runner = FakeRunner::new(vec![FakeRunner::script("Get-FileHash", ok(INTEGRITY))]);
    let host = host();
    let result = IntegrityCollector.collect(&context(
        &runner,
        &host,
        &processes,
        &persistence,
        "win32",
        false,
        None,
    ));

    assert_eq!(result.items.len(), 6);
    let svchost = result
        .items
        .iter()
        .find(|entry| entry.path.ends_with("svchost.exe"))
        .unwrap();
    assert!(svchost.exists);
    assert_eq!(
        svchost.sha256.as_deref(),
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
    assert_eq!(svchost.error, None);
    let missing = result
        .items
        .iter()
        .find(|entry| entry.path.ends_with("OneDrive.exe"))
        .unwrap();
    assert_eq!(missing.error.as_deref(), Some("Sin resultado del sistema"));
    assert_partial(&result, "Archivos bloqueados o sin permisos");
    assert!(
        result
            .coverage
            .details
            .iter()
            .any(|detail| detail.contains("1 archivos sin hash o firma completos"))
    );

    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].options.timeout_ms, 60_000);
    let targets_file = calls[0].options.env.get("SYSPULSE_TARGETS_FILE").unwrap();
    assert!(targets_file.ends_with("targets-0.json"));
    assert!(!std::path::Path::new(targets_file).exists());
}

#[test]
fn integrity_without_targets_returns_partial_without_commands() {
    let runner = FakeRunner::new(Vec::new());
    let host = host();
    let result = IntegrityCollector.collect(&simple_context(&runner, &host));

    assert!(result.items.is_empty());
    assert_partial(&result, "Sin rutas accesibles para analizar");
    assert!(runner.calls().is_empty());
}

#[test]
fn integrity_batches_every_25_targets() {
    let processes: Vec<ProcessInfo> = (1..=26)
        .map(|pid| ProcessInfo {
            pid,
            parent_pid: 0,
            name: format!("p{pid}.exe"),
            path: Some(format!(r"C:\Apps\p{pid}.exe")),
            command_line: None,
            parent_name: None,
            cpu_seconds: None,
            working_set_bytes: None,
        })
        .collect();
    let runner = FakeRunner::new(vec![FakeRunner::script("Get-FileHash", ok("[]"))]);
    let host = host();
    let result = IntegrityCollector.collect(&context(
        &runner,
        &host,
        &processes,
        &[],
        "win32",
        false,
        None,
    ));

    assert_eq!(result.items.len(), 26);
    assert_eq!(runner.calls().len(), 2);
    assert!(
        result
            .items
            .iter()
            .all(|entry| entry.error.as_deref() == Some("Sin resultado del sistema"))
    );
    let calls = runner.calls();
    let first_env = calls[0].options.env.get("SYSPULSE_TARGETS_FILE").unwrap();
    let second_env = calls[1].options.env.get("SYSPULSE_TARGETS_FILE").unwrap();
    assert!(first_env.ends_with("targets-0.json"));
    assert!(second_env.ends_with("targets-25.json"));
}

#[test]
fn integrity_aborted_batch_stops_subsequent_batches() {
    let processes: Vec<ProcessInfo> = (1..=26)
        .map(|pid| ProcessInfo {
            pid,
            parent_pid: 0,
            name: format!("p{pid}.exe"),
            path: Some(format!(r"C:\Apps\p{pid}.exe")),
            command_line: None,
            parent_name: None,
            cpu_seconds: None,
            working_set_bytes: None,
        })
        .collect();
    let runner = FakeRunner::new(vec![FakeRunner::script(
        "Get-FileHash",
        CommandResult::aborted(),
    )]);
    let host = host();
    let result = IntegrityCollector.collect(&context(
        &runner,
        &host,
        &processes,
        &[],
        "win32",
        false,
        None,
    ));

    assert_eq!(runner.calls().len(), 1);
    assert_eq!(result.items.len(), 25);
    assert_partial(&result, "Cancelado");
    assert!(
        result
            .coverage
            .details
            .iter()
            .any(|detail| detail.contains("Lote 1: Cancelado"))
    );
    assert!(
        result
            .items
            .iter()
            .all(|entry| entry.error.as_deref() == Some("Timeout o error al analizar el lote"))
    );
}

#[test]
fn integrity_cancelled_before_start_skips_commands() {
    let processes = parse_cim_processes(PROCESSES).unwrap();
    let token = CancelToken::new();
    token.cancel(CancelReason::User);
    let runner = FakeRunner::new(Vec::new());
    let host = host();
    let result = IntegrityCollector.collect(&context(
        &runner,
        &host,
        &processes,
        &[],
        "win32",
        false,
        Some(token),
    ));

    assert!(result.items.is_empty());
    assert_partial(&result, "Cancelado");
    assert!(
        result
            .coverage
            .details
            .iter()
            .any(|detail| detail == "Recolección cancelada")
    );
    assert!(runner.calls().is_empty());
}

#[test]
fn integrity_invalid_output_marks_batch_placeholder() {
    let processes = vec![ProcessInfo {
        pid: 10,
        parent_pid: 0,
        name: "a.exe".to_string(),
        path: Some(r"C:\Apps\a.exe".to_string()),
        command_line: None,
        parent_name: None,
        cpu_seconds: None,
        working_set_bytes: None,
    }];
    let runner = FakeRunner::new(vec![FakeRunner::script("Get-FileHash", ok("no-json"))]);
    let host = host();
    let result = IntegrityCollector.collect(&context(
        &runner,
        &host,
        &processes,
        &[],
        "win32",
        false,
        None,
    ));

    assert_eq!(result.items.len(), 1);
    assert_eq!(
        result.items[0].error.as_deref(),
        Some("Salida de integridad inválida")
    );
    assert_partial(&result, "Archivos bloqueados o sin permisos");
    assert!(
        result
            .coverage
            .details
            .iter()
            .any(|detail| detail.starts_with("Lote 1: "))
    );
}

#[test]
fn surface_parses_firewall_defender_security_center_software_and_rdp() {
    let entries = parse_surface(SURFACE).unwrap();
    assert_eq!(entries.len(), 8);
    assert_eq!(
        entries
            .iter()
            .filter(|entry| matches!(entry, SurfaceEntry::FirewallProfile { .. }))
            .count(),
        3
    );
    let keys: Vec<&str> = entries.iter().map(SurfaceEntry::key).collect();
    assert_eq!(
        keys,
        vec![
            "defender",
            "firewall:domain",
            "firewall:private",
            "firewall:public",
            "rdp",
            "security-center",
            "software:hkcu:7-zip",
            "software:hklm:google chrome",
        ]
    );
    let public = entries
        .iter()
        .find(|entry| entry.key() == "firewall:public")
        .unwrap();
    assert!(matches!(
        public,
        SurfaceEntry::FirewallProfile { enabled: false, .. }
    ));

    let defender = entries
        .iter()
        .find(|entry| entry.key() == "defender")
        .unwrap();
    assert!(matches!(
        defender,
        SurfaceEntry::Defender {
            antivirus_enabled: Some(true),
            real_time_protection_enabled: Some(false),
            ..
        }
    ));

    let security_center = entries
        .iter()
        .find(|entry| entry.key() == "security-center")
        .unwrap();
    assert!(matches!(
        security_center,
        SurfaceEntry::SecurityCenter { antivirus_products, .. }
            if antivirus_products == &vec!["Windows Defender".to_string()]
    ));

    let seven_zip = entries
        .iter()
        .find(|entry| entry.key() == "software:hkcu:7-zip")
        .unwrap();
    assert!(matches!(
        seven_zip,
        SurfaceEntry::Software {
            install_date: None,
            scope: syspulse_diagnostics::types::SoftwareScope::Hkcu,
            ..
        }
    ));

    let rdp = entries.iter().find(|entry| entry.key() == "rdp").unwrap();
    assert!(matches!(
        rdp,
        SurfaceEntry::Rdp {
            enabled: true,
            f_deny_ts_connections: Some(0),
            ..
        }
    ));

    let errors = parse_surface_errors(SURFACE).unwrap();
    assert_eq!(
        errors,
        vec!["software:Broken: Access is denied.".to_string()]
    );
}

#[test]
fn surface_collector_reports_partial_errors_and_aborts() {
    let host = host();
    let runner = FakeRunner::new(vec![FakeRunner::script(
        "Get-NetFirewallProfile",
        ok(SURFACE),
    )]);
    let result = SurfaceCollector.collect(&simple_context(&runner, &host));
    assert_eq!(result.items.len(), 8);
    assert_partial(&result, "Cobertura limitada por permisos de usuario");
    assert!(
        result
            .coverage
            .details
            .join(" ")
            .contains("software:Broken: Access is denied.")
    );
    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].options.timeout_ms, 30_000);

    let abort_runner = FakeRunner::new(vec![FakeRunner::script(
        "Get-NetFirewallProfile",
        CommandResult::aborted(),
    )]);
    let result = SurfaceCollector.collect(&simple_context(&abort_runner, &host));
    assert!(result.items.is_empty());
    assert_partial(&result, "Cancelado");
    assert_eq!(result.coverage.details, vec!["Recolección cancelada"]);

    let timeout_runner = FakeRunner::new(vec![FakeRunner::script(
        "Get-NetFirewallProfile",
        CommandResult::timed_out(),
    )]);
    let result = SurfaceCollector.collect(&simple_context(&timeout_runner, &host));
    assert!(result.items.is_empty());
    assert_partial(&result, "Timeout de la recolección");
    assert_eq!(
        result.coverage.details,
        vec!["PowerShell excedió el timeout"]
    );
}

#[test]
fn surface_collector_invalid_output_is_unavailable() {
    let runner = FakeRunner::new(vec![FakeRunner::script(
        "Get-NetFirewallProfile",
        ok("no-json"),
    )]);
    let host = host();
    let result = SurfaceCollector.collect(&simple_context(&runner, &host));
    assert!(result.items.is_empty());
    assert_eq!(result.coverage.status, CoverageStatus::Unavailable);
    assert_eq!(
        result.coverage.reason.as_deref(),
        Some("Salida de superficie inválida")
    );
}

#[test]
fn surface_parse_handles_missing_security_center_key_and_dedupes_software() {
    let entries = parse_surface(
        r#"{"firewall":[],"software":[{"scope":"HKLM","name":"App","version":"1"},{"scope":"HKLM","name":"app","version":"2"}],"rdp":{"fDenyTSConnections":"1"}}"#,
    )
    .unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].key(), "rdp");
    assert!(matches!(
        entries[0],
        SurfaceEntry::Rdp {
            enabled: false,
            f_deny_ts_connections: Some(1),
            ..
        }
    ));
    assert!(matches!(
        &entries[1],
        SurfaceEntry::Software { version: Some(version), .. } if version == "1"
    ));
}
