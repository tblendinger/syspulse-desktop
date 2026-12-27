use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use syspulse_diagnostics::elevated_job::{
    ELEVATED_JOB_TIMEOUT_MS, ELEVATED_MODULES, ElevatedJobRequest, ElevatedJobResult,
    ElevatedPayload, ElevationError, ElevationProvider, create_elevated_job,
    ejecutar_elevated_job_headless, merge_coverage, merge_persistence, merge_processes,
    parse_elevated_job, validate_elevated_job, validate_elevated_result,
};
use syspulse_diagnostics::engine::{EngineOptions, run_scan};
use syspulse_diagnostics::normalize::hash_command;
use syspulse_diagnostics::runner::{CancelReason, CancelToken, CommandRunner};
use syspulse_diagnostics::schema::validate_scan_report;
use syspulse_diagnostics::types::{
    CommandOptions, CommandResult, CoverageEntry, CoverageStatus, HostInfo, ModuleId,
    PersistenceEntry, PersistenceType, ProcessInfo, Profile,
};

const SCAN_ID: &str = "123e4567-e89b-12d3-a456-426614174000";

fn host() -> HostInfo {
    HostInfo {
        name: "TEST".to_string(),
        user: "tester".to_string(),
        domain: Some("TEST".to_string()),
        platform: "win32".to_string(),
        release: "10.0.26100".to_string(),
    }
}

fn process(pid: u32, name: &str, path: Option<&str>, command_line: Option<&str>) -> ProcessInfo {
    ProcessInfo {
        pid,
        parent_pid: 4,
        name: name.to_string(),
        path: path.map(str::to_string),
        command_line: command_line.map(str::to_string),
        parent_name: None,
        cpu_seconds: None,
        working_set_bytes: None,
    }
}

fn persistence_entry(
    kind: PersistenceType,
    location: &str,
    name: &str,
    command: Option<&str>,
) -> PersistenceEntry {
    PersistenceEntry {
        kind,
        location: location.to_string(),
        name: name.to_string(),
        command: command.map(str::to_string),
        enabled: true,
    }
}

#[test]
fn valida_scan_id_y_modulos_permitidos() {
    let job = create_elevated_job(SCAN_ID, ELEVATED_MODULES.to_vec());
    assert_eq!(job.version, 1);
    assert_eq!(job.scan_id, SCAN_ID);
    assert_eq!(
        job.modules,
        vec![ModuleId::Processes, ModuleId::Persistence]
    );
    assert!(!job.requested_at.is_empty());
    assert_eq!(job.timeout_ms, None);
    assert!(validate_elevated_job(&job).is_empty());

    let json = serde_json::to_value(&job).unwrap();
    assert_eq!(json["version"], json!(1));
    assert_eq!(json["scanId"], json!(SCAN_ID));
    assert_eq!(json["modules"], json!(["processes", "persistence"]));
    assert!(json["requestedAt"].is_string());
    assert!(json.get("timeoutMs").is_none());

    let parsed: ElevatedJobRequest = serde_json::from_value(json).unwrap();
    assert_eq!(parsed, job);
    assert_eq!(
        parse_elevated_job(&serde_json::to_string(&job).unwrap()).unwrap(),
        job
    );

    let bad_ids = [
        "",
        "no-es-uuid",
        "../escape",
        "../../etc/passwd",
        "123e4567e89b12d3a456426614174000",
        "123e4567-e89b-12d3-a456-426614174000/../x",
    ];
    for bad in bad_ids {
        let mut invalid = job.clone();
        invalid.scan_id = bad.to_string();
        let errors = validate_elevated_job(&invalid);
        assert!(
            errors.iter().any(|error| error.contains("scanId")),
            "scanId inválido {bad:?} no fue rechazado: {errors:?}"
        );
    }

    let mut bad_version = job.clone();
    bad_version.version = 2;
    assert!(
        validate_elevated_job(&bad_version)
            .iter()
            .any(|error| error == "version debe ser 1")
    );

    for disallowed in [ModuleId::Network, ModuleId::Integrity, ModuleId::Surface] {
        let mut bad_modules = job.clone();
        bad_modules.modules = vec![ModuleId::Processes, disallowed];
        let errors = validate_elevated_job(&bad_modules);
        assert!(
            errors
                .iter()
                .any(|error| error.contains(disallowed.as_str())),
            "módulo {disallowed:?} no fue rechazado: {errors:?}"
        );
    }

    let mut zero_timeout = job.clone();
    zero_timeout.timeout_ms = Some(0);
    assert!(
        validate_elevated_job(&zero_timeout)
            .iter()
            .any(|error| error.contains("timeoutMs"))
    );

    let mut valid_timeout = job.clone();
    valid_timeout.timeout_ms = Some(120_000);
    assert!(validate_elevated_job(&valid_timeout).is_empty());

    let error = parse_elevated_job(r#"{"version":1,"scanId":"../escape","modules":["processes"]}"#)
        .unwrap_err();
    assert!(error.starts_with("Job inválido:"), "{error}");
    assert!(error.contains("scanId"), "{error}");
}

#[test]
fn valida_salida_elevada_y_extrae_payload() {
    let result = ElevatedJobResult {
        version: 1,
        scan_id: SCAN_ID.to_string(),
        ok: true,
        finished_at: "2026-12-27T00:00:00.000Z".to_string(),
        elevated: true,
        processes: vec![process(
            300,
            "lsass.exe",
            Some(r"C:\Windows\System32\lsass.exe"),
            None,
        )],
        persistence: Vec::new(),
        coverage: vec![CoverageEntry {
            module: ModuleId::Processes,
            status: CoverageStatus::Complete,
            reason: None,
            details: vec!["elevado".to_string()],
        }],
        error: None,
    };
    assert!(validate_elevated_result(&result).is_empty());

    let payload = result.clone().into_payload(SCAN_ID).unwrap();
    assert_eq!(payload.processes.len(), 1);
    assert_eq!(payload.coverage[0].module, ModuleId::Processes);

    let wrong_scan = result
        .clone()
        .into_payload("00000000-0000-0000-0000-000000000000");
    assert!(wrong_scan.unwrap_err().contains("scanId"));

    let failed = ElevatedJobResult {
        ok: false,
        error: Some("fallo elevado".to_string()),
        ..result.clone()
    };
    assert_eq!(failed.into_payload(SCAN_ID).unwrap_err(), "fallo elevado");

    let invalid = ElevatedJobResult {
        version: 2,
        ..result
    };
    assert!(
        invalid
            .into_payload(SCAN_ID)
            .unwrap_err()
            .contains("Salida elevada inválida")
    );
}

#[test]
fn mezcla_procesos_por_pid_conservando_datos_del_elevado() {
    let base = vec![
        process(
            100,
            "svchost.exe",
            Some(r"C:\Windows\System32\svchost.exe"),
            Some("svchost -k"),
        ),
        process(
            200,
            "app.exe",
            Some(r"C:\ProgramData\SysPulse\app.exe"),
            None,
        ),
    ];
    let extra = vec![
        process(
            200,
            "app.exe",
            Some(r"C:\ProgramData\SysPulse\app.exe"),
            Some("app.exe --elevated"),
        ),
        process(
            300,
            "lsass.exe",
            Some(r"C:\Windows\System32\lsass.exe"),
            Some("lsass.exe"),
        ),
    ];

    let merged = merge_processes(base, extra);
    assert_eq!(
        merged.iter().map(|item| item.pid).collect::<Vec<_>>(),
        vec![100, 200, 300]
    );
    let app = merged.iter().find(|item| item.pid == 200).unwrap();
    assert_eq!(app.command_line.as_deref(), Some("app.exe --elevated"));
    assert!(
        merged
            .iter()
            .any(|item| item.pid == 300 && item.name == "lsass.exe")
    );
}

#[test]
fn mezcla_persistencia_por_clave_sin_distinguir_mayusculas() {
    let base = vec![
        persistence_entry(
            PersistenceType::RegistryRun,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "Updater",
            Some("old.exe"),
        ),
        persistence_entry(
            PersistenceType::Service,
            "service:Spooler",
            "Print Spooler",
            Some("spoolsv.exe"),
        ),
    ];
    let extra = vec![
        persistence_entry(
            PersistenceType::RegistryRun,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "updater",
            Some("new.exe"),
        ),
        persistence_entry(
            PersistenceType::RegistryRun,
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            "ElevatedRun",
            Some("elevated.exe"),
        ),
    ];

    let merged = merge_persistence(base, extra);
    assert_eq!(merged.len(), 3);
    assert_eq!(merged[0].name, "updater");
    assert_eq!(merged[0].command.as_deref(), Some("new.exe"));
    assert_eq!(merged[1].location, "service:Spooler");
    assert_eq!(merged[2].name, "ElevatedRun");
    assert_eq!(
        merged[2].location,
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"
    );
}

#[test]
fn mezcla_cobertura_por_modulo() {
    let base = vec![
        CoverageEntry {
            module: ModuleId::Processes,
            status: CoverageStatus::Complete,
            reason: None,
            details: Vec::new(),
        },
        CoverageEntry {
            module: ModuleId::Network,
            status: CoverageStatus::Complete,
            reason: None,
            details: Vec::new(),
        },
    ];
    let extra = vec![
        CoverageEntry {
            module: ModuleId::Processes,
            status: CoverageStatus::Partial,
            reason: Some("elevado parcial".to_string()),
            details: vec!["detalle elevado".to_string()],
        },
        CoverageEntry {
            module: ModuleId::Persistence,
            status: CoverageStatus::Complete,
            reason: None,
            details: Vec::new(),
        },
    ];

    let merged = merge_coverage(base, extra);
    assert_eq!(
        merged.iter().map(|entry| entry.module).collect::<Vec<_>>(),
        vec![
            ModuleId::Processes,
            ModuleId::Network,
            ModuleId::Persistence
        ]
    );
    assert_eq!(merged[0].status, CoverageStatus::Partial);
    assert_eq!(merged[0].reason.as_deref(), Some("elevado parcial"));
    assert_eq!(merged[2].status, CoverageStatus::Complete);
}

#[derive(Clone)]
struct Response {
    fragment: &'static str,
    result: CommandResult,
}

impl Response {
    fn ok(fragment: &'static str, stdout: &str) -> Self {
        Self {
            fragment,
            result: CommandResult::success(stdout.to_string()),
        }
    }
}

struct ScriptRunner {
    responses: Vec<Response>,
    calls: Mutex<Vec<String>>,
}

impl ScriptRunner {
    fn new(responses: Vec<Response>) -> Self {
        Self {
            responses,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn called_with(&self, fragment: &str) -> bool {
        self.calls().iter().any(|call| call.contains(fragment))
    }
}

impl CommandRunner for ScriptRunner {
    fn run(&self, file: &str, args: &[String], _options: &CommandOptions) -> CommandResult {
        let joined = format!("{file} {}", args.join(" "));
        self.calls.lock().unwrap().push(joined.clone());
        for response in &self.responses {
            if joined.contains(response.fragment) {
                return response.result.clone();
            }
        }
        CommandResult::failure(format!("sin respuesta para {file}"))
    }
}

const PROCESSES_JSON: &str = r#"[
  {"ProcessId":100,"ParentProcessId":4,"Name":"svchost.exe","ExecutablePath":"C:\\Windows\\System32\\svchost.exe","CommandLine":"svchost -k"},
  {"ProcessId":200,"ParentProcessId":100,"Name":"app.exe","ExecutablePath":"C:\\ProgramData\\SysPulse\\app.exe","CommandLine":"app.exe --run"}
]"#;

const PROCESS_LOAD_JSON: &str = r#"[]"#;
const TCP_JSON: &str = r#"[]"#;
const UDP_JSON: &str = r#"[]"#;
const PERSISTENCE_JSON: &str =
    r#"{"registry":[],"startup":[],"tasks":[],"hklm":[],"services":[],"errors":[]}"#;
const INTEGRITY_JSON: &str = r#"[
  {"path":"C:\\Windows\\System32\\svchost.exe","resolvedPath":null,"exists":true,"size":123,"modifiedAt":null,"sha256":"aaa111","signatureStatus":"Valid","signer":"CN=Test","error":null}
]"#;
const SURFACE_JSON: &str = r#"{
  "firewall":[{"Name":"Domain","Enabled":true,"DefaultInboundAction":"Block","DefaultOutboundAction":"Allow"}],
  "defender":{"antivirusEnabled":true,"realTimeProtectionEnabled":true,"signatureVersion":"1.2.3","signatureUpdatedAt":"2026-12-20T00:00:00.000Z"},
  "securityCenter":[],
  "software":[],
  "rdp":{"fDenyTSConnections":1},
  "errors":[]
}"#;

fn full_responses() -> Vec<Response> {
    vec![
        Response::ok("Win32_Process", PROCESSES_JSON),
        Response::ok("Get-Process |", PROCESS_LOAD_JSON),
        Response::ok("Get-NetTCPConnection", TCP_JSON),
        Response::ok("Get-NetUDPEndpoint", UDP_JSON),
        Response::ok("Get-ScheduledTask", PERSISTENCE_JSON),
        Response::ok("SYSPULSE_TARGETS_FILE", INTEGRITY_JSON),
        Response::ok("Get-MpComputerStatus", SURFACE_JSON),
    ]
}

struct FakeProvider {
    result: Result<ElevatedPayload, ElevationError>,
    requests: Mutex<Vec<ElevatedJobRequest>>,
}

impl FakeProvider {
    fn ok(payload: ElevatedPayload) -> Self {
        Self {
            result: Ok(payload),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn err(error: ElevationError) -> Self {
        Self {
            result: Err(error),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<ElevatedJobRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl ElevationProvider for FakeProvider {
    fn elevate(
        &self,
        request: &ElevatedJobRequest,
        _cancel: Option<&CancelToken>,
    ) -> Result<ElevatedPayload, ElevationError> {
        self.requests.lock().unwrap().push(request.clone());
        self.result.clone()
    }
}

fn elevated_payload() -> ElevatedPayload {
    ElevatedPayload {
        processes: vec![
            process(
                200,
                "app.exe",
                Some(r"C:\ProgramData\SysPulse\app.exe"),
                Some("app.exe --elevated"),
            ),
            process(
                300,
                "lsass.exe",
                Some(r"C:\Windows\System32\lsass.exe"),
                Some("lsass.exe"),
            ),
        ],
        persistence: vec![persistence_entry(
            PersistenceType::RegistryRun,
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            "ElevatedRun",
            Some(r"C:\Windows\System32\elevated.exe"),
        )],
        coverage: vec![
            CoverageEntry {
                module: ModuleId::Processes,
                status: CoverageStatus::Complete,
                reason: None,
                details: vec!["cobertura elevada".to_string()],
            },
            CoverageEntry {
                module: ModuleId::Persistence,
                status: CoverageStatus::Complete,
                reason: None,
                details: vec!["persistencia elevada".to_string()],
            },
        ],
    }
}

#[test]
fn engine_con_provider_exitoso_mezcla_salida_y_marca_used() {
    let runner = ScriptRunner::new(full_responses());
    let host = host();
    let provider = FakeProvider::ok(elevated_payload());
    let mut options = EngineOptions::new(&runner, &host, "win32");
    options.profile = Profile::Full;
    options.elevate = true;
    options.elevation = Some(&provider);
    options.scan_id = Some(SCAN_ID);

    let result = run_scan(&options).expect("escaneo con elevación");
    assert!(result.report.elevation.requested);
    assert!(result.report.elevation.used);
    assert_eq!(result.report.elevation.reason, None);

    let app = result
        .snapshot
        .processes
        .iter()
        .find(|item| item.name == "app.exe")
        .expect("proceso app normalizado");
    assert_eq!(app.command_hash, hash_command(Some("app.exe --elevated")));
    assert!(result.snapshot.processes.iter().any(|item| {
        item.path
            .as_deref()
            .is_some_and(|path| path.to_lowercase().contains("lsass.exe"))
    }));
    assert!(
        result
            .snapshot
            .persistence
            .iter()
            .any(|item| item.name == "ElevatedRun")
    );

    let processes_coverage = result
        .report
        .coverage
        .iter()
        .find(|entry| entry.module == ModuleId::Processes)
        .unwrap();
    assert_eq!(processes_coverage.details, vec!["cobertura elevada"]);
    let persistence_coverage = result
        .report
        .coverage
        .iter()
        .find(|entry| entry.module == ModuleId::Persistence)
        .unwrap();
    assert_eq!(persistence_coverage.details, vec!["persistencia elevada"]);

    let requests = provider.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].scan_id, SCAN_ID);
    assert_eq!(
        requests[0].modules,
        vec![ModuleId::Processes, ModuleId::Persistence]
    );
    assert_eq!(requests[0].timeout_ms, None);

    let value = serde_json::to_value(&result.report).unwrap();
    assert!(validate_scan_report(&value).is_empty());
}

fn assert_not_applied(result: &syspulse_diagnostics::types::ScanResult, reason_part: &str) {
    assert!(result.report.elevation.requested);
    assert!(!result.report.elevation.used);
    let reason = result
        .report
        .elevation
        .reason
        .as_deref()
        .expect("motivo de elevación");
    assert!(reason.contains(reason_part), "motivo: {reason}");
    assert!(
        result
            .snapshot
            .processes
            .iter()
            .all(|item| item.name != "lsass.exe"),
        "no debe mezclarse salida elevada"
    );
    assert!(result.snapshot.persistence.is_empty());
    for module in [ModuleId::Processes, ModuleId::Persistence] {
        let entry = result
            .report
            .coverage
            .iter()
            .find(|entry| entry.module == module)
            .expect("cobertura del módulo");
        assert_eq!(entry.status, CoverageStatus::Complete);
        assert!(
            entry
                .details
                .iter()
                .any(|detail| detail == &format!("Elevación no aplicada: {reason}")),
            "detalle ausente en {module:?}: {:?}",
            entry.details
        );
    }
}

#[test]
fn engine_rechazo_uac_no_mezcla_salida_y_marca_no_aplicada() {
    let runner = ScriptRunner::new(full_responses());
    let host = host();
    let provider = FakeProvider::err(ElevationError::Denied { code: 1223 });
    let mut options = EngineOptions::new(&runner, &host, "win32");
    options.profile = Profile::Full;
    options.elevate = true;
    options.elevation = Some(&provider);
    options.scan_id = Some(SCAN_ID);

    let result = run_scan(&options).expect("escaneo con rechazo UAC");
    assert_not_applied(&result, "1223");
    assert!(
        result
            .report
            .elevation
            .reason
            .as_deref()
            .unwrap()
            .contains("UAC")
    );
    assert_eq!(provider.requests().len(), 1);
}

#[test]
fn engine_timeout_de_elevacion_no_mezcla_salida() {
    let runner = ScriptRunner::new(full_responses());
    let host = host();
    let provider = FakeProvider::err(ElevationError::Timeout {
        timeout_ms: ELEVATED_JOB_TIMEOUT_MS,
    });
    let mut options = EngineOptions::new(&runner, &host, "win32");
    options.profile = Profile::Full;
    options.elevate = true;
    options.elevation = Some(&provider);
    options.scan_id = Some(SCAN_ID);

    let result = run_scan(&options).expect("escaneo con timeout de elevación");
    assert_not_applied(&result, "tiempo máximo de espera");
    assert!(
        result
            .report
            .elevation
            .reason
            .as_deref()
            .unwrap()
            .contains("180000")
    );
}

#[test]
fn engine_salida_invalida_no_mezcla_datos() {
    let runner = ScriptRunner::new(full_responses());
    let host = host();
    let provider = FakeProvider::err(ElevationError::InvalidOutput(
        "out.json corrupto".to_string(),
    ));
    let mut options = EngineOptions::new(&runner, &host, "win32");
    options.profile = Profile::Full;
    options.elevate = true;
    options.elevation = Some(&provider);
    options.scan_id = Some(SCAN_ID);

    let result = run_scan(&options).expect("escaneo con salida inválida");
    assert_not_applied(&result, "Salida elevada inválida: out.json corrupto");
}

#[test]
fn engine_fuera_de_windows_no_invoca_al_provider() {
    let runner = ScriptRunner::new(full_responses());
    let mut host = host();
    host.platform = "linux".to_string();
    let provider = FakeProvider::err(ElevationError::Unsupported);
    let mut options = EngineOptions::new(&runner, &host, "linux");
    options.profile = Profile::Full;
    options.elevate = true;
    options.elevation = Some(&provider);
    options.scan_id = Some(SCAN_ID);

    let result = run_scan(&options).expect("escaneo fuera de Windows");
    assert!(result.report.elevation.requested);
    assert!(!result.report.elevation.used);
    assert_eq!(
        result.report.elevation.reason.as_deref(),
        Some("Elevación solo disponible en Windows")
    );
    assert!(provider.requests().is_empty());
}

#[test]
fn headless_ejecuta_solo_modulos_permitidos() {
    let runner = ScriptRunner::new(full_responses());
    let job = create_elevated_job(SCAN_ID, ELEVATED_MODULES.to_vec());

    let result = ejecutar_elevated_job_headless(&job, &runner, &host(), None);
    assert!(result.ok);
    assert!(result.elevated);
    assert_eq!(result.version, 1);
    assert_eq!(result.scan_id, SCAN_ID);
    assert_eq!(result.error, None);
    assert!(validate_elevated_result(&result).is_empty());
    assert_eq!(result.processes.len(), 2);
    assert!(
        result
            .coverage
            .iter()
            .any(|entry| entry.module == ModuleId::Processes)
    );
    assert!(
        result
            .coverage
            .iter()
            .any(|entry| entry.module == ModuleId::Persistence)
    );
    assert!(runner.called_with("Win32_Process"));
    assert!(runner.called_with("Get-ScheduledTask"));
    assert!(runner.called_with("Win32_Service"));
    let payload = result.into_payload(SCAN_ID).expect("payload válido");
    assert_eq!(payload.processes.len(), 2);

    let only_processes_runner = ScriptRunner::new(full_responses());
    let only_processes = create_elevated_job(SCAN_ID, vec![ModuleId::Processes]);
    let result =
        ejecutar_elevated_job_headless(&only_processes, &only_processes_runner, &host(), None);
    assert!(result.ok);
    assert!(result.persistence.is_empty());
    assert!(only_processes_runner.called_with("Win32_Process"));
    assert!(!only_processes_runner.called_with("Get-ScheduledTask"));
}

#[test]
fn headless_rechaza_job_invalido_y_cancelacion_previa() {
    let runner = ScriptRunner::new(full_responses());
    let invalid = create_elevated_job("../escape", vec![ModuleId::Processes]);
    let result = ejecutar_elevated_job_headless(&invalid, &runner, &host(), None);
    assert!(!result.ok);
    let error = result.error.expect("error de job inválido");
    assert!(error.starts_with("Job inválido:"), "{error}");
    assert!(error.contains("scanId"), "{error}");
    assert!(result.processes.is_empty());
    assert!(runner.calls().is_empty());

    let cancel = CancelToken::new();
    assert!(cancel.cancel(CancelReason::User));
    let valid = create_elevated_job(SCAN_ID, ELEVATED_MODULES.to_vec());
    let result = ejecutar_elevated_job_headless(&valid, &runner, &host(), Some(cancel));
    assert!(!result.ok);
    assert_eq!(result.error.as_deref(), Some("Operación cancelada"));
    assert!(runner.calls().is_empty());
}

struct SlowRunner {
    calls: Mutex<usize>,
}

impl SlowRunner {
    fn new() -> Self {
        Self {
            calls: Mutex::new(0),
        }
    }

    fn calls(&self) -> usize {
        *self.calls.lock().unwrap()
    }
}

impl CommandRunner for SlowRunner {
    fn run(&self, _file: &str, _args: &[String], options: &CommandOptions) -> CommandResult {
        *self.calls.lock().unwrap() += 1;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if options
                .cancel
                .as_ref()
                .is_some_and(|token| token.is_cancelled())
            {
                return CommandResult::aborted();
            }
            thread::sleep(Duration::from_millis(5));
        }
        CommandResult::failure("sin cancelación")
    }
}

#[test]
fn headless_timeout_inyectable_cancela_recoleccion() {
    let runner = SlowRunner::new();
    let mut job = create_elevated_job(SCAN_ID, ELEVATED_MODULES.to_vec());
    job.timeout_ms = Some(40);

    let result = ejecutar_elevated_job_headless(&job, &runner, &host(), None);
    assert!(!result.ok);
    assert!(runner.calls() >= 1);
    assert_eq!(
        result.error.as_deref(),
        Some("Timeout interno de _elevated (40ms)")
    );
    assert!(result.processes.is_empty());
    assert!(result.persistence.is_empty());
}
