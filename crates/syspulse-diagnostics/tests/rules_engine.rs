use std::sync::Mutex;

use serde_json::json;

use syspulse_diagnostics::baseline::BASELINE_SCHEMA_VERSION;
use syspulse_diagnostics::collectors::Collector;
use syspulse_diagnostics::collectors::network::NetworkCollector;
use syspulse_diagnostics::engine::{EngineOptions, ScanError, run_scan};
use syspulse_diagnostics::rules::evaluate_rules;
use syspulse_diagnostics::runner::{CancelReason, CancelToken, CommandRunner};
use syspulse_diagnostics::schema::{severity_rank, validate_scan_report};
use syspulse_diagnostics::types::{
    Baseline, BaselineHost, CategoryDiff, ChangedItem, CollectorContext, CommandOptions,
    CommandResult, CoverageStatus, DiffResult, Finding, HostInfo, IntegrityEntry, ModuleId,
    NormalizedPersistence, NormalizedPort, NormalizedProcess, PersistenceEntry, PersistenceType,
    PrivilegeLevel, ProcessInfo, Profile, Protocol, RuleContext, Severity, SurfaceEntry,
};
use syspulse_diagnostics::util::parse_timestamp_millis;

const SIGNATURE_MAX_AGE_MS: i64 = 7 * 24 * 60 * 60 * 1000;

fn host() -> HostInfo {
    HostInfo {
        name: "TEST".to_string(),
        user: "tester".to_string(),
        domain: Some("TEST".to_string()),
        platform: "win32".to_string(),
        release: "10.0.26100".to_string(),
    }
}

fn empty_baseline() -> Baseline {
    Baseline {
        schema_version: BASELINE_SCHEMA_VERSION,
        created_at: "2026-12-01T00:00:00.000Z".to_string(),
        host: BaselineHost {
            name: "TEST".to_string(),
            user: "tester".to_string(),
        },
        profile: Profile::Full,
        modules: ModuleId::ALL.to_vec(),
        privilege: PrivilegeLevel::Standard,
        processes: Vec::new(),
        listening: Vec::new(),
        persistence: Vec::new(),
        integrity: Vec::new(),
        surface: Vec::new(),
    }
}

fn empty_diff() -> DiffResult {
    DiffResult {
        baseline_path: "baseline.json".to_string(),
        baseline_created_at: "2026-12-01T00:00:00.000Z".to_string(),
        skipped: Vec::new(),
        notes: Vec::new(),
        processes: CategoryDiff::default(),
        listening: CategoryDiff::default(),
        persistence: CategoryDiff::default(),
        integrity: CategoryDiff::default(),
        surface: CategoryDiff::default(),
    }
}

fn surface_defender(
    antivirus: Option<bool>,
    realtime: Option<bool>,
    signature_version: Option<&str>,
    signature_updated_at: Option<&str>,
) -> SurfaceEntry {
    SurfaceEntry::Defender {
        key: "defender".to_string(),
        antivirus_enabled: antivirus,
        real_time_protection_enabled: realtime,
        signature_version: signature_version.map(str::to_string),
        signature_updated_at: signature_updated_at.map(str::to_string),
    }
}

fn evaluate_surface(
    surface: &[SurfaceEntry],
    baseline: Option<&Baseline>,
    diff: Option<&DiffResult>,
    now_ms: i64,
) -> Vec<Finding> {
    let host = host();
    evaluate_rules(&RuleContext {
        host: &host,
        processes: &[],
        listening: &[],
        persistence: &[],
        integrity: &[],
        surface,
        baseline,
        diff,
        now_ms,
    })
}

fn process_info(pid: u32, name: &str, path: &str) -> ProcessInfo {
    ProcessInfo {
        pid,
        parent_pid: 4,
        name: name.to_string(),
        path: Some(path.to_string()),
        command_line: None,
        parent_name: Some("explorer.exe".to_string()),
        cpu_seconds: None,
        working_set_bytes: None,
    }
}

#[test]
fn reglas_processes_masquerading_y_remota_aceptada() {
    let host = host();
    let fake_system = process_info(4242, "svchost.exe", r"C:\Fake\svchost.exe");
    let findings = evaluate_rules(&RuleContext {
        host: &host,
        processes: std::slice::from_ref(&fake_system),
        listening: &[],
        persistence: &[],
        integrity: &[],
        surface: &[],
        baseline: None,
        diff: None,
        now_ms: 0,
    });
    let masquerade = findings
        .iter()
        .find(|finding| finding.id.starts_with("proc-masquerade-"))
        .expect("finding de masquerading");
    assert_eq!(masquerade.module, ModuleId::Processes);
    assert_eq!(masquerade.severity, Severity::Alta);
    assert_eq!(
        masquerade.title,
        "Posible masquerading de binario del sistema"
    );
    assert_eq!(masquerade.evidence["path"], json!(r"C:\Fake\svchost.exe"));

    let remote = process_info(5000, "AnyDesk.exe", r"C:\Program Files\AnyDesk\AnyDesk.exe");
    let mut baseline = empty_baseline();
    baseline.processes.push(NormalizedProcess {
        key: r"c:\program files\anydesk\anydesk.exe".to_string(),
        name: "AnyDesk.exe".to_string(),
        path: Some(r"C:\Program Files\AnyDesk\AnyDesk.exe".to_string()),
        parent_name: None,
        command_hash: None,
    });
    let findings = evaluate_rules(&RuleContext {
        host: &host,
        processes: std::slice::from_ref(&remote),
        listening: &[],
        persistence: &[],
        integrity: &[],
        surface: &[],
        baseline: Some(&baseline),
        diff: None,
        now_ms: 0,
    });
    let remote_finding = findings
        .iter()
        .find(|finding| finding.id.starts_with("proc-remote-tool-"))
        .expect("finding de herramienta remota");
    assert_eq!(remote_finding.module, ModuleId::Processes);
    assert_eq!(remote_finding.severity, Severity::Info);
    assert_eq!(remote_finding.evidence["acceptedInBaseline"], json!(true));
    assert_eq!(remote_finding.evidence["tool"], json!("AnyDesk"));

    let findings_without_baseline = evaluate_rules(&RuleContext {
        host: &host,
        processes: std::slice::from_ref(&remote),
        listening: &[],
        persistence: &[],
        integrity: &[],
        surface: &[],
        baseline: None,
        diff: None,
        now_ms: 0,
    });
    let unaccepted = findings_without_baseline
        .iter()
        .find(|finding| finding.id.starts_with("proc-remote-tool-"))
        .expect("finding sin baseline");
    assert_eq!(unaccepted.severity, Severity::Media);
    assert_eq!(unaccepted.evidence["acceptedInBaseline"], json!(false));
}

#[test]
fn reglas_network_udp_efimero_es_info() {
    let host = host();
    let mut diff = empty_diff();
    diff.listening.added.push(NormalizedPort {
        key: "udp:0.0.0.0:53530".to_string(),
        protocol: Protocol::Udp,
        address: "0.0.0.0".to_string(),
        port: 53530,
        process: Some("svc.exe".to_string()),
    });
    let findings = evaluate_rules(&RuleContext {
        host: &host,
        processes: &[],
        listening: &[],
        persistence: &[],
        integrity: &[],
        surface: &[],
        baseline: None,
        diff: Some(&diff),
        now_ms: 0,
    });
    let finding = findings
        .iter()
        .find(|finding| finding.id.starts_with("net-new-listener-"))
        .expect("finding de puerto UDP nuevo");
    assert_eq!(finding.module, ModuleId::Network);
    assert_eq!(finding.severity, Severity::Info);
    assert_eq!(
        finding.title,
        "Puerto UDP efímero nuevo respecto al baseline"
    );
    assert_eq!(finding.evidence["ephemeralUdp"], json!(true));
    assert_eq!(finding.evidence["port"], json!(53530));
}

#[test]
fn reglas_persistence_detecta_inline_y_unsigned_sin_duplicar_persist_new() {
    let host = host();
    let entry = PersistenceEntry {
        kind: PersistenceType::RegistryRun,
        location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
        name: "Updater".to_string(),
        command: Some("powershell.exe -WindowStyle Hidden -EncodedCommand SQBFAFgA".to_string()),
        enabled: true,
    };
    let source = format!(
        "persistence:{}:{}:{}",
        entry.kind.as_str(),
        entry.location,
        entry.name
    );
    let integrity = IntegrityEntry {
        path: r"C:\ProgramData\Updater\updater.exe".to_string(),
        resolved_path: None,
        sources: vec![source],
        exists: true,
        size: Some(100),
        modified_at: None,
        sha256: Some("deadbeef".to_string()),
        signature_status: Some("NotSigned".to_string()),
        signer: None,
        error: None,
    };
    let mut diff = empty_diff();
    diff.persistence.added.push(NormalizedPersistence {
        key: format!("{}:{}:{}", entry.kind.as_str(), entry.location, entry.name).to_lowercase(),
        kind: entry.kind,
        location: entry.location.clone(),
        name: entry.name.clone(),
        command_hash: None,
        enabled: true,
    });

    let findings = evaluate_rules(&RuleContext {
        host: &host,
        processes: &[],
        listening: &[],
        persistence: std::slice::from_ref(&entry),
        integrity: std::slice::from_ref(&integrity),
        surface: &[],
        baseline: None,
        diff: Some(&diff),
        now_ms: 0,
    });

    let suspicious = findings
        .iter()
        .find(|finding| finding.id.starts_with("persist-suspicious-"))
        .expect("finding de persistencia sospechosa");
    assert_eq!(suspicious.severity, Severity::Alta);
    assert_eq!(
        suspicious.title,
        "Persistencia con ejecución inline sospechosa"
    );
    assert_eq!(
        suspicious.evidence["inlineExecution"]["encodedCommand"],
        json!(true)
    );
    assert_eq!(
        suspicious.evidence["inlineExecution"]["hidden"],
        json!(true)
    );

    let unsigned = findings
        .iter()
        .find(|finding| finding.id.starts_with("persist-unsigned-"))
        .expect("finding unsigned");
    assert_eq!(unsigned.severity, Severity::Media);
    assert!(unsigned.title.contains("sin firma válida"));
    assert_eq!(unsigned.evidence["signatureStatus"], json!("NotSigned"));

    assert!(
        !findings
            .iter()
            .any(|finding| finding.id.starts_with("persist-new-")),
        "no debe duplicarse persist-new: {:?}",
        findings
            .iter()
            .map(|finding| &finding.id)
            .collect::<Vec<_>>()
    );
}

#[test]
fn reglas_integrity_hash_mismatch_es_critica() {
    let host = host();
    let entry = IntegrityEntry {
        path: r"C:\ProgramData\App\bad.exe".to_string(),
        resolved_path: None,
        sources: Vec::new(),
        exists: true,
        size: Some(10),
        modified_at: None,
        sha256: Some("dead".to_string()),
        signature_status: Some("HashMismatch".to_string()),
        signer: None,
        error: None,
    };
    let findings = evaluate_rules(&RuleContext {
        host: &host,
        processes: &[],
        listening: &[],
        persistence: &[],
        integrity: std::slice::from_ref(&entry),
        surface: &[],
        baseline: None,
        diff: None,
        now_ms: 0,
    });
    let finding = findings
        .iter()
        .find(|finding| finding.id.starts_with("integrity-hash-mismatch-"))
        .expect("finding HashMismatch");
    assert_eq!(finding.module, ModuleId::Integrity);
    assert_eq!(finding.severity, Severity::Critica);
    assert_eq!(
        finding.title,
        "Firma con hash inválido (posible binario alterado)"
    );
    assert_eq!(finding.evidence["signatureStatus"], json!("HashMismatch"));
}

#[test]
fn reglas_integrity_resumen_info_tope_30_y_truncated() {
    let host = host();
    let mut entries: Vec<IntegrityEntry> = (0..31)
        .map(|index| IntegrityEntry {
            path: format!(r"C:\ProgramData\Unsigned\file{index:02}.exe"),
            resolved_path: None,
            sources: Vec::new(),
            exists: true,
            size: Some(10),
            modified_at: None,
            sha256: Some(format!("hash{index:02}")),
            signature_status: Some("NotSigned".to_string()),
            signer: None,
            error: None,
        })
        .collect();
    entries.push(IntegrityEntry {
        path: r"C:\ProgramData\Unsigned\valid.exe".to_string(),
        resolved_path: None,
        sources: Vec::new(),
        exists: true,
        size: Some(10),
        modified_at: None,
        sha256: Some("validhash".to_string()),
        signature_status: Some("Valid".to_string()),
        signer: Some("CN=Valid".to_string()),
        error: None,
    });
    entries.push(IntegrityEntry {
        path: r"C:\ProgramData\Unsigned\sin-hash.exe".to_string(),
        resolved_path: None,
        sources: Vec::new(),
        exists: false,
        size: None,
        modified_at: None,
        sha256: None,
        signature_status: None,
        signer: None,
        error: None,
    });

    let findings = evaluate_rules(&RuleContext {
        host: &host,
        processes: &[],
        listening: &[],
        persistence: &[],
        integrity: &entries,
        surface: &[],
        baseline: None,
        diff: None,
        now_ms: 0,
    });
    assert_eq!(findings.len(), 1);
    let summary = &findings[0];
    assert_eq!(summary.id, "integrity-unsigned-summary");
    assert_eq!(summary.module, ModuleId::Integrity);
    assert_eq!(summary.severity, Severity::Info);
    assert_eq!(summary.evidence["total"], json!(31));
    assert_eq!(summary.evidence["shown"], json!(30));
    assert_eq!(summary.evidence["truncated"], json!(true));
    assert_eq!(summary.evidence["items"].as_array().map(Vec::len), Some(30));
}

#[test]
fn reglas_surface_av_desactivado_con_y_sin_terceros() {
    let defender = surface_defender(Some(false), Some(true), Some("1.0"), None);

    let without = evaluate_surface(std::slice::from_ref(&defender), None, None, 0);
    let finding = without
        .iter()
        .find(|finding| finding.id.starts_with("surface-antivirus-off-"))
        .expect("finding antivirus sin terceros");
    assert_eq!(finding.severity, Severity::Alta);
    assert_eq!(finding.title, "Windows Defender desactivado");
    assert_eq!(finding.evidence["thirdPartyAv"], json!([]));

    let security_center = SurfaceEntry::SecurityCenter {
        key: "security-center".to_string(),
        antivirus_products: vec!["OtherAV".to_string()],
    };
    let with = evaluate_surface(&[defender, security_center], None, None, 0);
    let finding = with
        .iter()
        .find(|finding| finding.id.starts_with("surface-antivirus-off-"))
        .expect("finding antivirus con terceros");
    assert_eq!(finding.severity, Severity::Info);
    assert_eq!(
        finding.title,
        "Windows Defender desactivado; hay antivirus de terceros"
    );
    assert_eq!(finding.evidence["thirdPartyAv"], json!(["OtherAV"]));
}

#[test]
fn reglas_surface_firma_desactualizada_usa_now_ms() {
    let updated = "2026-01-01T00:00:00.000Z";
    let updated_ms = parse_timestamp_millis(updated).expect("fecha parseable");
    let defender = surface_defender(Some(true), Some(true), Some("1.0"), Some(updated));

    let old = evaluate_surface(
        std::slice::from_ref(&defender),
        None,
        None,
        updated_ms + SIGNATURE_MAX_AGE_MS + 1,
    );
    let finding = old
        .iter()
        .find(|finding| finding.id.starts_with("surface-signature-old-"))
        .expect("finding de firma vieja");
    assert_eq!(finding.severity, Severity::Media);
    assert_eq!(finding.title, "Firmas de Windows Defender desactualizadas");
    assert_eq!(
        finding.triggered_signal,
        "Última firma: 2026-01-01T00:00:00.000Z"
    );

    let boundary = evaluate_surface(
        std::slice::from_ref(&defender),
        None,
        None,
        updated_ms + SIGNATURE_MAX_AGE_MS,
    );
    assert!(
        !boundary
            .iter()
            .any(|finding| finding.id.starts_with("surface-signature-old-"))
    );
}

#[test]
fn reglas_surface_actualizacion_solo_de_firmas_es_info() {
    let after = surface_defender(
        Some(true),
        Some(true),
        Some("2.0"),
        Some("2026-12-26T00:00:00.000Z"),
    );
    let mut diff = empty_diff();
    diff.surface.changed.push(ChangedItem {
        key: "defender".to_string(),
        field: "attributes".to_string(),
        before: json!({
            "kind": "defender",
            "antivirusEnabled": true,
            "realTimeProtectionEnabled": true,
            "signatureVersion": "1.0",
            "signatureUpdatedAt": "2026-12-20T00:00:00.000Z"
        }),
        after: json!({
            "kind": "defender",
            "antivirusEnabled": true,
            "realTimeProtectionEnabled": true,
            "signatureVersion": "2.0",
            "signatureUpdatedAt": "2026-12-26T00:00:00.000Z"
        }),
        item: after.clone(),
    });
    let now_ms = parse_timestamp_millis("2026-12-27T00:00:00.000Z").expect("fecha fija");

    let findings = evaluate_surface(&[after], None, Some(&diff), now_ms);
    let finding = findings
        .iter()
        .find(|finding| finding.id.starts_with("surface-signatures-updated-"))
        .expect("finding de firmas actualizadas");
    assert_eq!(finding.severity, Severity::Info);
    assert_eq!(finding.title, "Firmas de Windows Defender actualizadas");
    assert!(
        !findings
            .iter()
            .any(|finding| finding.id.starts_with("surface-config-changed-"))
    );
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
    cancel_on: Option<(&'static str, CancelToken)>,
}

impl ScriptRunner {
    fn new(responses: Vec<Response>) -> Self {
        Self {
            responses,
            calls: Mutex::new(Vec::new()),
            cancel_on: None,
        }
    }

    fn cancel_on(mut self, fragment: &'static str, token: CancelToken) -> Self {
        self.cancel_on = Some((fragment, token));
        self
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
        if let Some((fragment, token)) = &self.cancel_on
            && joined.contains(fragment)
        {
            token.cancel(CancelReason::User);
            return CommandResult::aborted();
        }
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

const PROCESS_LOAD_JSON: &str = r#"[
  {"Id":100,"CPU":1.0,"WorkingSet64":1000},
  {"Id":200,"CPU":2.0,"WorkingSet64":2000}
]"#;

const TCP_JSON: &str = r#"[{"LocalAddress":"0.0.0.0","LocalPort":445,"OwningProcess":200}]"#;
const UDP_JSON: &str = r#"[{"LocalAddress":"0.0.0.0","LocalPort":53530,"OwningProcess":200}]"#;
const PERSISTENCE_JSON: &str =
    r#"{"registry":[],"startup":[],"tasks":[],"hklm":[],"services":[],"errors":[]}"#;

const INTEGRITY_JSON: &str = r#"[
  {"path":"C:\\Windows\\System32\\svchost.exe","resolvedPath":null,"exists":true,"size":123,"modifiedAt":null,"sha256":"aaa111","signatureStatus":"HashMismatch","signer":null,"error":null},
  {"path":"C:\\ProgramData\\SysPulse\\app.exe","resolvedPath":null,"exists":true,"size":456,"modifiedAt":null,"sha256":"bbb222","signatureStatus":"NotSigned","signer":null,"error":null}
]"#;

const SURFACE_JSON: &str = r#"{
  "firewall":[{"Name":"Domain","Enabled":true,"DefaultInboundAction":"Block","DefaultOutboundAction":"Allow"}],
  "defender":{"antivirusEnabled":false,"realTimeProtectionEnabled":true,"signatureVersion":"1.2.3","signatureUpdatedAt":"2026-12-20T00:00:00.000Z"},
  "securityCenter":[],
  "software":[{"scope":"HKLM","name":"AnyDesk","version":"8.0","publisher":"AnyDesk","installDate":"","registryKey":"AnyDesk"}],
  "rdp":{"fDenyTSConnections":0},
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

#[test]
fn engine_quick_solo_corre_sus_modulos() {
    let runner = ScriptRunner::new(full_responses());
    let host = host();
    let mut options = EngineOptions::new(&runner, &host, "win32");
    options.profile = Profile::Quick;
    options.scan_id = Some("scan-quick");

    let result = run_scan(&options).expect("escaneo quick");
    assert_eq!(result.report.schema_version, 1);
    assert_eq!(result.report.scan_id, "scan-quick");
    assert_eq!(result.report.profile, Profile::Quick);
    assert!(!result.report.elevation.requested);
    assert!(!result.report.elevation.used);
    assert_eq!(
        result
            .report
            .coverage
            .iter()
            .map(|entry| entry.module)
            .collect::<Vec<_>>(),
        vec![ModuleId::Processes, ModuleId::Network, ModuleId::Surface]
    );
    assert!(!result.snapshot.processes.is_empty());
    assert!(!result.snapshot.listening.is_empty());
    assert!(result.snapshot.persistence.is_empty());
    assert!(result.snapshot.integrity.is_empty());
    assert!(!result.snapshot.surface.is_empty());

    assert!(runner.called_with("Win32_Process"));
    assert!(runner.called_with("Get-NetTCPConnection"));
    assert!(runner.called_with("Get-MpComputerStatus"));
    assert!(!runner.called_with("Get-ScheduledTask"));
    assert!(!runner.called_with("SYSPULSE_TARGETS_FILE"));

    let value = serde_json::to_value(&result.report).expect("reporte serializable");
    let errors = validate_scan_report(&value);
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn engine_full_ordena_findings_y_arma_reporte_valido() {
    let runner = ScriptRunner::new(full_responses());
    let host = host();
    let fixed = || parse_timestamp_millis("2026-12-27T00:00:00.000Z").expect("fecha fija");
    let clock: &dyn Fn() -> i64 = &fixed;
    let mut options = EngineOptions::new(&runner, &host, "win32");
    options.profile = Profile::Full;
    options.clock = Some(clock);
    options.scan_id = Some("scan-full");

    let result = run_scan(&options).expect("escaneo full");
    assert_eq!(result.report.profile, Profile::Full);
    assert_eq!(result.report.scan_id, "scan-full");
    assert_eq!(result.report.timestamp, "2026-12-27T00:00:00.000Z");
    assert_eq!(result.report.duration_ms, 0);
    assert_eq!(
        result
            .report
            .coverage
            .iter()
            .map(|entry| entry.module)
            .collect::<Vec<_>>(),
        ModuleId::ALL.to_vec()
    );
    assert!(
        result
            .report
            .coverage
            .iter()
            .all(|entry| entry.status == CoverageStatus::Complete)
    );
    assert_eq!(result.snapshot.processes.len(), 2);
    assert_eq!(result.snapshot.listening.len(), 2);
    assert!(result.snapshot.persistence.is_empty());
    assert_eq!(result.snapshot.integrity.len(), 2);
    assert_eq!(result.snapshot.surface.len(), 5);

    let findings = &result.report.findings;
    assert!(!findings.is_empty(), "el escaneo debe producir findings");
    let hash_mismatch = findings
        .iter()
        .find(|finding| finding.id.starts_with("integrity-hash-mismatch-"))
        .expect("finding crítico");
    assert_eq!(hash_mismatch.severity, Severity::Critica);

    let summary = findings
        .iter()
        .find(|finding| finding.id == "integrity-unsigned-summary")
        .expect("resumen de integridad");
    assert_eq!(summary.severity, Severity::Info);
    assert_eq!(summary.evidence["total"], json!(2));
    assert_eq!(summary.evidence["shown"], json!(2));
    assert_eq!(summary.evidence["truncated"], json!(false));

    assert!(
        findings
            .windows(2)
            .all(|pair| severity_rank(pair[0].severity) <= severity_rank(pair[1].severity)),
        "findings fuera de orden: {:?}",
        findings
            .iter()
            .map(|finding| (finding.id.clone(), finding.severity))
            .collect::<Vec<_>>()
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.id.starts_with("surface-antivirus-off-"))
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.id.starts_with("net-risky-port-"))
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.id.starts_with("surface-rdp-enabled-"))
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.id.starts_with("surface-remote-tool-"))
    );

    let value = serde_json::to_value(&result.report).expect("reporte serializable");
    let errors = validate_scan_report(&value);
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn engine_elevate_en_windows_degrada_con_cobertura_parcial() {
    let host = host();

    let runner = ScriptRunner::new(full_responses());
    let mut options = EngineOptions::new(&runner, &host, "win32");
    options.profile = Profile::Full;
    options.elevate = true;
    let full = run_scan(&options).expect("full con elevación degradada");
    assert!(full.report.elevation.requested);
    assert!(!full.report.elevation.used);
    assert_eq!(
        full.report.elevation.reason.as_deref(),
        Some("Elevación UAC disponible en el Hito 3")
    );
    for module in [ModuleId::Processes, ModuleId::Persistence] {
        let entry = full
            .report
            .coverage
            .iter()
            .find(|entry| entry.module == module)
            .expect("cobertura del módulo presente");
        assert!(
            entry
                .details
                .iter()
                .any(|detail| detail
                    == "Elevación no aplicada: Elevación UAC disponible en el Hito 3"),
            "detalle de elevación ausente en {module:?}: {:?}",
            entry.details
        );
        assert_eq!(entry.status, CoverageStatus::Complete);
    }

    let quick_runner = ScriptRunner::new(full_responses());
    let mut quick_options = EngineOptions::new(&quick_runner, &host, "win32");
    quick_options.profile = Profile::Quick;
    quick_options.elevate = true;
    let quick = run_scan(&quick_options).expect("quick con elevación degradada");
    assert!(!quick.report.elevation.used);
    assert_eq!(
        quick.report.elevation.reason.as_deref(),
        Some("Elevación UAC disponible en el Hito 3")
    );
    let processes = quick
        .report
        .coverage
        .iter()
        .find(|entry| entry.module == ModuleId::Processes)
        .expect("cobertura de procesos");
    assert!(
        processes
            .details
            .iter()
            .any(|detail| detail.contains("Elevación no aplicada"))
    );
    assert!(
        quick
            .report
            .coverage
            .iter()
            .all(|entry| entry.module != ModuleId::Persistence)
    );
}

#[test]
fn engine_elevate_fuera_de_windows_usa_razon_especifica() {
    let runner = ScriptRunner::new(full_responses());
    let mut host = host();
    host.platform = "linux".to_string();
    let mut options = EngineOptions::new(&runner, &host, "linux");
    options.profile = Profile::Full;
    options.elevate = true;

    let result = run_scan(&options).expect("scan fuera de Windows");
    assert!(result.report.elevation.requested);
    assert!(!result.report.elevation.used);
    assert_eq!(
        result.report.elevation.reason.as_deref(),
        Some("Elevación solo disponible en Windows")
    );
    assert!(runner.calls().is_empty());
    for module in [ModuleId::Processes, ModuleId::Persistence] {
        let entry = result
            .report
            .coverage
            .iter()
            .find(|entry| entry.module == module)
            .expect("cobertura del módulo presente");
        assert!(
            entry.details.iter().any(|detail| {
                detail == "Elevación no aplicada: Elevación solo disponible en Windows"
            }),
            "detalle de elevación ausente en {module:?}: {:?}",
            entry.details
        );
    }
}

#[test]
fn engine_cancelacion_previa_no_ejecuta_comandos() {
    let host = host();

    let runner = ScriptRunner::new(full_responses());
    let token = CancelToken::new();
    assert!(token.cancel(CancelReason::User));
    let mut options = EngineOptions::new(&runner, &host, "win32");
    options.profile = Profile::Full;
    options.cancel = Some(token);
    assert_eq!(run_scan(&options).unwrap_err(), ScanError::Cancelled);
    assert!(runner.calls().is_empty());

    let timeout_runner = ScriptRunner::new(full_responses());
    let timeout_token = CancelToken::new();
    assert!(timeout_token.cancel(CancelReason::GlobalTimeout));
    let mut timeout_options = EngineOptions::new(&timeout_runner, &host, "win32");
    timeout_options.profile = Profile::Full;
    timeout_options.cancel = Some(timeout_token);
    assert_eq!(run_scan(&timeout_options).unwrap_err(), ScanError::Timeout);
    assert!(timeout_runner.calls().is_empty());
}

#[test]
fn engine_cancelacion_intermedia_corta_sin_fallbacks() {
    let host = host();
    let token = CancelToken::new();
    let runner =
        ScriptRunner::new(full_responses()).cancel_on("Get-NetTCPConnection", token.clone());
    let mut options = EngineOptions::new(&runner, &host, "win32");
    options.profile = Profile::Quick;
    options.cancel = Some(token.clone());

    assert_eq!(run_scan(&options).unwrap_err(), ScanError::Cancelled);
    assert!(runner.called_with("Win32_Process"));
    assert!(runner.called_with("Get-NetTCPConnection"));
    assert!(!runner.called_with("Get-NetUDPEndpoint"));
    assert!(!runner.called_with("netstat"));
    assert!(!runner.called_with("Get-MpComputerStatus"));
    assert!(!runner.called_with("Get-ScheduledTask"));
    assert!(!runner.called_with("SYSPULSE_TARGETS_FILE"));

    let partial_token = CancelToken::new();
    let partial_runner = ScriptRunner::new(full_responses())
        .cancel_on("Get-NetTCPConnection", partial_token.clone());
    let context = CollectorContext {
        runner: &partial_runner,
        platform: "win32",
        host: &host,
        known_processes: &[],
        known_persistence: &[],
        elevated: false,
        cancel: Some(partial_token),
    };
    let collected = NetworkCollector.collect(&context);
    assert!(collected.items.is_empty());
    assert_eq!(collected.coverage.status, CoverageStatus::Partial);
    assert_eq!(collected.coverage.reason.as_deref(), Some("Cancelado"));
    assert!(
        collected
            .coverage
            .details
            .iter()
            .any(|detail| detail == "Get-NetTCPConnection cancelado")
    );
    assert!(!partial_runner.called_with("Get-NetUDPEndpoint"));
    assert!(!partial_runner.called_with("netstat"));
}
