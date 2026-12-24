use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use syspulse_core::audit::{AuditEntry, AuditPhase, AuditResult, AuditSink, MemoryAuditSink};
use syspulse_core::error::{AuditError, ControlError};
use syspulse_core::kill::{
    Clock, KillRequest, KillService, Platform, ProcessControl, ProcessTarget, TerminateOutcome,
    is_protected_name, is_protected_pid, normalize_process_name, parse_pid, sanitize_raw_pid,
};

struct FakeControl {
    self_pid: u64,
    parent_pid: Option<u64>,
    processes: Mutex<HashMap<u64, (String, TerminateOutcome)>>,
    events: Mutex<Vec<String>>,
    lookup_error: Option<ControlError>,
    terminate_error: Option<ControlError>,
}

impl FakeControl {
    fn new() -> Self {
        let mut processes = HashMap::new();
        processes.insert(1234, ("notepad.exe".to_string(), TerminateOutcome::Killed));
        processes.insert(2000, ("LSASS.EXE".to_string(), TerminateOutcome::Killed));
        processes.insert(
            3000,
            ("owned.exe".to_string(), TerminateOutcome::PermissionDenied),
        );
        processes.insert(4000, ("kernel_task".to_string(), TerminateOutcome::Killed));
        Self {
            self_pid: 1000,
            parent_pid: Some(900),
            processes: Mutex::new(processes),
            events: Mutex::new(Vec::new()),
            lookup_error: None,
            terminate_error: None,
        }
    }

    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }
}

impl ProcessControl for FakeControl {
    fn self_pid(&self) -> u64 {
        self.self_pid
    }

    fn parent_pid(&self) -> Option<u64> {
        self.parent_pid
    }

    fn lookup(&self, pid: u64) -> Result<Option<ProcessTarget>, ControlError> {
        self.events.lock().unwrap().push(format!("lookup:{pid}"));
        if let Some(error) = &self.lookup_error {
            return Err(error.clone());
        }
        Ok(self
            .processes
            .lock()
            .unwrap()
            .get(&pid)
            .map(|(name, _)| ProcessTarget { name: name.clone() }))
    }

    fn terminate(&self, pid: u64) -> Result<TerminateOutcome, ControlError> {
        self.events.lock().unwrap().push(format!("terminate:{pid}"));
        if let Some(error) = &self.terminate_error {
            return Err(error.clone());
        }
        let mut processes = self.processes.lock().unwrap();
        let Some((_, outcome)) = processes.get(&pid) else {
            return Ok(TerminateOutcome::NotFound);
        };
        let outcome = *outcome;
        if outcome == TerminateOutcome::Killed {
            processes.remove(&pid);
        }
        Ok(outcome)
    }
}

struct FailingSink {
    fail_attempt: bool,
    fail_result: bool,
    inner: MemoryAuditSink,
}

impl AuditSink for FailingSink {
    fn record(&self, entry: &AuditEntry) -> Result<(), AuditError> {
        match entry.phase {
            AuditPhase::Attempt if self.fail_attempt => {
                Err(AuditError::new("auditoría no disponible"))
            }
            AuditPhase::Outcome if self.fail_result => {
                Err(AuditError::new("auditoría no disponible"))
            }
            _ => self.inner.record(entry),
        }
    }
}

fn fixed_clock() -> Clock {
    Arc::new(|| {
        DateTime::parse_from_rfc3339("2026-01-02T03:04:05.678Z")
            .unwrap()
            .with_timezone(&Utc)
    })
}

fn service_with(
    control: Arc<FakeControl>,
    audit: Arc<dyn AuditSink>,
    platform: Platform,
) -> KillService {
    let counter = Arc::new(AtomicUsize::new(0));
    KillService::new(
        control,
        audit,
        platform,
        fixed_clock(),
        Arc::new(move || {
            let next = counter.fetch_add(1, Ordering::SeqCst) + 1;
            format!("req-{next}")
        }),
    )
}

fn service(control: Arc<FakeControl>, audit: Arc<MemoryAuditSink>) -> KillService {
    service_with(control, audit, Platform::Windows)
}

fn post(raw_pid: &str) -> KillRequest {
    KillRequest {
        raw_pid_segment: raw_pid.to_string(),
        method: "POST".to_string(),
        body: Some(json!({ "confirm": true })),
    }
}

fn error_of(body: &Value) -> &str {
    body["error"].as_str().unwrap_or_default()
}

#[test]
fn parse_pid_acepta_solo_enteros_positivos_decimales() {
    assert_eq!(parse_pid("1"), Some(1));
    assert_eq!(parse_pid("1234"), Some(1234));
    assert_eq!(parse_pid("4294967296"), Some(4_294_967_296));
    assert_eq!(parse_pid("9007199254740991"), Some(9_007_199_254_740_991));

    for raw in [
        "",
        "0",
        "-1",
        "1.5",
        "12.0",
        "1e3",
        "0x10",
        "+5",
        "12abc",
        " 12",
        "12 ",
        "abc",
        "01",
        "0012",
        "12\n",
        "9007199254740992",
        "99999999999999999999999999999999",
    ] {
        assert_eq!(parse_pid(raw), None, "debe rechazar {raw:?}");
    }
}

#[test]
fn normaliza_y_protege_nombres_criticos() {
    assert_eq!(normalize_process_name("  LSASS.EXE "), "lsass");
    assert_eq!(normalize_process_name("System"), "system");
    assert_eq!(normalize_process_name("notepad.exe.exe"), "notepad.exe");
    for name in [
        "System",
        "system",
        "SYSTEM.EXE",
        "System Idle Process",
        "Registry",
        "Memory Compression",
        "smss.exe",
        "csrss.EXE",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "winlogon.exe",
        "systemd",
        "init",
        "sshd",
        "launchd",
        "kernel_task",
        "  lsass.exe  ",
    ] {
        assert!(is_protected_name(name), "{name} debe estar protegido");
    }
    for name in [
        "notepad.exe",
        "explorer.exe",
        "chrome.exe",
        "lsass2.exe",
        "",
    ] {
        assert!(!is_protected_name(name), "{name} no debe estar protegido");
    }
}

#[test]
fn proteccion_de_pids_por_plataforma() {
    assert!(is_protected_pid(1000, Platform::Windows, 1000, Some(900)));
    assert!(is_protected_pid(900, Platform::Windows, 1000, Some(900)));
    assert!(is_protected_pid(4, Platform::Windows, 1000, Some(900)));
    assert!(is_protected_pid(0, Platform::Windows, 1000, Some(900)));
    assert!(!is_protected_pid(1, Platform::Windows, 1000, Some(900)));
    assert!(is_protected_pid(1, Platform::Linux, 1000, Some(900)));
    assert!(is_protected_pid(1, Platform::MacOs, 1000, Some(900)));
    assert!(is_protected_pid(0, Platform::Linux, 1000, None));
    assert!(!is_protected_pid(1234, Platform::Linux, 1000, Some(900)));
}

#[test]
fn sanitiza_raw_pid() {
    assert_eq!(sanitize_raw_pid("12\u{0}3\u{1f}4\u{7f}5"), "12345");
    let long = "x".repeat(100);
    assert_eq!(sanitize_raw_pid(&long).chars().count(), 64);
    assert_eq!(sanitize_raw_pid("abc"), "abc");
}

#[test]
fn pid_invalido_responde_400_y_audita_solo_result_invalid() {
    let control = Arc::new(FakeControl::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let service = service(control.clone(), audit.clone());

    let invalid = [
        "0",
        "-1",
        "1.5",
        "12.0",
        "1e3",
        "0x10",
        "+5",
        "12abc",
        " 12",
        "12 ",
        "abc",
        "9007199254740992",
        "01",
    ];
    for raw in invalid {
        let response = service.handle(post(raw));
        assert_eq!(response.status, 400, "debe rechazar {raw:?}");
        assert_eq!(response.body["ok"], json!(false));
        assert!(error_of(&response.body).contains("PID inválido"));
    }

    let entries = audit.entries();
    assert_eq!(entries.len(), invalid.len());
    for (entry, raw) in entries.iter().zip(invalid) {
        assert_eq!(entry.phase, AuditPhase::Outcome);
        assert_eq!(entry.result, Some(AuditResult::Invalid));
        assert_eq!(entry.status, Some(400));
        assert_eq!(entry.pid, None);
        assert_eq!(entry.raw_pid.as_deref(), Some(raw));
        assert_eq!(entry.action, "kill");
        assert_eq!(entry.schema_version, 1);
        assert_eq!(entry.origin, None);
        assert_eq!(entry.name, None);
        assert_eq!(entry.reason.as_deref(), Some("PID inválido"));
        assert_eq!(entry.timestamp, "2026-01-02T03:04:05.678Z");
    }
    assert!(control.events().is_empty());
}

#[test]
fn pid_crudo_se_sanitiza_en_la_auditoria() {
    let control = Arc::new(FakeControl::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let service = service(control, audit.clone());

    let response = service.handle(post("12\u{0}abc"));
    assert_eq!(response.status, 400);
    let entries = audit.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].raw_pid.as_deref(), Some("12abc"));
}

#[test]
fn metodo_incorrecto_responde_405_y_audita_method_not_allowed() {
    let control = Arc::new(FakeControl::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let service = service(control.clone(), audit.clone());

    let response = service.handle(KillRequest {
        raw_pid_segment: "1234".to_string(),
        method: "GET".to_string(),
        body: None,
    });
    assert_eq!(response.status, 405);
    assert_eq!(response.body["ok"], json!(false));
    assert_eq!(error_of(&response.body), "Method Not Allowed");

    let entries = audit.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].phase, AuditPhase::Outcome);
    assert_eq!(entries[0].result, Some(AuditResult::MethodNotAllowed));
    assert_eq!(entries[0].status, Some(405));
    assert_eq!(entries[0].pid, None);
    assert_eq!(entries[0].raw_pid.as_deref(), Some("1234"));
    assert_eq!(entries[0].reason.as_deref(), Some("Método GET"));
    assert!(control.events().is_empty());
}

#[test]
fn confirmacion_es_obligatoria_y_no_escribe_attempt() {
    let control = Arc::new(FakeControl::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let service = service(control.clone(), audit.clone());

    let bodies = [
        None,
        Some(json!({})),
        Some(json!({ "confirm": "true" })),
        Some(json!({ "confirm": 1 })),
        Some(json!(true)),
        Some(json!(null)),
        Some(json!([true])),
    ];
    for body in &bodies {
        let response = service.handle(KillRequest {
            raw_pid_segment: "1234".to_string(),
            method: "POST".to_string(),
            body: body.clone(),
        });
        assert_eq!(response.status, 403, "body {body:?}");
        assert_eq!(response.body["ok"], json!(false));
        assert_eq!(
            error_of(&response.body),
            "Confirmación requerida: enviá {\"confirm\": true}"
        );
    }

    let entries = audit.entries();
    assert_eq!(entries.len(), bodies.len());
    for entry in &entries {
        assert_eq!(entry.phase, AuditPhase::Outcome);
        assert_eq!(entry.result, Some(AuditResult::Forbidden));
        assert_eq!(entry.status, Some(403));
        assert_eq!(entry.pid, Some(1234));
        assert_eq!(entry.raw_pid.as_deref(), Some("1234"));
    }
    assert!(control.events().is_empty());
}

#[test]
fn protege_pid_propio_padre_y_critico_con_attempt_previo() {
    let control = Arc::new(FakeControl::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let service = service(control.clone(), audit.clone());

    let cases = [
        ("1000", "propia aplicación"),
        ("900", "padre"),
        ("4", "crítico del sistema"),
    ];
    for (pid, expected) in cases {
        let response = service.handle(post(pid));
        assert_eq!(response.status, 403, "pid {pid}");
        assert!(error_of(&response.body).contains(expected));
    }

    let entries = audit.entries();
    assert_eq!(entries.len(), 6);
    for pair in entries.chunks(2) {
        assert_eq!(pair[0].phase, AuditPhase::Attempt);
        assert_eq!(pair[0].result, None);
        assert_eq!(pair[0].status, None);
        assert_eq!(pair[0].name, None);
        assert_eq!(pair[0].reason, None);
        assert_eq!(pair[1].phase, AuditPhase::Outcome);
        assert_eq!(pair[1].result, Some(AuditResult::Forbidden));
        assert_eq!(pair[1].status, Some(403));
        assert_eq!(pair[0].request_id, pair[1].request_id);
        assert_eq!(pair[0].pid, pair[1].pid);
        assert_eq!(pair[0].raw_pid, pair[1].raw_pid);
        assert_eq!(pair[0].origin, None);
    }
    assert_eq!(entries[0].request_id, "req-1");
    assert_eq!(entries[1].request_id, "req-1");
    assert_eq!(entries[2].request_id, "req-2");
    assert_eq!(entries[4].request_id, "req-3");
    assert_eq!(
        entries[1].reason.as_deref(),
        Some("No se puede terminar la propia aplicación")
    );
    assert_eq!(
        entries[3].reason.as_deref(),
        Some("No se puede terminar el proceso padre de la aplicación")
    );
    assert_eq!(
        entries[5].reason.as_deref(),
        Some("Proceso crítico del sistema")
    );
    assert!(control.events().is_empty());
}

#[test]
fn pid_critico_depende_de_la_plataforma() {
    let audit = Arc::new(MemoryAuditSink::new());
    let linux = service_with(Arc::new(FakeControl::new()), audit.clone(), Platform::Linux);
    assert_eq!(linux.handle(post("1")).status, 403);
    // 4 no es crítico en Linux: sigue el flujo normal y no existe.
    assert_eq!(linux.handle(post("4")).status, 404);
}

#[test]
fn pid_inexistente_responde_404_con_attempt_y_result() {
    let control = Arc::new(FakeControl::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let service = service(control.clone(), audit.clone());

    let response = service.handle(post("2147483647"));
    assert_eq!(response.status, 404);
    assert_eq!(response.body["ok"], json!(false));
    assert_eq!(
        error_of(&response.body),
        "No existe un proceso con PID 2147483647"
    );

    let entries = audit.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].phase, AuditPhase::Attempt);
    assert_eq!(entries[0].pid, Some(2_147_483_647));
    assert_eq!(entries[1].phase, AuditPhase::Outcome);
    assert_eq!(entries[1].result, Some(AuditResult::NotFound));
    assert_eq!(entries[1].status, Some(404));
    assert_eq!(entries[1].reason.as_deref(), Some("Proceso inexistente"));
    assert_eq!(entries[0].request_id, entries[1].request_id);
    assert_eq!(control.events(), vec!["lookup:2147483647"]);
}

#[test]
fn pid_mayor_que_u32_se_trata_como_inexistente_sin_consultar_al_so() {
    let control = Arc::new(FakeControl::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let service = service(control.clone(), audit.clone());

    let response = service.handle(post("4294967296"));
    assert_eq!(response.status, 404);
    let entries = audit.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].result, Some(AuditResult::NotFound));
    assert!(control.events().is_empty());
}

#[test]
fn nombre_critico_se_rechaza_sin_terminar() {
    let control = Arc::new(FakeControl::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let service = service(control.clone(), audit.clone());

    for pid in ["2000", "4000"] {
        let response = service.handle(post(pid));
        assert_eq!(response.status, 403);
        assert!(error_of(&response.body).starts_with("Proceso crítico del sistema ("));
    }
    assert!(
        !control
            .events()
            .iter()
            .any(|event| event.starts_with("terminate:"))
    );
    let entries = audit.entries();
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[1].result, Some(AuditResult::Forbidden));
    assert_eq!(entries[1].name.as_deref(), Some("LSASS.EXE"));
    assert_eq!(entries[3].name.as_deref(), Some("kernel_task"));
    assert_eq!(
        entries[1].reason.as_deref(),
        Some("Proceso crítico del sistema (LSASS.EXE)")
    );
}

#[test]
fn sin_permisos_responde_403() {
    let control = Arc::new(FakeControl::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let service = service(control.clone(), audit.clone());

    let response = service.handle(post("3000"));
    assert_eq!(response.status, 403);
    assert_eq!(
        error_of(&response.body),
        "Sin permisos para terminar el proceso"
    );
    let entries = audit.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].result, Some(AuditResult::Forbidden));
    assert_eq!(entries[1].status, Some(403));
    assert_eq!(entries[1].name, None);
    assert_eq!(
        entries[1].reason.as_deref(),
        Some("Sin permisos para terminar el proceso")
    );
}

#[test]
fn kill_exitoso_responde_200_y_audita_attempt_y_result() {
    let control = Arc::new(FakeControl::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let service = service(control.clone(), audit.clone());

    let response = service.handle(post("1234"));
    assert_eq!(response.status, 200);
    assert_eq!(
        response.body,
        json!({ "ok": true, "pid": 1234, "name": "notepad.exe" })
    );

    let entries = audit.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].phase, AuditPhase::Attempt);
    assert_eq!(entries[0].result, None);
    assert_eq!(entries[0].status, None);
    assert_eq!(entries[1].phase, AuditPhase::Outcome);
    assert_eq!(entries[1].result, Some(AuditResult::Killed));
    assert_eq!(entries[1].status, Some(200));
    assert_eq!(entries[1].name.as_deref(), Some("notepad.exe"));
    assert_eq!(entries[1].reason, None);
    assert_eq!(entries[0].request_id, entries[1].request_id);
    assert_eq!(entries[0].pid, Some(1234));
    assert_eq!(entries[1].raw_pid.as_deref(), Some("1234"));
    assert_eq!(control.events(), vec!["lookup:1234", "terminate:1234"]);
    assert_eq!(entries[0].timestamp, "2026-01-02T03:04:05.678Z");
}

#[test]
fn errores_del_adaptador_responden_500_con_mensaje_generico() {
    let audit = Arc::new(MemoryAuditSink::new());
    let mut control = FakeControl::new();
    control.lookup_error = Some(ControlError::new("lookup-code", "detalle interno"));
    let kill_service = service(Arc::new(control), audit.clone());
    let response = kill_service.handle(post("1234"));
    assert_eq!(response.status, 500);
    assert_eq!(error_of(&response.body), "No se pudo terminar el proceso");
    let entries = audit.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].result, Some(AuditResult::Error));
    assert_eq!(entries[1].status, Some(500));
    assert_eq!(entries[1].reason.as_deref(), Some("lookup-code"));

    let audit = Arc::new(MemoryAuditSink::new());
    let mut control = FakeControl::new();
    control.terminate_error = Some(ControlError::new("kill-code", "detalle interno"));
    let kill_service = service(Arc::new(control), audit.clone());
    let response = kill_service.handle(post("1234"));
    assert_eq!(response.status, 500);
    assert_eq!(error_of(&response.body), "No se pudo terminar el proceso");
    let entries = audit.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].result, Some(AuditResult::Error));
    assert_eq!(entries[1].reason.as_deref(), Some("kill-code"));
}

#[test]
fn si_falla_attempt_responde_503_y_no_toca_el_proceso() {
    let control = Arc::new(FakeControl::new());
    let sink = Arc::new(FailingSink {
        fail_attempt: true,
        fail_result: false,
        inner: MemoryAuditSink::new(),
    });
    let service = service_with(control.clone(), sink.clone(), Platform::Windows);

    let response = service.handle(post("1234"));
    assert_eq!(response.status, 503);
    assert_eq!(response.body["ok"], json!(false));
    assert_eq!(
        error_of(&response.body),
        "Auditoría no disponible; operación no ejecutada"
    );
    assert!(control.events().is_empty(), "no debe consultar ni terminar");
    assert!(sink.inner.entries().is_empty());
}

#[test]
fn si_falla_result_se_preserva_la_respuesta_real() {
    let control = Arc::new(FakeControl::new());
    let sink = Arc::new(FailingSink {
        fail_attempt: false,
        fail_result: true,
        inner: MemoryAuditSink::new(),
    });
    let service = service_with(control.clone(), sink.clone(), Platform::Windows);

    let response = service.handle(post("1234"));
    assert_eq!(response.status, 200);
    assert_eq!(
        response.body,
        json!({ "ok": true, "pid": 1234, "name": "notepad.exe" })
    );
    let entries = sink.inner.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].phase, AuditPhase::Attempt);
    assert_eq!(control.events(), vec!["lookup:1234", "terminate:1234"]);
}

#[test]
fn request_id_y_timestamp_por_defecto_son_validos() {
    let control = Arc::new(FakeControl::new());
    let audit = Arc::new(MemoryAuditSink::new());
    let service = KillService::with_defaults(control, audit.clone(), Platform::Windows);
    let response = service.handle(post("1234"));
    assert_eq!(response.status, 200);
    let entries = audit.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].request_id, entries[1].request_id);
    assert_eq!(entries[0].request_id.len(), 36);
    assert!(DateTime::parse_from_rfc3339(&entries[0].timestamp).is_ok());
    assert!(DateTime::parse_from_rfc3339(&entries[1].timestamp).is_ok());
}
