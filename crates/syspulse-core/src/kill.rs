//! Validación, protección y orquestación auditada de la terminación de
//! procesos (paridad con `src/processes.ts` y el handler de kill de
//! `src/server.ts` de v1, sin auth ni Origin porque no hay socket HTTP).

use std::sync::Arc;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};

use crate::audit::{AuditEntry, AuditResult, AuditSink};
use crate::error::ControlError;

pub const MAX_SAFE_PID: u64 = 9_007_199_254_740_991;
pub const RAW_PID_MAX_CHARS: usize = 64;

/// Procesos reservados por el SO: idle/kernel y System (Windows) o init (Unix).
pub const CRITICAL_PIDS_WINDOWS: &[u64] = &[0, 4];
pub const CRITICAL_PIDS_UNIX: &[u64] = &[0, 1];

/// Nombres que nunca se deben terminar. Se normalizan a minúsculas y sin
/// ".exe" antes de comparar.
pub const CRITICAL_NAMES: &[&str] = &[
    "system",
    "system idle process",
    "registry",
    "memory compression",
    "smss",
    "csrss",
    "wininit",
    "services",
    "lsass",
    "winlogon",
    "systemd",
    "init",
    "sshd",
    "launchd",
    "kernel_task",
];

/// Igual que `sanitizeRawPid()` de v1: máximo 64 caracteres, sin controles.
pub fn sanitize_raw_pid(raw: &str) -> String {
    raw.chars()
        .take(RAW_PID_MAX_CHARS)
        .filter(|character| {
            let code = *character as u32;
            !(code <= 0x1f || code == 0x7f)
        })
        .collect()
}

/// Acepta solo enteros positivos decimales: rechaza signos, espacios, hex,
/// exponentes, decimales, ceros a la izquierda y valores fuera del rango
/// seguro de JavaScript.
pub fn parse_pid(raw: &str) -> Option<u64> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || !(b'1'..=b'9').contains(&bytes[0]) {
        return None;
    }
    if !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let pid = raw.parse::<u64>().ok()?;
    if pid == 0 || pid > MAX_SAFE_PID {
        return None;
    }
    Some(pid)
}

pub fn normalize_process_name(name: &str) -> String {
    let trimmed = name.trim().to_lowercase();
    match trimmed.strip_suffix(".exe") {
        Some(stripped) => stripped.to_string(),
        None => trimmed,
    }
}

pub fn is_protected_name(name: &str) -> bool {
    let normalized = normalize_process_name(name);
    CRITICAL_NAMES.contains(&normalized.as_str())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Windows,
    Linux,
    MacOs,
}

impl Platform {
    pub fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }

    pub fn critical_pids(self) -> &'static [u64] {
        match self {
            Self::Windows => CRITICAL_PIDS_WINDOWS,
            Self::Linux | Self::MacOs => CRITICAL_PIDS_UNIX,
        }
    }
}

pub fn is_protected_pid(
    pid: u64,
    platform: Platform,
    self_pid: u64,
    parent_pid: Option<u64>,
) -> bool {
    pid == self_pid || parent_pid == Some(pid) || platform.critical_pids().contains(&pid)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessTarget {
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminateOutcome {
    Killed,
    NotFound,
    PermissionDenied,
}

/// Adaptador del sistema operativo que usa el servicio de kill.
pub trait ProcessControl: Send + Sync {
    fn self_pid(&self) -> u64;
    fn parent_pid(&self) -> Option<u64>;
    fn lookup(&self, pid: u64) -> Result<Option<ProcessTarget>, ControlError>;
    fn terminate(&self, pid: u64) -> Result<TerminateOutcome, ControlError>;
}

pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;
pub type RequestIdGenerator = Arc<dyn Fn() -> String + Send + Sync>;

/// Pedido de kill tal como lo arma el puente Tauri.
#[derive(Debug, Clone)]
pub struct KillRequest {
    /// Segmento crudo del PID en la ruta, sin decodificar.
    pub raw_pid_segment: String,
    pub method: String,
    /// Cuerpo JSON ya parseado; `None` equivale a cuerpo ausente.
    pub body: Option<Value>,
}

/// Respuesta con la misma forma que el transporte HTTP de v1 (`ok`, `status`,
/// `body`), lista para envolverla en el puente.
#[derive(Debug, Clone, PartialEq)]
pub struct KillHttpResponse {
    pub status: u16,
    pub body: Value,
}

impl KillHttpResponse {
    pub fn json(status: u16, body: Value) -> Self {
        Self { status, body }
    }

    pub fn error(status: u16, error: impl Into<String>) -> Self {
        Self::json(status, json!({ "ok": false, "error": error.into() }))
    }
}

pub struct KillService {
    control: Arc<dyn ProcessControl>,
    audit: Arc<dyn AuditSink>,
    platform: Platform,
    clock: Clock,
    request_ids: RequestIdGenerator,
}

impl KillService {
    pub fn new(
        control: Arc<dyn ProcessControl>,
        audit: Arc<dyn AuditSink>,
        platform: Platform,
        clock: Clock,
        request_ids: RequestIdGenerator,
    ) -> Self {
        Self {
            control,
            audit,
            platform,
            clock,
            request_ids,
        }
    }

    pub fn with_defaults(
        control: Arc<dyn ProcessControl>,
        audit: Arc<dyn AuditSink>,
        platform: Platform,
    ) -> Self {
        Self::new(
            control,
            audit,
            platform,
            Arc::new(Utc::now),
            Arc::new(|| uuid::Uuid::new_v4().to_string()),
        )
    }

    fn timestamp(&self) -> String {
        (self.clock)().to_rfc3339_opts(SecondsFormat::Millis, true)
    }

    fn record_best_effort(&self, entry: AuditEntry) {
        if let Err(error) = self.audit.record(&entry) {
            tracing::error!(
                requestId = %entry.request_id,
                phase = ?entry.phase,
                error = %error,
                "No se pudo registrar la auditoría"
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_outcome(
        &self,
        request_id: &str,
        pid: Option<u64>,
        raw_pid: &str,
        result: AuditResult,
        status: u16,
        name: Option<String>,
        reason: Option<String>,
    ) {
        let mut entry = AuditEntry::result(
            request_id.to_string(),
            self.timestamp(),
            pid,
            Some(raw_pid.to_string()),
            result,
            status,
        );
        entry.name = name;
        entry.reason = reason;
        self.record_best_effort(entry);
    }

    /// Ejecuta el flujo completo: método → PID → confirmación → `attempt` →
    /// política/terminación → `result`. Un fallo al escribir `attempt` aborta
    /// con 503 sin tocar el proceso; un fallo al escribir `result` conserva la
    /// respuesta real.
    pub fn handle(&self, request: KillRequest) -> KillHttpResponse {
        let request_id = (self.request_ids)();
        let raw_pid = sanitize_raw_pid(&request.raw_pid_segment);

        if request.method != "POST" {
            let method = if request.method.is_empty() {
                "desconocido"
            } else {
                request.method.as_str()
            };
            self.record_outcome(
                &request_id,
                None,
                &raw_pid,
                AuditResult::MethodNotAllowed,
                405,
                None,
                Some(format!("Método {method}")),
            );
            return KillHttpResponse::error(405, "Method Not Allowed");
        }

        let Some(pid) = parse_pid(&request.raw_pid_segment) else {
            self.record_outcome(
                &request_id,
                None,
                &raw_pid,
                AuditResult::Invalid,
                400,
                None,
                Some("PID inválido".to_string()),
            );
            return KillHttpResponse::error(400, "PID inválido: debe ser un entero positivo");
        };

        let confirmed = matches!(
            &request.body,
            Some(Value::Object(map)) if matches!(map.get("confirm"), Some(Value::Bool(true)))
        );
        if !confirmed {
            self.record_outcome(
                &request_id,
                Some(pid),
                &raw_pid,
                AuditResult::Forbidden,
                403,
                None,
                Some("Confirmación requerida".to_string()),
            );
            return KillHttpResponse::error(
                403,
                "Confirmación requerida: enviá {\"confirm\": true}",
            );
        }

        let attempt = AuditEntry::attempt(
            request_id.clone(),
            self.timestamp(),
            Some(pid),
            Some(raw_pid.clone()),
        );
        if let Err(error) = self.audit.record(&attempt) {
            tracing::error!(
                requestId = %attempt.request_id,
                pid,
                error = %error,
                "No se pudo registrar el intento; operación abortada"
            );
            return KillHttpResponse::error(503, "Auditoría no disponible; operación no ejecutada");
        }

        let forbidden = |reason: String, name: Option<String>| -> KillHttpResponse {
            self.record_outcome(
                &request_id,
                Some(pid),
                &raw_pid,
                AuditResult::Forbidden,
                403,
                name,
                Some(reason.clone()),
            );
            KillHttpResponse::error(403, reason)
        };
        let not_found = || -> KillHttpResponse {
            self.record_outcome(
                &request_id,
                Some(pid),
                &raw_pid,
                AuditResult::NotFound,
                404,
                None,
                Some("Proceso inexistente".to_string()),
            );
            KillHttpResponse::error(404, format!("No existe un proceso con PID {pid}"))
        };
        let internal_error = |code: String| -> KillHttpResponse {
            self.record_outcome(
                &request_id,
                Some(pid),
                &raw_pid,
                AuditResult::Error,
                500,
                None,
                Some(code),
            );
            KillHttpResponse::error(500, "No se pudo terminar el proceso")
        };

        if pid == self.control.self_pid() {
            return forbidden(
                "No se puede terminar la propia aplicación".to_string(),
                None,
            );
        }
        if self.control.parent_pid() == Some(pid) {
            return forbidden(
                "No se puede terminar el proceso padre de la aplicación".to_string(),
                None,
            );
        }
        if self.platform.critical_pids().contains(&pid) {
            return forbidden("Proceso crítico del sistema".to_string(), None);
        }
        if pid > u64::from(u32::MAX) {
            return not_found();
        }

        let target = match self.control.lookup(pid) {
            Ok(Some(target)) => target,
            Ok(None) => return not_found(),
            Err(error) => {
                tracing::error!(
                    pid,
                    requestId = %request_id,
                    code = %error.code,
                    error = %error.message,
                    "Error terminando proceso"
                );
                return internal_error(error.code);
            }
        };

        if is_protected_name(&target.name) {
            return forbidden(
                format!("Proceso crítico del sistema ({})", target.name),
                Some(target.name),
            );
        }

        match self.control.terminate(pid) {
            Ok(TerminateOutcome::Killed) => {
                self.record_outcome(
                    &request_id,
                    Some(pid),
                    &raw_pid,
                    AuditResult::Killed,
                    200,
                    Some(target.name.clone()),
                    None,
                );
                KillHttpResponse::json(200, json!({ "ok": true, "pid": pid, "name": target.name }))
            }
            Ok(TerminateOutcome::NotFound) => not_found(),
            Ok(TerminateOutcome::PermissionDenied) => {
                forbidden("Sin permisos para terminar el proceso".to_string(), None)
            }
            Err(error) => {
                tracing::error!(
                    pid,
                    requestId = %request_id,
                    code = %error.code,
                    error = %error.message,
                    "Error terminando proceso"
                );
                internal_error(error.code)
            }
        }
    }
}
