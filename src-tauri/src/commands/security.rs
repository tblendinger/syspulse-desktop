//! Comandos de `/api/security/*`: envuelven `ReportStore`, `BaselineStore` y
//! `ScanManager` en `spawn_blocking` y replican códigos y cuerpos de v1.

use std::io;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use syspulse_diagnostics::baseline::BaselineError;
use syspulse_diagnostics::baseline_store::{BaselineStore, BaselineStoreError};
use syspulse_diagnostics::report_store::{ReportStore, ReportStoreError};
use syspulse_diagnostics::scan_manager::{
    ScanManager, ScanManagerError, StartJobRequest, StartJobResult,
};
use syspulse_diagnostics::types::Profile;
use tauri::State;

use crate::bridge::BridgeResponse;
use crate::state::AppState;

const INVALID_REPORT_ID: &str = "ID de reporte inválido";
const INVALID_BASELINE_NAME: &str = "Nombre de baseline inválido";
const INVALID_LIMIT: &str = "limit debe ser un entero entre 1 y 100";
const INVALID_PROFILE: &str = "profile debe ser quick o full";
const INVALID_ELEVATE: &str = "elevate debe ser boolean";
const INVALID_OVERWRITE: &str = "overwrite debe ser boolean";
const REPORT_NOT_FOUND: &str = "Reporte no encontrado";
const BASELINE_NOT_FOUND: &str = "Baseline no encontrado";
const NO_ACTIVE_SCAN: &str = "No hay un diagnóstico en curso";
const BUSY_ERROR: &str = "Ya hay un escaneo en curso";
const BASELINE_EXISTS_ERROR: &str = "El baseline ya existe";
const HTML_NOT_READY: &str = "La exportación HTML estará disponible en el Hito 3";

/// UUID estricto (`8-4-4-4-12` hexadecimal), igual que `REPORT_ID_PATTERN` de v1.
fn is_valid_report_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(index, byte)| {
        if matches!(index, 8 | 13 | 18 | 23) {
            *byte == b'-'
        } else {
            byte.is_ascii_hexdigit()
        }
    })
}

/// `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, igual que `BASELINE_NAME_PATTERN` de v1.
fn is_valid_baseline_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 || !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_limit(candidate: f64) -> Option<i64> {
    if candidate.is_finite() && candidate.fract() == 0.0 && (1.0..=100.0).contains(&candidate) {
        Some(candidate as i64)
    } else {
        None
    }
}

/// Acepta `null`/ausente (default 20), número entero o string numérico, con el
/// mismo rango 1..=100 que v1.
fn parse_limit(value: Option<&Value>) -> Option<i64> {
    match value {
        None | Some(Value::Null) => Some(20),
        Some(Value::Number(number)) => number.as_f64().and_then(valid_limit),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Ok(integer) = trimmed.parse::<i64>() {
                return valid_limit(integer as f64);
            }
            trimmed.parse::<f64>().ok().and_then(valid_limit)
        }
        _ => None,
    }
}

fn parse_profile(record: &Map<String, Value>) -> Option<Profile> {
    match record.get("profile") {
        None | Some(Value::Null) => Some(Profile::Full),
        Some(Value::String(value)) if value == "quick" => Some(Profile::Quick),
        Some(Value::String(value)) if value == "full" => Some(Profile::Full),
        _ => None,
    }
}

fn is_report_not_found(error: &ReportStoreError) -> bool {
    matches!(error, ReportStoreError::Io(io_error) if io_error.kind() == io::ErrorKind::NotFound)
}

fn is_baseline_not_found(error: &BaselineStoreError) -> bool {
    matches!(
        error,
        BaselineStoreError::Baseline(BaselineError::Io(io_error))
            if io_error.kind() == io::ErrorKind::NotFound
    )
}

fn status_response(reports: &ReportStore, scans: &ScanManager) -> BridgeResponse {
    let status = scans.get_status();
    let last_report = match reports.last_summary() {
        Ok(summary) => summary,
        Err(error) => {
            tracing::error!(error = %error, "No se pudo obtener el último resumen de reportes");
            return BridgeResponse::internal_error();
        }
    };
    BridgeResponse::json(
        200,
        json!({
            "ok": true,
            "running": status.running,
            "job": status.job,
            "lastReport": last_report,
        }),
    )
}

fn list_reports_response(reports: &ReportStore, limit: Option<Value>) -> BridgeResponse {
    let Some(limit) = parse_limit(limit.as_ref()) else {
        return BridgeResponse::error(400, INVALID_LIMIT);
    };
    match reports.list(limit as usize) {
        Ok(listed) => BridgeResponse::json(200, json!({ "ok": true, "reports": listed })),
        Err(error) => {
            tracing::error!(error = %error, "No se pudieron listar los reportes");
            BridgeResponse::internal_error()
        }
    }
}

fn report_json_response(reports: &ReportStore, id: &str) -> BridgeResponse {
    if !is_valid_report_id(id) {
        return BridgeResponse::error(400, INVALID_REPORT_ID);
    }
    match reports.read(id) {
        Ok(report) => match serde_json::to_value(&report) {
            Ok(body) => BridgeResponse::json(200, body),
            Err(error) => {
                tracing::error!(error = %error, "No se pudo serializar el reporte");
                BridgeResponse::internal_error()
            }
        },
        Err(error) if is_report_not_found(&error) => BridgeResponse::error(404, REPORT_NOT_FOUND),
        Err(error) => {
            tracing::error!(error = %error, "No se pudo leer el reporte");
            BridgeResponse::internal_error()
        }
    }
}

fn start_result_response(result: Result<StartJobResult, ScanManagerError>) -> BridgeResponse {
    match result {
        Ok(StartJobResult::Accepted(job)) => BridgeResponse::json(
            202,
            json!({
                "ok": true,
                "scanId": job.id,
                "status": "running",
                "kind": job.kind,
                "profile": job.profile,
                "baseline": job.baseline_name,
                "startedAt": job.started_at,
            }),
        ),
        Ok(StartJobResult::Busy { running_id }) => BridgeResponse::json(
            409,
            json!({
                "ok": false,
                "error": BUSY_ERROR,
                "scanId": running_id,
            }),
        ),
        Ok(StartJobResult::BaselineExists { name }) => BridgeResponse::json(
            409,
            json!({
                "ok": false,
                "error": BASELINE_EXISTS_ERROR,
                "baseline": name,
            }),
        ),
        Err(error) => {
            tracing::error!(error = %error, "No se pudo iniciar el trabajo de seguridad");
            BridgeResponse::internal_error()
        }
    }
}

fn start_scan_response(
    baselines: &BaselineStore,
    scans: &ScanManager,
    body: Option<Value>,
) -> BridgeResponse {
    let empty = Map::new();
    let record = body.as_ref().and_then(Value::as_object).unwrap_or(&empty);

    let Some(profile) = parse_profile(record) else {
        return BridgeResponse::error(400, INVALID_PROFILE);
    };
    let elevate = match record.get("elevate") {
        None => false,
        Some(Value::Bool(value)) => *value,
        _ => return BridgeResponse::error(400, INVALID_ELEVATE),
    };

    let mut baseline = None;
    let mut baseline_path = None;
    if let Some(value) = record.get("baseline") {
        let Some(name) = value.as_str().filter(|name| is_valid_baseline_name(name)) else {
            return BridgeResponse::error(400, INVALID_BASELINE_NAME);
        };
        match baselines.read(name) {
            Ok(loaded) => baseline = Some(loaded),
            Err(error) if is_baseline_not_found(&error) => {
                return BridgeResponse::error(404, BASELINE_NOT_FOUND);
            }
            Err(error) => {
                tracing::error!(error = %error, "No se pudo leer el baseline para el escaneo");
                return BridgeResponse::internal_error();
            }
        }
        match baselines.path_for(name) {
            Ok(path) => baseline_path = Some(path.to_string_lossy().into_owned()),
            Err(error) => {
                tracing::error!(error = %error, "No se pudo resolver la ruta del baseline");
                return BridgeResponse::internal_error();
            }
        }
    }

    let mut request = StartJobRequest::scan(profile);
    request.baseline = baseline;
    request.baseline_path = baseline_path;
    request.elevate = elevate;
    start_result_response(scans.start(request))
}

fn cancel_scan_response(scans: &ScanManager) -> BridgeResponse {
    match scans.cancel() {
        Some(job) => BridgeResponse::json(
            200,
            json!({
                "ok": true,
                "scanId": job.id,
                "status": "cancelling",
            }),
        ),
        None => BridgeResponse::error(409, NO_ACTIVE_SCAN),
    }
}

fn list_baselines_response(baselines: &BaselineStore) -> BridgeResponse {
    match baselines.list() {
        Ok(listed) => BridgeResponse::json(200, json!({ "ok": true, "baselines": listed })),
        Err(error) => {
            tracing::error!(error = %error, "No se pudieron listar los baselines");
            BridgeResponse::internal_error()
        }
    }
}

fn create_baseline_response(scans: &ScanManager, body: Option<Value>) -> BridgeResponse {
    let empty = Map::new();
    let record = body.as_ref().and_then(Value::as_object).unwrap_or(&empty);

    let name = match record.get("name") {
        None => syspulse_platform::get_host_info().name,
        Some(Value::String(value)) if is_valid_baseline_name(value) => value.clone(),
        _ => return BridgeResponse::error(400, INVALID_BASELINE_NAME),
    };
    if !is_valid_baseline_name(&name) {
        return BridgeResponse::error(400, INVALID_BASELINE_NAME);
    }
    let Some(profile) = parse_profile(record) else {
        return BridgeResponse::error(400, INVALID_PROFILE);
    };
    let overwrite = match record.get("overwrite") {
        None => false,
        Some(Value::Bool(value)) => *value,
        _ => return BridgeResponse::error(400, INVALID_OVERWRITE),
    };
    let elevate = match record.get("elevate") {
        None => false,
        Some(Value::Bool(value)) => *value,
        _ => return BridgeResponse::error(400, INVALID_ELEVATE),
    };

    let mut request = StartJobRequest::baseline(profile, name);
    request.overwrite = overwrite;
    request.elevate = elevate;
    start_result_response(scans.start(request))
}

fn get_baseline_response(baselines: &BaselineStore, name: &str) -> BridgeResponse {
    if !is_valid_baseline_name(name) {
        return BridgeResponse::error(400, INVALID_BASELINE_NAME);
    }
    match baselines.read(name) {
        Ok(baseline) => BridgeResponse::json(200, json!({ "ok": true, "baseline": baseline })),
        Err(error) if is_baseline_not_found(&error) => {
            BridgeResponse::error(404, BASELINE_NOT_FOUND)
        }
        Err(error) => {
            tracing::error!(error = %error, "No se pudo leer el baseline");
            BridgeResponse::internal_error()
        }
    }
}

async fn blocking_response<F>(job: F) -> BridgeResponse
where
    F: FnOnce() -> BridgeResponse + Send + 'static,
{
    match tauri::async_runtime::spawn_blocking(job).await {
        Ok(response) => response,
        Err(error) => {
            tracing::error!(error = %error, "Un comando de seguridad abortó");
            BridgeResponse::internal_error()
        }
    }
}

#[tauri::command]
pub async fn get_security_status(state: State<'_, AppState>) -> Result<BridgeResponse, String> {
    let reports = Arc::clone(&state.reports);
    let scans = state.scans.clone();
    Ok(blocking_response(move || status_response(&reports, &scans)).await)
}

#[tauri::command]
pub async fn list_reports(
    state: State<'_, AppState>,
    limit: Option<Value>,
) -> Result<BridgeResponse, String> {
    let reports = Arc::clone(&state.reports);
    Ok(blocking_response(move || list_reports_response(&reports, limit)).await)
}

#[tauri::command]
pub async fn get_report_json(
    state: State<'_, AppState>,
    id: String,
) -> Result<BridgeResponse, String> {
    let reports = Arc::clone(&state.reports);
    Ok(blocking_response(move || report_json_response(&reports, &id)).await)
}

#[tauri::command]
pub fn get_report_html(id: String) -> BridgeResponse {
    if !is_valid_report_id(&id) {
        return BridgeResponse::error(400, INVALID_REPORT_ID);
    }
    BridgeResponse::error(501, HTML_NOT_READY)
}

#[tauri::command]
pub async fn start_scan(
    state: State<'_, AppState>,
    body: Option<Value>,
) -> Result<BridgeResponse, String> {
    let baselines = Arc::clone(&state.baselines);
    let scans = state.scans.clone();
    Ok(blocking_response(move || start_scan_response(&baselines, &scans, body)).await)
}

#[tauri::command]
pub async fn cancel_scan(state: State<'_, AppState>) -> Result<BridgeResponse, String> {
    let scans = state.scans.clone();
    Ok(blocking_response(move || cancel_scan_response(&scans)).await)
}

#[tauri::command]
pub async fn list_baselines(state: State<'_, AppState>) -> Result<BridgeResponse, String> {
    let baselines = Arc::clone(&state.baselines);
    Ok(blocking_response(move || list_baselines_response(&baselines)).await)
}

#[tauri::command]
pub async fn create_baseline(
    state: State<'_, AppState>,
    body: Option<Value>,
) -> Result<BridgeResponse, String> {
    let scans = state.scans.clone();
    Ok(blocking_response(move || create_baseline_response(&scans, body)).await)
}

#[tauri::command]
pub async fn get_baseline(
    state: State<'_, AppState>,
    name: String,
) -> Result<BridgeResponse, String> {
    let baselines = Arc::clone(&state.baselines);
    Ok(blocking_response(move || get_baseline_response(&baselines, &name)).await)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use syspulse_diagnostics::scan_manager::{ScanExecutor, ScanManagerOptions};
    use syspulse_diagnostics::util::noop_warn;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn valida_ids_de_reporte() {
        assert!(is_valid_report_id("123e4567-e89b-12d3-a456-426614174000"));
        assert!(is_valid_report_id("ABCDEF01-2345-6789-ABCD-EF0123456789"));
        assert!(!is_valid_report_id("123e4567e89b12d3a456426614174000"));
        assert!(!is_valid_report_id("123e4567-e89b-12d3-a456-42661417400g"));
        assert!(!is_valid_report_id(
            "../123e4567-e89b-12d3-a456-426614174000"
        ));
        assert!(!is_valid_report_id(""));
    }

    #[test]
    fn valida_nombres_de_baseline() {
        assert!(is_valid_baseline_name("default"));
        assert!(is_valid_baseline_name("host-01.local_a"));
        assert!(is_valid_baseline_name("A"));
        assert!(!is_valid_baseline_name(""));
        assert!(!is_valid_baseline_name(".hidden"));
        assert!(!is_valid_baseline_name(".."));
        assert!(!is_valid_baseline_name("con espacio"));
        assert!(!is_valid_baseline_name("a/b"));
        assert!(!is_valid_baseline_name("a\\b"));
        assert!(!is_valid_baseline_name(&"a".repeat(65)));
        assert!(!is_valid_baseline_name("nombre\0"));
    }

    #[test]
    fn valida_limit() {
        assert_eq!(parse_limit(None), Some(20));
        assert_eq!(parse_limit(Some(&json!(null))), Some(20));
        assert_eq!(parse_limit(Some(&json!(5))), Some(5));
        assert_eq!(parse_limit(Some(&json!("20"))), Some(20));
        assert_eq!(parse_limit(Some(&json!(" 7 "))), Some(7));
        assert_eq!(parse_limit(Some(&json!("2e1"))), Some(20));
        assert_eq!(parse_limit(Some(&json!(0))), None);
        assert_eq!(parse_limit(Some(&json!(101))), None);
        assert_eq!(parse_limit(Some(&json!(1.5))), None);
        assert_eq!(parse_limit(Some(&json!("abc"))), None);
        assert_eq!(parse_limit(Some(&json!(""))), None);
        assert_eq!(parse_limit(Some(&json!(true))), None);
    }

    fn test_components(dir: &Path) -> (Arc<ReportStore>, Arc<BaselineStore>, ScanManager) {
        let reports = Arc::new(ReportStore::with_max_reports(
            dir.join("reports"),
            Some(10),
            noop_warn(),
        ));
        let baselines = Arc::new(BaselineStore::new(dir.join("baselines"), noop_warn()));
        let execute: ScanExecutor = Arc::new(|_| Err("no se ejecuta en este test".to_string()));
        let scans = ScanManager::new(
            Arc::clone(&reports),
            Arc::clone(&baselines),
            ScanManagerOptions::new(execute).with_warn(noop_warn()),
        );
        (reports, baselines, scans)
    }

    #[test]
    fn respuestas_responden_estados_vacios_y_validaciones() {
        let dir = tempdir().unwrap();
        let (reports, baselines, scans) = test_components(dir.path());

        let status = status_response(&reports, &scans);
        assert_eq!(status.status, 200);
        assert!(status.ok);
        assert_eq!(status.body["running"], json!(false));
        assert_eq!(status.body["job"], Value::Null);
        assert_eq!(status.body["lastReport"], Value::Null);

        let listed = list_reports_response(&reports, Some(json!(20)));
        assert_eq!(listed.status, 200);
        assert_eq!(listed.body["reports"], json!([]));

        let invalid_limit = list_reports_response(&reports, Some(json!(0)));
        assert_eq!(invalid_limit.status, 400);
        assert_eq!(invalid_limit.body["error"], json!(INVALID_LIMIT));

        let baseline_list = list_baselines_response(&baselines);
        assert_eq!(baseline_list.status, 200);
        assert_eq!(baseline_list.body["baselines"], json!([]));

        assert_eq!(report_json_response(&reports, "nope").status, 400);
        let missing_report = report_json_response(&reports, "123e4567-e89b-12d3-a456-426614174000");
        assert_eq!(missing_report.status, 404);
        assert_eq!(missing_report.body["error"], json!(REPORT_NOT_FOUND));

        assert_eq!(get_baseline_response(&baselines, "mal nombre").status, 400);
        let missing_baseline = get_baseline_response(&baselines, "default");
        assert_eq!(missing_baseline.status, 404);
        assert_eq!(missing_baseline.body["error"], json!(BASELINE_NOT_FOUND));

        let no_scan = cancel_scan_response(&scans);
        assert_eq!(no_scan.status, 409);
        assert_eq!(no_scan.body["error"], json!(NO_ACTIVE_SCAN));

        let bad_profile =
            start_scan_response(&baselines, &scans, Some(json!({ "profile": "rapido" })));
        assert_eq!(bad_profile.status, 400);
        assert_eq!(bad_profile.body["error"], json!(INVALID_PROFILE));

        let bad_elevate = start_scan_response(&baselines, &scans, Some(json!({ "elevate": "si" })));
        assert_eq!(bad_elevate.status, 400);
        assert_eq!(bad_elevate.body["error"], json!(INVALID_ELEVATE));

        let bad_baseline =
            start_scan_response(&baselines, &scans, Some(json!({ "baseline": "../escape" })));
        assert_eq!(bad_baseline.status, 400);
        assert_eq!(bad_baseline.body["error"], json!(INVALID_BASELINE_NAME));

        let missing_scan_baseline =
            start_scan_response(&baselines, &scans, Some(json!({ "baseline": "missing" })));
        assert_eq!(missing_scan_baseline.status, 404);
        assert_eq!(
            missing_scan_baseline.body["error"],
            json!(BASELINE_NOT_FOUND)
        );

        let bad_baseline_name =
            create_baseline_response(&scans, Some(json!({ "name": "mal nombre" })));
        assert_eq!(bad_baseline_name.status, 400);
        assert_eq!(
            bad_baseline_name.body["error"],
            json!(INVALID_BASELINE_NAME)
        );

        let bad_overwrite =
            create_baseline_response(&scans, Some(json!({ "name": "ok", "overwrite": "si" })));
        assert_eq!(bad_overwrite.status, 400);
        assert_eq!(bad_overwrite.body["error"], json!(INVALID_OVERWRITE));

        assert_eq!(get_report_html("nope".into()).status, 400);
        let html = get_report_html("123e4567-e89b-12d3-a456-426614174000".into());
        assert_eq!(html.status, 501);
        assert_eq!(html.body["error"], json!(HTML_NOT_READY));
    }
}
