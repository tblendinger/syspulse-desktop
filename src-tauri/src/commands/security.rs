//! Comandos de `/api/security/*`: envuelven `ReportStore`, `BaselineStore` y
//! `ScanManager` en `spawn_blocking` y replican códigos y cuerpos de v1.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Map, Value, json};
use syspulse_diagnostics::baseline::BaselineError;
use syspulse_diagnostics::baseline_store::{BaselineStore, BaselineStoreError};
use syspulse_diagnostics::report_html::render_report_html;
use syspulse_diagnostics::report_store::{ReportStore, ReportStoreError};
use syspulse_diagnostics::scan_manager::{
    ScanManager, ScanManagerError, StartJobRequest, StartJobResult,
};
use syspulse_diagnostics::types::{Profile, ScanReport};
use tauri::State;

use crate::bridge::BridgeResponse;
use crate::state::AppState;

const INVALID_REPORT_ID: &str = "ID de reporte inválido";
const INVALID_FORMAT: &str = "format debe ser html o json";
const INVALID_BASELINE_NAME: &str = "Nombre de baseline inválido";
const INVALID_LIMIT: &str = "limit debe ser un entero entre 1 y 100";
const INVALID_PROFILE: &str = "profile debe ser quick o full";
const INVALID_ELEVATE: &str = "elevate debe ser boolean";
const INVALID_OVERWRITE: &str = "overwrite debe ser boolean";
const REPORT_NOT_FOUND: &str = "Reporte no encontrado";
const BASELINE_NOT_FOUND: &str = "Baseline no encontrado";
const NO_ACTIVE_SCAN: &str = "No hay un diagnóstico en curso";
const BUSY_ERROR: &str = "Ya hay un escaneo en curso";
const LOCKED_ERROR: &str = "Ya hay otro proceso ejecutando un trabajo de seguridad";
const BASELINE_EXISTS_ERROR: &str = "El baseline ya existe";
#[cfg(windows)]
const HTML_OPEN_ERROR: &str = "No se pudo abrir el reporte HTML";
#[cfg(not(windows))]
const HTML_OPEN_UNSUPPORTED: &str = "Abrir el reporte HTML solo está disponible en Windows";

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

fn load_report_for_export(reports: &ReportStore, id: &str) -> Result<ScanReport, BridgeResponse> {
    if !is_valid_report_id(id) {
        return Err(BridgeResponse::error(400, INVALID_REPORT_ID));
    }
    match reports.read(id) {
        Ok(report) => Ok(report),
        Err(error) if is_report_not_found(&error) => {
            Err(BridgeResponse::error(404, REPORT_NOT_FOUND))
        }
        Err(error) => {
            tracing::error!(error = %error, "No se pudo leer el reporte");
            Err(BridgeResponse::internal_error())
        }
    }
}

fn report_html_response(reports: &ReportStore, id: &str) -> BridgeResponse {
    let report = match load_report_for_export(reports, id) {
        Ok(report) => report,
        Err(response) => return response,
    };
    BridgeResponse::json(200, Value::String(render_report_html(&report)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SaveReportFormat {
    Html,
    Json,
}

fn parse_save_format(value: &str) -> Option<SaveReportFormat> {
    match value {
        "html" => Some(SaveReportFormat::Html),
        "json" => Some(SaveReportFormat::Json),
        _ => None,
    }
}

fn save_report_content(report: &ScanReport, format: SaveReportFormat) -> Result<String, String> {
    match format {
        SaveReportFormat::Html => Ok(render_report_html(report)),
        SaveReportFormat::Json => serde_json::to_string_pretty(report)
            .map(|mut text| {
                text.push('\n');
                text
            })
            .map_err(|error| error.to_string()),
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn write_file_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("report");
    let temp_path = parent.join(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));

    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, path)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

#[cfg(windows)]
fn open_with_shell(path: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let file: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let operation: Vec<u16> = "open".encode_utf16().chain([0]).collect();
    // SAFETY: ambos punteros apuntan a cadenas UTF-16 terminadas en NUL y
    // viven durante la llamada; el resto de parámetros opcionales es nulo.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            operation.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if result as isize > 32 {
        Ok(())
    } else {
        Err(format!("ShellExecuteW devolvió {}", result as isize))
    }
}

fn cleanup_orphan_html_previews(reports: &ReportStore, data_dir: &Path) {
    let preview_dir = data_dir.join("html-preview");
    let Ok(entries) = fs::read_dir(&preview_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(report_id) = name.strip_suffix(".html") else {
            continue;
        };
        if !is_valid_report_id(report_id) {
            continue;
        }
        if let Err(error) = reports.read(report_id)
            && is_report_not_found(&error)
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn open_report_html_response(reports: &ReportStore, data_dir: &Path, id: &str) -> BridgeResponse {
    let report = match load_report_for_export(reports, id) {
        Ok(report) => report,
        Err(response) => return response,
    };
    let html = render_report_html(&report);
    let preview_path = data_dir.join("html-preview").join(format!("{id}.html"));
    if let Err(error) = write_file_atomic(&preview_path, html.as_bytes()) {
        tracing::error!(error = %error, "No se pudo escribir la vista previa HTML");
        return BridgeResponse::internal_error();
    }
    cleanup_orphan_html_previews(reports, data_dir);

    #[cfg(windows)]
    {
        match open_with_shell(&preview_path) {
            Ok(()) => BridgeResponse::json(200, json!({ "ok": true, "opened": true, "id": id })),
            Err(error) => {
                tracing::error!(error = %error, "No se pudo abrir el reporte HTML");
                BridgeResponse::error(500, HTML_OPEN_ERROR)
            }
        }
    }
    #[cfg(not(windows))]
    {
        BridgeResponse::error(501, HTML_OPEN_UNSUPPORTED)
    }
}

fn save_report_response(
    reports: &ReportStore,
    id: &str,
    format: &str,
    parent: Option<&tauri::WebviewWindow>,
) -> BridgeResponse {
    if !is_valid_report_id(id) {
        return BridgeResponse::error(400, INVALID_REPORT_ID);
    }
    let Some(format) = parse_save_format(format) else {
        return BridgeResponse::error(400, INVALID_FORMAT);
    };
    let report = match load_report_for_export(reports, id) {
        Ok(report) => report,
        Err(response) => return response,
    };
    let content = match save_report_content(&report, format) {
        Ok(content) => content,
        Err(error) => {
            tracing::error!(error = %error, "No se pudo serializar el reporte");
            return BridgeResponse::internal_error();
        }
    };
    let (filter_name, extension, default_name) = match format {
        SaveReportFormat::Html => ("Informe HTML", "html", format!("syspulse-{id}.html")),
        SaveReportFormat::Json => ("JSON", "json", format!("syspulse-{id}.json")),
    };
    let mut dialog = rfd::FileDialog::new()
        .set_title("Guardar reporte SysPulse")
        .set_file_name(&default_name)
        .add_filter(filter_name, &[extension]);
    #[cfg(windows)]
    if let Some(parent) = parent {
        dialog = dialog.set_parent(parent);
    }
    #[cfg(not(windows))]
    let _ = parent;
    let Some(path) = dialog.save_file() else {
        return BridgeResponse::json(
            200,
            json!({ "ok": true, "saved": false, "cancelled": true }),
        );
    };
    match write_file_atomic(&path, content.as_bytes()) {
        Ok(()) => BridgeResponse::json(
            200,
            json!({
                "ok": true,
                "saved": true,
                "cancelled": false,
                "path": path.to_string_lossy(),
            }),
        ),
        Err(error) => {
            tracing::error!(error = %error, "No se pudo guardar el reporte");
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
        Err(ScanManagerError::Locked { holder }) => {
            let holder = holder.map(|holder| {
                json!({
                    "pid": holder.pid,
                    "owner": holder.owner,
                    "mode": holder.mode,
                    "startedAt": holder.started_at,
                })
            });
            BridgeResponse::json(
                409,
                json!({
                    "ok": false,
                    "error": LOCKED_ERROR,
                    "code": "locked",
                    "holder": holder,
                }),
            )
        }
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
pub async fn get_report_html(
    state: State<'_, AppState>,
    id: String,
) -> Result<BridgeResponse, String> {
    let reports = Arc::clone(&state.reports);
    Ok(blocking_response(move || report_html_response(&reports, &id)).await)
}

#[tauri::command]
pub async fn open_report_html(
    state: State<'_, AppState>,
    id: String,
) -> Result<BridgeResponse, String> {
    let reports = Arc::clone(&state.reports);
    let data_dir = state.data_dir.clone();
    Ok(blocking_response(move || open_report_html_response(&reports, &data_dir, &id)).await)
}

#[tauri::command]
pub async fn save_report(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    id: String,
    format: String,
) -> Result<BridgeResponse, String> {
    let reports = Arc::clone(&state.reports);
    Ok(
        blocking_response(move || save_report_response(&reports, &id, &format, Some(&window)))
            .await,
    )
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
    fn locked_responde_409_con_codigo_y_holder() {
        let holder = syspulse_diagnostics::process_lock::ProcessLockMetadata {
            version: 1,
            pid: 4242,
            started_at: "2026-12-27T00:00:00.000Z".to_string(),
            owner: "otro@host".to_string(),
            mode: syspulse_diagnostics::process_lock::LockMode::Scan,
            command: "scan".to_string(),
            token: "token-ajeno".to_string(),
        };
        let response = start_result_response(Err(ScanManagerError::Locked {
            holder: Some(holder),
        }));
        assert_eq!(response.status, 409);
        assert!(!response.ok);
        assert_eq!(response.body["code"], json!("locked"));
        assert_eq!(response.body["holder"]["pid"], json!(4242));
        assert_eq!(response.body["holder"]["owner"], json!("otro@host"));
        assert_eq!(response.body["holder"]["mode"], json!("scan"));
        assert_eq!(
            response.body["holder"]["startedAt"],
            json!("2026-12-27T00:00:00.000Z")
        );
        assert!(response.body["holder"].get("token").is_none());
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

        assert_eq!(report_html_response(&reports, "nope").status, 400);
        let missing_html = report_html_response(&reports, "123e4567-e89b-12d3-a456-426614174000");
        assert_eq!(missing_html.status, 404);
        assert_eq!(missing_html.body["error"], json!(REPORT_NOT_FOUND));
    }

    const REPORT_ID: &str = "123e4567-e89b-12d3-a456-426614174000";

    fn sample_report(id: &str) -> ScanReport {
        serde_json::from_value(json!({
            "schemaVersion": 1,
            "scanId": id,
            "timestamp": "2026-12-27T00:00:00.000Z",
            "host": {
                "name": "PC-LAB",
                "user": "ana",
                "domain": null,
                "platform": "win32",
                "release": "10.0"
            },
            "profile": "quick",
            "elevation": { "requested": false, "used": false, "reason": null },
            "durationMs": 1000,
            "coverage": [],
            "findings": [],
            "diff": null
        }))
        .unwrap()
    }

    #[test]
    fn get_report_html_responde_200_400_y_404() {
        let dir = tempdir().unwrap();
        let reports = ReportStore::new(dir.path().join("reports"), noop_warn());
        reports.save(&sample_report(REPORT_ID)).unwrap();

        let ok = report_html_response(&reports, REPORT_ID);
        assert_eq!(ok.status, 200);
        assert!(ok.ok);
        let html = ok.body.as_str().expect("el cuerpo debe ser el HTML");
        assert!(html.contains("<!doctype html>"));
        assert!(html.contains(REPORT_ID));
        assert!(html.contains("Content-Security-Policy"));
        assert!(!html.contains("unsafe-inline"));

        let bad_id = report_html_response(&reports, "../escape");
        assert_eq!(bad_id.status, 400);
        assert_eq!(bad_id.body["error"], json!(INVALID_REPORT_ID));

        let missing = report_html_response(&reports, "00000000-0000-0000-0000-000000000000");
        assert_eq!(missing.status, 404);
        assert_eq!(missing.body["error"], json!(REPORT_NOT_FOUND));
    }

    #[test]
    fn valida_uuid_y_formato_en_open_y_save() {
        let dir = tempdir().unwrap();
        let reports = ReportStore::new(dir.path().join("reports"), noop_warn());
        reports.save(&sample_report(REPORT_ID)).unwrap();

        let bad_open = open_report_html_response(&reports, dir.path(), "nope");
        assert_eq!(bad_open.status, 400);
        assert_eq!(bad_open.body["error"], json!(INVALID_REPORT_ID));

        let missing_open =
            open_report_html_response(&reports, dir.path(), "00000000-0000-0000-0000-000000000000");
        assert_eq!(missing_open.status, 404);
        assert_eq!(missing_open.body["error"], json!(REPORT_NOT_FOUND));
        assert!(!dir.path().join("html-preview").exists());

        let bad_save_id = save_report_response(&reports, "nope", "html", None);
        assert_eq!(bad_save_id.status, 400);
        assert_eq!(bad_save_id.body["error"], json!(INVALID_REPORT_ID));

        for invalid in ["", "pdf", "HTML", "html5"] {
            let bad_format = save_report_response(&reports, REPORT_ID, invalid, None);
            assert_eq!(bad_format.status, 400);
            assert_eq!(bad_format.body["error"], json!(INVALID_FORMAT));
        }

        let missing_save = save_report_response(
            &reports,
            "00000000-0000-0000-0000-000000000000",
            "json",
            None,
        );
        assert_eq!(missing_save.status, 404);
        assert_eq!(missing_save.body["error"], json!(REPORT_NOT_FOUND));

        assert_eq!(parse_save_format("html"), Some(SaveReportFormat::Html));
        assert_eq!(parse_save_format("json"), Some(SaveReportFormat::Json));
        assert_eq!(parse_save_format("xml"), None);

        let html = save_report_content(&sample_report(REPORT_ID), SaveReportFormat::Html).unwrap();
        assert!(html.starts_with("<!doctype html>"));
        let json_text =
            save_report_content(&sample_report(REPORT_ID), SaveReportFormat::Json).unwrap();
        let parsed: Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(parsed["scanId"], json!(REPORT_ID));
    }

    #[test]
    fn limpia_vistas_previas_huerfanas_sin_tocar_reportes_vivos() {
        let dir = tempdir().unwrap();
        let reports = ReportStore::new(dir.path().join("reports"), noop_warn());
        reports.save(&sample_report(REPORT_ID)).unwrap();

        let preview_dir = dir.path().join("html-preview");
        std::fs::create_dir_all(&preview_dir).unwrap();
        let live = preview_dir.join(format!("{REPORT_ID}.html"));
        let orphan_id = "00000000-0000-0000-0000-000000000000";
        let orphan = preview_dir.join(format!("{orphan_id}.html"));
        let other = preview_dir.join("nota.html");
        std::fs::write(&live, b"vivo").unwrap();
        std::fs::write(&orphan, b"huerfano").unwrap();
        std::fs::write(&other, b"otro").unwrap();

        cleanup_orphan_html_previews(&reports, dir.path());
        assert!(live.exists());
        assert!(!orphan.exists());
        assert!(other.exists());
    }

    #[test]
    fn escritura_atomica_reemplaza_y_no_deja_temporales() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("html-preview").join("vista.html");
        write_file_atomic(&path, b"primero").unwrap();
        write_file_atomic(&path, b"segundo").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"segundo");

        let entries = std::fs::read_dir(path.parent().unwrap()).unwrap().count();
        assert_eq!(entries, 1);
    }
}
