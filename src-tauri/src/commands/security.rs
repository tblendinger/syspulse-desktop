//! Stubs de `/api/security/*` para el Hito 1. Las lecturas devuelven estados
//! vacíos coherentes con la UI y las operaciones de escritura responden 501
//! con un mensaje claro hasta que el motor de diagnóstico llegue en el Hito 2.

use serde_json::{Value, json};

use crate::bridge::BridgeResponse;

const HITO_2: &str = "El diagnóstico de seguridad estará disponible en el Hito 2";
const INVALID_REPORT_ID: &str = "ID de reporte inválido";
const INVALID_BASELINE_NAME: &str = "Nombre de baseline inválido";
const INVALID_LIMIT: &str = "limit debe ser un entero entre 1 y 100";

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

#[tauri::command]
pub fn get_security_status() -> BridgeResponse {
    BridgeResponse::json(
        200,
        json!({ "ok": true, "running": false, "job": null, "lastReport": null }),
    )
}

#[tauri::command]
pub fn list_reports(limit: Option<Value>) -> BridgeResponse {
    match parse_limit(limit.as_ref()) {
        Some(_limit) => BridgeResponse::json(200, json!({ "ok": true, "reports": [] })),
        None => BridgeResponse::error(400, INVALID_LIMIT),
    }
}

#[tauri::command]
pub fn get_report_json(id: String) -> BridgeResponse {
    if !is_valid_report_id(&id) {
        return BridgeResponse::error(400, INVALID_REPORT_ID);
    }
    BridgeResponse::error(501, HITO_2)
}

#[tauri::command]
pub fn get_report_html(id: String) -> BridgeResponse {
    if !is_valid_report_id(&id) {
        return BridgeResponse::error(400, INVALID_REPORT_ID);
    }
    BridgeResponse::error(501, HITO_2)
}

#[tauri::command]
pub fn start_scan(_body: Option<Value>) -> BridgeResponse {
    BridgeResponse::error(501, HITO_2)
}

#[tauri::command]
pub fn cancel_scan() -> BridgeResponse {
    BridgeResponse::error(501, HITO_2)
}

#[tauri::command]
pub fn list_baselines() -> BridgeResponse {
    BridgeResponse::json(200, json!({ "ok": true, "baselines": [] }))
}

#[tauri::command]
pub fn create_baseline(_body: Option<Value>) -> BridgeResponse {
    BridgeResponse::error(501, HITO_2)
}

#[tauri::command]
pub fn get_baseline(name: String) -> BridgeResponse {
    if !is_valid_baseline_name(&name) {
        return BridgeResponse::error(400, INVALID_BASELINE_NAME);
    }
    BridgeResponse::error(501, HITO_2)
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn stubs_devuelven_estados_vacios_y_501() {
        let status = get_security_status();
        assert_eq!(status.status, 200);
        assert!(status.ok);
        assert_eq!(status.body["running"], json!(false));
        assert_eq!(status.body["job"], Value::Null);

        let reports = list_reports(Some(json!(20)));
        assert_eq!(reports.status, 200);
        assert_eq!(reports.body["reports"], json!([]));

        let invalid = list_reports(Some(json!(0)));
        assert_eq!(invalid.status, 400);
        assert!(!invalid.ok);

        let scan = start_scan(None);
        assert_eq!(scan.status, 501);
        assert_eq!(scan.body["error"], json!(HITO_2));

        let baselines = list_baselines();
        assert_eq!(baselines.status, 200);
        assert_eq!(baselines.body["baselines"], json!([]));

        assert_eq!(get_report_json("nope".into()).status, 400);
        assert_eq!(
            get_report_json("123e4567-e89b-12d3-a456-426614174000".into()).status,
            501
        );
        assert_eq!(get_baseline("mal nombre".into()).status, 400);
        assert_eq!(get_baseline("default".into()).status, 501);
        assert_eq!(cancel_scan().status, 501);
        assert_eq!(create_baseline(None).status, 501);
        assert_eq!(get_report_html("nope".into()).status, 400);
    }
}
