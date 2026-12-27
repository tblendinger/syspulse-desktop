use serde_json::Value;
use thiserror::Error;

use crate::types::{CoverageStatus, ModuleId, Severity};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SchemaError {
    #[error("Reporte inválido: {0}")]
    InvalidReport(String),
}

pub fn is_record(value: &Value) -> bool {
    value.is_object()
}

fn is_module(value: &str) -> bool {
    ModuleId::ALL.iter().any(|module| module.as_str() == value)
}

fn is_severity(value: &str) -> bool {
    matches!(value, "info" | "baja" | "media" | "alta" | "critica")
}

fn is_coverage_status(value: &str) -> bool {
    matches!(value, "complete" | "partial" | "unavailable")
}

fn string_value<'a>(value: &'a Value, field: &str) -> Option<&'a str> {
    value.get(field).and_then(Value::as_str)
}

fn is_valid_timestamp(value: &str) -> bool {
    chrono::DateTime::parse_from_rfc3339(value).is_ok()
}

/// Mismas validaciones y mensajes que `validateScanReport()` de v1.
pub fn validate_scan_report(value: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    if !is_record(value) {
        return vec!["el reporte debe ser un objeto".to_string()];
    }
    let Some(object) = value.as_object() else {
        return vec!["el reporte debe ser un objeto".to_string()];
    };

    if object.get("schemaVersion").and_then(Value::as_f64) != Some(1.0) {
        errors.push("schemaVersion debe ser 1".to_string());
    }
    let scan_id_ok = object
        .get("scanId")
        .and_then(Value::as_str)
        .is_some_and(|text| !text.is_empty());
    if !scan_id_ok {
        errors.push("scanId debe ser un string no vacío".to_string());
    }
    let timestamp_ok = object
        .get("timestamp")
        .and_then(Value::as_str)
        .is_some_and(is_valid_timestamp);
    if !timestamp_ok {
        errors.push("timestamp debe ser una fecha ISO válida".to_string());
    }
    if !object
        .get("profile")
        .and_then(Value::as_str)
        .is_some_and(|profile| matches!(profile, "quick" | "full"))
    {
        errors.push("profile debe ser quick o full".to_string());
    }

    match object.get("elevation") {
        Some(elevation) if is_record(elevation) => {
            if !matches!(elevation.get("requested"), Some(Value::Bool(_))) {
                errors.push("elevation.requested debe ser boolean".to_string());
            }
            if !matches!(elevation.get("used"), Some(Value::Bool(_))) {
                errors.push("elevation.used debe ser boolean".to_string());
            }
            let reason_ok = matches!(
                elevation.get("reason"),
                Some(Value::String(_)) | Some(Value::Null)
            );
            if !reason_ok {
                errors.push("elevation.reason debe ser string o null".to_string());
            }
        }
        _ => errors.push("elevation es obligatorio".to_string()),
    }

    let duration_ok = object
        .get("durationMs")
        .and_then(Value::as_f64)
        .is_some_and(|duration| duration >= 0.0);
    if !duration_ok {
        errors.push("durationMs debe ser un número >= 0".to_string());
    }

    match object.get("host") {
        Some(host) if is_record(host) => {
            for field in ["name", "user", "platform", "release"] {
                if !host.get(field).is_some_and(Value::is_string) {
                    errors.push(format!("host.{field} debe ser string"));
                }
            }
        }
        _ => errors.push("host es obligatorio".to_string()),
    }

    match object.get("coverage") {
        Some(Value::Array(coverage)) => {
            for (index, entry) in coverage.iter().enumerate() {
                if !is_record(entry) {
                    errors.push(format!("coverage[{index}] debe ser un objeto"));
                    continue;
                }
                let module = string_value(entry, "module").unwrap_or("");
                if !is_module(module) {
                    errors.push(format!("coverage[{index}].module inválido"));
                }
                let status = string_value(entry, "status").unwrap_or("");
                if !is_coverage_status(status) {
                    errors.push(format!("coverage[{index}].status inválido"));
                }
                if !matches!(entry.get("details"), Some(Value::Array(_))) {
                    errors.push(format!("coverage[{index}].details debe ser array"));
                }
            }
        }
        _ => errors.push("coverage debe ser un array".to_string()),
    }

    match object.get("findings") {
        Some(Value::Array(findings)) => {
            for (index, finding) in findings.iter().enumerate() {
                if !is_record(finding) {
                    errors.push(format!("findings[{index}] debe ser un objeto"));
                    continue;
                }
                let id_ok = string_value(finding, "id").is_some_and(|id| !id.is_empty());
                if !id_ok {
                    errors.push(format!("findings[{index}].id es obligatorio"));
                }
                let module = string_value(finding, "module").unwrap_or("");
                if !is_module(module) {
                    errors.push(format!("findings[{index}].module inválido"));
                }
                let severity = string_value(finding, "severity").unwrap_or("");
                if !is_severity(severity) {
                    errors.push(format!("findings[{index}].severity inválida"));
                }
                for field in ["title", "triggeredSignal", "verificationRecommendation"] {
                    let ok = string_value(finding, field).is_some_and(|text| !text.is_empty());
                    if !ok {
                        errors.push(format!("findings[{index}].{field} es obligatorio"));
                    }
                }
                if !matches!(finding.get("evidence"), Some(Value::Object(_))) {
                    errors.push(format!("findings[{index}].evidence debe ser objeto"));
                }
            }
        }
        _ => errors.push("findings debe ser un array".to_string()),
    }

    match object.get("diff") {
        Some(diff) if is_record(diff) => {
            if !matches!(diff.get("skipped"), Some(Value::Array(_))) {
                errors.push("diff.skipped debe ser un array".to_string());
            }
            if !matches!(diff.get("notes"), Some(Value::Array(_))) {
                errors.push("diff.notes debe ser un array".to_string());
            }
        }
        Some(Value::Null) => {}
        _ => errors.push("diff debe ser null o un objeto".to_string()),
    }

    errors
}

pub fn is_scan_report(value: &Value) -> bool {
    validate_scan_report(value).is_empty()
}

pub fn assert_scan_report(value: &Value) -> Result<(), SchemaError> {
    let errors = validate_scan_report(value);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(SchemaError::InvalidReport(errors.join("; ")))
    }
}

pub fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Critica => 0,
        Severity::Alta => 1,
        Severity::Media => 2,
        Severity::Baja => 3,
        Severity::Info => 4,
    }
}

pub fn is_coverage_status_value(value: &str) -> Option<CoverageStatus> {
    match value {
        "complete" => Some(CoverageStatus::Complete),
        "partial" => Some(CoverageStatus::Partial),
        "unavailable" => Some(CoverageStatus::Unavailable),
        _ => None,
    }
}
