use std::sync::Arc;

use chrono::{DateTime, NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use serde_json::Value;
use sha1::{Digest, Sha1};

pub type WarnCallback = Arc<dyn Fn(&str) + Send + Sync>;

pub fn noop_warn() -> WarnCallback {
    Arc::new(|_| {})
}

/// Callback por defecto para avisos de configuración/almacenamiento. La capa
/// Tauri puede inyectar su propio logger; en tests se usa `noop_warn`.
pub fn default_warn() -> WarnCallback {
    Arc::new(|message| eprintln!("[syspulse] {message}"))
}

pub fn iso_now_millis() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// `Date.parse()` acotado a los formatos que emite el motor (ISO-8601).
pub fn parse_timestamp_millis(value: &str) -> Option<i64> {
    if let Ok(parsed) = DateTime::parse_from_rfc3339(value) {
        return Some(parsed.timestamp_millis());
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f") {
        return Some(naive.and_utc().timestamp_millis());
    }
    NaiveDate::parse_from_str(value, "%Y-%m-%d")
        .ok()
        .and_then(|date| date.and_hms_opt(0, 0, 0))
        .map(|datetime| datetime.and_utc().timestamp_millis())
}

/// Hash SHA-1 hexadecimal en minúsculas, usado para derivar `findingId` de
/// forma determinista sin exponer evidencia cruda.
pub fn sha1_hex(value: &str) -> String {
    let digest = Sha1::digest(value.as_bytes());
    format!("{digest:x}")
}

/// Equivalente a `toArray()` de v1: `null`/ausente → vacío, array → elementos,
/// cualquier otro valor → un solo elemento.
pub fn to_array(value: Option<&Value>) -> Vec<&Value> {
    match value {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items.iter().collect(),
        Some(other) => vec![other],
    }
}

pub fn parse_json(stdout: &str) -> Result<Value, serde_json::Error> {
    serde_json::from_str(stdout)
}

pub fn truncate(value: &str, max_length: usize) -> String {
    let text = value.trim();
    if text.chars().count() > max_length {
        let mut cut: String = text.chars().take(max_length).collect();
        cut.push('…');
        cut
    } else {
        text.to_string()
    }
}

/// Convierte un valor JSON a número con la semántica laxa de `Number()` de JS
/// para los casos que usan los colectores (números y strings numéricos).
pub fn js_number(value: Option<&Value>) -> Option<f64> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::Number(number)) => number.as_f64(),
        Some(Value::Bool(flag)) => Some(if *flag { 1.0 } else { 0.0 }),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                Some(0.0)
            } else {
                trimmed
                    .parse::<f64>()
                    .ok()
                    .filter(|number| number.is_finite())
            }
        }
        _ => None,
    }
}

/// `String(valor ?? "")` para valores ya presentes.
pub fn js_string_or_empty(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Array(_)) => "[object Array]".to_string(),
        Some(Value::Object(_)) => "[object Object]".to_string(),
    }
}

pub fn object_get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.as_object().and_then(|object| object.get(key))
}

/// `valor ?? null` de v1 cuando se espera un string o `null`.
pub fn nullable_string_field(value: &Value, key: &str) -> Option<String> {
    match object_get(value, key) {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(other) => Some(js_string_or_empty(Some(other))),
    }
}

/// Semántica de verdad de JavaScript para los campos que v1 evalúa con `if`.
pub fn is_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|value| value != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

/// `Number(valor)` sin coerción de `??`: distingue ausencia de `null`, porque
/// en JavaScript `Number(null) === 0`.
pub fn js_number_loose(value: Option<&Value>) -> Option<f64> {
    match value {
        None => None,
        Some(Value::Null) => Some(0.0),
        Some(Value::Number(number)) => number.as_f64().filter(|number| number.is_finite()),
        Some(Value::Bool(flag)) => Some(if *flag { 1.0 } else { 0.0 }),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                Some(0.0)
            } else {
                trimmed
                    .parse::<f64>()
                    .ok()
                    .filter(|number| number.is_finite())
            }
        }
        Some(Value::Array(items)) => match items.as_slice() {
            [] => Some(0.0),
            [single] => js_number_loose(Some(single)),
            _ => None,
        },
        Some(Value::Object(_)) => None,
    }
}

pub fn string_field(value: &Value, key: &str) -> Option<String> {
    match object_get(value, key) {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(other) => Some(js_string_or_empty(Some(other))),
    }
}

pub fn trimmed_string_field(value: &Value, key: &str) -> Option<String> {
    match object_get(value, key) {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Some(other) => {
            let text = js_string_or_empty(Some(other));
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
    }
}

/// `optionalString()` de los colectores: `null`/ausente → `None`, resto →
/// `String(valor).trim()` si no queda vacío.
pub fn optional_string(value: Option<&Value>) -> Option<String> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Some(other) => {
            let text = js_string_or_empty(Some(other));
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
    }
}

pub fn to_boolean(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64() == Some(1.0),
        Some(Value::String(text)) => text.to_lowercase() == "true",
        _ => false,
    }
}

pub fn integer_u32(value: Option<&Value>) -> Option<u32> {
    let number = js_number(value)?;
    if number.is_finite() && number.fract() == 0.0 && number >= 0.0 && number <= u32::MAX as f64 {
        Some(number as u32)
    } else {
        None
    }
}

pub fn integer_u16(value: Option<&Value>) -> Option<u16> {
    let number = js_number(value)?;
    if number.is_finite() && number.fract() == 0.0 && number > 0.0 && number <= u16::MAX as f64 {
        Some(number as u16)
    } else {
        None
    }
}

pub fn integer_i64(value: Option<&Value>) -> Option<i64> {
    let number = js_number(value)?;
    if number.is_finite()
        && number.fract() == 0.0
        && number >= i64::MIN as f64
        && number <= i64::MAX as f64
    {
        Some(number as i64)
    } else {
        None
    }
}

pub fn error_message(error: &dyn std::error::Error) -> String {
    error.to_string()
}

/// Aproximación determinista a `localeCompare`: primero compara en minúsculas
/// y desempata con el texto original para mantener un orden estable.
pub fn locale_compare(a: &str, b: &str) -> std::cmp::Ordering {
    let left = a.to_lowercase();
    let right = b.to_lowercase();
    left.cmp(&right).then_with(|| a.cmp(b))
}

/// `String(valor)` de JavaScript para los valores JSON que aparecen en
/// mensajes de evidencia (`null` → `"null"`, arrays unidos por comas).
pub fn js_string(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        Value::Array(items) => items
            .iter()
            .map(|item| {
                if matches!(item, Value::Null) {
                    String::new()
                } else {
                    js_string(item)
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_string(),
    }
}
