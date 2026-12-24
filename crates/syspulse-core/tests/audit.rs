use std::collections::HashSet;
use std::fs;
use std::sync::Arc;
use std::thread;

use serde_json::{Value, json};
use syspulse_core::audit::{AuditEntry, AuditPhase, AuditResult, AuditSink, FileAuditSink};
use syspulse_core::config::{
    DEFAULT_AUDIT_MAX_BYTES, DEFAULT_AUDIT_MAX_FILES, DEFAULT_METRICS_TTL_MS, EnvMap,
    load_audit_settings, load_metrics_ttl_ms, resolve_audit_log_path,
};

fn outcome(pid: u64) -> AuditEntry {
    AuditEntry::result(
        format!("req-{pid}"),
        "2026-01-02T03:04:05.678Z".to_string(),
        Some(pid),
        Some(pid.to_string()),
        AuditResult::Killed,
        200,
    )
    .with_name(Some("node".to_string()))
}

fn env(pairs: &[(&str, &str)]) -> EnvMap {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect()
}

#[test]
fn file_sink_escribe_jsonl_crea_directorio_y_respeta_el_esquema() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("nested").join("audit.log");
    let sink = FileAuditSink::new(&file, 0, 0);

    let first = outcome(123);
    let second = AuditEntry::result(
        "req-124".to_string(),
        "2026-01-02T03:04:06.000Z".to_string(),
        Some(124),
        Some("124".to_string()),
        AuditResult::Forbidden,
        403,
    )
    .with_reason("Proceso crítico");

    sink.record(&first).unwrap();
    sink.record(&second).unwrap();

    let content = fs::read_to_string(&file).unwrap();
    assert!(content.ends_with('\n'));
    let lines: Vec<&str> = content.trim_end().split('\n').collect();
    assert_eq!(lines.len(), 2);

    // Claves y orden exactos de una entrada `result` (paridad con v1).
    let expected_first = concat!(
        r#"{"schemaVersion":1,"timestamp":"2026-01-02T03:04:05.678Z","requestId":"req-123","#,
        r#""action":"kill","pid":123,"rawPid":"123","name":"node","reason":null,"origin":null,"#,
        r#""phase":"result","result":"killed","status":200}"#
    );
    assert_eq!(lines[0], expected_first);

    let parsed: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(parsed, serde_json::to_value(&first).unwrap());
    assert_eq!(parsed["name"], json!("node"));
    assert_eq!(parsed["origin"], Value::Null);
    assert_eq!(parsed["result"], json!("killed"));

    let second_parsed: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(second_parsed["pid"], json!(124));
    assert_eq!(second_parsed["result"], json!("forbidden"));
    assert_eq!(second_parsed["reason"], json!("Proceso crítico"));
    assert_eq!(second_parsed["status"], json!(403));
}

#[test]
fn entrada_attempt_serializa_result_y_status_en_null() {
    let entry = AuditEntry::attempt(
        "req-1".to_string(),
        "2026-01-02T03:04:05.678Z".to_string(),
        Some(42),
        Some("42".to_string()),
    );
    let value = serde_json::to_value(&entry).unwrap();
    assert_eq!(value["phase"], json!("attempt"));
    assert_eq!(value["result"], Value::Null);
    assert_eq!(value["status"], Value::Null);
    assert_eq!(value["origin"], Value::Null);
    assert_eq!(value["schemaVersion"], json!(1));
    assert_eq!(value["action"], json!("kill"));

    // rawPid ausente cuando no se provee (igual que JSON.stringify con undefined).
    let entry = AuditEntry::attempt("req-2".to_string(), "t".to_string(), None, None);
    let value = serde_json::to_value(&entry).unwrap();
    assert!(value.get("rawPid").is_none());
    assert_eq!(value["pid"], Value::Null);

    // Todos los resultados de v1 se serializan en kebab-case.
    for (result, expected) in [
        (AuditResult::Killed, "killed"),
        (AuditResult::Unauthorized, "unauthorized"),
        (AuditResult::Forbidden, "forbidden"),
        (AuditResult::NotFound, "not-found"),
        (AuditResult::Invalid, "invalid"),
        (AuditResult::Error, "error"),
        (AuditResult::MethodNotAllowed, "method-not-allowed"),
    ] {
        assert_eq!(serde_json::to_value(result).unwrap(), json!(expected));
    }
    assert_eq!(
        serde_json::to_value(AuditPhase::Outcome).unwrap(),
        json!("result")
    );
}

#[test]
fn escrituras_concurrentes_no_se_entremezclan() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("audit.log");
    let sink = Arc::new(FileAuditSink::new(&file, 0, 0));

    let mut handles = Vec::new();
    for thread_index in 0..4u64 {
        let sink = sink.clone();
        handles.push(thread::spawn(move || {
            for pid in 1..=25u64 {
                sink.record(&outcome(thread_index * 100 + pid)).unwrap();
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let content = fs::read_to_string(&file).unwrap();
    let lines: Vec<&str> = content.trim_end().split('\n').collect();
    assert_eq!(lines.len(), 100);
    let unique: HashSet<u64> = lines
        .iter()
        .map(|line| {
            serde_json::from_str::<Value>(line).unwrap()["pid"]
                .as_u64()
                .unwrap()
        })
        .collect();
    assert_eq!(unique.len(), 100);
}

#[test]
fn propaga_el_error_de_escritura_y_la_cola_sigue_usable() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("audit.log");
    fs::create_dir(&file).unwrap(); // un directorio en la ruta fuerza el fallo

    let sink = FileAuditSink::new(&file, 0, 0);
    assert!(sink.record(&outcome(1)).is_err());

    fs::remove_dir(&file).unwrap();
    sink.record(&outcome(124)).unwrap();

    let content = fs::read_to_string(&file).unwrap();
    let lines: Vec<&str> = content.trim_end().split('\n').collect();
    assert_eq!(lines.len(), 1);
    let parsed: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(parsed["pid"], json!(124));
}

#[test]
fn rota_por_tamano_y_respeta_la_retencion() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("audit.log");
    let sample = format!("{}\n", serde_json::to_string(&outcome(1)).unwrap());
    let sample_len = sample.len() as u64;
    let sink = FileAuditSink::new(&file, sample_len + 5, 2);

    for pid in 1..=5 {
        sink.record(&outcome(pid)).unwrap();
    }

    let mut files: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    files.sort();
    assert_eq!(files, vec!["audit.log", "audit.log.1", "audit.log.2"]);

    let mut lines = 0;
    for name in &files {
        let content = fs::read_to_string(dir.path().join(name)).unwrap();
        lines += content.trim_end().split('\n').count();
    }
    assert_eq!(lines, 3, "solo se retienen el archivo actual y dos rotados");
}

#[test]
fn rotacion_desactivada_usa_un_solo_archivo() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("audit.log");
    let sink = FileAuditSink::new(&file, 0, 2);
    for pid in 1..=3 {
        sink.record(&outcome(pid)).unwrap();
    }
    let files: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files, vec!["audit.log"]);
}

#[test]
fn tolera_un_fallo_de_rotacion_y_escribe_igual() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("audit.log");
    let sink = FileAuditSink::new(&file, 10, 2);
    fs::write(&file, "x".repeat(20)).unwrap();
    // Un directorio en audit.log.2 hace fallar la poda y dispara el warning.
    fs::create_dir(format!("{}.2", file.display())).unwrap();

    sink.record(&outcome(1)).unwrap();

    let content = fs::read_to_string(&file).unwrap();
    assert!(
        content.contains(r#""pid":1"#),
        "la entrada no se pierde: {content}"
    );
}

#[test]
fn config_de_auditoria_usa_defaults_ante_variables_invalidas() {
    let vars = env(&[
        ("SYSPULSE_AUDIT_MAX_BYTES", "abc"),
        ("SYSPULSE_AUDIT_MAX_FILES", "-1"),
    ]);
    let mut warnings: Vec<String> = Vec::new();
    let settings = load_audit_settings(&vars, &mut |message| warnings.push(message.to_string()));
    assert_eq!(settings.max_bytes, DEFAULT_AUDIT_MAX_BYTES);
    assert_eq!(settings.max_files, DEFAULT_AUDIT_MAX_FILES);
    assert_eq!(warnings.len(), 2);
    assert!(warnings[0].contains("SYSPULSE_AUDIT_MAX_BYTES"));
    assert!(warnings[1].contains("SYSPULSE_AUDIT_MAX_FILES"));

    let vars = env(&[
        ("SYSPULSE_AUDIT_MAX_BYTES", "0"),
        ("SYSPULSE_AUDIT_MAX_FILES", "0"),
    ]);
    let mut warnings: Vec<String> = Vec::new();
    let settings = load_audit_settings(&vars, &mut |message| warnings.push(message.to_string()));
    assert_eq!(settings.max_bytes, 0);
    assert_eq!(settings.max_files, 0);
    assert!(warnings.is_empty());
}

#[test]
fn ttl_de_metricas_lee_entorno_y_rechaza_invalidos() {
    assert_eq!(
        load_metrics_ttl_ms(&EnvMap::new()).unwrap(),
        DEFAULT_METRICS_TTL_MS
    );
    assert_eq!(
        load_metrics_ttl_ms(&env(&[("SYSPULSE_METRICS_TTL_MS", "250")])).unwrap(),
        250
    );
    assert_eq!(
        load_metrics_ttl_ms(&env(&[("SYSPULSE_METRICS_TTL_MS", " 10 ")])).unwrap(),
        10
    );
    assert_eq!(
        load_metrics_ttl_ms(&env(&[("SYSPULSE_METRICS_TTL_MS", "0")])).unwrap(),
        0
    );
    for raw in ["abc", "-1", "1.5", "+5", "", "9007199254740992", "1e3"] {
        let error = load_metrics_ttl_ms(&env(&[("SYSPULSE_METRICS_TTL_MS", raw)])).unwrap_err();
        assert_eq!(error.variable, "SYSPULSE_METRICS_TTL_MS");
        assert!(error.message.contains("SYSPULSE_METRICS_TTL_MS"));
    }
}

#[test]
fn ruta_de_auditoria_respeta_entorno_y_default() {
    let data_dir = std::path::Path::new("C:\\data\\syspulse");
    assert_eq!(
        resolve_audit_log_path(&EnvMap::new(), data_dir),
        data_dir.join("logs").join("audit.log")
    );
    assert_eq!(
        resolve_audit_log_path(&env(&[("SYSPULSE_AUDIT_LOG", "   ")]), data_dir),
        std::env::current_dir().unwrap().join("   ")
    );
    assert_eq!(
        resolve_audit_log_path(&env(&[("SYSPULSE_AUDIT_LOG", "")]), data_dir),
        data_dir.join("logs").join("audit.log")
    );
    let absolute = std::env::temp_dir().join("syspulse-custom-audit.log");
    assert_eq!(
        resolve_audit_log_path(
            &env(&[("SYSPULSE_AUDIT_LOG", absolute.to_str().unwrap())]),
            data_dir
        ),
        absolute
    );
    let relative =
        resolve_audit_log_path(&env(&[("SYSPULSE_AUDIT_LOG", "logs/custom.log")]), data_dir);
    assert_eq!(
        relative,
        std::env::current_dir().unwrap().join("logs/custom.log")
    );
    assert!(relative.is_absolute());
}
