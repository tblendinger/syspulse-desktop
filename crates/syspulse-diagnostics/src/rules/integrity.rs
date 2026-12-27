use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use serde_json::json;

use crate::normalize::finding_id;
use crate::paths::path_key;
use crate::rules::heuristics::is_unusual_path;
use crate::rules::{evidence, make_finding};
use crate::types::{Finding, ModuleId, ProcessInfo, RuleContext, Severity};
use crate::util::{js_string, locale_compare};

fn top_consumption_pids(processes: &[ProcessInfo]) -> HashSet<u32> {
    let mut by_cpu: Vec<&ProcessInfo> = processes
        .iter()
        .filter(|proc| proc.cpu_seconds.is_some())
        .collect();
    by_cpu.sort_by(|a, b| {
        b.cpu_seconds
            .unwrap_or(0.0)
            .partial_cmp(&a.cpu_seconds.unwrap_or(0.0))
            .unwrap_or(Ordering::Equal)
    });
    let mut by_memory: Vec<&ProcessInfo> = processes
        .iter()
        .filter(|proc| proc.working_set_bytes.is_some())
        .collect();
    by_memory.sort_by(|a, b| {
        b.working_set_bytes
            .unwrap_or(0)
            .cmp(&a.working_set_bytes.unwrap_or(0))
    });

    by_cpu
        .into_iter()
        .take(10)
        .chain(by_memory.into_iter().take(10))
        .map(|proc| proc.pid)
        .collect()
}

pub fn evaluate_integrity_rules(context: &RuleContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let top_pids = top_consumption_pids(context.processes);

    let mut processes_by_path: HashMap<String, Vec<&ProcessInfo>> = HashMap::new();
    for proc in context.processes {
        if let Some(path) = proc.path.as_deref() {
            processes_by_path
                .entry(path_key(path))
                .or_default()
                .push(proc);
        }
    }

    let mut flagged: HashSet<String> = HashSet::new();

    for entry in context.integrity {
        let key = path_key(entry.resolved_path.as_deref().unwrap_or(&entry.path));
        let related = processes_by_path
            .get(&key)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let effective_path = entry.resolved_path.as_deref().unwrap_or(&entry.path);
        let unusual = is_unusual_path(effective_path);
        let status = entry.signature_status.as_deref().unwrap_or("Unknown");
        let valid_signature = status == "Valid";

        let pids: Vec<u32> = related.iter().map(|proc| proc.pid).collect();
        let evidence_map = evidence([
            ("path", json!(entry.path)),
            ("resolvedPath", json!(entry.resolved_path.as_deref())),
            ("sha256", json!(entry.sha256.as_deref())),
            ("signatureStatus", json!(entry.signature_status.as_deref())),
            ("signer", json!(entry.signer.as_deref())),
            ("sources", json!(entry.sources)),
            ("pids", json!(pids)),
        ]);

        if status == "HashMismatch" {
            flagged.insert(key.clone());
            findings.push(make_finding(
                finding_id("integrity-hash-mismatch", &key),
                ModuleId::Integrity,
                Severity::Critica,
                "Firma con hash inválido (posible binario alterado)",
                evidence_map,
                format!(
                    "Get-AuthenticodeSignature devolvió HashMismatch para {}",
                    entry.path
                ),
                format!(
                    "Volvé a hashear con 'Get-FileHash \"{}\" -Algorithm SHA256' y compará con el firmante esperado. No ejecutes el binario hasta verificarlo.",
                    entry.path
                ),
            ));
            continue;
        }

        if !valid_signature && unusual {
            flagged.insert(key.clone());
            findings.push(make_finding(
                finding_id("integrity-unsigned-unusual", &key),
                ModuleId::Integrity,
                Severity::Alta,
                "Ejecutable sin firma válida en ruta temporal o inusual",
                evidence_map.clone(),
                format!("Firma {status} y ruta de baja confianza: {effective_path}"),
                format!(
                    "Revisá la firma con 'Get-AuthenticodeSignature \"{}\"' y el origen del archivo antes de ejecutarlo.",
                    entry.path
                ),
            ));
        }

        if !valid_signature && !flagged.contains(&key) {
            let high_consumption = related.iter().any(|proc| top_pids.contains(&proc.pid));
            if high_consumption {
                flagged.insert(key.clone());
                findings.push(make_finding(
                    finding_id("integrity-unsigned-busy", &key),
                    ModuleId::Integrity,
                    Severity::Media,
                    "Ejecutable sin firma válida entre los procesos de mayor consumo",
                    evidence_map,
                    format!("Firma {status} en un proceso con alto CPU/memoria"),
                    "Identificá el programa dueño del proceso y verificá su firma y origen antes de mantenerlo en ejecución.",
                ));
            }
        }
    }

    if let Some(diff) = context.diff {
        for change in &diff.integrity.changed {
            if change.field == "resolvedPath"
                && js_string(&change.before).to_lowercase()
                    == js_string(&change.after).to_lowercase()
            {
                continue;
            }
            let is_signature = change.field == "signatureStatus" || change.field == "signer";
            let invalid_after = js_string(&change.after) != "Valid";
            let severity = if change.field == "sha256" || (is_signature && invalid_after) {
                Some(Severity::Alta)
            } else if is_signature || change.field == "resolvedPath" {
                Some(Severity::Media)
            } else {
                None
            };
            let Some(severity) = severity else {
                continue;
            };
            let title = if change.field == "sha256" {
                "El hash SHA-256 de un binario cambió respecto al baseline"
            } else {
                "El estado de firma de un binario cambió respecto al baseline"
            };
            findings.push(make_finding(
                finding_id(
                    "integrity-changed",
                    &format!("{}:{}", change.key, change.field),
                ),
                ModuleId::Integrity,
                severity,
                title,
                evidence([
                    ("path", json!(change.item.path)),
                    ("field", json!(change.field)),
                    ("before", change.before.clone()),
                    ("after", change.after.clone()),
                ]),
                format!(
                    "{}: {} pasó de {} a {}",
                    change.item.path,
                    change.field,
                    js_string(&change.before),
                    js_string(&change.after)
                ),
                "Confirmá si hubo una actualización legítima del programa; si no, revisá el archivo con antivirus y firma digital antes de ejecutarlo.",
            ));
        }
    }

    let mut unsigned: Vec<&crate::types::IntegrityEntry> = context
        .integrity
        .iter()
        .filter(|entry| {
            entry.sha256.as_deref().is_some_and(|sha| !sha.is_empty())
                && entry.signature_status.as_deref() != Some("Valid")
        })
        .collect();
    unsigned.sort_by(|a, b| locale_compare(&a.path, &b.path));

    if !unsigned.is_empty() {
        let shown = &unsigned[..unsigned.len().min(30)];
        let items: Vec<serde_json::Value> = shown
            .iter()
            .map(|entry| {
                json!({
                    "path": entry.path,
                    "signatureStatus": entry.signature_status.as_deref(),
                    "sources": entry.sources,
                })
            })
            .collect();
        findings.push(make_finding(
            "integrity-unsigned-summary".to_string(),
            ModuleId::Integrity,
            Severity::Info,
            format!("Resumen de binarios sin firma válida ({})", unsigned.len()),
            evidence([
                ("total", json!(unsigned.len())),
                ("shown", json!(shown.len())),
                ("truncated", json!(unsigned.len() > shown.len())),
                ("items", serde_json::Value::Array(items)),
            ]),
            format!(
                "{} ejecutables analizados no tienen firma válida",
                unsigned.len()
            ),
            "Revisá cada ruta con Get-AuthenticodeSignature antes de crear el baseline.",
        ));
    }

    findings
}
