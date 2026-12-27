use serde_json::{Value, json};

use crate::normalize::finding_id;
use crate::paths::{detect_inline_execution, extract_executable_path, path_key, win32_extname};
use crate::redact::redact_command;
use crate::rules::heuristics::is_unusual_path;
use crate::rules::{evidence, make_finding};
use crate::types::{Finding, ModuleId, RuleContext, Severity};

const SCRIPT_EXTENSIONS: &[&str] = &[".ps1", ".bat", ".cmd", ".vbs", ".js", ".wsf", ".hta"];

fn rest_of_line(lower: &str, start: usize) -> &str {
    let rest = &lower[start..];
    match rest.find(['\r', '\n']) {
        Some(end) => &rest[..end],
        None => rest,
    }
}

fn has_flag_with_whitespace(lower: &str, needle: &str) -> bool {
    let mut from = 0;
    while let Some(offset) = lower[from..].find(needle) {
        let start = from + offset;
        let after = if lower[start..].starts_with("-encodedcommand") {
            start + "-encodedcommand".len()
        } else {
            start + needle.len()
        };
        if lower[after..]
            .chars()
            .next()
            .is_some_and(char::is_whitespace)
        {
            return true;
        }
        from = start + 1;
        if from >= lower.len() {
            break;
        }
    }
    false
}

/// Equivalente sin regex a `SUSPICIOUS_COMMAND` de v1:
/// rutas temporales/descargas/públicas, `-enc`/`-encodedcommand` con espacio,
/// LOLBins clásicos y `rundll32 ... http(s):` / `powershell ... (http|hidden)`
/// en una misma línea. A diferencia de `UNUSUAL_PATH`, no incluye la papelera.
fn is_suspicious_command(command: &str) -> bool {
    const SUSPICIOUS_PATH_NEEDLES: &[&str] = &[
        r"\appdata\local\temp\",
        r"\windows\temp\",
        r"\downloads\",
        r"\public\",
    ];
    let lower = command.to_lowercase();
    if SUSPICIOUS_PATH_NEEDLES
        .iter()
        .any(|needle| lower.contains(needle))
        || ["mshta", "wscript", "cscript", "regsvr32"]
            .iter()
            .any(|needle| lower.contains(needle))
        || has_flag_with_whitespace(&lower, "-enc")
    {
        return true;
    }

    let mut from = 0;
    while let Some(offset) = lower[from..].find("rundll32") {
        let start = from + offset;
        let after = start + "rundll32".len();
        let line = rest_of_line(&lower, after);
        if line.contains("http:") || line.contains("https:") {
            return true;
        }
        from = start + 1;
        if from >= lower.len() {
            break;
        }
    }

    let mut from = 0;
    while let Some(offset) = lower[from..].find("powershell") {
        let start = from + offset;
        let after = start + "powershell".len();
        let line = rest_of_line(&lower, after);
        if line.contains("http") || line.contains("hidden") {
            return true;
        }
        from = start + 1;
        if from >= lower.len() {
            break;
        }
    }

    false
}

pub fn evaluate_persistence_rules(context: &RuleContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut flagged_keys = std::collections::HashSet::new();

    for entry in context.persistence {
        if !entry.enabled {
            continue;
        }
        let command = entry.command.as_deref().unwrap_or("");
        let inline = detect_inline_execution(entry.command.as_deref());
        let high_inline = inline.encoded_command || inline.download || inline.url.is_some();
        let suspicious = is_suspicious_command(command);
        let unusual = is_unusual_path(command);
        if !suspicious && !inline.hidden && !high_inline {
            continue;
        }

        flagged_keys.insert(
            format!("{}:{}:{}", entry.kind.as_str(), entry.location, entry.name).to_lowercase(),
        );
        let severity = if high_inline || unusual {
            Severity::Alta
        } else if inline.hidden {
            Severity::Media
        } else {
            Severity::Alta
        };
        let title = if high_inline {
            "Persistencia con ejecución inline sospechosa"
        } else if inline.hidden {
            "Persistencia con ejecución oculta"
        } else {
            "Entrada de persistencia apuntando a un destino sospechoso"
        };
        let redacted = redact_command(entry.command.as_deref());
        let id = finding_id(
            "persist-suspicious",
            &format!("{}:{}:{}", entry.kind.as_str(), entry.location, entry.name),
        );
        let recommendation = if high_inline {
            "Decodificá el comando (base64) y revisá la URL o el script descargado antes de habilitar la entrada.".to_string()
        } else {
            "Revisá el archivo destino con \"Get-AuthenticodeSignature\" y, si no lo reconocés, deshabilitá la entrada desde Administrador de tareas → Inicio o Task Scheduler.".to_string()
        };
        findings.push(make_finding(
            id,
            ModuleId::Persistence,
            severity,
            title,
            evidence([
                ("type", json!(entry.kind.as_str())),
                ("location", json!(entry.location)),
                ("name", json!(entry.name)),
                ("command", json!(redacted.as_deref())),
                ("inlineExecution", json!(inline)),
            ]),
            format!(
                "La entrada {} ejecuta: {}",
                entry.name,
                redacted.as_deref().unwrap_or("(sin comando)")
            ),
            recommendation,
        ));
    }

    for entry in context.persistence {
        if !entry.enabled {
            continue;
        }
        let source = format!(
            "persistence:{}:{}:{}",
            entry.kind.as_str(),
            entry.location,
            entry.name
        );
        let primary = extract_executable_path(entry.command.as_deref());
        let primary_key = primary.as_deref().map(path_key);

        for item in context
            .integrity
            .iter()
            .filter(|candidate| candidate.sources.iter().any(|value| value == &source))
        {
            if item.signature_status.as_deref() == Some("Valid") {
                continue;
            }

            let effective_path = item.resolved_path.as_deref().unwrap_or(&item.path);
            let extension = win32_extname(effective_path);
            let is_script = SCRIPT_EXTENSIONS.contains(&extension.as_str());
            let unusual = is_unusual_path(effective_path);
            let is_payload = primary_key
                .as_deref()
                .is_some_and(|key| path_key(&item.path) != key);

            let severity = if !item.exists {
                if is_payload {
                    if unusual {
                        Severity::Alta
                    } else {
                        Severity::Media
                    }
                } else {
                    Severity::Baja
                }
            } else if item.signature_status.as_deref() == Some("HashMismatch") || unusual {
                Severity::Alta
            } else {
                Severity::Media
            };

            let title = if !item.exists {
                if is_payload {
                    "Payload de persistencia apunta a un archivo inexistente"
                } else {
                    "Entrada de persistencia apunta a un archivo inexistente"
                }
            } else if is_script {
                "Script de persistencia sin firma válida"
            } else if is_payload {
                "Payload de persistencia sin firma válida"
            } else {
                "Binario de persistencia sin firma válida"
            };

            let redacted = redact_command(entry.command.as_deref());
            let id = finding_id("persist-unsigned", &format!("{source}:{}", item.path));
            let trigger = if !item.exists {
                format!(
                    "La persistencia {} apunta a {effective_path}, que no existe",
                    entry.name
                )
            } else {
                format!(
                    "La persistencia {} apunta a {effective_path} con firma {}",
                    entry.name,
                    item.signature_status.as_deref().unwrap_or("desconocida")
                )
            };
            findings.push(make_finding(
                id,
                ModuleId::Persistence,
                severity,
                title,
                evidence([
                    (
                        "persistence",
                        json!({
                            "type": entry.kind.as_str(),
                            "location": entry.location,
                            "name": entry.name,
                        }),
                    ),
                    ("payload", json!(is_payload)),
                    ("primaryExecutable", json!(primary.as_deref())),
                    ("command", json!(redacted.as_deref())),
                    ("path", json!(item.path)),
                    ("resolvedPath", json!(item.resolved_path.as_deref())),
                    ("signatureStatus", json!(item.signature_status.as_deref())),
                    ("signer", json!(item.signer.as_deref())),
                    ("sha256", json!(item.sha256.as_deref())),
                    ("sources", json!(item.sources)),
                ]),
                trigger,
                format!(
                    "Verificá con 'Get-AuthenticodeSignature \"{effective_path}\"' y 'Get-FileHash \"{effective_path}\" -Algorithm SHA256'; revisá la entrada {} en {}.",
                    entry.name, entry.location
                ),
            ));
            flagged_keys.insert(
                format!("{}:{}:{}", entry.kind.as_str(), entry.location, entry.name).to_lowercase(),
            );
        }
    }

    if let Some(diff) = context.diff {
        for entry in &diff.persistence.added {
            if !entry.enabled {
                continue;
            }
            if flagged_keys.contains(&entry.key) {
                continue;
            }
            let id = finding_id("persist-new", &entry.key);
            findings.push(make_finding(
                id,
                ModuleId::Persistence,
                Severity::Media,
                "Entrada de persistencia nueva respecto al baseline",
                evidence([
                    ("type", json!(entry.kind.as_str())),
                    ("location", json!(entry.location)),
                    ("name", json!(entry.name)),
                ]),
                format!(
                    "La entrada {} ({}) no estaba en el baseline",
                    entry.name,
                    entry.kind.as_str()
                ),
                "Confirmá si instalaste un programa nuevo; si no, revisá el comando asociado y el archivo que ejecuta.",
            ));
        }

        for change in &diff.persistence.changed {
            if change.field == "commandHash" {
                let id = finding_id("persist-command-changed", &change.key);
                findings.push(make_finding(
                    id,
                    ModuleId::Persistence,
                    Severity::Alta,
                    "El comando de una entrada de persistencia cambió",
                    evidence([
                        ("type", json!(change.item.kind.as_str())),
                        ("location", json!(change.item.location)),
                        ("name", json!(change.item.name)),
                        ("before", change.before.clone()),
                        ("after", change.after.clone()),
                    ]),
                    format!(
                        "La entrada {} cambió su comando respecto al baseline",
                        change.item.name
                    ),
                    "Compará el comando actual con el que recordás haber configurado y verificá el binario destino.",
                ));
            } else if change.field == "enabled" && change.after == Value::Bool(true) {
                let id = finding_id("persist-reenabled", &change.key);
                findings.push(make_finding(
                    id,
                    ModuleId::Persistence,
                    Severity::Media,
                    "Una entrada de persistencia deshabilitada volvió a habilitarse",
                    evidence([
                        ("type", json!(change.item.kind.as_str())),
                        ("location", json!(change.item.location)),
                        ("name", json!(change.item.name)),
                    ]),
                    format!("{} pasó de deshabilitada a habilitada", change.item.name),
                    "Revisá quién o qué programa la volvió a habilitar y el comando que ejecuta.",
                ));
            }
        }
    }

    findings
}
