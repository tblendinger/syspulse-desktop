use std::collections::{HashMap, HashSet};

use serde_json::{Value, json};

use crate::normalize::finding_id;
use crate::redact::redact_command;
use crate::rules::heuristics::is_unusual_path;
use crate::rules::remote_tools::{RemoteAccessTool, match_remote_tool};
use crate::rules::{evidence, make_finding};
use crate::types::{Finding, ModuleId, RuleContext, Severity};
use crate::util::js_string;

const SYSTEM_BINARY_NAMES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "winlogon.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe",
];

fn is_system_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    lower.contains(r"\windows\system32\") || lower.contains(r"\windows\syswow64\")
}

fn is_system_binary(name: &str) -> bool {
    SYSTEM_BINARY_NAMES.contains(&name.to_lowercase().as_str())
}

struct RemoteGroup<'a> {
    tool: &'static RemoteAccessTool,
    processes: Vec<&'a crate::types::ProcessInfo>,
}

pub fn evaluate_process_rules(context: &RuleContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut flagged_paths: HashSet<String> = HashSet::new();

    for proc in context.processes {
        if let Some(path) = proc.path.as_deref()
            && is_unusual_path(path)
        {
            flagged_paths.insert(path.to_lowercase());
            let id = finding_id("proc-unusual-path", &format!("{}:{}", proc.pid, path));
            let command = redact_command(proc.command_line.as_deref());
            findings.push(make_finding(
                id,
                ModuleId::Processes,
                Severity::Media,
                "Proceso ejecutándose desde una carpeta temporal o pública",
                evidence([
                    ("pid", json!(proc.pid)),
                    ("name", json!(proc.name)),
                    ("path", json!(path)),
                    ("parent", json!(proc.parent_name.as_deref())),
                    ("commandLine", json!(command.as_deref())),
                ]),
                format!("Executable dentro de una ruta de baja confianza: {path}"),
                format!(
                    "Revisá la firma con 'Get-AuthenticodeSignature \"{path}\"' y confirmá el origen del archivo antes de ejecutarlo."
                ),
            ));
        }

        if let Some(path) = proc.path.as_deref()
            && is_system_binary(&proc.name)
            && !is_system_path(path)
        {
            flagged_paths.insert(path.to_lowercase());
            let id = finding_id("proc-masquerade", &format!("{}:{}", proc.pid, path));
            findings.push(make_finding(
                id,
                ModuleId::Processes,
                Severity::Alta,
                "Posible masquerading de binario del sistema",
                evidence([
                    ("pid", json!(proc.pid)),
                    ("name", json!(proc.name)),
                    ("path", json!(path)),
                    ("expected", json!("C:\\Windows\\System32 o SysWOW64")),
                ]),
                format!(
                    "{} corre desde {}, fuera de la ruta del sistema",
                    proc.name, path
                ),
                "Compará la ruta con la del binario legítimo en System32 y verificá la firma con 'Get-AuthenticodeSignature'.",
            ));
        }
    }

    if let Some(diff) = context.diff {
        for change in &diff.processes.changed {
            if change.field != "path" {
                continue;
            }
            if let (Some(before), Some(after)) = (change.before.as_str(), change.after.as_str())
                && before.to_lowercase() == after.to_lowercase()
            {
                continue;
            }
            let id = finding_id("proc-path-changed", &change.key);
            findings.push(make_finding(
                id,
                ModuleId::Processes,
                Severity::Alta,
                "La ruta de un proceso conocido cambió",
                evidence([
                    ("process", json!(change.item.name)),
                    ("before", change.before.clone()),
                    ("after", change.after.clone()),
                ]),
                format!(
                    "{} antes corría desde {} y ahora desde {}",
                    change.item.name,
                    js_string(&change.before),
                    js_string(&change.after)
                ),
                "Confirmá si actualizaste o reinstalaste el programa; si no, revisá el binario nuevo con antivirus y firma digital.",
            ));
        }

        for proc in &diff.processes.added {
            if let Some(path) = proc.path.as_deref()
                && flagged_paths.contains(&path.to_lowercase())
            {
                continue;
            }
            let id = finding_id("proc-new", &proc.key);
            findings.push(make_finding(
                id,
                ModuleId::Processes,
                Severity::Media,
                "Proceso nuevo respecto al baseline",
                evidence([
                    ("name", json!(proc.name)),
                    ("path", json!(proc.path.as_deref())),
                    ("parent", json!(proc.parent_name.as_deref())),
                ]),
                format!("El proceso {} no estaba en el baseline", proc.name),
                "Identificá el programa dueño del proceso y, si no lo reconocés, revisá su ruta y firma con \"Get-AuthenticodeSignature\".",
            ));
        }
    }

    let mut remote_groups: Vec<RemoteGroup<'_>> = Vec::new();
    let mut remote_index: HashMap<&'static str, usize> = HashMap::new();
    for proc in context.processes {
        let haystack = format!("{} {}", proc.name, proc.path.as_deref().unwrap_or(""));
        let Some(tool) = match_remote_tool(&haystack) else {
            continue;
        };
        if let Some(&index) = remote_index.get(tool.id) {
            remote_groups[index].processes.push(proc);
        } else {
            remote_index.insert(tool.id, remote_groups.len());
            remote_groups.push(RemoteGroup {
                tool,
                processes: vec![proc],
            });
        }
    }

    for group in remote_groups {
        let accepted_in_baseline = context.baseline.is_some_and(|baseline| {
            baseline.processes.iter().any(|baseline_proc| {
                group
                    .processes
                    .iter()
                    .any(|proc| baseline_proc.name.to_lowercase() == proc.name.to_lowercase())
            })
        });

        let mut pids: Vec<Value> = Vec::new();
        let mut names: Vec<String> = Vec::new();
        let mut seen_names: HashSet<String> = HashSet::new();
        let mut paths: Vec<String> = Vec::new();
        let mut seen_paths: HashSet<String> = HashSet::new();
        for proc in &group.processes {
            pids.push(json!(proc.pid));
            if seen_names.insert(proc.name.clone()) {
                names.push(proc.name.clone());
            }
            if let Some(path) = proc.path.as_deref()
                && seen_paths.insert(path.to_string())
            {
                paths.push(path.to_string());
            }
        }

        let severity = if accepted_in_baseline {
            Severity::Info
        } else {
            Severity::Media
        };
        let id = finding_id("proc-remote-tool", group.tool.id);
        findings.push(make_finding(
            id,
            ModuleId::Processes,
            severity,
            format!(
                "Herramienta de acceso remoto en ejecución: {}",
                group.tool.label
            ),
            evidence([
                ("tool", json!(group.tool.label)),
                ("pids", Value::Array(pids)),
                ("names", json!(names)),
                ("paths", json!(paths)),
                ("acceptedInBaseline", json!(accepted_in_baseline)),
            ]),
            format!(
                "{} está corriendo ({} proceso/s)",
                group.tool.label,
                group.processes.len()
            ),
            "Confirmá si el acceso remoto es intencional y quién lo usa; si no, terminá el proceso y revisá su persistencia.",
        ));
    }

    findings
}
