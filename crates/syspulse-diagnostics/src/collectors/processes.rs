//! Colector de procesos: CIM/WMI primario, `tasklist` como fallback y
//! `Get-Process` como fuente auxiliar de CPU/memoria.

use std::collections::{BTreeMap, HashMap};

use serde_json::Value;

use crate::collectors::{Collector, run_powershell};
use crate::coverage::{complete_coverage, partial_coverage, unavailable_coverage};
use crate::types::{CollectorContext, CollectorResult, CommandOptions, ModuleId, ProcessInfo};
use crate::util::{
    integer_u32, js_number, js_string_or_empty, object_get, optional_string, parse_json, to_array,
};

const PROCESS_SCRIPT: &str = "Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine | ConvertTo-Json -Depth 3 -Compress";

const PROCESS_LOAD_SCRIPT: &str =
    "Get-Process | Select-Object Id, CPU, WorkingSet64 | ConvertTo-Json -Depth 3 -Compress";

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProcessLoad {
    pub cpu_seconds: Option<f64>,
    pub working_set_bytes: Option<u64>,
}

fn usize_or_zero(value: Option<&Value>) -> f64 {
    js_number(value).unwrap_or(0.0)
}

fn number_to_u32(value: f64) -> Option<u32> {
    if value.is_finite() && value.fract() == 0.0 && value >= 0.0 && value <= u32::MAX as f64 {
        Some(value as u32)
    } else {
        None
    }
}

fn display_pid(value: Option<&Value>) -> String {
    if value.is_none() || matches!(value, Some(Value::Null)) {
        "?".to_string()
    } else {
        js_string_or_empty(value)
    }
}

/// Port de `parseCimProcesses()` de v1: resuelve `parentName` dentro del
/// conjunto y descarta PIDs no enteros o no positivos.
pub fn parse_cim_processes(stdout: &str) -> Result<Vec<ProcessInfo>, serde_json::Error> {
    if stdout.trim().is_empty() {
        return Ok(Vec::new());
    }
    let parsed = parse_json(stdout)?;
    struct Pending {
        pid_raw: f64,
        parent_pid_raw: f64,
        name: String,
        path: Option<String>,
        command_line: Option<String>,
    }

    let mut pending: Vec<Pending> = Vec::new();
    for item in to_array(Some(&parsed)) {
        let pid_value = object_get(item, "ProcessId");
        let parent_value = object_get(item, "ParentProcessId");
        let pid_raw = usize_or_zero(pid_value);
        let parent_pid_raw = usize_or_zero(parent_value);
        let name = match object_get(item, "Name") {
            None | Some(Value::Null) => format!("pid {}", display_pid(pid_value)),
            Some(Value::String(text)) => text.clone(),
            Some(other) => js_string_or_empty(Some(other)),
        };
        let path = optional_string(object_get(item, "ExecutablePath"));
        let command_line = optional_string(object_get(item, "CommandLine"));
        pending.push(Pending {
            pid_raw,
            parent_pid_raw,
            name,
            path,
            command_line,
        });
    }

    let mut names: HashMap<i64, String> = HashMap::new();
    for item in &pending {
        if item.pid_raw.is_finite()
            && item.pid_raw.fract() == 0.0
            && item.pid_raw >= i64::MIN as f64
            && item.pid_raw <= i64::MAX as f64
        {
            names.insert(item.pid_raw as i64, item.name.clone());
        }
    }

    let mut items = Vec::new();
    for item in pending {
        let Some(pid) = number_to_u32(item.pid_raw) else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let parent_pid = number_to_u32(item.parent_pid_raw).unwrap_or(0);
        let parent_name = if item.parent_pid_raw.is_finite()
            && item.parent_pid_raw.fract() == 0.0
            && item.parent_pid_raw >= i64::MIN as f64
            && item.parent_pid_raw <= i64::MAX as f64
        {
            names.get(&(item.parent_pid_raw as i64)).cloned()
        } else {
            None
        };
        items.push(ProcessInfo {
            pid,
            parent_pid,
            name: item.name,
            path: item.path,
            command_line: item.command_line,
            parent_name,
            cpu_seconds: None,
            working_set_bytes: None,
        });
    }
    Ok(items)
}

/// Port de `parseProcessLoad()`: solo acepta números JSON reales para CPU y
/// memoria, igual que `typeof item.CPU === 'number'` en v1.
pub fn parse_process_load(stdout: &str) -> Result<BTreeMap<u32, ProcessLoad>, serde_json::Error> {
    let mut map = BTreeMap::new();
    if stdout.trim().is_empty() {
        return Ok(map);
    }
    let parsed = parse_json(stdout)?;
    for item in to_array(Some(&parsed)) {
        let pid_value = object_get(item, "Id");
        let Some(pid) = integer_u32(pid_value) else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let cpu_seconds = match object_get(item, "CPU") {
            Some(Value::Number(number)) => number.as_f64(),
            _ => None,
        };
        let working_set_bytes = match object_get(item, "WorkingSet64") {
            Some(Value::Number(number)) => number.as_u64().or_else(|| {
                number
                    .as_f64()
                    .filter(|value| value.is_finite() && *value >= 0.0 && *value <= u64::MAX as f64)
                    .map(|value| value as u64)
            }),
            _ => None,
        };
        map.insert(
            pid,
            ProcessLoad {
                cpu_seconds,
                working_set_bytes,
            },
        );
    }
    Ok(map)
}

/// Fallback: `"Image Name","PID","Session Name","Session#","Mem Usage"`.
pub fn parse_tasklist(stdout: &str) -> Vec<ProcessInfo> {
    let mut items = Vec::new();
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut columns = Vec::new();
        let bytes = line.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'"' {
                let start = index + 1;
                let Some(offset) = bytes[start..].iter().position(|byte| *byte == b'"') else {
                    break;
                };
                let end = start + offset;
                if let Ok(column) = std::str::from_utf8(&bytes[start..end]) {
                    columns.push(column.to_string());
                }
                index = end + 1;
            } else {
                index += 1;
            }
        }
        let Some(name) = columns.first().filter(|name| !name.is_empty()) else {
            continue;
        };
        let Some(raw_pid) = columns.get(1) else {
            continue;
        };
        let trimmed = raw_pid.trim();
        let pid_value = if trimmed.is_empty() {
            0.0
        } else {
            match trimmed.parse::<f64>() {
                Ok(value) if value.is_finite() => value,
                _ => continue,
            }
        };
        let Some(pid) = number_to_u32(pid_value) else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        items.push(ProcessInfo {
            pid,
            parent_pid: 0,
            name: name.clone(),
            path: None,
            command_line: None,
            parent_name: None,
            cpu_seconds: None,
            working_set_bytes: None,
        });
    }
    items
}

pub struct ProcessesCollector;

impl Collector<ProcessInfo> for ProcessesCollector {
    fn id(&self) -> ModuleId {
        ModuleId::Processes
    }

    fn collect(&self, context: &CollectorContext<'_>) -> CollectorResult<ProcessInfo> {
        if context.platform != "win32" {
            return CollectorResult {
                items: Vec::new(),
                coverage: unavailable_coverage(
                    ModuleId::Processes,
                    "Etapa 1 soporta solo Windows",
                    Vec::new(),
                ),
            };
        }

        let primary_options = CommandOptions::new(CommandOptions::DEFAULT_TIMEOUT_MS)
            .with_cancel(context.cancel.clone());
        let result = run_powershell(context.runner, PROCESS_SCRIPT, &primary_options);
        let mut details: Vec<String> = Vec::new();
        let items: Vec<ProcessInfo>;

        if result.exit_code != 0 {
            if result.aborted {
                return CollectorResult {
                    items: Vec::new(),
                    coverage: partial_coverage(
                        ModuleId::Processes,
                        "Cancelado",
                        vec!["Recolección de procesos cancelada".to_string()],
                    ),
                };
            }
            let fallback_options = CommandOptions::new(CommandOptions::DEFAULT_TIMEOUT_MS)
                .with_cancel(context.cancel.clone());
            let fallback = context.runner.run(
                "tasklist",
                &["/FO".to_string(), "CSV".to_string(), "/NH".to_string()],
                &fallback_options,
            );
            if fallback.aborted {
                return CollectorResult {
                    items: Vec::new(),
                    coverage: partial_coverage(
                        ModuleId::Processes,
                        "Cancelado",
                        vec!["Fallback tasklist cancelado".to_string()],
                    ),
                };
            }
            if fallback.exit_code != 0 {
                let error_details = [result.stderr.trim(), fallback.stderr.trim()]
                    .into_iter()
                    .filter(|text| !text.is_empty())
                    .map(str::to_string)
                    .collect();
                return CollectorResult {
                    items: Vec::new(),
                    coverage: unavailable_coverage(
                        ModuleId::Processes,
                        "No se pudo listar procesos",
                        error_details,
                    ),
                };
            }
            items = parse_tasklist(&fallback.stdout);
            details.push("Fallback a tasklist: sin ruta ni línea de comandos".to_string());
        } else {
            match parse_cim_processes(&result.stdout) {
                Ok(parsed) => items = parsed,
                Err(error) => {
                    return CollectorResult {
                        items: Vec::new(),
                        coverage: unavailable_coverage(
                            ModuleId::Processes,
                            "Salida de procesos inválida",
                            vec![error.to_string()],
                        ),
                    };
                }
            }
        }

        let mut items = items;
        let load_options = CommandOptions::new(CommandOptions::DEFAULT_TIMEOUT_MS)
            .with_cancel(context.cancel.clone());
        let load = run_powershell(context.runner, PROCESS_LOAD_SCRIPT, &load_options);
        if load.aborted {
            details.push("Consumo por proceso cancelado".to_string());
        } else if load.timed_out {
            details.push("Consumo por proceso: timeout".to_string());
        } else if load.exit_code == 0 {
            match parse_process_load(&load.stdout) {
                Ok(by_pid) => {
                    for item in &mut items {
                        if let Some(extra) = by_pid.get(&item.pid) {
                            item.cpu_seconds = extra.cpu_seconds;
                            item.working_set_bytes = extra.working_set_bytes;
                        }
                    }
                }
                Err(_) => details.push("Consumo por proceso inválido".to_string()),
            }
        } else {
            details.push("Consumo por proceso no disponible".to_string());
        }

        let without_path = items.iter().filter(|item| item.path.is_none()).count();
        if without_path > 0 {
            details.push(if context.elevated {
                format!(
                    "{without_path} procesos protegidos del sistema (no accesibles vía CIM/WMI)"
                )
            } else {
                format!("{without_path} procesos sin ruta accesible sin elevación")
            });
        }

        let coverage = if details.is_empty() {
            complete_coverage(ModuleId::Processes)
        } else {
            let reason = if without_path > 0 {
                if context.elevated {
                    "Procesos protegidos del sistema"
                } else {
                    "Cobertura limitada por permisos de usuario"
                }
            } else {
                "Cobertura parcial"
            };
            partial_coverage(ModuleId::Processes, reason, details)
        };

        CollectorResult { items, coverage }
    }
}

pub fn collect_processes(context: &CollectorContext<'_>) -> CollectorResult<ProcessInfo> {
    ProcessesCollector.collect(context)
}
