//! Colector de persistencia: claves Run/RunOnce, carpeta Startup, tareas
//! programadas, y (con elevación) HKLM y servicios.

use serde_json::Value;

use crate::collectors::{Collector, run_powershell};
use crate::coverage::{complete_coverage, partial_coverage, unavailable_coverage};
use crate::types::{
    CollectorContext, CollectorResult, CommandOptions, ModuleId, PersistenceEntry, PersistenceType,
};
use crate::util::{
    is_truthy, js_string_or_empty, nullable_string_field, object_get, parse_json, to_array,
    truncate,
};

const PERSISTENCE_SCRIPT: &str = r#"
$out = [ordered]@{ registry = @(); startup = @(); tasks = @(); hklm = @(); services = @(); errors = @() }
try {
  $paths = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
  )
  foreach ($p in $paths) {
    if (Test-Path $p) {
      $props = Get-ItemProperty -Path $p -ErrorAction Stop
      foreach ($name in $props.PSObject.Properties.Name) {
        if ($name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
        $out['registry'] += [pscustomobject]@{ location = $p; name = $name; command = [string]$props.$name }
      }
    }
  }
} catch { $out['errors'] += [pscustomobject]@{ source = 'registry'; message = $_.Exception.Message } }
try {
  $startup = [Environment]::GetFolderPath('Startup')
  Get-ChildItem -LiteralPath $startup -Force -ErrorAction Stop | ForEach-Object {
    $out['startup'] += [pscustomobject]@{ location = $startup; name = $_.Name; command = $_.FullName }
  }
} catch { $out['errors'] += [pscustomobject]@{ source = 'startup'; message = $_.Exception.Message } }
try {
  Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
    $task = $_
    $actions = @($task.Actions | ForEach-Object { ("$($_.Execute) $($_.Arguments)").Trim() })
    $out['tasks'] += [pscustomobject]@{
      name = $task.TaskName
      path = $task.TaskPath
      state = [string]$task.State
      userId = [string]$task.Principal.UserId
      actions = $actions
    }
  }
} catch { $out['errors'] += [pscustomobject]@{ source = 'tasks'; message = $_.Exception.Message } }
__ELEVATED_COLLECTION__
$out | ConvertTo-Json -Depth 6 -Compress
"#;

const ELEVATED_COLLECTION: &str = r#"
try {
  $hklmPaths = @(
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
  )
  foreach ($p in $hklmPaths) {
    if (Test-Path $p) {
      $props = Get-ItemProperty -Path $p -ErrorAction Stop
      foreach ($name in $props.PSObject.Properties.Name) {
        if ($name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
        $out['hklm'] += [pscustomobject]@{ location = $p; name = $name; command = [string]$props.$name }
      }
    }
  }
} catch { $out['errors'] += [pscustomobject]@{ source = 'hklm'; message = $_.Exception.Message } }
try {
  Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object {
    $out['services'] += [pscustomobject]@{
      name = $_.Name
      displayName = $_.DisplayName
      state = [string]$_.State
      startMode = [string]$_.StartMode
      command = [string]$_.PathName
    }
  }
} catch { $out['errors'] += [pscustomobject]@{ source = 'services'; message = $_.Exception.Message } }
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPersistence {
    pub entries: Vec<PersistenceEntry>,
    pub errors: Vec<String>,
}

fn non_empty_string_field(item: &Value, key: &str) -> Option<String> {
    match object_get(item, key) {
        Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
        _ => None,
    }
}

fn location_or(item: &Value, fallback: &str) -> String {
    nullable_string_field(item, "location").unwrap_or_else(|| fallback.to_string())
}

fn push_registry_entries(
    entries: &mut Vec<PersistenceEntry>,
    payload: &Value,
    field: &str,
    fallback_location: &str,
) {
    for item in to_array(object_get(payload, field)) {
        let Some(name) = non_empty_string_field(item, "name") else {
            continue;
        };
        entries.push(PersistenceEntry {
            kind: PersistenceType::RegistryRun,
            location: location_or(item, fallback_location),
            name,
            command: nullable_string_field(item, "command"),
            enabled: true,
        });
    }
}

/// Port de `parsePersistence()` de v1.
pub fn parse_persistence(stdout: &str) -> Result<ParsedPersistence, serde_json::Error> {
    let mut entries = Vec::new();
    if stdout.trim().is_empty() {
        return Ok(ParsedPersistence {
            entries,
            errors: Vec::new(),
        });
    }
    let payload = parse_json(stdout)?;

    push_registry_entries(&mut entries, &payload, "registry", "HKCU");

    for item in to_array(object_get(&payload, "startup")) {
        let Some(name) = non_empty_string_field(item, "name") else {
            continue;
        };
        entries.push(PersistenceEntry {
            kind: PersistenceType::StartupFolder,
            location: location_or(item, "Startup"),
            name,
            command: nullable_string_field(item, "command"),
            enabled: true,
        });
    }

    for task in to_array(object_get(&payload, "tasks")) {
        let Some(name) = non_empty_string_field(task, "name") else {
            continue;
        };
        let actions: Vec<String> = to_array(object_get(task, "actions"))
            .into_iter()
            .filter_map(|action| match action {
                Value::String(text) if !text.is_empty() => Some(text.clone()),
                _ => None,
            })
            .collect();
        let path = nullable_string_field(task, "path").unwrap_or_else(|| "\\".to_string());
        let state = match object_get(task, "state") {
            None | Some(Value::Null) => String::new(),
            Some(other) => js_string_or_empty(Some(other)),
        };
        entries.push(PersistenceEntry {
            kind: PersistenceType::ScheduledTask,
            location: format!("{path}{name}"),
            name,
            command: if actions.is_empty() {
                None
            } else {
                Some(actions.join(" | "))
            },
            enabled: state.to_lowercase() != "disabled",
        });
    }

    push_registry_entries(&mut entries, &payload, "hklm", "HKLM");

    for service in to_array(object_get(&payload, "services")) {
        let Some(service_name) = non_empty_string_field(service, "name") else {
            continue;
        };
        let display_name = nullable_string_field(service, "displayName");
        let name = display_name
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| service_name.clone());
        let start_mode = match object_get(service, "startMode") {
            None | Some(Value::Null) => String::new(),
            Some(other) => js_string_or_empty(Some(other)),
        };
        entries.push(PersistenceEntry {
            kind: PersistenceType::Service,
            location: format!("service:{service_name}"),
            name,
            command: nullable_string_field(service, "command"),
            enabled: start_mode.to_lowercase() != "disabled",
        });
    }

    let errors = to_array(object_get(&payload, "errors"))
        .into_iter()
        .filter(|error| is_truthy(object_get(error, "message")))
        .map(|error| {
            let source =
                nullable_string_field(error, "source").unwrap_or_else(|| "unknown".to_string());
            let message = js_string_or_empty(object_get(error, "message"));
            format!("{source}: {}", truncate(&message, 300))
        })
        .collect();

    Ok(ParsedPersistence { entries, errors })
}

fn has_access_denied(stderr: &str) -> bool {
    let lower = stderr.to_lowercase();
    ["access", "denied", "permiso", "unauthorized"]
        .iter()
        .any(|needle| lower.contains(needle))
}

pub struct PersistenceCollector;

impl Collector<PersistenceEntry> for PersistenceCollector {
    fn id(&self) -> ModuleId {
        ModuleId::Persistence
    }

    fn collect(&self, context: &CollectorContext<'_>) -> CollectorResult<PersistenceEntry> {
        if context.platform != "win32" {
            return CollectorResult {
                items: Vec::new(),
                coverage: unavailable_coverage(
                    ModuleId::Persistence,
                    "Etapa 1 soporta solo Windows",
                    Vec::new(),
                ),
            };
        }

        let script = PERSISTENCE_SCRIPT.replace(
            "__ELEVATED_COLLECTION__",
            if context.elevated {
                ELEVATED_COLLECTION
            } else {
                ""
            },
        );
        let options = CommandOptions::new(30_000).with_cancel(context.cancel.clone());
        let result = run_powershell(context.runner, &script, &options);
        if result.exit_code != 0 {
            let stderr = truncate(&result.stderr, 300);
            let aborted = result.aborted;
            let timed_out = result.timed_out;
            let access_denied = has_access_denied(&stderr);
            let reason = if aborted {
                "Cancelado"
            } else if timed_out {
                "Timeout de la recolección de persistencia"
            } else if access_denied {
                "Cobertura limitada por permisos de usuario"
            } else {
                "No se pudo leer la persistencia"
            };
            let detail = if aborted {
                "Recolección cancelada".to_string()
            } else if timed_out {
                "PowerShell excedió el timeout".to_string()
            } else {
                stderr
            };
            let details = if detail.is_empty() {
                Vec::new()
            } else {
                vec![detail]
            };
            return CollectorResult {
                items: Vec::new(),
                coverage: partial_coverage(ModuleId::Persistence, reason, details),
            };
        }

        match parse_persistence(&result.stdout) {
            Ok(parsed) => {
                let coverage = if parsed.errors.is_empty() {
                    complete_coverage(ModuleId::Persistence)
                } else {
                    partial_coverage(
                        ModuleId::Persistence,
                        "Cobertura limitada por permisos de usuario",
                        parsed.errors,
                    )
                };
                CollectorResult {
                    items: parsed.entries,
                    coverage,
                }
            }
            Err(error) => CollectorResult {
                items: Vec::new(),
                coverage: unavailable_coverage(
                    ModuleId::Persistence,
                    "Salida de persistencia inválida",
                    vec![error.to_string()],
                ),
            },
        }
    }
}

pub fn collect_persistence(context: &CollectorContext<'_>) -> CollectorResult<PersistenceEntry> {
    PersistenceCollector.collect(context)
}
