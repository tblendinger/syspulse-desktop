//! Colector de superficie de seguridad: firewall, Defender, Security Center,
//! software instalado y RDP.

use std::collections::HashSet;

use serde_json::Value;

use crate::collectors::{Collector, run_powershell};
use crate::coverage::{complete_coverage, partial_coverage, unavailable_coverage};
use crate::types::{
    CollectorContext, CollectorResult, CommandOptions, ModuleId, SoftwareScope, SurfaceEntry,
};
use crate::util::{
    is_truthy, js_number_loose, js_string_or_empty, nullable_string_field, object_get,
    optional_string, parse_json, to_array, to_boolean, truncate,
};

const SURFACE_SCRIPT: &str = r#"
$out = [ordered]@{ firewall = @(); defender = $null; securityCenter = @(); software = @(); rdp = $null; errors = @() }
try {
  $out['firewall'] = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop |
    Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction)
} catch { $out['errors'] += [pscustomobject]@{ source = 'firewall'; message = $_.Exception.Message } }
try {
  $d = Get-MpComputerStatus -ErrorAction Stop
  $out['defender'] = [pscustomobject]@{
    antivirusEnabled = [bool]$d.AntivirusEnabled
    realTimeProtectionEnabled = [bool]$d.RealTimeProtectionEnabled
    signatureVersion = [string]$d.AntivirusSignatureVersion
    signatureUpdatedAt = if ($d.AntivirusSignatureLastUpdated) { $d.AntivirusSignatureLastUpdated.ToString('o') } else { $null }
  }
} catch { $out['errors'] += [pscustomobject]@{ source = 'defender'; message = $_.Exception.Message } }
try {
  $out['securityCenter'] = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop |
    Select-Object displayName, productState)
} catch { $out['errors'] += [pscustomobject]@{ source = 'securityCenter'; message = $_.Exception.Message } }
try {
  $paths = @(
    @{ scope = 'HKCU'; path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall' },
    @{ scope = 'HKLM'; path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall' },
    @{ scope = 'HKLM-WOW6432'; path = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' }
  )
  foreach ($p in $paths) {
    if (-not (Test-Path $p.path)) { continue }
    Get-ChildItem -LiteralPath $p.path -ErrorAction Stop | ForEach-Object {
      try {
        $item = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction Stop
        if ($item.DisplayName) {
          $out['software'] += [pscustomobject]@{
            scope = $p.scope
            name = [string]$item.DisplayName
            version = [string]$item.DisplayVersion
            publisher = [string]$item.Publisher
            installDate = [string]$item.InstallDate
            registryKey = $_.PSChildName
          }
        }
      } catch {
        $out['errors'] += [pscustomobject]@{ source = "software:$($_.PSChildName)"; message = $_.Exception.Message }
      }
    }
  }
} catch { $out['errors'] += [pscustomobject]@{ source = 'software'; message = $_.Exception.Message } }
try {
  $ts = Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction Stop
  $out['rdp'] = [pscustomobject]@{ fDenyTSConnections = [int]$ts.fDenyTSConnections }
} catch { $out['errors'] += [pscustomobject]@{ source = 'rdp'; message = $_.Exception.Message } }
$out | ConvertTo-Json -Depth 6 -Compress
"#;

fn software_scope(value: Option<&Value>) -> SoftwareScope {
    match value {
        Some(Value::String(text)) if text == "HKCU" => SoftwareScope::Hkcu,
        Some(Value::String(text)) if text == "HKLM-WOW6432" => SoftwareScope::HklmWow6432,
        _ => SoftwareScope::Hklm,
    }
}

fn optional_bool(value: Option<&Value>) -> Option<bool> {
    match value {
        None | Some(Value::Null) => None,
        other => Some(to_boolean(other)),
    }
}

/// Port de `parseSurface()` de v1: entradas ordenadas por `key`.
pub fn parse_surface(stdout: &str) -> Result<Vec<SurfaceEntry>, serde_json::Error> {
    let mut entries = Vec::new();
    if stdout.trim().is_empty() {
        return Ok(entries);
    }
    let payload = parse_json(stdout)?;

    for profile in to_array(object_get(&payload, "firewall")) {
        let Some(name) = optional_string(object_get(profile, "Name")) else {
            continue;
        };
        entries.push(SurfaceEntry::FirewallProfile {
            key: format!("firewall:{}", name.to_lowercase()),
            name,
            enabled: to_boolean(object_get(profile, "Enabled")),
            default_inbound: optional_string(object_get(profile, "DefaultInboundAction")),
            default_outbound: optional_string(object_get(profile, "DefaultOutboundAction")),
        });
    }

    if let Some(defender) = object_get(&payload, "defender").filter(|value| is_truthy(Some(value)))
    {
        entries.push(SurfaceEntry::Defender {
            key: "defender".to_string(),
            antivirus_enabled: optional_bool(object_get(defender, "antivirusEnabled")),
            real_time_protection_enabled: optional_bool(object_get(
                defender,
                "realTimeProtectionEnabled",
            )),
            signature_version: optional_string(object_get(defender, "signatureVersion")),
            signature_updated_at: optional_string(object_get(defender, "signatureUpdatedAt")),
        });
    }

    if let Some(security_center) = object_get(&payload, "securityCenter") {
        let antivirus_products = to_array(Some(security_center))
            .into_iter()
            .filter_map(|product| optional_string(object_get(product, "displayName")))
            .collect();
        entries.push(SurfaceEntry::SecurityCenter {
            key: "security-center".to_string(),
            antivirus_products,
        });
    }

    if let Some(rdp) = object_get(&payload, "rdp").filter(|value| is_truthy(Some(value)))
        && let Some(deny) = js_number_loose(object_get(rdp, "fDenyTSConnections"))
    {
        let deny_value =
            if deny.fract() == 0.0 && deny >= i64::MIN as f64 && deny <= i64::MAX as f64 {
                Some(deny as i64)
            } else {
                None
            };
        entries.push(SurfaceEntry::Rdp {
            key: "rdp".to_string(),
            enabled: deny == 0.0,
            f_deny_ts_connections: deny_value,
        });
    }

    let mut seen_software: HashSet<String> = HashSet::new();
    for item in to_array(object_get(&payload, "software")) {
        let Some(name) = optional_string(object_get(item, "name")) else {
            continue;
        };
        let scope = software_scope(object_get(item, "scope"));
        let key = format!(
            "software:{}:{}",
            scope.as_str().to_lowercase(),
            name.to_lowercase()
        );
        if !seen_software.insert(key.clone()) {
            continue;
        }
        entries.push(SurfaceEntry::Software {
            key,
            name,
            version: optional_string(object_get(item, "version")),
            publisher: optional_string(object_get(item, "publisher")),
            install_date: optional_string(object_get(item, "installDate")),
            scope,
        });
    }

    entries.sort_by(|left, right| left.key().cmp(right.key()));
    Ok(entries)
}

/// Errores no fatales devueltos por el script de superficie, formateados como
/// `source: mensaje truncado`.
pub fn parse_surface_errors(stdout: &str) -> Result<Vec<String>, serde_json::Error> {
    if stdout.trim().is_empty() {
        return Ok(Vec::new());
    }
    let payload = parse_json(stdout)?;
    Ok(to_array(object_get(&payload, "errors"))
        .into_iter()
        .filter(|error| is_truthy(object_get(error, "message")))
        .map(|error| {
            let source =
                nullable_string_field(error, "source").unwrap_or_else(|| "unknown".to_string());
            let message = js_string_or_empty(object_get(error, "message"));
            format!("{source}: {}", truncate(&message, 300))
        })
        .collect())
}

pub struct SurfaceCollector;

impl Collector<SurfaceEntry> for SurfaceCollector {
    fn id(&self) -> ModuleId {
        ModuleId::Surface
    }

    fn collect(&self, context: &CollectorContext<'_>) -> CollectorResult<SurfaceEntry> {
        if context.platform != "win32" {
            return CollectorResult {
                items: Vec::new(),
                coverage: unavailable_coverage(
                    ModuleId::Surface,
                    "Etapa 1 soporta solo Windows",
                    Vec::new(),
                ),
            };
        }

        let options = CommandOptions::new(30_000).with_cancel(context.cancel.clone());
        let result = run_powershell(context.runner, SURFACE_SCRIPT, &options);
        if result.exit_code != 0 {
            let aborted = result.aborted;
            let timed_out = result.timed_out;
            let reason = if aborted {
                "Cancelado"
            } else if timed_out {
                "Timeout de la recolección"
            } else {
                "No se pudo leer la superficie de seguridad"
            };
            let detail = if aborted {
                "Recolección cancelada".to_string()
            } else if timed_out {
                "PowerShell excedió el timeout".to_string()
            } else {
                truncate(&result.stderr, 300)
            };
            let details = if detail.is_empty() {
                Vec::new()
            } else {
                vec![detail]
            };
            return CollectorResult {
                items: Vec::new(),
                coverage: partial_coverage(ModuleId::Surface, reason, details),
            };
        }

        match parse_surface(&result.stdout) {
            Ok(items) => {
                let errors = match parse_surface_errors(&result.stdout) {
                    Ok(errors) => errors,
                    Err(error) => {
                        return CollectorResult {
                            items: Vec::new(),
                            coverage: unavailable_coverage(
                                ModuleId::Surface,
                                "Salida de superficie inválida",
                                vec![error.to_string()],
                            ),
                        };
                    }
                };
                let coverage = if errors.is_empty() {
                    complete_coverage(ModuleId::Surface)
                } else {
                    partial_coverage(
                        ModuleId::Surface,
                        "Cobertura limitada por permisos de usuario",
                        errors,
                    )
                };
                CollectorResult { items, coverage }
            }
            Err(error) => CollectorResult {
                items: Vec::new(),
                coverage: unavailable_coverage(
                    ModuleId::Surface,
                    "Salida de superficie inválida",
                    vec![error.to_string()],
                ),
            },
        }
    }
}

pub fn collect_surface(context: &CollectorContext<'_>) -> CollectorResult<SurfaceEntry> {
    SurfaceCollector.collect(context)
}
