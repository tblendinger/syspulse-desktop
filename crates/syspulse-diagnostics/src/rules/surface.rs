//! Reglas de superficie de seguridad: firewall, Defender, antivirus de
//! terceros, herramientas remotas, RDP y cambios contra el baseline. Port fiel
//! de `src/security/rules/surface.ts` de v1.

use std::collections::HashSet;

use serde_json::{Value, json};

use crate::normalize::finding_id;
use crate::rules::remote_tools::match_remote_tool;
use crate::rules::{evidence, make_finding};
use crate::types::{Finding, ModuleId, RuleContext, Severity, SurfaceEntry};
use crate::util::parse_timestamp_millis;

const SIGNATURE_MAX_AGE_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// Solo cambió la versión o la fecha de firmas, no las banderas de protección.
fn is_signature_only_defender_change(before: &Value, after: &Value) -> bool {
    let (Some(before), Some(after)) = (before.as_object(), after.as_object()) else {
        return false;
    };
    let protection_flags = ["antivirusEnabled", "realTimeProtectionEnabled"];
    if protection_flags
        .iter()
        .any(|field| before.get(*field) != after.get(*field))
    {
        return false;
    }
    before.get("signatureVersion") != after.get("signatureVersion")
        || before.get("signatureUpdatedAt") != after.get("signatureUpdatedAt")
}

fn baseline_accepts_surface_key(context: &RuleContext<'_>, key: &str) -> bool {
    context
        .baseline
        .is_some_and(|baseline| baseline.surface.iter().any(|item| item.key() == key))
}

pub fn evaluate_surface_rules(context: &RuleContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut flagged: HashSet<String> = HashSet::new();

    let third_party_av: Vec<String> = context
        .surface
        .iter()
        .find_map(|entry| match entry {
            SurfaceEntry::SecurityCenter {
                antivirus_products, ..
            } => Some(antivirus_products.clone()),
            _ => None,
        })
        .unwrap_or_default();

    for entry in context.surface {
        match entry {
            SurfaceEntry::FirewallProfile {
                key,
                name,
                enabled,
                default_inbound,
                default_outbound,
            } => {
                if !*enabled {
                    flagged.insert(key.clone());
                    findings.push(make_finding(
                        finding_id("surface-firewall-off", key),
                        ModuleId::Surface,
                        Severity::Alta,
                        format!("Firewall de Windows desactivado en el perfil {name}"),
                        evidence([
                            ("profile", json!(name)),
                            ("enabled", json!(enabled)),
                            ("defaultInbound", json!(default_inbound)),
                            ("defaultOutbound", json!(default_outbound)),
                        ]),
                        format!("Enabled=False para el perfil {name}"),
                        "Revisá 'Get-NetFirewallProfile -PolicyStore ActiveStore' y habilitá el perfil desde Windows Security o con Set-NetFirewallProfile.",
                    ));
                }
            }
            SurfaceEntry::Defender {
                key,
                antivirus_enabled,
                real_time_protection_enabled,
                signature_version,
                signature_updated_at,
            } => {
                if *real_time_protection_enabled == Some(false) {
                    flagged.insert(key.clone());
                    findings.push(make_finding(
                        finding_id("surface-realtime-off", key),
                        ModuleId::Surface,
                        Severity::Alta,
                        "Protección en tiempo real de Windows Defender desactivada",
                        evidence([
                            (
                                "realTimeProtectionEnabled",
                                json!(real_time_protection_enabled),
                            ),
                            ("signatureVersion", json!(signature_version)),
                        ]),
                        "Get-MpComputerStatus devolvió RealTimeProtectionEnabled=False",
                        "Ejecutá 'Get-MpComputerStatus | Select RealTimeProtectionEnabled' y revisá si hay otro antivirus activo o una política que lo deshabilite.",
                    ));
                }

                if *antivirus_enabled == Some(false) {
                    flagged.insert(key.clone());
                    let has_third_party = !third_party_av.is_empty();
                    let title = if has_third_party {
                        "Windows Defender desactivado; hay antivirus de terceros"
                    } else {
                        "Windows Defender desactivado"
                    };
                    let signal = if has_third_party {
                        format!(
                            "Defender desactivado con AV de terceros: {}",
                            third_party_av.join(", ")
                        )
                    } else {
                        "Get-MpComputerStatus devolvió AntivirusEnabled=False sin AV de terceros"
                            .to_string()
                    };
                    findings.push(make_finding(
                        finding_id("surface-antivirus-off", key),
                        ModuleId::Surface,
                        if has_third_party {
                            Severity::Info
                        } else {
                            Severity::Alta
                        },
                        title,
                        evidence([
                            ("antivirusEnabled", json!(antivirus_enabled)),
                            ("thirdPartyAv", json!(third_party_av)),
                        ]),
                        signal,
                        "Confirmá qué antivirus está protegiendo el equipo y que esté actualizado.",
                    ));
                }

                if let Some(updated_at) = signature_updated_at
                    .as_deref()
                    .filter(|value| !value.is_empty())
                    && let Some(updated_ms) = parse_timestamp_millis(updated_at)
                    && context.now_ms - updated_ms > SIGNATURE_MAX_AGE_MS
                {
                    findings.push(make_finding(
                        finding_id("surface-signature-old", key),
                        ModuleId::Surface,
                        Severity::Media,
                        "Firmas de Windows Defender desactualizadas",
                        evidence([
                            ("signatureVersion", json!(signature_version)),
                            ("signatureUpdatedAt", json!(signature_updated_at)),
                        ]),
                        format!("Última firma: {updated_at}"),
                        "Actualizá con 'Update-MpSignature' o desde Windows Update.",
                    ));
                }
            }
            SurfaceEntry::Software {
                key,
                name,
                version,
                publisher,
                scope,
                ..
            } => {
                if let Some(tool) = match_remote_tool(name) {
                    flagged.insert(key.clone());
                    let accepted_in_baseline = baseline_accepts_surface_key(context, key);
                    findings.push(make_finding(
                        finding_id("surface-remote-tool", &format!("{}:{key}", tool.id)),
                        ModuleId::Surface,
                        if accepted_in_baseline {
                            Severity::Info
                        } else {
                            Severity::Media
                        },
                        format!("Herramienta de acceso remoto instalada: {}", tool.label),
                        evidence([
                            ("tool", json!(tool.label)),
                            ("software", json!(name)),
                            ("version", json!(version)),
                            ("publisher", json!(publisher)),
                            ("scope", json!(scope.as_str())),
                            ("acceptedInBaseline", json!(accepted_in_baseline)),
                        ]),
                        format!("{name} coincide con {}", tool.label),
                        "Confirmá si el acceso remoto es intencional; si no, desinstalalo y revisá sus servicios y entradas de inicio.",
                    ));
                }
            }
            SurfaceEntry::Rdp {
                key,
                enabled,
                f_deny_ts_connections,
            } => {
                if *enabled {
                    flagged.insert(key.clone());
                    let accepted_in_baseline = context.baseline.is_some_and(|baseline| {
                        baseline
                            .surface
                            .iter()
                            .any(|item| matches!(item, SurfaceEntry::Rdp { enabled: true, .. }))
                    });
                    findings.push(make_finding(
                        finding_id("surface-rdp-enabled", "rdp"),
                        ModuleId::Surface,
                        if accepted_in_baseline {
                            Severity::Info
                        } else {
                            Severity::Media
                        },
                        "RDP habilitado en el equipo",
                        evidence([
                            ("fDenyTSConnections", json!(f_deny_ts_connections)),
                            ("acceptedInBaseline", json!(accepted_in_baseline)),
                        ]),
                        "fDenyTSConnections = 0 en Terminal Server",
                        "Revisá 'Get-ItemProperty HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server -Name fDenyTSConnections' y confirmá si RDP es necesario.",
                    ));
                }
            }
            SurfaceEntry::SecurityCenter { .. } => {}
        }
    }

    if let Some(diff) = context.diff {
        for item in &diff.surface.added {
            if let SurfaceEntry::Software {
                key,
                name,
                version,
                publisher,
                scope,
                ..
            } = item
            {
                findings.push(make_finding(
                    finding_id("surface-software-new", key),
                    ModuleId::Surface,
                    Severity::Media,
                    format!("Software nuevo respecto al baseline: {name}"),
                    evidence([
                        ("name", json!(name)),
                        ("version", json!(version)),
                        ("publisher", json!(publisher)),
                        ("scope", json!(scope.as_str())),
                    ]),
                    format!("El software {name} no estaba en el baseline"),
                    "Confirmá si lo instalaste vos; si no, revisá el origen y desinstalalo.",
                ));
            } else if !flagged.contains(item.key()) {
                findings.push(make_finding(
                    finding_id("surface-config-new", item.key()),
                    ModuleId::Surface,
                    Severity::Media,
                    "Nueva configuración de seguridad respecto al baseline",
                    evidence([("key", json!(item.key())), ("kind", json!(item.kind()))]),
                    format!("{} no estaba en el baseline", item.key()),
                    "Revisá si el cambio de configuración fue intencional.",
                ));
            }
        }

        for item in &diff.surface.removed {
            let SurfaceEntry::Software {
                key, name, version, ..
            } = item
            else {
                continue;
            };
            findings.push(make_finding(
                finding_id("surface-software-removed", key),
                ModuleId::Surface,
                Severity::Info,
                format!("Software removido respecto al baseline: {name}"),
                evidence([("name", json!(name)), ("version", json!(version))]),
                format!("El software {name} ya no está instalado"),
                "Si no lo desinstalaste vos, revisá si fue removido por malware o por una actualización.",
            ));
        }

        for change in &diff.surface.changed {
            if flagged.contains(&change.key) {
                continue;
            }

            if change.key == "defender"
                && is_signature_only_defender_change(&change.before, &change.after)
            {
                findings.push(make_finding(
                    finding_id("surface-signatures-updated", &change.key),
                    ModuleId::Surface,
                    Severity::Info,
                    "Firmas de Windows Defender actualizadas",
                    evidence([
                        ("before", change.before.clone()),
                        ("after", change.after.clone()),
                    ]),
                    "Solo cambió la versión o la fecha de las firmas de Defender",
                    "No requiere acción: es una actualización normal de firmas.",
                ));
                continue;
            }

            findings.push(make_finding(
                finding_id("surface-config-changed", &change.key),
                ModuleId::Surface,
                Severity::Media,
                "Configuración de seguridad modificada respecto al baseline",
                evidence([
                    ("key", json!(change.key)),
                    ("before", change.before.clone()),
                    ("after", change.after.clone()),
                ]),
                format!("{} cambió sus atributos respecto al baseline", change.key),
                "Compará el estado actual con el esperado y confirmá si el cambio fue intencional.",
            ));
        }
    }

    findings
}
