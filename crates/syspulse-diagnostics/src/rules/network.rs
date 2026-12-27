use std::collections::HashSet;

use serde_json::json;

use crate::normalize::finding_id;
use crate::rules::heuristics::is_loopback;
use crate::rules::{evidence, make_finding};
use crate::types::{Finding, ModuleId, Protocol, RuleContext, Severity};
use crate::util::js_string;

fn risky_port(port: u16) -> Option<(&'static str, Severity)> {
    match port {
        22 => Some(("SSH", Severity::Media)),
        445 => Some(("SMB", Severity::Alta)),
        3306 => Some(("MySQL", Severity::Media)),
        3389 => Some(("RDP", Severity::Alta)),
        5432 => Some(("PostgreSQL", Severity::Media)),
        5900 => Some(("VNC", Severity::Alta)),
        5985 => Some(("WinRM HTTP", Severity::Alta)),
        5986 => Some(("WinRM HTTPS", Severity::Alta)),
        6379 => Some(("Redis", Severity::Alta)),
        27017 => Some(("MongoDB", Severity::Alta)),
        _ => None,
    }
}

pub fn evaluate_network_rules(context: &RuleContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut flagged_ports: HashSet<String> = HashSet::new();
    let accepted_ports: HashSet<String> = context
        .baseline
        .map(|baseline| {
            baseline
                .listening
                .iter()
                .map(|port| format!("{}:{}", port.protocol.as_str(), port.port))
                .collect()
        })
        .unwrap_or_default();

    for port in context.listening {
        let Some((service, risky_severity)) = risky_port(port.port) else {
            continue;
        };
        if is_loopback(&port.address) {
            continue;
        }

        let port_key = format!("{}:{}", port.protocol.as_str(), port.port);
        let accepted = accepted_ports.contains(&port_key);
        flagged_ports.insert(port_key);
        let severity = if accepted {
            Severity::Info
        } else {
            risky_severity
        };
        let id = finding_id(
            "net-risky-port",
            &format!("{}:{}:{}", port.protocol.as_str(), port.port, port.address),
        );
        let title = if accepted {
            format!("{service} en escucha (aceptado en baseline)")
        } else {
            format!("{service} escuchando fuera de loopback")
        };
        let signal = if accepted {
            format!(
                "Puerto sensible {} ({service}) ya presente en el baseline",
                port.port
            )
        } else {
            format!(
                "Puerto sensible {} ({service}) en {}",
                port.port, port.address
            )
        };
        let recommendation = if accepted {
            "Este puerto ya existía en el baseline; confirmá que el servicio siga siendo intencional."
                .to_string()
        } else {
            format!(
                "Verificá con 'Get-NetTCPConnection -LocalPort {} -State Listen' y revisá qué servicio está asociado antes de deshabilitarlo.",
                port.port
            )
        };
        findings.push(make_finding(
            id,
            ModuleId::Network,
            severity,
            title,
            evidence([
                ("protocol", json!(port.protocol.as_str())),
                ("address", json!(port.address)),
                ("port", json!(port.port)),
                ("pid", json!(port.pid)),
                ("process", json!(port.process.as_deref())),
                ("acceptedInBaseline", json!(accepted)),
            ]),
            signal,
            recommendation,
        ));
    }

    if let Some(diff) = context.diff {
        for port in &diff.listening.added {
            let port_key = format!("{}:{}", port.protocol.as_str(), port.port);
            if flagged_ports.contains(&port_key) {
                continue;
            }
            let ephemeral_udp = port.protocol == Protocol::Udp && port.port >= 49152;
            let query = if port.protocol == Protocol::Tcp {
                format!(
                    "Get-NetTCPConnection -LocalPort {} -State Listen",
                    port.port
                )
            } else {
                format!("Get-NetUDPEndpoint -LocalPort {}", port.port)
            };
            let id = finding_id("net-new-listener", &port.key);
            let severity = if ephemeral_udp {
                Severity::Info
            } else {
                Severity::Media
            };
            let title = if ephemeral_udp {
                "Puerto UDP efímero nuevo respecto al baseline"
            } else {
                "Puerto nuevo en escucha respecto al baseline"
            };
            let signal = if ephemeral_udp {
                format!(
                    "Puerto UDP efímero {} en {} no estaba en el baseline",
                    port.port, port.address
                )
            } else {
                format!(
                    "El puerto {}/{} en {} no estaba en el baseline",
                    port.protocol.as_str(),
                    port.port,
                    port.address
                )
            };
            findings.push(make_finding(
                id,
                ModuleId::Network,
                severity,
                title,
                evidence([
                    ("protocol", json!(port.protocol.as_str())),
                    ("address", json!(port.address)),
                    ("port", json!(port.port)),
                    ("process", json!(port.process.as_deref())),
                    ("ephemeralUdp", json!(ephemeral_udp)),
                ]),
                signal,
                format!(
                    "Corré '{query}' y 'Get-Process -Id <PID>' para identificar qué programa lo abrió."
                ),
            ));
        }

        for change in &diff.listening.changed {
            if change.field != "address" {
                continue;
            }
            let exposed = !is_loopback(&js_string(&change.after));
            let id = finding_id(
                "net-exposure-changed",
                &format!("{}:{}", change.key, js_string(&change.after)),
            );
            let severity = if exposed {
                Severity::Alta
            } else {
                Severity::Baja
            };
            let title = if exposed {
                "Un puerto pasó a estar expuesto en la red"
            } else {
                "Un puerto dejó de estar expuesto"
            };
            findings.push(make_finding(
                id,
                ModuleId::Network,
                severity,
                title,
                evidence([
                    ("port", json!(change.item.port)),
                    ("protocol", json!(change.item.protocol.as_str())),
                    ("before", change.before.clone()),
                    ("after", change.after.clone()),
                    ("process", json!(change.item.process.as_deref())),
                ]),
                format!(
                    "El puerto {}/{} cambió de {} a {}",
                    change.item.protocol.as_str(),
                    change.item.port,
                    js_string(&change.before),
                    js_string(&change.after)
                ),
                "Revisá qué servicio escucha en ese puerto y si realmente necesita estar accesible desde otras interfaces.",
            ));
        }
    }

    findings
}
