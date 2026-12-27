//! Colector de sockets en escucha: cmdlets TCP/UDP y fallback `netstat -ano`.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use crate::collectors::{Collector, run_powershell};
use crate::coverage::{complete_coverage, partial_coverage, unavailable_coverage};
use crate::types::{
    CollectorContext, CollectorResult, CommandOptions, ListeningPort, ModuleId, Protocol,
};
use crate::util::{js_number, js_string_or_empty, object_get, parse_json, to_array};

const TCP_SCRIPT: &str = "Get-NetTCPConnection -State Listen -ErrorAction Stop | Select-Object LocalAddress, LocalPort, OwningProcess | ConvertTo-Json -Depth 3 -Compress";

const UDP_SCRIPT: &str = "Get-NetUDPEndpoint -ErrorAction Stop | Select-Object LocalAddress, LocalPort, OwningProcess | ConvertTo-Json -Depth 3 -Compress";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPort {
    pub protocol: Protocol,
    pub address: String,
    pub port: u16,
    pub pid: u32,
}

fn number_to_u32(value: f64) -> Option<u32> {
    if value.is_finite() && value.fract() == 0.0 && value >= 0.0 && value <= u32::MAX as f64 {
        Some(value as u32)
    } else {
        None
    }
}

fn number_to_port(value: f64) -> Option<u16> {
    if value.is_finite() && value.fract() == 0.0 && value > 0.0 && value <= u16::MAX as f64 {
        Some(value as u16)
    } else {
        None
    }
}

/// Port de `parseSocketJson()`: descarta direcciones vacías, puertos no
/// enteros/no positivos y PIDs no enteros.
pub fn parse_socket_json(
    stdout: &str,
    protocol: Protocol,
) -> Result<Vec<RawPort>, serde_json::Error> {
    let mut rows = Vec::new();
    if stdout.trim().is_empty() {
        return Ok(rows);
    }
    let parsed = parse_json(stdout)?;
    for socket in to_array(Some(&parsed)) {
        let address = match object_get(socket, "LocalAddress") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(text)) => text.trim().to_string(),
            Some(other) => js_string_or_empty(Some(other)).trim().to_string(),
        };
        let port_value = js_number(object_get(socket, "LocalPort")).unwrap_or(0.0);
        let pid_value = js_number(object_get(socket, "OwningProcess")).unwrap_or(0.0);
        let Some(port) = number_to_port(port_value) else {
            continue;
        };
        let Some(pid) = number_to_u32(pid_value) else {
            continue;
        };
        if address.is_empty() {
            continue;
        }
        rows.push(RawPort {
            protocol,
            address,
            port,
            pid,
        });
    }
    Ok(rows)
}

fn split_address(value: &str) -> Option<(String, f64)> {
    let (address, port_text) = value.rsplit_once(':')?;
    let mut address = address.to_string();
    if address.starts_with('[') && address.ends_with(']') && address.len() >= 2 {
        address = address[1..address.len() - 1].to_string();
    }
    let port = if port_text.trim().is_empty() {
        0.0
    } else {
        port_text.trim().parse::<f64>().ok()?
    };
    Some((address, port))
}

/// Parser de `netstat -ano` independiente del idioma: para TCP solo considera
/// conexiones en escucha (foreign address `0.0.0.0:0`, `[::]:0` o `*:*`).
pub fn parse_netstat(stdout: &str) -> Vec<RawPort> {
    let mut rows = Vec::new();
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let protocol = match parts[0].to_ascii_lowercase().as_str() {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => continue,
        };
        if protocol == Protocol::Tcp {
            let foreign = parts[2];
            if foreign != "0.0.0.0:0" && foreign != "[::]:0" && foreign != "*:*" {
                continue;
            }
        }
        let Some((address, port_value)) = split_address(parts[1]) else {
            continue;
        };
        let Some(port) = number_to_port(port_value) else {
            continue;
        };
        let Some(pid_value) = parts
            .last()
            .and_then(|value| value.trim().parse::<f64>().ok())
        else {
            continue;
        };
        let Some(pid) = number_to_u32(pid_value) else {
            continue;
        };
        if address.is_empty() {
            continue;
        }
        rows.push(RawPort {
            protocol,
            address,
            port,
            pid,
        });
    }
    rows
}

fn resolve_listening(
    raw: Vec<RawPort>,
    context: &CollectorContext<'_>,
) -> (Vec<ListeningPort>, usize) {
    let process_names: HashMap<u32, String> = context
        .known_processes
        .iter()
        .map(|process| (process.pid, process.name.clone()))
        .collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut items = Vec::new();
    for row in raw {
        let key = format!(
            "{}:{}:{}:{}",
            row.protocol.as_str(),
            row.address,
            row.port,
            row.pid
        );
        if !seen.insert(key) {
            continue;
        }
        items.push(ListeningPort {
            protocol: row.protocol,
            address: row.address,
            port: row.port,
            pid: row.pid,
            process: process_names.get(&row.pid).cloned(),
        });
    }
    items.sort_by(|left, right| {
        left.port
            .cmp(&right.port)
            .then_with(|| left.protocol.as_str().cmp(right.protocol.as_str()))
    });
    let unresolved = items.iter().filter(|item| item.process.is_none()).count();
    (items, unresolved)
}

pub struct NetworkCollector;

impl Collector<ListeningPort> for NetworkCollector {
    fn id(&self) -> ModuleId {
        ModuleId::Network
    }

    fn collect(&self, context: &CollectorContext<'_>) -> CollectorResult<ListeningPort> {
        if context.platform != "win32" {
            return CollectorResult {
                items: Vec::new(),
                coverage: unavailable_coverage(
                    ModuleId::Network,
                    "Etapa 1 soporta solo Windows",
                    Vec::new(),
                ),
            };
        }

        let mut details: Vec<String> = Vec::new();
        let mut raw: Vec<RawPort> = Vec::new();

        let tcp_options = CommandOptions::new(CommandOptions::DEFAULT_TIMEOUT_MS)
            .with_cancel(context.cancel.clone());
        let tcp = run_powershell(context.runner, TCP_SCRIPT, &tcp_options);
        if tcp.aborted {
            details.push("Get-NetTCPConnection cancelado".to_string());
            return CollectorResult {
                items: Vec::new(),
                coverage: partial_coverage(ModuleId::Network, "Cancelado", details),
            };
        }
        if tcp.exit_code == 0 {
            match parse_socket_json(&tcp.stdout, Protocol::Tcp) {
                Ok(rows) => raw.extend(rows),
                Err(_) => details.push("Salida TCP inválida".to_string()),
            }
        } else {
            details.push("Get-NetTCPConnection no disponible".to_string());
        }

        let udp_options = CommandOptions::new(CommandOptions::DEFAULT_TIMEOUT_MS)
            .with_cancel(context.cancel.clone());
        let udp = run_powershell(context.runner, UDP_SCRIPT, &udp_options);
        if udp.aborted {
            details.push("Get-NetUDPEndpoint cancelado".to_string());
            let (items, unresolved) = resolve_listening(raw, context);
            if unresolved > 0 {
                details.push(format!(
                    "{unresolved} sockets sin nombre de proceso resoluble"
                ));
            }
            return CollectorResult {
                items,
                coverage: partial_coverage(ModuleId::Network, "Cancelado", details),
            };
        }
        if udp.exit_code == 0 {
            match parse_socket_json(&udp.stdout, Protocol::Udp) {
                Ok(rows) => raw.extend(rows),
                Err(_) => details.push("Salida UDP inválida".to_string()),
            }
        } else {
            details.push("Get-NetUDPEndpoint no disponible".to_string());
        }

        let tcp_failed = tcp.exit_code != 0;
        let udp_failed = udp.exit_code != 0;
        if tcp_failed || udp_failed {
            let netstat_options = CommandOptions::new(CommandOptions::DEFAULT_TIMEOUT_MS)
                .with_cancel(context.cancel.clone());
            let netstat = context
                .runner
                .run("netstat", &["-ano".to_string()], &netstat_options);
            if netstat.aborted {
                details.push("Fallback netstat -ano cancelado".to_string());
                if raw.is_empty() {
                    return CollectorResult {
                        items: Vec::new(),
                        coverage: partial_coverage(ModuleId::Network, "Cancelado", details),
                    };
                }
            } else if netstat.exit_code == 0 {
                let parsed = parse_netstat(&netstat.stdout);
                if tcp_failed {
                    raw.extend(
                        parsed
                            .iter()
                            .filter(|row| row.protocol == Protocol::Tcp)
                            .cloned(),
                    );
                }
                if udp_failed {
                    raw.extend(
                        parsed
                            .iter()
                            .filter(|row| row.protocol == Protocol::Udp)
                            .cloned(),
                    );
                }
                details.push("Fallback a netstat -ano".to_string());
            } else if tcp.exit_code != 0 && udp.exit_code != 0 {
                return CollectorResult {
                    items: Vec::new(),
                    coverage: unavailable_coverage(
                        ModuleId::Network,
                        "No se pudo leer la red",
                        details,
                    ),
                };
            }
        }

        let (items, unresolved) = resolve_listening(raw, context);
        if unresolved > 0 {
            details.push(format!(
                "{unresolved} sockets sin nombre de proceso resoluble"
            ));
        }

        let coverage = if details.is_empty() {
            complete_coverage(ModuleId::Network)
        } else {
            partial_coverage(
                ModuleId::Network,
                "Cobertura limitada por permisos de usuario",
                details,
            )
        };
        CollectorResult { items, coverage }
    }
}

pub fn collect_network(context: &CollectorContext<'_>) -> CollectorResult<ListeningPort> {
    NetworkCollector.collect(context)
}
