//! Normalización determinística de la evidencia recolectada. Port fiel de
//! `src/security/normalize.ts` de v1: agrupa instancias por ruta real, calcula
//! hashes estables y ordena las colecciones antes de compararlas o persistirlas.

use std::collections::{BTreeSet, HashMap, HashSet};

use sha2::{Digest, Sha256};

use crate::paths::{PathResolver, normalize_windows_path, resolve_real_path_sync};
use crate::types::{
    IntegrityEntry, ListeningPort, NormalizedIntegrity, NormalizedPersistence, NormalizedPort,
    NormalizedProcess, PersistenceEntry, ProcessInfo, SurfaceEntry,
};
use crate::util::{locale_compare, sha1_hex};

/// SHA-256 de la línea de comando, truncado a 16 hex y con prefijo `sha256:`.
/// `None` o cadena vacía devuelven `None` (igual que `if (!command)` de v1).
pub fn hash_command(command: Option<&str>) -> Option<String> {
    let command = command?;
    if command.is_empty() {
        return None;
    }
    let digest = Sha256::digest(command.as_bytes());
    let hex = format!("{digest:x}");
    Some(format!("sha256:{}", &hex[..16]))
}

/// Primeros 8 hex del SHA-1 en minúsculas.
pub fn short_hash(value: &str) -> String {
    let hex = sha1_hex(value);
    hex[..8].to_string()
}

/// ID determinista de finding: `<prefijo>-<shortHash(valor)>`.
pub fn finding_id(prefix: &str, value: &str) -> String {
    format!("{prefix}-{}", short_hash(value))
}

struct MemoResolver<'a> {
    cache: HashMap<String, String>,
    inner: &'a PathResolver,
}

impl<'a> MemoResolver<'a> {
    fn new(inner: &'a PathResolver) -> Self {
        Self {
            cache: HashMap::new(),
            inner,
        }
    }

    fn resolve(&mut self, value: &str) -> String {
        if let Some(cached) = self.cache.get(value) {
            return cached.clone();
        }
        let resolved = (self.inner)(value);
        self.cache.insert(value.to_string(), resolved.clone());
        resolved
    }

    fn path_key(&mut self, input: &str) -> String {
        let normalized = normalize_windows_path(input);
        let resolved = self.resolve(&normalized);
        normalize_windows_path(&resolved).to_lowercase()
    }
}

fn normalize_process_impl<F>(proc: &ProcessInfo, resolve: &mut F) -> NormalizedProcess
where
    F: FnMut(&str) -> String,
{
    let original_path = proc
        .path
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let process_path = original_path.map(|path| {
        let normalized = normalize_windows_path(path);
        let resolved = resolve(&normalized);
        normalize_windows_path(&resolved)
    });
    let key = process_path
        .clone()
        .unwrap_or_else(|| proc.name.clone())
        .to_lowercase();
    NormalizedProcess {
        key,
        name: proc.name.clone(),
        path: process_path,
        parent_name: proc.parent_name.clone(),
        command_hash: hash_command(proc.command_line.as_deref()),
    }
}

/// Normaliza un proceso individual con un resolvedor explícito.
pub fn normalize_process(proc: &ProcessInfo, resolve: &PathResolver) -> NormalizedProcess {
    normalize_process_impl(proc, &mut |value| resolve(value))
}

struct ProcessGroup {
    name: String,
    path: Option<String>,
    parents: BTreeSet<String>,
    commands: BTreeSet<String>,
}

/// Agrupa procesos por ruta real normalizada (o nombre si no hay ruta) y
/// calcula el hash sobre el conjunto ordenado de líneas de comando.
pub fn normalize_processes(processes: &[ProcessInfo]) -> Vec<NormalizedProcess> {
    normalize_processes_with(processes, &resolve_real_path_sync)
}

pub fn normalize_processes_with(
    processes: &[ProcessInfo],
    resolve_path: &PathResolver,
) -> Vec<NormalizedProcess> {
    let mut resolver = MemoResolver::new(resolve_path);
    let mut order: Vec<String> = Vec::new();
    let mut groups: HashMap<String, ProcessGroup> = HashMap::new();

    for proc in processes {
        let item = normalize_process_impl(proc, &mut |value| resolver.resolve(value));
        if !groups.contains_key(&item.key) {
            order.push(item.key.clone());
            groups.insert(
                item.key.clone(),
                ProcessGroup {
                    name: item.name.clone(),
                    path: item.path.clone(),
                    parents: BTreeSet::new(),
                    commands: BTreeSet::new(),
                },
            );
        }
        let group = groups.get_mut(&item.key).expect("grupo recién insertado");
        if let Some(parent) = item.parent_name
            && !parent.is_empty()
        {
            group.parents.insert(parent);
        }
        if let Some(command) = proc.command_line.as_deref()
            && !command.is_empty()
        {
            group.commands.insert(command.to_string());
        }
    }

    let mut result: Vec<NormalizedProcess> = order
        .into_iter()
        .map(|key| {
            let group = groups.remove(&key).expect("grupo existente");
            let parent_name = if group.parents.is_empty() {
                None
            } else {
                Some(group.parents.into_iter().collect::<Vec<_>>().join(", "))
            };
            let commands = group.commands.into_iter().collect::<Vec<_>>().join("\n");
            NormalizedProcess {
                key,
                name: group.name,
                path: group.path,
                parent_name,
                command_hash: hash_command(Some(&commands)),
            }
        })
        .collect();
    result.sort_by(|a, b| locale_compare(&a.key, &b.key));
    result
}

pub fn normalize_port(port: &ListeningPort) -> NormalizedPort {
    NormalizedPort {
        key: format!("{}:{}:{}", port.protocol.as_str(), port.address, port.port).to_lowercase(),
        protocol: port.protocol,
        address: port.address.clone(),
        port: port.port,
        process: port.process.clone(),
    }
}

pub fn normalize_ports(ports: &[ListeningPort]) -> Vec<NormalizedPort> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut result = Vec::new();
    for port in ports {
        let item = normalize_port(port);
        if seen.insert(item.key.clone()) {
            result.push(item);
        }
    }
    result.sort_by(|a, b| locale_compare(&a.key, &b.key));
    result
}

pub fn normalize_persistence(entry: &PersistenceEntry) -> NormalizedPersistence {
    NormalizedPersistence {
        key: format!("{}:{}:{}", entry.kind.as_str(), entry.location, entry.name).to_lowercase(),
        kind: entry.kind,
        location: entry.location.clone(),
        name: entry.name.clone(),
        command_hash: hash_command(entry.command.as_deref()),
        enabled: entry.enabled,
    }
}

pub fn normalize_persistence_entries(entries: &[PersistenceEntry]) -> Vec<NormalizedPersistence> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut result = Vec::new();
    for entry in entries {
        let item = normalize_persistence(entry);
        if seen.insert(item.key.clone()) {
            result.push(item);
        }
    }
    result.sort_by(|a, b| locale_compare(&a.key, &b.key));
    result
}

pub fn normalize_integrity_entries(entries: &[IntegrityEntry]) -> Vec<NormalizedIntegrity> {
    normalize_integrity_entries_with(entries, &resolve_real_path_sync)
}

/// Deduplica por ruta real resuelta conservando la variante con `sha256`.
pub fn normalize_integrity_entries_with(
    entries: &[IntegrityEntry],
    resolve_path: &PathResolver,
) -> Vec<NormalizedIntegrity> {
    let mut resolver = MemoResolver::new(resolve_path);
    let mut order: Vec<String> = Vec::new();
    let mut by_key: HashMap<String, NormalizedIntegrity> = HashMap::new();

    for entry in entries {
        let key = resolver.path_key(entry.resolved_path.as_deref().unwrap_or(&entry.path));
        if let Some(existing) = by_key.get(&key) {
            let existing_has_hash = existing
                .sha256
                .as_deref()
                .is_some_and(|value| !value.is_empty());
            let entry_has_hash = entry
                .sha256
                .as_deref()
                .is_some_and(|value| !value.is_empty());
            if existing_has_hash || !entry_has_hash {
                continue;
            }
        } else {
            order.push(key.clone());
        }
        by_key.insert(
            key.clone(),
            NormalizedIntegrity {
                key,
                path: entry.path.clone(),
                resolved_path: entry.resolved_path.clone(),
                sha256: entry.sha256.clone(),
                signature_status: entry.signature_status.clone(),
                signer: entry.signer.clone(),
                size: entry.size,
                modified_at: entry.modified_at.clone(),
            },
        );
    }

    let mut result: Vec<NormalizedIntegrity> = order
        .into_iter()
        .map(|key| by_key.remove(&key).expect("integridad existente"))
        .collect();
    result.sort_by(|a, b| locale_compare(&a.key, &b.key));
    result
}

/// Deduplica entradas de superficie por `key`, conservando la primera.
pub fn normalize_surface_entries(entries: &[SurfaceEntry]) -> Vec<SurfaceEntry> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut result = Vec::new();
    for entry in entries {
        if seen.insert(entry.key().to_string()) {
            result.push(entry.clone());
        }
    }
    result.sort_by(|a, b| locale_compare(a.key(), b.key()));
    result
}
