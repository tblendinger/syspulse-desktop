//! Comparación determinística entre un baseline y un snapshot actual. Port de
//! `src/security/diff.ts` de v1 con las mismas reglas de casing, emparejamiento
//! de homónimos y omisión de removidos cuando el baseline fue elevado.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use crate::profiles::profile_modules;
use crate::types::{
    Baseline, CategoryDiff, ChangedItem, DiffResult, ModuleId, NormalizedIntegrity,
    NormalizedPersistence, NormalizedPort, NormalizedProcess, PrivilegeLevel, Profile,
    ScanSnapshot, SurfaceEntry,
};

pub fn empty_category_diff<T>() -> CategoryDiff<T> {
    CategoryDiff::default()
}

fn is_case_insensitive_field(field: &str) -> bool {
    matches!(field, "path" | "resolvedPath" | "location")
}

fn values_equal(before: &Value, after: &Value) -> bool {
    match (before, after) {
        (Value::Number(left), Value::Number(right)) => left.as_f64() == right.as_f64(),
        _ => before == after,
    }
}

fn same_field_value(field: &str, before: &Value, after: &Value) -> bool {
    if values_equal(before, after) {
        return true;
    }
    if is_case_insensitive_field(field)
        && let (Value::String(left), Value::String(right)) = (before, after)
    {
        return left.to_lowercase() == right.to_lowercase();
    }
    false
}

/// Campos comparables de un ítem normalizado. Devuelve el valor JSON que se
/// expone en `before`/`after` de `ChangedItem` (mismos nombres que v1).
pub trait DiffItem: Clone {
    fn key(&self) -> &str;
    fn field_value(&self, field: &str) -> Value;
}

impl DiffItem for NormalizedProcess {
    fn key(&self) -> &str {
        &self.key
    }

    fn field_value(&self, field: &str) -> Value {
        match field {
            "path" => serde_json::to_value(&self.path).unwrap_or(Value::Null),
            "parentName" => serde_json::to_value(&self.parent_name).unwrap_or(Value::Null),
            "commandHash" => serde_json::to_value(&self.command_hash).unwrap_or(Value::Null),
            _ => Value::Null,
        }
    }
}

impl DiffItem for NormalizedPort {
    fn key(&self) -> &str {
        &self.key
    }

    fn field_value(&self, field: &str) -> Value {
        match field {
            "process" => serde_json::to_value(&self.process).unwrap_or(Value::Null),
            "address" => serde_json::to_value(&self.address).unwrap_or(Value::Null),
            _ => Value::Null,
        }
    }
}

impl DiffItem for NormalizedPersistence {
    fn key(&self) -> &str {
        &self.key
    }

    fn field_value(&self, field: &str) -> Value {
        match field {
            "commandHash" => serde_json::to_value(&self.command_hash).unwrap_or(Value::Null),
            "enabled" => Value::Bool(self.enabled),
            "location" => Value::String(self.location.clone()),
            "type" => Value::String(self.kind.as_str().to_string()),
            _ => Value::Null,
        }
    }
}

impl DiffItem for NormalizedIntegrity {
    fn key(&self) -> &str {
        &self.key
    }

    fn field_value(&self, field: &str) -> Value {
        match field {
            "sha256" => serde_json::to_value(&self.sha256).unwrap_or(Value::Null),
            "signatureStatus" => {
                serde_json::to_value(&self.signature_status).unwrap_or(Value::Null)
            }
            "signer" => serde_json::to_value(&self.signer).unwrap_or(Value::Null),
            "size" => serde_json::to_value(self.size).unwrap_or(Value::Null),
            "resolvedPath" => serde_json::to_value(&self.resolved_path).unwrap_or(Value::Null),
            _ => Value::Null,
        }
    }
}

impl DiffItem for SurfaceEntry {
    fn key(&self) -> &str {
        SurfaceEntry::key(self)
    }

    fn field_value(&self, _field: &str) -> Value {
        Value::Null
    }
}

fn unique_by_key<T: DiffItem>(items: &[T]) -> Vec<T> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut result = Vec::new();
    for item in items {
        if seen.insert(item.key().to_string()) {
            result.push(item.clone());
        }
    }
    result
}

/// Diff por `key` conservando el primer duplicado, igual que `diffByKey` de v1.
pub fn diff_by_key<T: DiffItem>(baseline: &[T], current: &[T], fields: &[&str]) -> CategoryDiff<T> {
    let baseline_items = unique_by_key(baseline);
    let current_items = unique_by_key(current);
    let baseline_map: HashMap<String, T> = baseline_items
        .iter()
        .map(|item| (item.key().to_string(), item.clone()))
        .collect();
    let current_keys: HashSet<String> = current_items
        .iter()
        .map(|item| item.key().to_string())
        .collect();

    let added = current_items
        .iter()
        .filter(|item| !baseline_map.contains_key(item.key()))
        .cloned()
        .collect();
    let removed = baseline_items
        .iter()
        .filter(|item| !current_keys.contains(item.key()))
        .cloned()
        .collect();

    let mut changed = Vec::new();
    for item in &current_items {
        let Some(before) = baseline_map.get(item.key()) else {
            continue;
        };
        for field in fields {
            let before_value = before.field_value(field);
            let after_value = item.field_value(field);
            if !same_field_value(field, &before_value, &after_value) {
                changed.push(ChangedItem {
                    key: item.key().to_string(),
                    field: (*field).to_string(),
                    before: before_value,
                    after: after_value,
                    item: item.clone(),
                });
            }
        }
    }

    CategoryDiff {
        added,
        removed,
        changed,
    }
}

fn pair_unique_groups<T: Clone>(
    added: Vec<T>,
    removed: Vec<T>,
    group_of: impl Fn(&T) -> String,
    to_change: impl Fn(&T, &T) -> ChangedItem<T>,
) -> (Vec<T>, Vec<T>, Vec<ChangedItem<T>>) {
    let mut added_order: Vec<String> = Vec::new();
    let mut added_groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, item) in added.iter().enumerate() {
        let group = group_of(item);
        if !added_groups.contains_key(&group) {
            added_order.push(group.clone());
        }
        added_groups.entry(group).or_default().push(index);
    }

    let mut removed_groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, item) in removed.iter().enumerate() {
        removed_groups
            .entry(group_of(item))
            .or_default()
            .push(index);
    }

    let mut remaining_added = added;
    let mut remaining_removed = removed;
    let mut changed = Vec::new();

    for key in added_order {
        let added_indices = &added_groups[&key];
        let removed_indices = removed_groups.get(&key).cloned().unwrap_or_default();
        if added_indices.len() != 1 || removed_indices.len() != 1 {
            continue;
        }

        let item = remaining_added
            .iter()
            .find(|candidate| group_of(candidate) == key)
            .cloned();
        let before = remaining_removed
            .iter()
            .find(|candidate| group_of(candidate) == key)
            .cloned();
        let (Some(item), Some(before)) = (item, before) else {
            continue;
        };

        changed.push(to_change(&item, &before));
        let item_key = group_of(&item);
        if let Some(position) = remaining_added
            .iter()
            .position(|candidate| group_of(candidate) == item_key)
        {
            remaining_added.remove(position);
        }
        let before_key = group_of(&before);
        if let Some(position) = remaining_removed
            .iter()
            .position(|candidate| group_of(candidate) == before_key)
        {
            remaining_removed.remove(position);
        }
    }

    (remaining_added, remaining_removed, changed)
}

pub fn diff_processes(
    baseline: &[NormalizedProcess],
    current: &[NormalizedProcess],
) -> CategoryDiff<NormalizedProcess> {
    let base = diff_by_key(baseline, current, &["path", "parentName", "commandHash"]);
    let (added, removed, paired_changed) = pair_unique_groups(
        base.added,
        base.removed,
        |item| item.name.to_lowercase(),
        |item, before| ChangedItem {
            key: item.key.clone(),
            field: "path".to_string(),
            before: serde_json::to_value(&before.path).unwrap_or(Value::Null),
            after: serde_json::to_value(&item.path).unwrap_or(Value::Null),
            item: item.clone(),
        },
    );
    let mut changed = base.changed;
    changed.extend(paired_changed);
    CategoryDiff {
        added,
        removed,
        changed,
    }
}

pub fn diff_ports(
    baseline: &[NormalizedPort],
    current: &[NormalizedPort],
) -> CategoryDiff<NormalizedPort> {
    let base = diff_by_key(baseline, current, &["process"]);
    let (added, removed, paired_changed) = pair_unique_groups(
        base.added,
        base.removed,
        |item| format!("{}:{}", item.protocol.as_str(), item.port),
        |item, before| {
            if item.address != before.address {
                ChangedItem {
                    key: item.key.clone(),
                    field: "address".to_string(),
                    before: Value::String(before.address.clone()),
                    after: Value::String(item.address.clone()),
                    item: item.clone(),
                }
            } else {
                ChangedItem {
                    key: item.key.clone(),
                    field: "process".to_string(),
                    before: serde_json::to_value(&before.process).unwrap_or(Value::Null),
                    after: serde_json::to_value(&item.process).unwrap_or(Value::Null),
                    item: item.clone(),
                }
            }
        },
    );
    let mut changed = base.changed;
    changed.extend(paired_changed);
    CategoryDiff {
        added,
        removed,
        changed,
    }
}

pub fn diff_persistence(
    baseline: &[NormalizedPersistence],
    current: &[NormalizedPersistence],
) -> CategoryDiff<NormalizedPersistence> {
    diff_by_key(
        baseline,
        current,
        &["commandHash", "enabled", "location", "type"],
    )
}

pub fn diff_integrity(
    baseline: &[NormalizedIntegrity],
    current: &[NormalizedIntegrity],
) -> CategoryDiff<NormalizedIntegrity> {
    diff_by_key(
        baseline,
        current,
        &[
            "sha256",
            "signatureStatus",
            "signer",
            "size",
            "resolvedPath",
        ],
    )
}

fn surface_attributes(entry: &SurfaceEntry) -> Value {
    let mut value =
        serde_json::to_value(entry).unwrap_or_else(|_| Value::Object(Default::default()));
    if let Value::Object(object) = &mut value {
        object.remove("key");
    }
    value
}

/// Igualdad profunda independiente del orden de claves de los objetos.
pub fn deep_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| deep_equal(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(key, value)| b.get(key).is_some_and(|other| deep_equal(value, other)))
        }
        _ => left == right,
    }
}

pub fn diff_surface(
    baseline: &[SurfaceEntry],
    current: &[SurfaceEntry],
) -> CategoryDiff<SurfaceEntry> {
    let base = diff_by_key(baseline, current, &[]);
    let baseline_map: HashMap<String, SurfaceEntry> = baseline
        .iter()
        .map(|item| (item.key().to_string(), item.clone()))
        .collect();

    let mut changed = Vec::new();
    for item in current {
        let Some(before) = baseline_map.get(item.key()) else {
            continue;
        };
        let before_attributes = surface_attributes(before);
        let after_attributes = surface_attributes(item);
        if deep_equal(&before_attributes, &after_attributes) {
            continue;
        }
        changed.push(ChangedItem {
            key: item.key().to_string(),
            field: "attributes".to_string(),
            before: before_attributes,
            after: after_attributes,
            item: item.clone(),
        });
    }

    CategoryDiff {
        added: base.added,
        removed: base.removed,
        changed,
    }
}

pub fn compare_baseline(
    baseline: &Baseline,
    snapshot: &ScanSnapshot,
    baseline_path: &str,
    profile: Profile,
    current_privilege: PrivilegeLevel,
) -> DiffResult {
    let current_modules = profile_modules(profile);
    let has_current = |module: ModuleId| current_modules.contains(&module);
    let has_baseline = |module: ModuleId| baseline.modules.contains(&module);

    let mut skipped: Vec<ModuleId> = Vec::new();
    let mut comparable = |module: ModuleId| -> bool {
        let included = has_current(module) && has_baseline(module);
        if !included {
            skipped.push(module);
        }
        included
    };

    let processes = if comparable(ModuleId::Processes) {
        diff_processes(&baseline.processes, &snapshot.processes)
    } else {
        empty_category_diff()
    };
    let listening = if comparable(ModuleId::Network) {
        diff_ports(&baseline.listening, &snapshot.listening)
    } else {
        empty_category_diff()
    };
    let persistence = if comparable(ModuleId::Persistence) {
        diff_persistence(&baseline.persistence, &snapshot.persistence)
    } else {
        empty_category_diff()
    };
    let integrity = if comparable(ModuleId::Integrity) {
        diff_integrity(&baseline.integrity, &snapshot.integrity)
    } else {
        empty_category_diff()
    };
    let surface = if comparable(ModuleId::Surface) {
        diff_surface(&baseline.surface, &snapshot.surface)
    } else {
        empty_category_diff()
    };

    let mut processes = processes;
    let mut integrity = integrity;
    let mut notes = Vec::new();
    if baseline.privilege == PrivilegeLevel::Elevated
        && current_privilege == PrivilegeLevel::Standard
    {
        let unverified = processes.removed.len() + integrity.removed.len();
        if unverified > 0 {
            processes.removed.clear();
            integrity.removed.clear();
            notes.push(format!(
                "El baseline fue creado con elevación; {unverified} entradas no se pudieron verificar sin UAC y se omiten del diff."
            ));
        }
    }

    DiffResult {
        baseline_path: baseline_path.to_string(),
        baseline_created_at: baseline.created_at.clone(),
        skipped,
        notes,
        processes,
        listening,
        persistence,
        integrity,
        surface,
    }
}

/// Variante con los valores por defecto de v1 (`full` y `standard`).
pub fn compare_baseline_default(
    baseline: &Baseline,
    snapshot: &ScanSnapshot,
    baseline_path: &str,
) -> DiffResult {
    compare_baseline(
        baseline,
        snapshot,
        baseline_path,
        Profile::Full,
        PrivilegeLevel::Standard,
    )
}
