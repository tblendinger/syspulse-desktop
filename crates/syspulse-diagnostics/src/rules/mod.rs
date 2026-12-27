//! Reglas heurísticas de seguridad. Port fiel de `src/security/rules/*` de v1
//! con los mismos IDs, severidades, textos de evidencia y recomendaciones.

use std::collections::{BTreeMap, HashSet};

use serde_json::Value;

use crate::types::{Finding, ModuleId, RuleContext, Severity};

pub mod heuristics;
pub mod integrity;
pub mod network;
pub mod persistence;
pub mod processes;
pub mod remote_tools;
pub mod surface;

pub use heuristics::{is_loopback, is_unusual_path};
pub use remote_tools::{RemoteAccessTool, match_remote_tool};

pub(crate) fn evidence(
    pairs: impl IntoIterator<Item = (&'static str, Value)>,
) -> BTreeMap<String, Value> {
    pairs
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn make_finding(
    id: String,
    module: ModuleId,
    severity: Severity,
    title: impl Into<String>,
    evidence: BTreeMap<String, Value>,
    triggered_signal: impl Into<String>,
    verification_recommendation: impl Into<String>,
) -> Finding {
    Finding {
        id,
        module,
        severity,
        title: title.into(),
        evidence,
        triggered_signal: triggered_signal.into(),
        verification_recommendation: verification_recommendation.into(),
    }
}

/// Evalúa todas las reglas en el orden de v1 y elimina IDs duplicados
/// conservando la primera aparición.
pub fn evaluate_rules(context: &RuleContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    findings.extend(processes::evaluate_process_rules(context));
    findings.extend(network::evaluate_network_rules(context));
    findings.extend(persistence::evaluate_persistence_rules(context));
    findings.extend(integrity::evaluate_integrity_rules(context));
    findings.extend(surface::evaluate_surface_rules(context));

    let mut seen = HashSet::new();
    findings
        .into_iter()
        .filter(|finding| seen.insert(finding.id.clone()))
        .collect()
}
