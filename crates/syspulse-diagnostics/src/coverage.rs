use crate::types::{CoverageEntry, CoverageStatus, ModuleId};

pub fn complete_coverage(module: ModuleId) -> CoverageEntry {
    CoverageEntry {
        module,
        status: CoverageStatus::Complete,
        reason: None,
        details: Vec::new(),
    }
}

pub fn partial_coverage(
    module: ModuleId,
    reason: impl Into<String>,
    details: Vec<String>,
) -> CoverageEntry {
    CoverageEntry {
        module,
        status: CoverageStatus::Partial,
        reason: Some(reason.into()),
        details,
    }
}

pub fn unavailable_coverage(
    module: ModuleId,
    reason: impl Into<String>,
    details: Vec<String>,
) -> CoverageEntry {
    CoverageEntry {
        module,
        status: CoverageStatus::Unavailable,
        reason: Some(reason.into()),
        details,
    }
}

pub fn unavailable_coverage_only(module: ModuleId, reason: impl Into<String>) -> CoverageEntry {
    unavailable_coverage(module, reason, Vec::new())
}
