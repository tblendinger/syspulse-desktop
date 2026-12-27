//! Contratos de datos del motor de diagnóstico. Los nombres y la forma JSON
//! replican `src/security/types.ts` de v1 (`camelCase`, mismos valores de enum
//! y `null` explícito donde v1 lo emite).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::runner::{CancelToken, CommandRunner};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModuleId {
    Processes,
    Network,
    Persistence,
    Integrity,
    Surface,
}

impl ModuleId {
    pub const ALL: [ModuleId; 5] = [
        ModuleId::Processes,
        ModuleId::Network,
        ModuleId::Persistence,
        ModuleId::Integrity,
        ModuleId::Surface,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            ModuleId::Processes => "processes",
            ModuleId::Network => "network",
            ModuleId::Persistence => "persistence",
            ModuleId::Integrity => "integrity",
            ModuleId::Surface => "surface",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Baja,
    Media,
    Alta,
    Critica,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CoverageStatus {
    Complete,
    Partial,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Quick,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrivilegeLevel {
    Standard,
    Elevated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostInfo {
    pub name: String,
    pub user: String,
    pub domain: Option<String>,
    pub platform: String,
    pub release: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageEntry {
    pub module: ModuleId,
    pub status: CoverageStatus,
    pub reason: Option<String>,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    pub module: ModuleId,
    pub severity: Severity,
    pub title: String,
    pub evidence: BTreeMap<String, Value>,
    pub triggered_signal: String,
    pub verification_recommendation: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub command_line: Option<String>,
    pub parent_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_seconds: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_set_bytes: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListeningPort {
    pub protocol: Protocol,
    pub address: String,
    pub port: u16,
    pub pid: u32,
    pub process: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PersistenceType {
    RegistryRun,
    StartupFolder,
    ScheduledTask,
    Service,
}

impl PersistenceType {
    pub const fn as_str(self) -> &'static str {
        match self {
            PersistenceType::RegistryRun => "registry-run",
            PersistenceType::StartupFolder => "startup-folder",
            PersistenceType::ScheduledTask => "scheduled-task",
            PersistenceType::Service => "service",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistenceEntry {
    #[serde(rename = "type")]
    pub kind: PersistenceType,
    pub location: String,
    pub name: String,
    pub command: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityEntry {
    pub path: String,
    pub resolved_path: Option<String>,
    pub sources: Vec<String>,
    pub exists: bool,
    pub size: Option<u64>,
    pub modified_at: Option<String>,
    pub sha256: Option<String>,
    pub signature_status: Option<String>,
    pub signer: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SoftwareScope {
    #[serde(rename = "HKCU")]
    Hkcu,
    #[serde(rename = "HKLM")]
    Hklm,
    #[serde(rename = "HKLM-WOW6432")]
    HklmWow6432,
}

impl SoftwareScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            SoftwareScope::Hkcu => "HKCU",
            SoftwareScope::Hklm => "HKLM",
            SoftwareScope::HklmWow6432 => "HKLM-WOW6432",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum SurfaceEntry {
    #[serde(rename = "firewall-profile")]
    FirewallProfile {
        key: String,
        name: String,
        enabled: bool,
        #[serde(rename = "defaultInbound")]
        default_inbound: Option<String>,
        #[serde(rename = "defaultOutbound")]
        default_outbound: Option<String>,
    },
    #[serde(rename = "defender")]
    Defender {
        key: String,
        #[serde(rename = "antivirusEnabled")]
        antivirus_enabled: Option<bool>,
        #[serde(rename = "realTimeProtectionEnabled")]
        real_time_protection_enabled: Option<bool>,
        #[serde(rename = "signatureVersion")]
        signature_version: Option<String>,
        #[serde(rename = "signatureUpdatedAt")]
        signature_updated_at: Option<String>,
    },
    #[serde(rename = "security-center")]
    SecurityCenter {
        key: String,
        #[serde(rename = "antivirusProducts")]
        antivirus_products: Vec<String>,
    },
    #[serde(rename = "software")]
    Software {
        key: String,
        name: String,
        version: Option<String>,
        publisher: Option<String>,
        #[serde(rename = "installDate")]
        install_date: Option<String>,
        scope: SoftwareScope,
    },
    #[serde(rename = "rdp")]
    Rdp {
        key: String,
        enabled: bool,
        #[serde(rename = "fDenyTSConnections")]
        f_deny_ts_connections: Option<i64>,
    },
}

impl SurfaceEntry {
    pub fn key(&self) -> &str {
        match self {
            SurfaceEntry::FirewallProfile { key, .. }
            | SurfaceEntry::Defender { key, .. }
            | SurfaceEntry::SecurityCenter { key, .. }
            | SurfaceEntry::Software { key, .. }
            | SurfaceEntry::Rdp { key, .. } => key,
        }
    }

    pub const fn kind(&self) -> &'static str {
        match self {
            SurfaceEntry::FirewallProfile { .. } => "firewall-profile",
            SurfaceEntry::Defender { .. } => "defender",
            SurfaceEntry::SecurityCenter { .. } => "security-center",
            SurfaceEntry::Software { .. } => "software",
            SurfaceEntry::Rdp { .. } => "rdp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedProcess {
    pub key: String,
    pub name: String,
    pub path: Option<String>,
    pub parent_name: Option<String>,
    pub command_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedPort {
    pub key: String,
    pub protocol: Protocol,
    pub address: String,
    pub port: u16,
    pub process: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedPersistence {
    pub key: String,
    #[serde(rename = "type")]
    pub kind: PersistenceType,
    pub location: String,
    pub name: String,
    pub command_hash: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedIntegrity {
    pub key: String,
    pub path: String,
    pub resolved_path: Option<String>,
    pub sha256: Option<String>,
    pub signature_status: Option<String>,
    pub signer: Option<String>,
    pub size: Option<u64>,
    pub modified_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSnapshot {
    pub processes: Vec<NormalizedProcess>,
    pub listening: Vec<NormalizedPort>,
    pub persistence: Vec<NormalizedPersistence>,
    pub integrity: Vec<NormalizedIntegrity>,
    pub surface: Vec<SurfaceEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BaselineHost {
    pub name: String,
    pub user: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Baseline {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "createdAt")]
    pub created_at: String,
    pub host: BaselineHost,
    pub profile: Profile,
    pub modules: Vec<ModuleId>,
    pub privilege: PrivilegeLevel,
    pub processes: Vec<NormalizedProcess>,
    pub listening: Vec<NormalizedPort>,
    pub persistence: Vec<NormalizedPersistence>,
    pub integrity: Vec<NormalizedIntegrity>,
    pub surface: Vec<SurfaceEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangedItem<T> {
    pub key: String,
    pub field: String,
    pub before: Value,
    pub after: Value,
    pub item: T,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CategoryDiff<T> {
    pub added: Vec<T>,
    pub removed: Vec<T>,
    pub changed: Vec<ChangedItem<T>>,
}

impl<T> Default for CategoryDiff<T> {
    fn default() -> Self {
        Self {
            added: Vec::new(),
            removed: Vec::new(),
            changed: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffResult {
    pub baseline_path: String,
    pub baseline_created_at: String,
    pub skipped: Vec<ModuleId>,
    pub notes: Vec<String>,
    pub processes: CategoryDiff<NormalizedProcess>,
    pub listening: CategoryDiff<NormalizedPort>,
    pub persistence: CategoryDiff<NormalizedPersistence>,
    pub integrity: CategoryDiff<NormalizedIntegrity>,
    pub surface: CategoryDiff<SurfaceEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElevationInfo {
    pub requested: bool,
    pub used: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanReport {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "scanId")]
    pub scan_id: String,
    pub timestamp: String,
    pub host: HostInfo,
    pub profile: Profile,
    pub elevation: ElevationInfo,
    #[serde(rename = "durationMs")]
    pub duration_ms: u64,
    pub coverage: Vec<CoverageEntry>,
    pub findings: Vec<Finding>,
    pub diff: Option<DiffResult>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub report: ScanReport,
    pub snapshot: ScanSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub aborted: bool,
    pub timed_out: bool,
}

impl CommandResult {
    pub fn success(stdout: String) -> Self {
        Self {
            stdout,
            stderr: String::new(),
            exit_code: 0,
            aborted: false,
            timed_out: false,
        }
    }

    pub fn failure(stderr: impl Into<String>) -> Self {
        Self {
            stdout: String::new(),
            stderr: stderr.into(),
            exit_code: 1,
            aborted: false,
            timed_out: false,
        }
    }

    pub fn aborted() -> Self {
        Self {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 130,
            aborted: true,
            timed_out: false,
        }
    }

    pub fn timed_out() -> Self {
        Self {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 124,
            aborted: false,
            timed_out: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CommandOptions {
    pub timeout_ms: u64,
    pub env: BTreeMap<String, String>,
    pub cancel: Option<CancelToken>,
}

impl Default for CommandOptions {
    fn default() -> Self {
        Self::new(Self::DEFAULT_TIMEOUT_MS)
    }
}

impl CommandOptions {
    pub const DEFAULT_TIMEOUT_MS: u64 = 20_000;

    pub fn new(timeout_ms: u64) -> Self {
        Self {
            timeout_ms,
            env: BTreeMap::new(),
            cancel: None,
        }
    }

    pub fn with_cancel(mut self, cancel: Option<CancelToken>) -> Self {
        self.cancel = cancel;
        self
    }

    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }
}

pub struct CollectorContext<'a> {
    pub runner: &'a dyn CommandRunner,
    pub platform: &'a str,
    pub host: &'a HostInfo,
    pub known_processes: &'a [ProcessInfo],
    pub known_persistence: &'a [PersistenceEntry],
    pub elevated: bool,
    pub cancel: Option<CancelToken>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CollectorResult<T> {
    pub items: Vec<T>,
    pub coverage: CoverageEntry,
}

/// Contexto de evaluación de reglas contra la evidencia cruda y, si existe,
/// el baseline/diff calculado. `now_ms` permite determinismo en tests para la
/// regla de antigüedad de firmas.
pub struct RuleContext<'a> {
    pub host: &'a HostInfo,
    pub processes: &'a [ProcessInfo],
    pub listening: &'a [ListeningPort],
    pub persistence: &'a [PersistenceEntry],
    pub integrity: &'a [IntegrityEntry],
    pub surface: &'a [SurfaceEntry],
    pub baseline: Option<&'a Baseline>,
    pub diff: Option<&'a DiffResult>,
    pub now_ms: i64,
}
