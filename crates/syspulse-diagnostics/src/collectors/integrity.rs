//! Colector de integridad: deduce rutas de ejecutables desde procesos y
//! persistencia, y las analiza en lotes con PowerShell (hash, firma, tamaño).

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::collectors::{Collector, run_powershell};
use crate::coverage::{complete_coverage, partial_coverage, unavailable_coverage};
use crate::fsutil::TempDirGuard;
use crate::paths::{
    CachedPathResolver, extract_persistence_targets, is_windows_absolute, normalize_windows_path,
    path_key,
};
use crate::types::{
    CollectorContext, CollectorResult, CommandOptions, IntegrityEntry, ModuleId, PersistenceEntry,
    ProcessInfo,
};
use crate::util::{parse_json, to_array};

const BATCH_SIZE: usize = 25;
const MAX_TARGETS: usize = 400;
const BATCH_TIMEOUT_MS: u64 = 60_000;

const INTEGRITY_SCRIPT: &str = r#"
$targets = Get-Content -LiteralPath $env:SYSPULSE_TARGETS_FILE -Raw | ConvertFrom-Json
$results = foreach ($t in @($targets)) {
  $effective = $t
  $item = [ordered]@{
    path = $t
    resolvedPath = $null
    exists = $false
    size = $null
    modifiedAt = $null
    sha256 = $null
    signatureStatus = $null
    signer = $null
    error = $null
  }
  try {
    if ($t -match '\.lnk$') {
      $shell = New-Object -ComObject WScript.Shell
      $resolved = $shell.CreateShortcut($t).TargetPath
      if (-not $resolved) { throw 'El acceso directo no tiene TargetPath' }
      $effective = $resolved
      $item['resolvedPath'] = $resolved
    }
    $file = Get-Item -LiteralPath $effective -Force -ErrorAction Stop
    if ($file.PSIsContainer) { throw 'La ruta es un directorio' }
    $item['exists'] = $true
    $item['size'] = $file.Length
    $item['modifiedAt'] = $file.LastWriteTimeUtc.ToString('o')
    $item['sha256'] = (Get-FileHash -LiteralPath $effective -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
    try {
      $sig = Get-AuthenticodeSignature -LiteralPath $effective -ErrorAction Stop
      $item['signatureStatus'] = [string]$sig.Status
      if ($sig.SignerCertificate) { $item['signer'] = $sig.SignerCertificate.Subject }
    } catch {
      $item['error'] = "signature: $($_.Exception.Message)"
    }
  } catch {
    $message = $_.Exception.Message
    $item['error'] = if ($item['error']) { "$($item['error']); $message" } else { $message }
  }
  [pscustomobject]$item
}
$results | ConvertTo-Json -Depth 4 -Compress
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityTarget {
    pub key: String,
    pub path: String,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RawIntegrityResult {
    pub path: Option<String>,
    pub resolved_path: Option<String>,
    pub exists: Option<bool>,
    pub size: Option<u64>,
    pub modified_at: Option<String>,
    pub sha256: Option<String>,
    pub signature_status: Option<String>,
    pub signer: Option<String>,
    pub error: Option<String>,
}

/// Deduplica y ordena las rutas a analizar, conservando el origen de cada una.
pub fn build_integrity_targets(
    processes: &[ProcessInfo],
    persistence: &[PersistenceEntry],
) -> Vec<IntegrityTarget> {
    let mut targets: HashMap<String, (String, BTreeSet<String>)> = HashMap::new();
    let mut resolver = CachedPathResolver::new();

    let mut add = |raw_path: &str, source: String| {
        let normalized = normalize_windows_path(raw_path);
        if normalized.is_empty() || !is_windows_absolute(&normalized) {
            return;
        }
        let key = resolver.path_key(&normalized);
        let entry = targets
            .entry(key)
            .or_insert_with(|| (normalized.clone(), BTreeSet::new()));
        entry.1.insert(source);
    };

    for process in processes {
        if let Some(path) = process.path.as_deref() {
            add(path, format!("process:{}", process.pid));
        }
    }

    for entry in persistence {
        let source = format!(
            "persistence:{}:{}:{}",
            entry.kind.as_str(),
            entry.location,
            entry.name
        );
        let extracted = extract_persistence_targets(entry.command.as_deref());
        if let Some(executable) = extracted.executable.as_deref() {
            add(executable, source.clone());
        }
        for payload in &extracted.payloads {
            add(payload, source.clone());
        }
    }

    let mut output: Vec<IntegrityTarget> = targets
        .into_iter()
        .map(|(key, (path, sources))| IntegrityTarget {
            key,
            path,
            sources: sources.into_iter().collect(),
        })
        .collect();
    output.sort_by(|left, right| left.key.cmp(&right.key));
    output
}

/// Parsea la salida JSON del script de integridad. Los valores ausentes se
/// traducen a `None`.
pub fn parse_integrity_output(stdout: &str) -> Result<Vec<RawIntegrityResult>, serde_json::Error> {
    if stdout.trim().is_empty() {
        return Ok(Vec::new());
    }
    let parsed = parse_json(stdout)?;
    let items = to_array(Some(&parsed));
    let mut results = Vec::with_capacity(items.len());
    for item in items {
        results.push(serde_json::from_value(item.clone())?);
    }
    Ok(results)
}

fn failed_entries(batch: &[IntegrityTarget], error: &str) -> Vec<IntegrityEntry> {
    batch
        .iter()
        .map(|target| IntegrityEntry {
            path: target.path.clone(),
            resolved_path: None,
            sources: target.sources.clone(),
            exists: false,
            size: None,
            modified_at: None,
            sha256: None,
            signature_status: None,
            signer: None,
            error: Some(error.to_string()),
        })
        .collect()
}

struct BatchResult {
    entries: Vec<IntegrityEntry>,
    failed: Option<String>,
    aborted: bool,
}

fn hash_batch(
    context: &CollectorContext<'_>,
    work_dir: &Path,
    batch_index: usize,
    batch: &[IntegrityTarget],
) -> BatchResult {
    let targets_file = work_dir.join(format!("targets-{batch_index}.json"));
    let target_paths: Vec<&str> = batch.iter().map(|target| target.path.as_str()).collect();
    let serialized = match serde_json::to_string(&target_paths) {
        Ok(value) => value,
        Err(error) => {
            return BatchResult {
                entries: failed_entries(batch, "Timeout o error al analizar el lote"),
                failed: Some(error.to_string()),
                aborted: false,
            };
        }
    };
    if let Err(error) = fs::write(&targets_file, serialized) {
        return BatchResult {
            entries: failed_entries(batch, "Timeout o error al analizar el lote"),
            failed: Some(error.to_string()),
            aborted: false,
        };
    }

    let options = CommandOptions::new(BATCH_TIMEOUT_MS)
        .with_cancel(context.cancel.clone())
        .with_env(
            "SYSPULSE_TARGETS_FILE",
            targets_file.to_string_lossy().into_owned(),
        );
    let result = run_powershell(context.runner, INTEGRITY_SCRIPT, &options);

    if result.exit_code != 0 {
        let failed = if result.aborted {
            "Cancelado".to_string()
        } else if result.timed_out {
            "Timeout del lote".to_string()
        } else if !result.stderr.trim().is_empty() {
            result.stderr.trim().to_string()
        } else {
            format!("PowerShell terminó con código {}", result.exit_code)
        };
        return BatchResult {
            entries: failed_entries(batch, "Timeout o error al analizar el lote"),
            failed: Some(failed),
            aborted: result.aborted,
        };
    }

    let parsed = match parse_integrity_output(&result.stdout) {
        Ok(parsed) => parsed,
        Err(error) => {
            return BatchResult {
                entries: failed_entries(batch, "Salida de integridad inválida"),
                failed: Some(error.to_string()),
                aborted: false,
            };
        }
    };

    let mut by_path: HashMap<String, RawIntegrityResult> = HashMap::new();
    for item in parsed {
        let key = path_key(item.path.as_deref().unwrap_or(""));
        by_path.insert(key, item);
    }

    let entries = batch
        .iter()
        .map(|target| {
            let item = by_path.get(&target.key);
            IntegrityEntry {
                path: target.path.clone(),
                resolved_path: item.and_then(|value| value.resolved_path.clone()),
                sources: target.sources.clone(),
                exists: item.and_then(|value| value.exists).unwrap_or(false),
                size: item.and_then(|value| value.size),
                modified_at: item.and_then(|value| value.modified_at.clone()),
                sha256: item.and_then(|value| value.sha256.clone()),
                signature_status: item.and_then(|value| value.signature_status.clone()),
                signer: item.and_then(|value| value.signer.clone()),
                error: match item {
                    Some(value) => value.error.clone(),
                    None => Some("Sin resultado del sistema".to_string()),
                },
            }
        })
        .collect();

    BatchResult {
        entries,
        failed: None,
        aborted: false,
    }
}

pub struct IntegrityCollector;

impl Collector<IntegrityEntry> for IntegrityCollector {
    fn id(&self) -> ModuleId {
        ModuleId::Integrity
    }

    fn collect(&self, context: &CollectorContext<'_>) -> CollectorResult<IntegrityEntry> {
        if context.platform != "win32" {
            return CollectorResult {
                items: Vec::new(),
                coverage: unavailable_coverage(
                    ModuleId::Integrity,
                    "Etapa 1 soporta solo Windows",
                    Vec::new(),
                ),
            };
        }

        let all_targets =
            build_integrity_targets(context.known_processes, context.known_persistence);
        if all_targets.is_empty() {
            return CollectorResult {
                items: Vec::new(),
                coverage: partial_coverage(
                    ModuleId::Integrity,
                    "Sin rutas accesibles para analizar",
                    vec!["No se obtuvieron ejecutables de procesos ni de persistencia".to_string()],
                ),
            };
        }

        let targets = &all_targets[..all_targets.len().min(MAX_TARGETS)];
        let mut details: Vec<String> = Vec::new();
        if all_targets.len() > MAX_TARGETS {
            details.push(format!(
                "{} rutas omitidas por el límite de {}",
                all_targets.len() - MAX_TARGETS,
                MAX_TARGETS
            ));
        }

        let work_dir = match TempDirGuard::create("syspulse-integrity-") {
            Ok(guard) => guard,
            Err(error) => {
                return CollectorResult {
                    items: Vec::new(),
                    coverage: unavailable_coverage(
                        ModuleId::Integrity,
                        "No se pudo preparar el análisis de integridad",
                        vec![error.to_string()],
                    ),
                };
            }
        };

        let mut entries: Vec<IntegrityEntry> = Vec::new();
        let mut aborted = false;
        let mut batch_number = 0usize;
        let mut index = 0usize;
        while index < targets.len() {
            if context
                .cancel
                .as_ref()
                .is_some_and(|token| token.is_cancelled())
            {
                aborted = true;
                if !details
                    .iter()
                    .any(|detail| detail == "Recolección cancelada")
                {
                    details.push("Recolección cancelada".to_string());
                }
                break;
            }
            let batch = &targets[index..(index + BATCH_SIZE).min(targets.len())];
            batch_number += 1;
            let outcome = hash_batch(context, work_dir.path(), index, batch);
            let was_aborted = outcome.aborted;
            entries.extend(outcome.entries);
            if let Some(failed) = outcome.failed {
                details.push(format!("Lote {batch_number}: {failed}"));
            }
            if was_aborted {
                aborted = true;
                break;
            }
            index += BATCH_SIZE;
        }

        let with_errors = entries
            .iter()
            .filter(|entry| entry.error.is_some() || entry.sha256.is_none())
            .count();
        if with_errors > 0 {
            details.push(format!("{with_errors} archivos sin hash o firma completos"));
        }

        let coverage = if aborted {
            partial_coverage(ModuleId::Integrity, "Cancelado", details)
        } else if !details.is_empty() {
            partial_coverage(
                ModuleId::Integrity,
                "Archivos bloqueados o sin permisos",
                details,
            )
        } else {
            complete_coverage(ModuleId::Integrity)
        };

        CollectorResult {
            items: entries,
            coverage,
        }
    }
}

pub fn collect_integrity(context: &CollectorContext<'_>) -> CollectorResult<IntegrityEntry> {
    IntegrityCollector.collect(context)
}
