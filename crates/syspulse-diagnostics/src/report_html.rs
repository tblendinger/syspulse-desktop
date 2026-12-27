//! Informe HTML offline de SysPulse.
//!
//! Réplica de `src/security/report-html.ts` de v1: todo dato dinámico se
//! escapa, el CSS y el JS de filtros son estáticos y la CSP del documento se
//! apoya en hashes SHA-256 en Base64 (sin `unsafe-inline` ni recursos
//! remotos).

use chrono::{DateTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::types::{
    CategoryDiff, CoverageStatus, DiffResult, ElevationInfo, Finding, HostInfo, ModuleId,
    NormalizedIntegrity, NormalizedPersistence, NormalizedPort, NormalizedProcess, Profile,
    ScanReport, Severity, SurfaceEntry,
};
use crate::util::parse_timestamp_millis;

const SEVERITIES: [Severity; 5] = [
    Severity::Critica,
    Severity::Alta,
    Severity::Media,
    Severity::Baja,
    Severity::Info,
];

const MODULES: [ModuleId; 5] = [
    ModuleId::Processes,
    ModuleId::Network,
    ModuleId::Persistence,
    ModuleId::Integrity,
    ModuleId::Surface,
];

fn severity_str(severity: Severity) -> &'static str {
    match severity {
        Severity::Critica => "critica",
        Severity::Alta => "alta",
        Severity::Media => "media",
        Severity::Baja => "baja",
        Severity::Info => "info",
    }
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Critica => "Crítica",
        Severity::Alta => "Alta",
        Severity::Media => "Media",
        Severity::Baja => "Baja",
        Severity::Info => "Info",
    }
}

fn module_label(module: ModuleId) -> &'static str {
    match module {
        ModuleId::Processes => "Procesos",
        ModuleId::Network => "Red",
        ModuleId::Persistence => "Persistencia",
        ModuleId::Integrity => "Integridad",
        ModuleId::Surface => "Superficie",
    }
}

fn profile_str(profile: Profile) -> &'static str {
    match profile {
        Profile::Quick => "quick",
        Profile::Full => "full",
    }
}

fn coverage_status_str(status: CoverageStatus) -> &'static str {
    match status {
        CoverageStatus::Complete => "complete",
        CoverageStatus::Partial => "partial",
        CoverageStatus::Unavailable => "unavailable",
    }
}

/// Escape HTML estricto de todo dato dinámico.
pub fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        encoded.push(TABLE[(first >> 2) as usize] as char);
        encoded.push(TABLE[(((first & 0x03) << 4) | (second >> 4)) as usize] as char);
        if chunk.len() > 1 {
            encoded.push(TABLE[(((second & 0x0f) << 2) | (third >> 6)) as usize] as char);
        } else {
            encoded.push('=');
        }
        if chunk.len() > 2 {
            encoded.push(TABLE[(third & 0x3f) as usize] as char);
        } else {
            encoded.push('=');
        }
    }
    encoded
}

fn sha256_base64(content: &str) -> String {
    let digest = Sha256::digest(content.as_bytes());
    format!("sha256-{}", base64_encode(&digest))
}

/// Hash CSP del CSS embebido (`sha256-...`).
pub fn report_style_hash() -> String {
    sha256_base64(REPORT_CSS)
}

/// Hash CSP del script de filtros embebido (`sha256-...`).
pub fn report_script_hash() -> String {
    sha256_base64(FILTER_SCRIPT)
}

fn format_date(iso: &str) -> String {
    parse_timestamp_millis(iso)
        .and_then(DateTime::<Utc>::from_timestamp_millis)
        .map(|date| date.format("%d/%m/%Y, %H:%M:%S").to_string())
        .unwrap_or_else(|| iso.to_string())
}

fn format_duration(ms: u64) -> String {
    let seconds = (ms as f64 / 1000.0).round().max(0.0) as u64;
    if seconds < 60 {
        format!("{seconds}s")
    } else {
        format!("{}m {}s", seconds / 60, seconds % 60)
    }
}

fn short_value(value: &Value) -> String {
    match value {
        Value::Null => "–".to_string(),
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn render_header(report: &ScanReport) -> String {
    let ElevationInfo {
        requested,
        used,
        reason,
    } = &report.elevation;
    let elevation = if *requested {
        if *used {
            "UAC aplicado".to_string()
        } else {
            match reason.as_deref().filter(|reason| !reason.is_empty()) {
                Some(reason) => format!("UAC no aplicado: {reason}"),
                None => "UAC no aplicado".to_string(),
            }
        }
    } else {
        "no solicitada".to_string()
    };
    let HostInfo {
        name,
        user,
        platform,
        release,
        ..
    } = &report.host;

    format!(
        r#"<header class="hero">
    <div class="brand"><span class="prompt">$</span> SysPulse <span class="tag">informe de diagnóstico</span></div>
    <dl class="meta">
      <div><dt>Scan ID</dt><dd>{}</dd></div>
      <div><dt>Fecha</dt><dd>{}</dd></div>
      <div><dt>Equipo</dt><dd>{} · {}</dd></div>
      <div><dt>SO</dt><dd>{} {}</dd></div>
      <div><dt>Perfil</dt><dd>{}</dd></div>
      <div><dt>Duración</dt><dd>{}</dd></div>
      <div><dt>Elevación</dt><dd>{}</dd></div>
    </dl>
  </header>"#,
        escape_html(&report.scan_id),
        escape_html(&format_date(&report.timestamp)),
        escape_html(name),
        escape_html(user),
        escape_html(platform),
        escape_html(release),
        escape_html(profile_str(report.profile)),
        escape_html(&format_duration(report.duration_ms)),
        escape_html(&elevation),
    )
}

fn render_counters(report: &ScanReport) -> String {
    let mut items = String::new();
    for severity in SEVERITIES {
        let count = report
            .findings
            .iter()
            .filter(|finding| finding.severity == severity)
            .count();
        let severity_text = escape_html(severity_str(severity));
        items.push_str(&format!(
            r#"<div class="counter sev-{severity_text}"><strong>{count}</strong><span>{}</span></div>"#,
            escape_html(severity_label(severity))
        ));
    }
    format!(
        r#"<div class="counters">{items}<div class="counter total"><strong>{}</strong><span>Total</span></div></div>"#,
        report.findings.len()
    )
}

fn render_coverage(report: &ScanReport) -> String {
    if report.coverage.is_empty() {
        return r#"<p class="muted">Sin datos de cobertura.</p>"#.to_string();
    }
    let mut entries = String::new();
    for entry in &report.coverage {
        let reason = entry
            .reason
            .as_deref()
            .filter(|reason| !reason.is_empty())
            .map(|reason| format!(r#"<span class="muted">{}</span>"#, escape_html(reason)))
            .unwrap_or_default();
        let details = if entry.details.is_empty() {
            String::new()
        } else {
            let items = entry
                .details
                .iter()
                .map(|detail| format!("<li>{}</li>", escape_html(detail)))
                .collect::<String>();
            format!(r#"<ul class="details">{items}</ul>"#)
        };
        let status = coverage_status_str(entry.status);
        let coverage_label = match entry.status {
            CoverageStatus::Complete => "completo",
            CoverageStatus::Partial => "parcial",
            CoverageStatus::Unavailable => "sin permisos",
        };
        entries.push_str(&format!(
            r#"<li class="cov">
        <div class="cov-head">
          <span class="cov-module">{}</span>
          <span class="chip {}">{}</span>
          {reason}
        </div>
        {details}
      </li>"#,
            escape_html(module_label(entry.module)),
            escape_html(status),
            escape_html(coverage_label),
        ));
    }
    format!(r#"<ul class="coverage">{entries}</ul>"#)
}

fn render_findings(report: &ScanReport) -> String {
    if report.findings.is_empty() {
        return r#"<p class="muted">Sin hallazgos.</p>"#.to_string();
    }

    let severity_options = SEVERITIES
        .iter()
        .map(|severity| {
            format!(
                r#"<option value="{}">{}</option>"#,
                escape_html(severity_str(*severity)),
                escape_html(severity_label(*severity))
            )
        })
        .collect::<String>();
    let module_options = MODULES
        .iter()
        .map(|module| {
            format!(
                r#"<option value="{}">{}</option>"#,
                escape_html(ModuleId::as_str(*module)),
                escape_html(module_label(*module))
            )
        })
        .collect::<String>();
    let filters = format!(
        r#"<div class="filters">
    <label>Severidad
      <select id="filter-severity">
        <option value="">todas</option>
        {severity_options}
      </select>
    </label>
    <label>Módulo
      <select id="filter-module">
        <option value="">todos</option>
        {module_options}
      </select>
    </label>
    <label>Buscar
      <input id="filter-text" type="search" placeholder="texto, ruta, proceso…" />
    </label>
  </div>"#
    );

    let mut cards = String::new();
    for finding in &report.findings {
        cards.push_str(&render_finding(finding));
    }

    format!(
        r#"{filters}<div class="findings">{cards}</div>
  <p id="findings-empty" class="muted hidden">Sin coincidencias.</p>"#
    )
}

fn render_finding(finding: &Finding) -> String {
    let module = ModuleId::as_str(finding.module);
    let severity = severity_str(finding.severity);
    let evidence_compact = serde_json::to_string(&finding.evidence).unwrap_or_default();
    let searchable = [
        finding.title.as_str(),
        finding.triggered_signal.as_str(),
        module,
        severity,
        finding.verification_recommendation.as_str(),
        evidence_compact.as_str(),
    ]
    .join(" ")
    .to_lowercase();
    let evidence_pretty = serde_json::to_string_pretty(&finding.evidence).unwrap_or_default();

    format!(
        r#"<article class="finding sev-{}"
        data-severity="{}"
        data-module="{}"
        data-text="{}">
        <header class="finding-head">
          <span class="sev {}">{}</span>
          <span class="module">{}</span>
          <h3>{}</h3>
        </header>
        <p class="signal">{}</p>
        <details>
          <summary>Evidencia</summary>
          <pre>{}</pre>
        </details>
        <p class="verify"><strong>Verificación:</strong> {}</p>
      </article>"#,
        escape_html(severity),
        escape_html(severity),
        escape_html(module),
        escape_html(&searchable),
        escape_html(severity),
        escape_html(severity_label(finding.severity)),
        escape_html(module_label(finding.module)),
        escape_html(&finding.title),
        escape_html(&finding.triggered_signal),
        escape_html(&evidence_pretty),
        escape_html(&finding.verification_recommendation),
    )
}

trait DiffItemKey {
    fn diff_key(&self) -> &str;
}

impl DiffItemKey for NormalizedProcess {
    fn diff_key(&self) -> &str {
        &self.key
    }
}

impl DiffItemKey for NormalizedPort {
    fn diff_key(&self) -> &str {
        &self.key
    }
}

impl DiffItemKey for NormalizedPersistence {
    fn diff_key(&self) -> &str {
        &self.key
    }
}

impl DiffItemKey for NormalizedIntegrity {
    fn diff_key(&self) -> &str {
        &self.key
    }
}

impl DiffItemKey for SurfaceEntry {
    fn diff_key(&self) -> &str {
        self.key()
    }
}

fn render_category<T: DiffItemKey>(label: &str, diff: &CategoryDiff<T>) -> String {
    let added = diff
        .added
        .iter()
        .take(8)
        .map(|item| format!("<li>+ {}</li>", escape_html(item.diff_key())))
        .collect::<String>();
    let removed = diff
        .removed
        .iter()
        .take(8)
        .map(|item| format!("<li>- {}</li>", escape_html(item.diff_key())))
        .collect::<String>();
    let changed = diff
        .changed
        .iter()
        .take(8)
        .map(|change| {
            format!(
                "<li>~ {} · {}: {} → {}</li>",
                escape_html(&change.key),
                escape_html(&change.field),
                escape_html(&short_value(&change.before)),
                escape_html(&short_value(&change.after)),
            )
        })
        .collect::<String>();
    let list = if added.is_empty() && removed.is_empty() && changed.is_empty() {
        String::new()
    } else {
        format!(r#"<ul class="diff-list">{added}{removed}{changed}</ul>"#)
    };

    format!(
        r#"<section class="diffcat">
    <h3>{}</h3>
    <p class="chips">
      <span class="chip added">+{}</span>
      <span class="chip removed">-{}</span>
      <span class="chip changed">~{}</span>
    </p>
    {list}
  </section>"#,
        escape_html(label),
        diff.added.len(),
        diff.removed.len(),
        diff.changed.len(),
    )
}

fn render_diff(diff: Option<&DiffResult>) -> String {
    let Some(diff) = diff else {
        return r#"<p class="muted">Sin baseline: no se calculó diff en esta corrida.</p>"#
            .to_string();
    };

    let notes = if diff.notes.is_empty() {
        String::new()
    } else {
        let items = diff
            .notes
            .iter()
            .map(|note| format!("<li>{}</li>", escape_html(note)))
            .collect::<String>();
        format!(r#"<ul class="notes">{items}</ul>"#)
    };
    let skipped = if diff.skipped.is_empty() {
        String::new()
    } else {
        let labels = diff
            .skipped
            .iter()
            .map(|module| escape_html(module_label(*module)))
            .collect::<Vec<_>>()
            .join(", ");
        format!(r#"<p class="muted">Categorías omitidas: {labels}</p>"#)
    };

    format!(
        r#"<p class="muted">Baseline: {} · {}</p>
    {notes}
    {skipped}
    <div class="diffgrid">
      {}
      {}
      {}
      {}
      {}
    </div>"#,
        escape_html(&diff.baseline_path),
        escape_html(&format_date(&diff.baseline_created_at)),
        render_category("Procesos", &diff.processes),
        render_category("Puertos", &diff.listening),
        render_category("Persistencia", &diff.persistence),
        render_category("Integridad", &diff.integrity),
        render_category("Superficie", &diff.surface),
    )
}

const REPORT_CSS: &str = r#"
:root {
  --bg: #0a0f0d; --panel: #0f1513; --border: #1d2a24; --track: #182420;
  --text: #d6e4dd; --muted: #6f857a; --accent: #3ddc97;
  --info: #7aa2f7; --baja: #9ece6a; --media: #f5b84d; --alta: #ff9d5c; --critica: #ff6b6b;
  --mono: "JetBrains Mono", "Cascadia Code", Consolas, "Courier New", monospace;
}
* { box-sizing: border-box; }
body {
  margin: 0; padding: 24px; background:
    radial-gradient(1200px 600px at 15% -10%, rgba(61, 220, 151, 0.08), transparent 60%), var(--bg);
  color: var(--text); font-family: var(--mono); font-size: 13px; line-height: 1.5;
}
.hero { max-width: 1100px; margin: 0 auto 20px; border-bottom: 1px solid var(--border); padding-bottom: 16px; }
.brand { font-size: 20px; font-weight: 700; letter-spacing: 0.06em; text-transform: lowercase; }
.prompt { color: var(--accent); }
.tag { font-size: 12px; font-weight: 400; color: var(--muted); letter-spacing: 0; }
.meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 8px 20px; margin: 16px 0 0; }
.meta div { min-width: 0; }
.meta dt { color: var(--muted); font-size: 10px; text-transform: uppercase; letter-spacing: 0.1em; }
.meta dd { margin: 2px 0 0; overflow-wrap: anywhere; }
main { max-width: 1100px; margin: 0 auto; display: grid; gap: 16px; }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; min-width: 0; }
.card h2 { margin: 0 0 14px; font-size: 12px; letter-spacing: 0.12em; text-transform: uppercase; color: var(--muted); }
h3 { font-size: 14px; margin: 0; }
.counters { display: flex; flex-wrap: wrap; gap: 10px; }
.counter { min-width: 92px; padding: 10px 12px; border: 1px solid var(--border); border-radius: 8px; background: #0b100e; }
.counter strong { display: block; font-size: 24px; line-height: 1.1; }
.counter span { color: var(--muted); font-size: 10px; text-transform: uppercase; letter-spacing: 0.08em; }
.counter.total { border-color: rgba(61, 220, 151, 0.4); }
.counter.sev-critica strong { color: var(--critica); }
.counter.sev-alta strong { color: var(--alta); }
.counter.sev-media strong { color: var(--media); }
.counter.sev-baja strong { color: var(--baja); }
.counter.sev-info strong { color: var(--info); }
.coverage { list-style: none; margin: 0; padding: 0; display: grid; gap: 10px; }
.cov { border-left: 2px solid var(--border); padding-left: 12px; }
.cov-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.cov-module { font-weight: 700; }
.details, .notes, .diff-list { margin: 6px 0 0; padding-left: 20px; color: var(--muted); overflow-wrap: anywhere; }
.chip { display: inline-block; padding: 1px 7px; border-radius: 999px; border: 1px solid var(--border); font-size: 10px; text-transform: uppercase; letter-spacing: 0.06em; }
.chip.complete { color: var(--accent); border-color: rgba(61, 220, 151, 0.5); }
.chip.partial { color: var(--media); border-color: rgba(245, 184, 77, 0.5); }
.chip.unavailable { color: var(--critica); border-color: rgba(255, 107, 107, 0.5); }
.chip.added { color: var(--accent); }
.chip.removed { color: var(--critica); }
.chip.changed { color: var(--media); }
.filters { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 14px; }
.filters label { display: grid; gap: 4px; color: var(--muted); font-size: 10px; text-transform: uppercase; letter-spacing: 0.08em; }
select, input {
  font-family: inherit; font-size: 12px; color: var(--text); background: #0a100e;
  border: 1px solid #24312b; border-radius: 6px; padding: 7px 9px; outline: none;
}
select:focus, input:focus { border-color: var(--accent); }
.findings { display: grid; gap: 10px; }
.finding { border: 1px solid var(--border); border-left: 3px solid var(--border); border-radius: 8px; padding: 12px; background: #0b100e; }
.finding.sev-critica { border-left-color: var(--critica); }
.finding.sev-alta { border-left-color: var(--alta); }
.finding.sev-media { border-left-color: var(--media); }
.finding.sev-baja { border-left-color: var(--baja); }
.finding.sev-info { border-left-color: var(--info); }
.finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.finding-head h3 { flex-basis: 100%; }
.sev { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em; }
.sev.critica { color: var(--critica); } .sev.alta { color: var(--alta); }
.sev.media { color: var(--media); } .sev.baja { color: var(--baja); } .sev.info { color: var(--info); }
.module { color: var(--muted); font-size: 11px; }
.signal { margin: 8px 0; }
.verify { margin: 8px 0 0; color: #b8c9c0; }
details { margin-top: 8px; }
summary { cursor: pointer; color: var(--muted); }
pre { margin: 8px 0 0; padding: 10px; background: #070b09; border: 1px solid var(--border); border-radius: 6px; overflow: auto; font-size: 12px; white-space: pre-wrap; overflow-wrap: anywhere; }
.diffgrid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }
.diffcat { border: 1px solid var(--border); border-radius: 8px; padding: 12px; }
.chips { display: flex; gap: 6px; margin: 8px 0; }
.muted { color: var(--muted); }
.hidden, .finding[hidden] { display: none; }
footer { max-width: 1100px; margin: 24px auto 0; color: var(--muted); font-size: 11px; border-top: 1px solid var(--border); padding-top: 12px; }
"#;

const FILTER_SCRIPT: &str = r#"
(function () {
  var severity = document.getElementById('filter-severity');
  var module = document.getElementById('filter-module');
  var text = document.getElementById('filter-text');
  var empty = document.getElementById('findings-empty');
  if (!severity || !module || !text) return;
  function apply() {
    var term = text.value.trim().toLowerCase();
    var visible = 0;
    document.querySelectorAll('.finding').forEach(function (card) {
      var show = (!severity.value || card.dataset.severity === severity.value)
        && (!module.value || card.dataset.module === module.value)
        && (!term || (card.dataset.text || '').indexOf(term) !== -1);
      card.hidden = !show;
      if (show) visible += 1;
    });
    if (empty) empty.classList.toggle('hidden', visible !== 0);
  }
  severity.addEventListener('change', apply);
  module.addEventListener('change', apply);
  text.addEventListener('input', apply);
})();
"#;

fn csp_content() -> String {
    format!(
        "default-src 'none'; style-src '{}'; script-src '{}'; base-uri 'none'; form-action 'none';",
        report_style_hash(),
        report_script_hash()
    )
}

/// Renderiza un `ScanReport` como documento HTML autocontenido y offline.
pub fn render_report_html(report: &ScanReport) -> String {
    let csp = csp_content();
    format!(
        r#"<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>SysPulse · Informe {}</title>
  <meta http-equiv="Content-Security-Policy" content="{csp}" />
  <style>{REPORT_CSS}</style>
</head>
<body>
  {}
  <main>
    <section class="card">
      <h2>Resumen</h2>
      {}
    </section>
    <section class="card">
      <h2>Cobertura</h2>
      {}
    </section>
    <section class="card">
      <h2>Hallazgos</h2>
      {}
    </section>
    <section class="card">
      <h2>Diff vs baseline</h2>
      {}
    </section>
  </main>
  <footer>Generado por SysPulse · {}</footer>
  <script>{FILTER_SCRIPT}</script>
</body>
</html>
"#,
        escape_html(&report.scan_id),
        render_header(report),
        render_counters(report),
        render_coverage(report),
        render_findings(report),
        render_diff(report.diff.as_ref()),
        escape_html(&format_date(&report.timestamp)),
    )
}
