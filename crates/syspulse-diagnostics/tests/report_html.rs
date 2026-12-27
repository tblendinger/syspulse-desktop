use std::collections::BTreeMap;

use serde_json::json;
use sha2::{Digest, Sha256};
use syspulse_diagnostics::report_html::render_report_html;
use syspulse_diagnostics::types::{
    CategoryDiff, ChangedItem, CoverageEntry, CoverageStatus, DiffResult, ElevationInfo, Finding,
    HostInfo, ModuleId, NormalizedProcess, Profile, ScanReport, Severity,
};

fn base_report() -> ScanReport {
    ScanReport {
        schema_version: 1,
        scan_id: "123e4567-e89b-12d3-a456-426614174000".to_string(),
        timestamp: "2026-12-27T00:00:00.000Z".to_string(),
        host: HostInfo {
            name: "PC-LAB".to_string(),
            user: "ana".to_string(),
            domain: None,
            platform: "win32".to_string(),
            release: "10.0.19045".to_string(),
        },
        profile: Profile::Full,
        elevation: ElevationInfo {
            requested: true,
            used: false,
            reason: Some("UAC rechazado".to_string()),
        },
        duration_ms: 65_000,
        coverage: vec![CoverageEntry {
            module: ModuleId::Processes,
            status: CoverageStatus::Partial,
            reason: Some("acceso denegado".to_string()),
            details: vec!["detalle uno".to_string()],
        }],
        findings: Vec::new(),
        diff: None,
    }
}

fn sample_finding() -> Finding {
    let mut evidence = BTreeMap::new();
    evidence.insert("ruta".to_string(), json!("C:\\Temp\\apk.exe"));
    evidence.insert("puerto".to_string(), json!(8080));
    Finding {
        id: "finding-1".to_string(),
        module: ModuleId::Persistence,
        severity: Severity::Critica,
        title: "Persistencia sospechosa".to_string(),
        evidence,
        triggered_signal: "Entrada sin firma".to_string(),
        verification_recommendation: "Revisar la entrada".to_string(),
    }
}

fn normalize_process(key: &str) -> NormalizedProcess {
    NormalizedProcess {
        key: key.to_string(),
        name: "demo.exe".to_string(),
        path: Some("C:\\demo.exe".to_string()),
        parent_name: None,
        command_hash: None,
    }
}

fn extract_between<'a>(html: &'a str, start: &str, end: &str) -> &'a str {
    let start_index = html.find(start).expect("inicio presente") + start.len();
    let end_index = html[start_index..].find(end).expect("fin presente") + start_index;
    &html[start_index..end_index]
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        output.push(TABLE[(b0 >> 2) as usize] as char);
        output.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            output.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }
    }
    output
}

fn sha256_base64(content: &str) -> String {
    format!(
        "sha256-{}",
        base64_encode(&Sha256::digest(content.as_bytes()))
    )
}

fn csp_content(html: &str) -> &str {
    let marker = "<meta http-equiv=\"Content-Security-Policy\" content=\"";
    let start = html.find(marker).expect("meta CSP presente") + marker.len();
    let end = html[start..].find("\" />").expect("cierre del meta") + start;
    &html[start..end]
}

#[test]
fn escapa_xss_en_todo_dato_dinamico() {
    let mut report = base_report();
    report.scan_id = "\"><script>alert(0)</script>".to_string();
    report.host.name = "<script>alert(1)</script>".to_string();
    report.host.user = "\" onclick=\"alert(2)".to_string();
    report.coverage[0].reason = Some("\" onclick=\"alert(8)".to_string());
    report.coverage[0].details = vec!["</ul><script>alert(7)</script>".to_string()];

    let mut evidence = BTreeMap::new();
    evidence.insert("ruta".to_string(), json!("<script>alert(5)</script>"));
    evidence.insert("nota".to_string(), json!("\" onclick=\"alert(6)"));
    report.findings.push(Finding {
        id: "f-1".to_string(),
        module: ModuleId::Persistence,
        severity: Severity::Alta,
        title: "<img src=x onerror=\"alert(3)\">".to_string(),
        evidence,
        triggered_signal: "\"><script>alert(4)</script>".to_string(),
        verification_recommendation: "<b>revisar</b> & 'cita'".to_string(),
    });

    let mut processes = CategoryDiff::default();
    processes
        .added
        .push(normalize_process("\"><script>alert(12)</script>"));
    processes.changed.push(ChangedItem {
        key: "\"><script>alert(13)</script>".to_string(),
        field: "\" onmouseover=\"alert(14)".to_string(),
        before: json!("<script>alert(15)</script>"),
        after: json!("\" onclick=\"alert(16)"),
        item: normalize_process("demo"),
    });
    report.diff = Some(DiffResult {
        baseline_path: "\"><script>alert(9)</script>".to_string(),
        baseline_created_at: "2026-12-26T00:00:00.000Z".to_string(),
        skipped: vec![ModuleId::Network],
        notes: vec!["<svg onload=alert(10)>".to_string()],
        processes,
        listening: CategoryDiff::default(),
        persistence: CategoryDiff::default(),
        integrity: CategoryDiff::default(),
        surface: CategoryDiff::default(),
    });

    let html = render_report_html(&report);

    let raw_payloads = [
        "<script>alert(0)</script>",
        "<script>alert(1)</script>",
        "\" onclick=\"alert(2)",
        "<img src=x onerror=\"alert(3)\">",
        "\"><script>alert(4)</script>",
        "<script>alert(5)</script>",
        "\" onclick=\"alert(6)",
        "</ul><script>alert(7)</script>",
        "\" onclick=\"alert(8)",
        "\"><script>alert(9)</script>",
        "<svg onload=alert(10)>",
        "\"><script>alert(12)</script>",
        "\"><script>alert(13)</script>",
        "\" onmouseover=\"alert(14)",
        "<script>alert(15)</script>",
        "\" onclick=\"alert(16)",
    ];
    for payload in raw_payloads {
        assert!(
            !html.contains(payload),
            "payload sin escapar en el HTML: {payload}"
        );
    }
    assert!(!html.contains("<script>alert"));
    assert!(!html.contains("onclick=\"alert"));
    assert!(!html.contains("onerror=\"alert"));

    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("&quot; onclick=&quot;alert(2)"));
    assert!(html.contains("&lt;img src=x onerror=&quot;alert(3)&quot;&gt;"));
    assert!(html.contains("&lt;b&gt;revisar&lt;/b&gt; &amp; &#39;cita&#39;"));
    assert!(html.contains("&lt;script&gt;alert(5)&lt;/script&gt;"));
    assert!(html.contains(r#"\&quot; onclick=\&quot;alert(6)"#));
    assert!(html.contains("&lt;svg onload=alert(10)&gt;"));
}

#[test]
fn meta_csp_estricta_y_hashes_coinciden_con_style_y_script() {
    let html = render_report_html(&base_report());
    let csp = csp_content(&html);

    assert!(csp.contains("default-src 'none';"));
    assert!(csp.contains("base-uri 'none';"));
    assert!(csp.contains("form-action 'none';"));
    assert!(!csp.contains("unsafe-inline"));
    assert!(!csp.contains("unsafe-eval"));
    assert!(!csp.contains("'self'"));
    assert!(!csp.contains("http:"));
    assert!(!csp.contains("https:"));

    assert!(!html.contains("unsafe-inline"));
    assert!(!html.contains("unsafe-eval"));
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));
    assert!(!html.contains("src=\"http"));
    assert!(!html.contains("href=\"http"));

    let style = extract_between(&html, "<style>", "</style>");
    let script = extract_between(&html, "<script>", "</script>");
    let style_hash = sha256_base64(style);
    let script_hash = sha256_base64(script);

    assert!(
        csp.contains(&format!("style-src '{style_hash}'")),
        "CSP sin el hash real del style: {csp}"
    );
    assert!(
        csp.contains(&format!("script-src '{script_hash}'")),
        "CSP sin el hash real del script: {csp}"
    );
    assert!(!style.is_empty());
    assert!(!script.is_empty());
}

#[test]
fn renderiza_reporte_sin_hallazgos_y_cobertura_parcial() {
    let html = render_report_html(&base_report());

    assert!(html.starts_with("<!doctype html>"));
    assert!(html.contains("<html lang=\"es\">"));
    assert!(html.contains("<p class=\"muted\">Sin hallazgos.</p>"));
    assert!(!html.contains("<article class=\"finding"));
    assert!(html.contains("Sin baseline: no se calculó diff en esta corrida."));
    assert!(html.contains("parcial"));
    assert!(html.contains("Procesos"));
    assert!(html.contains("acceso denegado"));
    assert!(html.contains("detalle uno"));
    assert!(html.contains("UAC no aplicado: UAC rechazado"));
    assert!(html.contains("1m 5s"));
    assert!(html.contains("27/12/2026, 00:00:00"));
    assert!(html.contains("<strong>0</strong><span>Total</span>"));
    assert!(html.contains("Generado por SysPulse"));
}

#[test]
fn renderiza_hallazgos_diff_y_cobertura_parcial() {
    let mut report = base_report();
    report.findings.push(sample_finding());
    report.coverage.push(CoverageEntry {
        module: ModuleId::Network,
        status: CoverageStatus::Unavailable,
        reason: None,
        details: Vec::new(),
    });

    let mut processes = CategoryDiff::default();
    for index in 0..9 {
        processes
            .added
            .push(normalize_process(&format!("proceso-{index}")));
    }
    processes.removed.push(normalize_process("proceso-viejo"));
    processes.changed.push(ChangedItem {
        key: "demo".to_string(),
        field: "commandHash".to_string(),
        before: json!("hash-a"),
        after: json!("hash-b"),
        item: normalize_process("demo"),
    });
    report.diff = Some(DiffResult {
        baseline_path: "C:\\datos\\baselines\\base.json".to_string(),
        baseline_created_at: "2026-12-26T00:00:00.000Z".to_string(),
        skipped: vec![ModuleId::Network],
        notes: vec!["nota de diff".to_string()],
        processes,
        listening: CategoryDiff::default(),
        persistence: CategoryDiff::default(),
        integrity: CategoryDiff::default(),
        surface: CategoryDiff::default(),
    });

    let html = render_report_html(&report);

    assert!(html.contains("Persistencia sospechosa"));
    assert!(html.contains("Entrada sin firma"));
    assert!(html.contains("Revisar la entrada"));
    assert!(html.contains(r#"C:\\Temp\\apk.exe"#));
    assert!(html.contains("Persistencia"));
    assert!(html.contains("Crítica"));
    assert!(html.contains("sin permisos"));
    assert!(html.contains("<strong>1</strong><span>Total</span>"));
    assert!(html.contains("Baseline: C:\\datos\\baselines\\base.json"));
    assert!(html.contains("nota de diff"));
    assert!(html.contains("Categorías omitidas: Red"));
    assert!(html.contains("+9"));
    assert!(html.contains("-1"));
    assert!(html.contains("~1"));
    assert!(html.contains("+ proceso-0"));
    assert!(html.contains("+ proceso-7"));
    assert!(!html.contains("+ proceso-8"));
    assert!(html.contains("- proceso-viejo"));
    assert!(html.contains("~ demo · commandHash: hash-a → hash-b"));
}
