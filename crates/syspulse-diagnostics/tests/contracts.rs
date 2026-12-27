use std::collections::BTreeMap;

use serde_json::{Value, json};
use syspulse_diagnostics::coverage::{complete_coverage, partial_coverage, unavailable_coverage};
use syspulse_diagnostics::fsutil::{TempDirGuard, write_atomic};
use syspulse_diagnostics::profiles::{FULL_MODULES, QUICK_MODULES};
use syspulse_diagnostics::schema::{
    SchemaError, assert_scan_report, is_scan_report, severity_rank, validate_scan_report,
};
use syspulse_diagnostics::store_paths::{
    StorePathError, is_valid_baseline_name, is_valid_report_id, safe_decode_segment, safe_join,
};
use syspulse_diagnostics::types::{
    CoverageEntry, CoverageStatus, DiffResult, ElevationInfo, Finding, HostInfo, ModuleId,
    PersistenceEntry, PersistenceType, Profile, Protocol, ScanReport, Severity, SoftwareScope,
    SurfaceEntry,
};

fn valid_report() -> ScanReport {
    let mut evidence = BTreeMap::new();
    evidence.insert("port".to_string(), json!(3389));
    ScanReport {
        schema_version: 1,
        scan_id: "scan-1".to_string(),
        timestamp: "2026-12-14T00:00:00.000Z".to_string(),
        host: HostInfo {
            name: "TEST".to_string(),
            user: "tester".to_string(),
            domain: None,
            platform: "win32".to_string(),
            release: "10.0.26100".to_string(),
        },
        profile: Profile::Quick,
        elevation: ElevationInfo {
            requested: false,
            used: false,
            reason: None,
        },
        duration_ms: 5,
        coverage: vec![
            complete_coverage(ModuleId::Processes),
            partial_coverage(
                ModuleId::Integrity,
                "Archivos bloqueados",
                vec!["1 archivo".to_string()],
            ),
        ],
        findings: vec![Finding {
            id: "net-risky-port-1".to_string(),
            module: ModuleId::Surface,
            severity: Severity::Alta,
            title: "Puerto riesgoso".to_string(),
            evidence,
            triggered_signal: "RDP expuesto".to_string(),
            verification_recommendation: "Revisá el servicio".to_string(),
        }],
        diff: None,
    }
}

#[test]
fn contracts_serialize_scan_report_with_v1_shape() {
    let report = valid_report();
    let value = serde_json::to_value(&report).expect("serializa reporte");
    assert_eq!(value["schemaVersion"], 1);
    assert_eq!(value["scanId"], "scan-1");
    assert_eq!(value["durationMs"], 5);
    assert_eq!(value["profile"], "quick");
    assert_eq!(value["host"]["domain"], Value::Null);
    assert_eq!(value["elevation"]["reason"], Value::Null);
    assert_eq!(value["coverage"][0]["status"], "complete");
    assert_eq!(value["coverage"][0]["reason"], Value::Null);
    assert_eq!(value["findings"][0]["severity"], "alta");
    assert_eq!(value["findings"][0]["triggeredSignal"], "RDP expuesto");
    assert_eq!(
        value["findings"][0]["verificationRecommendation"],
        "Revisá el servicio"
    );
    assert_eq!(value["diff"], Value::Null);
    assert_eq!(validate_scan_report(&value), Vec::<String>::new());
    assert!(is_scan_report(&value));
    assert_scan_report(&value).expect("reporte válido");
}

#[test]
fn contracts_serialize_domain_enums_and_entries() {
    assert_eq!(
        serde_json::to_value(ModuleId::Surface).unwrap(),
        json!("surface")
    );
    assert_eq!(serde_json::to_value(Profile::Full).unwrap(), json!("full"));
    assert_eq!(serde_json::to_value(Protocol::Tcp).unwrap(), json!("tcp"));
    assert_eq!(
        serde_json::to_value(PersistenceType::ScheduledTask).unwrap(),
        json!("scheduled-task")
    );
    assert_eq!(
        serde_json::to_value(SoftwareScope::HklmWow6432).unwrap(),
        json!("HKLM-WOW6432")
    );
    assert_eq!(
        serde_json::to_value(CoverageStatus::Unavailable).unwrap(),
        json!("unavailable")
    );
    assert_eq!(
        serde_json::to_value(Severity::Critica).unwrap(),
        json!("critica")
    );

    let persistence = PersistenceEntry {
        kind: PersistenceType::RegistryRun,
        location: "HKCU".to_string(),
        name: "OneDrive".to_string(),
        command: None,
        enabled: true,
    };
    let value = serde_json::to_value(&persistence).unwrap();
    assert_eq!(value["type"], "registry-run");
    assert_eq!(value["command"], Value::Null);
    assert_eq!(value["enabled"], true);

    let rdp = SurfaceEntry::Rdp {
        key: "rdp".to_string(),
        enabled: true,
        f_deny_ts_connections: Some(0),
    };
    let value = serde_json::to_value(&rdp).unwrap();
    assert_eq!(value["kind"], "rdp");
    assert_eq!(value["key"], "rdp");
    assert_eq!(value["enabled"], true);
    assert_eq!(value["fDenyTSConnections"], 0);

    let software = SurfaceEntry::Software {
        key: "software:hklm:7-zip".to_string(),
        name: "7-Zip".to_string(),
        version: Some("24.0".to_string()),
        publisher: None,
        install_date: None,
        scope: SoftwareScope::Hklm,
    };
    let value = serde_json::to_value(&software).unwrap();
    assert_eq!(value["kind"], "software");
    assert_eq!(value["scope"], "HKLM");
    assert_eq!(value["installDate"], Value::Null);

    let firewall = SurfaceEntry::FirewallProfile {
        key: "firewall:domain".to_string(),
        name: "Domain".to_string(),
        enabled: true,
        default_inbound: Some("Block".to_string()),
        default_outbound: None,
    };
    let value = serde_json::to_value(&firewall).unwrap();
    assert_eq!(value["kind"], "firewall-profile");
    assert_eq!(value["defaultInbound"], "Block");
    assert_eq!(value["defaultOutbound"], Value::Null);
}

#[test]
fn contracts_serialize_diff_with_category_diffs() {
    let diff = DiffResult {
        baseline_path: "C:\\base\\b.json".to_string(),
        baseline_created_at: "2026-12-01T00:00:00.000Z".to_string(),
        skipped: vec![ModuleId::Integrity],
        notes: vec!["nota".to_string()],
        ..serde_json::from_value::<DiffResult>(json!({
            "baselinePath": "C:\\base\\b.json",
            "baselineCreatedAt": "2026-12-01T00:00:00.000Z",
            "skipped": ["integrity"],
            "notes": ["nota"],
            "processes": {"added": [], "removed": [], "changed": []},
            "listening": {"added": [], "removed": [], "changed": []},
            "persistence": {"added": [], "removed": [], "changed": []},
            "integrity": {"added": [], "removed": [], "changed": []},
            "surface": {"added": [], "removed": [], "changed": []}
        }))
        .expect("diff deserializa")
    };
    let value = serde_json::to_value(&diff).unwrap();
    assert_eq!(value["baselinePath"], "C:\\base\\b.json");
    assert_eq!(value["skipped"], json!(["integrity"]));
    assert_eq!(
        value["processes"],
        json!({"added": [], "removed": [], "changed": []})
    );
}

#[test]
fn contracts_profiles_and_coverage_helpers() {
    assert_eq!(
        QUICK_MODULES,
        &[ModuleId::Processes, ModuleId::Network, ModuleId::Surface]
    );
    assert_eq!(
        FULL_MODULES,
        &[
            ModuleId::Processes,
            ModuleId::Network,
            ModuleId::Persistence,
            ModuleId::Integrity,
            ModuleId::Surface,
        ]
    );

    let complete = complete_coverage(ModuleId::Network);
    assert_eq!(
        complete,
        CoverageEntry {
            module: ModuleId::Network,
            status: CoverageStatus::Complete,
            reason: None,
            details: Vec::new(),
        }
    );
    let partial = partial_coverage(ModuleId::Network, "Cancelado", vec!["detalle".into()]);
    assert_eq!(partial.status, CoverageStatus::Partial);
    assert_eq!(partial.reason.as_deref(), Some("Cancelado"));
    let unavailable = unavailable_coverage(ModuleId::Network, "Sin soporte", Vec::new());
    assert_eq!(unavailable.status, CoverageStatus::Unavailable);
}

#[test]
fn contracts_schema_rejects_each_invalid_field_with_spanish_messages() {
    assert_eq!(
        validate_scan_report(&json!("nope")),
        vec!["el reporte debe ser un objeto".to_string()]
    );

    type Mutation = (&'static str, Box<dyn Fn(&mut Value)>, &'static str);
    let mutations: Vec<Mutation> = vec![
        (
            "schemaVersion",
            Box::new(|report| report["schemaVersion"] = json!(2)),
            "schemaVersion debe ser 1",
        ),
        (
            "scanId",
            Box::new(|report| report["scanId"] = json!("")),
            "scanId debe ser un string no vacío",
        ),
        (
            "timestamp",
            Box::new(|report| report["timestamp"] = json!("nope")),
            "timestamp debe ser una fecha ISO válida",
        ),
        (
            "profile",
            Box::new(|report| report["profile"] = json!("turbo")),
            "profile debe ser quick o full",
        ),
        (
            "elevation",
            Box::new(|report| {
                report.as_object_mut().unwrap().remove("elevation");
            }),
            "elevation es obligatorio",
        ),
        (
            "elevation.requested",
            Box::new(|report| report["elevation"]["requested"] = json!("si")),
            "elevation.requested debe ser boolean",
        ),
        (
            "elevation.used",
            Box::new(|report| report["elevation"]["used"] = json!(1)),
            "elevation.used debe ser boolean",
        ),
        (
            "elevation.reason",
            Box::new(|report| report["elevation"]["reason"] = json!(5)),
            "elevation.reason debe ser string o null",
        ),
        (
            "durationMs",
            Box::new(|report| report["durationMs"] = json!(-1)),
            "durationMs debe ser un número >= 0",
        ),
        (
            "host",
            Box::new(|report| {
                report.as_object_mut().unwrap().remove("host");
            }),
            "host es obligatorio",
        ),
        (
            "host.name",
            Box::new(|report| report["host"]["name"] = json!(5)),
            "host.name debe ser string",
        ),
        (
            "coverage",
            Box::new(|report| report["coverage"] = json!("nope")),
            "coverage debe ser un array",
        ),
        (
            "coverage entry",
            Box::new(|report| report["coverage"].as_array_mut().unwrap().push(Value::Null)),
            "coverage[2] debe ser un objeto",
        ),
        (
            "coverage module",
            Box::new(|report| report["coverage"][0]["module"] = json!("nope")),
            "coverage[0].module inválido",
        ),
        (
            "coverage status",
            Box::new(|report| report["coverage"][0]["status"] = json!("nope")),
            "coverage[0].status inválido",
        ),
        (
            "coverage details",
            Box::new(|report| report["coverage"][0]["details"] = json!("nope")),
            "coverage[0].details debe ser array",
        ),
        (
            "findings",
            Box::new(|report| report["findings"] = json!("nope")),
            "findings debe ser un array",
        ),
        (
            "finding entry",
            Box::new(|report| report["findings"].as_array_mut().unwrap().push(Value::Null)),
            "findings[1] debe ser un objeto",
        ),
        (
            "finding id",
            Box::new(|report| report["findings"][0]["id"] = json!("")),
            "findings[0].id es obligatorio",
        ),
        (
            "finding module",
            Box::new(|report| report["findings"][0]["module"] = json!("nope")),
            "findings[0].module inválido",
        ),
        (
            "finding severity",
            Box::new(|report| report["findings"][0]["severity"] = json!("urgente")),
            "findings[0].severity inválida",
        ),
        (
            "finding title",
            Box::new(|report| report["findings"][0]["title"] = json!("")),
            "findings[0].title es obligatorio",
        ),
        (
            "finding triggeredSignal",
            Box::new(|report| report["findings"][0]["triggeredSignal"] = json!("")),
            "findings[0].triggeredSignal es obligatorio",
        ),
        (
            "finding recommendation",
            Box::new(|report| report["findings"][0]["verificationRecommendation"] = json!("")),
            "findings[0].verificationRecommendation es obligatorio",
        ),
        (
            "finding evidence",
            Box::new(|report| report["findings"][0]["evidence"] = json!("nope")),
            "findings[0].evidence debe ser objeto",
        ),
        (
            "diff",
            Box::new(|report| report["diff"] = json!("nope")),
            "diff debe ser null o un objeto",
        ),
        (
            "diff skipped",
            Box::new(|report| report["diff"] = json!({"skipped": "nope", "notes": []})),
            "diff.skipped debe ser un array",
        ),
        (
            "diff notes",
            Box::new(|report| report["diff"] = json!({"skipped": [], "notes": "nope"})),
            "diff.notes debe ser un array",
        ),
    ];

    for (label, mutate, expected) in mutations {
        let mut report = serde_json::to_value(valid_report()).unwrap();
        mutate(&mut report);
        let errors = validate_scan_report(&report);
        assert!(
            errors.iter().any(|error| error == expected),
            "{label}: {errors:?}"
        );
        assert!(!is_scan_report(&report));
        assert!(matches!(
            assert_scan_report(&report),
            Err(SchemaError::InvalidReport(_))
        ));
    }

    let mut with_diff = serde_json::to_value(valid_report()).unwrap();
    with_diff["diff"] = json!({"skipped": [], "notes": []});
    assert_eq!(validate_scan_report(&with_diff), Vec::<String>::new());
}

#[test]
fn contracts_severity_rank_matches_v1_order() {
    assert_eq!(severity_rank(Severity::Critica), 0);
    assert_eq!(severity_rank(Severity::Alta), 1);
    assert_eq!(severity_rank(Severity::Media), 2);
    assert_eq!(severity_rank(Severity::Baja), 3);
    assert_eq!(severity_rank(Severity::Info), 4);
}

#[test]
fn contracts_store_paths_validate_ids_names_and_containment() {
    assert!(is_valid_report_id("123e4567-e89b-12d3-a456-426614174000"));
    assert!(is_valid_report_id("123E4567-E89B-12D3-A456-426614174000"));
    assert!(!is_valid_report_id("123e4567-e89b-12d3-a456-42661417400"));
    assert!(!is_valid_report_id("123e4567e89b12d3a456426614174000"));
    assert!(!is_valid_report_id(
        "../123e4567-e89b-12d3-a456-426614174000"
    ));
    assert!(!is_valid_report_id("zzze4567-e89b-12d3-a456-426614174000"));

    assert!(is_valid_baseline_name("baseline"));
    assert!(is_valid_baseline_name("A.b_c-123"));
    assert!(is_valid_baseline_name(&"a".repeat(64)));
    assert!(!is_valid_baseline_name(&"a".repeat(65)));
    assert!(!is_valid_baseline_name(""));
    assert!(!is_valid_baseline_name(".hidden"));
    assert!(!is_valid_baseline_name("-start"));
    assert!(!is_valid_baseline_name("con/slash"));
    assert!(!is_valid_baseline_name("con\\slash"));
    assert!(!is_valid_baseline_name("con\0nul"));
    assert!(!is_valid_baseline_name("con space"));

    let base = std::env::temp_dir().join("syspulse-store-base");
    let base_text = base.to_string_lossy().into_owned();
    let joined = safe_join(&base_text, "report", ".json").expect("ruta contenida");
    assert_eq!(joined, base.join("report.json"));
    assert!(matches!(
        safe_join(&base_text, "../escape", ".json"),
        Err(StorePathError::OutsideBase)
    ));
    assert!(matches!(
        safe_join(&base_text, "..", "\\escape.json"),
        Err(StorePathError::OutsideBase)
    ));
    assert_eq!(safe_decode_segment("a%20b").as_deref(), Some("a b"));
    assert_eq!(safe_decode_segment("%C3%A9"), Some("é".to_string()));
    assert_eq!(safe_decode_segment("%ZZ"), None);
    assert_eq!(safe_decode_segment("%2"), None);
}

#[test]
fn contracts_fsutil_writes_atomically_and_cleans_temp_dirs() {
    let dir = tempfile::tempdir().expect("directorio temporal de test");
    let target = dir.path().join("nested").join("data.json");
    write_atomic(&target, b"primero").expect("escritura atómica");
    assert_eq!(std::fs::read(&target).unwrap(), b"primero");
    write_atomic(&target, b"segundo").expect("reemplazo atómico");
    assert_eq!(std::fs::read(&target).unwrap(), b"segundo");
    let leftovers: Vec<_> = std::fs::read_dir(target.parent().unwrap())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "no deben quedar temporales");

    let guard = TempDirGuard::create("syspulse-test-").expect("temp dir");
    let path = guard.path().to_path_buf();
    assert!(path.is_dir());
    drop(guard);
    assert!(!path.exists(), "el directorio temporal debe limpiarse");
}
