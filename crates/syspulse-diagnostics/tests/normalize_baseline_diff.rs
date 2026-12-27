use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use tempfile::tempdir;

use syspulse_diagnostics::baseline::{
    BASELINE_SCHEMA_VERSION, BaselineError, create_baseline, load_baseline, migrate_baseline,
    save_baseline, validate_baseline,
};
use syspulse_diagnostics::diff::{
    compare_baseline, deep_equal, diff_integrity, diff_persistence, diff_processes, diff_surface,
};
use syspulse_diagnostics::normalize::{
    finding_id, hash_command, normalize_integrity_entries_with, normalize_persistence_entries,
    normalize_ports, normalize_processes_with, normalize_surface_entries,
};
use syspulse_diagnostics::paths::PathResolver;
use syspulse_diagnostics::profiles::profile_modules;
use syspulse_diagnostics::types::{
    Baseline, BaselineHost, ElevationInfo, HostInfo, IntegrityEntry, ListeningPort, ModuleId,
    NormalizedIntegrity, NormalizedPersistence, NormalizedPort, NormalizedProcess,
    PersistenceEntry, PersistenceType, PrivilegeLevel, ProcessInfo, Profile, Protocol, ScanReport,
    ScanResult, ScanSnapshot, SurfaceEntry,
};

fn process_info(
    pid: u32,
    name: &str,
    path: Option<&str>,
    command_line: Option<&str>,
    parent_name: Option<&str>,
) -> ProcessInfo {
    ProcessInfo {
        pid,
        parent_pid: 4,
        name: name.to_string(),
        path: path.map(str::to_string),
        command_line: command_line.map(str::to_string),
        parent_name: parent_name.map(str::to_string),
        cpu_seconds: None,
        working_set_bytes: None,
    }
}

fn normalized_process(
    key: &str,
    name: &str,
    path: Option<&str>,
    parent: Option<&str>,
    command_hash: Option<&str>,
) -> NormalizedProcess {
    NormalizedProcess {
        key: key.to_string(),
        name: name.to_string(),
        path: path.map(str::to_string),
        parent_name: parent.map(str::to_string),
        command_hash: command_hash.map(str::to_string),
    }
}

fn normalized_integrity(
    key: &str,
    path: &str,
    resolved_path: Option<&str>,
    sha256: Option<&str>,
) -> NormalizedIntegrity {
    NormalizedIntegrity {
        key: key.to_string(),
        path: path.to_string(),
        resolved_path: resolved_path.map(str::to_string),
        sha256: sha256.map(str::to_string),
        signature_status: Some("Valid".to_string()),
        signer: Some("CN=Test".to_string()),
        size: Some(10),
        modified_at: Some("2026-12-01T00:00:00.000Z".to_string()),
    }
}

fn integrity_entry(path: &str, sha256: Option<&str>) -> IntegrityEntry {
    IntegrityEntry {
        path: path.to_string(),
        resolved_path: None,
        sources: Vec::new(),
        exists: true,
        size: Some(10),
        modified_at: None,
        sha256: sha256.map(str::to_string),
        signature_status: None,
        signer: None,
        error: None,
    }
}

fn defender_entry(
    antivirus: Option<bool>,
    realtime: Option<bool>,
    signature_version: Option<&str>,
    signature_updated_at: Option<&str>,
) -> SurfaceEntry {
    SurfaceEntry::Defender {
        key: "defender".to_string(),
        antivirus_enabled: antivirus,
        real_time_protection_enabled: realtime,
        signature_version: signature_version.map(str::to_string),
        signature_updated_at: signature_updated_at.map(str::to_string),
    }
}

fn empty_snapshot() -> ScanSnapshot {
    ScanSnapshot {
        processes: Vec::new(),
        listening: Vec::new(),
        persistence: Vec::new(),
        integrity: Vec::new(),
        surface: Vec::new(),
    }
}

fn sample_baseline() -> Baseline {
    Baseline {
        schema_version: BASELINE_SCHEMA_VERSION,
        created_at: "2026-12-01T00:00:00.000Z".to_string(),
        host: BaselineHost {
            name: "TEST".to_string(),
            user: "tester".to_string(),
        },
        profile: Profile::Full,
        modules: ModuleId::ALL.to_vec(),
        privilege: PrivilegeLevel::Standard,
        processes: Vec::new(),
        listening: Vec::new(),
        persistence: Vec::new(),
        integrity: Vec::new(),
        surface: Vec::new(),
    }
}

fn sample_result(profile: Profile, elevated: bool) -> ScanResult {
    let mut snapshot = empty_snapshot();
    snapshot.processes.push(normalized_process(
        r"c:\apps\tool.exe",
        "Tool.exe",
        Some(r"C:\Apps\Tool.exe"),
        Some("explorer.exe"),
        Some("sha256:0123456789abcdef"),
    ));
    snapshot.listening.push(NormalizedPort {
        key: "tcp:0.0.0.0:445".to_string(),
        protocol: Protocol::Tcp,
        address: "0.0.0.0".to_string(),
        port: 445,
        process: Some("Tool.exe".to_string()),
    });
    snapshot.persistence.push(NormalizedPersistence {
        key: r"registry-run:hkcu\run:updater".to_string(),
        kind: PersistenceType::RegistryRun,
        location: r"HKCU\Run".to_string(),
        name: "Updater".to_string(),
        command_hash: Some("sha256:fedcba9876543210".to_string()),
        enabled: true,
    });
    snapshot.integrity.push(normalized_integrity(
        r"c:\apps\tool.exe",
        r"C:\Apps\Tool.exe",
        None,
        Some("abc123"),
    ));
    snapshot.surface.push(defender_entry(
        Some(true),
        Some(true),
        Some("1.0"),
        Some("2026-12-01T00:00:00.000Z"),
    ));

    ScanResult {
        report: ScanReport {
            schema_version: 1,
            scan_id: "scan-1".to_string(),
            timestamp: "2026-12-27T00:00:00.000Z".to_string(),
            host: HostInfo {
                name: "TEST".to_string(),
                user: "tester".to_string(),
                domain: Some("TEST".to_string()),
                platform: "win32".to_string(),
                release: "10.0.26100".to_string(),
            },
            profile,
            elevation: ElevationInfo {
                requested: elevated,
                used: elevated,
                reason: None,
            },
            duration_ms: 25,
            coverage: Vec::new(),
            findings: Vec::new(),
            diff: None,
        },
        snapshot,
    }
}

#[test]
fn hash_command_y_finding_id_tienen_formato_estable() {
    assert_eq!(hash_command(None), None);
    assert_eq!(hash_command(Some("")), None);

    let hashed = hash_command(Some("tool.exe --run")).expect("hash presente");
    assert!(hashed.starts_with("sha256:"));
    assert_eq!(hashed.len(), "sha256:".len() + 16);
    let hex = &hashed["sha256:".len()..];
    assert!(
        hex.chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
    );
    assert_eq!(hash_command(Some("tool.exe --run")), Some(hashed));
    assert_ne!(
        hash_command(Some("tool.exe --run")),
        hash_command(Some("tool.exe --other"))
    );

    let expected_hex = format!("{:x}", Sha1::digest(b"valor"));
    let expected = format!("prefijo-{}", &expected_hex[..8]);
    let generated = finding_id("prefijo", "valor");
    assert_eq!(generated, expected);
    assert_eq!(generated.len(), "prefijo-".len() + 8);
    assert_ne!(
        finding_id("prefijo", "valor"),
        finding_id("prefijo", "otro")
    );
}

#[test]
fn normalize_processes_agrupa_por_key_y_ordena_parents_y_commands() {
    let processes = vec![
        process_info(
            101,
            "Tool.exe",
            Some(r"C:\Apps\Tool.exe"),
            Some("tool --b"),
            Some("Zeta"),
        ),
        process_info(
            102,
            "Tool.exe",
            Some(r"c:\apps\tool.exe"),
            Some("tool --a"),
            Some("Alpha"),
        ),
        process_info(103, "Other.exe", None, None, None),
    ];
    let identity = |value: &str| value.to_string();
    let resolve: &PathResolver = &identity;

    let normalized = normalize_processes_with(&processes, resolve);
    assert_eq!(normalized.len(), 2);

    let tool = normalized
        .iter()
        .find(|item| item.name == "Tool.exe")
        .expect("proceso agrupado");
    assert_eq!(tool.key, r"c:\apps\tool.exe");
    assert_eq!(tool.parent_name.as_deref(), Some("Alpha, Zeta"));
    assert_eq!(tool.command_hash, hash_command(Some("tool --a\ntool --b")));

    let other = normalized
        .iter()
        .find(|item| item.name == "Other.exe")
        .expect("proceso sin ruta");
    assert_eq!(other.key, "other.exe");
    assert_eq!(other.path, None);
    assert_eq!(other.command_hash, None);
    assert!(normalized[0].key < normalized[1].key);
}

#[test]
fn normalize_deduplica_ports_persistence_y_surface_conservando_el_primero() {
    let ports = vec![
        ListeningPort {
            protocol: Protocol::Tcp,
            address: "0.0.0.0".to_string(),
            port: 80,
            pid: 1,
            process: Some("first.exe".to_string()),
        },
        ListeningPort {
            protocol: Protocol::Tcp,
            address: "0.0.0.0".to_string(),
            port: 80,
            pid: 2,
            process: Some("second.exe".to_string()),
        },
        ListeningPort {
            protocol: Protocol::Udp,
            address: "0.0.0.0".to_string(),
            port: 53,
            pid: 3,
            process: None,
        },
    ];
    let normalized_ports = normalize_ports(&ports);
    assert_eq!(normalized_ports.len(), 2);
    assert_eq!(normalized_ports[0].key, "tcp:0.0.0.0:80");
    assert_eq!(normalized_ports[0].process.as_deref(), Some("first.exe"));
    assert_eq!(normalized_ports[1].key, "udp:0.0.0.0:53");

    let persistence = vec![
        PersistenceEntry {
            kind: PersistenceType::RegistryRun,
            location: r"HKCU\Run".to_string(),
            name: "Updater".to_string(),
            command: Some("a.exe".to_string()),
            enabled: true,
        },
        PersistenceEntry {
            kind: PersistenceType::RegistryRun,
            location: r"hkcu\run".to_string(),
            name: "updater".to_string(),
            command: Some("b.exe".to_string()),
            enabled: false,
        },
        PersistenceEntry {
            kind: PersistenceType::Service,
            location: "service:spooler".to_string(),
            name: "Print Spooler".to_string(),
            command: None,
            enabled: true,
        },
    ];
    let normalized_persistence = normalize_persistence_entries(&persistence);
    assert_eq!(normalized_persistence.len(), 2);
    assert_eq!(
        normalized_persistence[0].key,
        r"registry-run:hkcu\run:updater"
    );
    assert_eq!(
        normalized_persistence[0].command_hash,
        hash_command(Some("a.exe"))
    );
    assert!(normalized_persistence[0].enabled);
    assert_eq!(
        normalized_persistence[1].key,
        "service:service:spooler:print spooler"
    );

    let surface = vec![
        defender_entry(
            Some(true),
            Some(true),
            Some("1.0"),
            Some("2026-12-01T00:00:00.000Z"),
        ),
        defender_entry(
            Some(false),
            Some(false),
            Some("2.0"),
            Some("2026-12-02T00:00:00.000Z"),
        ),
        SurfaceEntry::FirewallProfile {
            key: "firewall:domain".to_string(),
            name: "Domain".to_string(),
            enabled: true,
            default_inbound: None,
            default_outbound: None,
        },
    ];
    let normalized_surface = normalize_surface_entries(&surface);
    assert_eq!(normalized_surface.len(), 2);
    assert_eq!(normalized_surface[0].key(), "defender");
    assert_eq!(normalized_surface[1].key(), "firewall:domain");
    assert_eq!(
        normalized_surface[0],
        defender_entry(
            Some(true),
            Some(true),
            Some("1.0"),
            Some("2026-12-01T00:00:00.000Z"),
        )
    );
}

#[test]
fn normalize_integrity_trata_sha256_vacio_como_ausente_y_reemplaza() {
    let entries = vec![
        integrity_entry(r"C:\Apps\a.exe", Some("")),
        integrity_entry(r"c:\apps\A.EXE", Some("abc")),
        integrity_entry(r"C:\Apps\b.exe", Some("keep")),
        integrity_entry(r"C:\Apps\b.exe", Some("")),
        integrity_entry(r"C:\Apps\c.exe", None),
        integrity_entry(r"C:\Apps\c.exe", Some("new")),
    ];
    let identity = |value: &str| value.to_string();
    let resolve: &PathResolver = &identity;

    let normalized = normalize_integrity_entries_with(&entries, resolve);
    assert_eq!(normalized.len(), 3);
    assert_eq!(normalized[0].key, r"c:\apps\a.exe");
    assert_eq!(normalized[0].sha256.as_deref(), Some("abc"));
    assert_eq!(normalized[0].path, r"c:\apps\A.EXE");
    assert_eq!(normalized[1].key, r"c:\apps\b.exe");
    assert_eq!(normalized[1].sha256.as_deref(), Some("keep"));
    assert_eq!(normalized[2].key, r"c:\apps\c.exe");
    assert_eq!(normalized[2].sha256.as_deref(), Some("new"));
}

#[test]
fn baseline_create_usa_v2_y_perfil() {
    let full = create_baseline(&sample_result(Profile::Full, false));
    assert_eq!(full.schema_version, 2);
    assert_eq!(full.created_at, "2026-12-27T00:00:00.000Z");
    assert_eq!(full.host.name, "TEST");
    assert_eq!(full.host.user, "tester");
    assert_eq!(full.profile, Profile::Full);
    assert_eq!(full.modules, profile_modules(Profile::Full).to_vec());
    assert_eq!(full.privilege, PrivilegeLevel::Standard);
    assert_eq!(full.processes.len(), 1);
    assert_eq!(full.listening.len(), 1);
    assert_eq!(full.persistence.len(), 1);
    assert_eq!(full.integrity.len(), 1);
    assert_eq!(full.surface.len(), 1);

    let quick = create_baseline(&sample_result(Profile::Quick, true));
    assert_eq!(quick.profile, Profile::Quick);
    assert_eq!(quick.modules, profile_modules(Profile::Quick).to_vec());
    assert_eq!(quick.privilege, PrivilegeLevel::Elevated);
}

#[test]
fn baseline_migra_fixture_v1_a_v2() {
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/baseline-v1.json");
    let baseline = load_baseline(&fixture).expect("baseline v1 migrado");
    assert_eq!(baseline.schema_version, 2);
    assert_eq!(baseline.created_at, "2026-12-01T00:00:00.000Z");
    assert_eq!(baseline.host.name, "TEST");
    assert_eq!(baseline.host.user, "tester");
    assert_eq!(baseline.profile, Profile::Full);
    assert_eq!(
        baseline.modules,
        vec![
            ModuleId::Processes,
            ModuleId::Network,
            ModuleId::Persistence
        ]
    );
    assert_eq!(baseline.privilege, PrivilegeLevel::Standard);
    assert!(baseline.integrity.is_empty());
    assert!(baseline.surface.is_empty());

    let raw: Value =
        serde_json::from_str(&fs::read_to_string(&fixture).unwrap()).expect("json fixture");
    let migrated = migrate_baseline(&raw);
    assert_eq!(migrated["schemaVersion"], json!(2));
    assert_eq!(
        migrated["modules"],
        json!(["processes", "network", "persistence"])
    );
    assert_eq!(migrated["privilege"], json!("standard"));
    assert_eq!(migrated["integrity"], json!([]));
    assert_eq!(migrated["surface"], json!([]));

    let quick = migrate_baseline(&json!({
        "schemaVersion": 1,
        "createdAt": "2026-12-01T00:00:00.000Z",
        "host": { "name": "TEST", "user": "tester" },
        "profile": "quick",
        "processes": [],
        "listening": [],
        "persistence": []
    }));
    assert_eq!(quick["modules"], json!(["processes", "network"]));
}

#[test]
fn baseline_validate_rechaza_datos_invalidos() {
    assert_eq!(
        validate_baseline(&json!([])),
        vec!["el baseline debe ser un objeto".to_string()]
    );

    let errors = validate_baseline(&json!({
        "schemaVersion": 1,
        "createdAt": "no-es-fecha",
        "host": { "name": 1 },
        "profile": "inventado",
        "privilege": "admin",
        "modules": ["processes", "desconocido"],
        "processes": {},
        "listening": [],
        "persistence": [],
        "integrity": [{ "key": "x" }],
        "surface": [{ "kind": "defender" }]
    }));
    assert!(
        errors
            .iter()
            .any(|error| error == "schemaVersion debe ser 2")
    );
    assert!(
        errors
            .iter()
            .any(|error| error == "createdAt debe ser una fecha ISO válida")
    );
    assert!(
        errors
            .iter()
            .any(|error| error == "host.user debe ser string")
    );
    assert!(
        errors
            .iter()
            .any(|error| error == "profile debe ser quick o full")
    );
    assert!(
        errors
            .iter()
            .any(|error| error == "privilege debe ser standard o elevated")
    );
    assert!(
        errors
            .iter()
            .any(|error| error == "módulo inválido en modules: desconocido")
    );
    assert!(
        errors
            .iter()
            .any(|error| error == "processes debe ser un array")
    );
    assert!(
        errors
            .iter()
            .any(|error| error == "integrity[0] debe tener key y path")
    );
    assert!(
        errors
            .iter()
            .any(|error| error == "surface[0] debe tener key y kind")
    );
}

#[test]
fn baseline_save_y_load_en_directorio_temporal() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("baselines").join("test.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let baseline = create_baseline(&sample_result(Profile::Full, true));

    save_baseline(&path, &baseline).expect("guardar baseline");
    let text = fs::read_to_string(&path).expect("leer baseline");
    assert!(text.ends_with('\n'));
    assert!(text.contains("\"schemaVersion\": 2"));

    let loaded = load_baseline(&path).expect("cargar baseline");
    assert_eq!(loaded, baseline);

    let invalid_path = dir.path().join("invalid.json");
    fs::write(&invalid_path, r#"{"schemaVersion": 9}"#).unwrap();
    let error = load_baseline(&invalid_path).expect_err("baseline inválido");
    match error {
        BaselineError::Invalid { path, errors } => {
            assert!(path.contains("invalid.json"));
            assert!(errors.contains("schemaVersion debe ser 2"));
        }
        other => panic!("error inesperado: {other:?}"),
    }
}

#[test]
fn diff_compara_rutas_sin_importar_mayusculas() {
    let baseline_process = normalized_process(
        r"c:\windows\app.exe",
        "app.exe",
        Some(r"C:\Windows\App.exe"),
        Some("explorer.exe"),
        Some("h1"),
    );
    let current_process = normalized_process(
        r"c:\windows\app.exe",
        "app.exe",
        Some(r"c:\windows\app.exe"),
        Some("explorer.exe"),
        Some("h1"),
    );
    let process_diff = diff_processes(&[baseline_process], &[current_process]);
    assert!(process_diff.changed.is_empty());
    assert!(process_diff.added.is_empty());
    assert!(process_diff.removed.is_empty());

    let baseline_persistence = NormalizedPersistence {
        key: r"registry-run:hkcu\run:updater".to_string(),
        kind: PersistenceType::RegistryRun,
        location: r"HKCU\Run".to_string(),
        name: "Updater".to_string(),
        command_hash: Some("h".to_string()),
        enabled: true,
    };
    let current_persistence = NormalizedPersistence {
        location: r"hkcu\run".to_string(),
        ..baseline_persistence.clone()
    };
    let persistence_diff = diff_persistence(&[baseline_persistence], &[current_persistence]);
    assert!(persistence_diff.changed.is_empty());

    let baseline_integrity = normalized_integrity(
        r"c:\apps\app.exe",
        r"C:\Apps\App.exe",
        Some(r"C:\Apps\App.exe"),
        Some("abc"),
    );
    let current_integrity = normalized_integrity(
        r"c:\apps\app.exe",
        r"C:\Apps\App.exe",
        Some(r"c:\apps\app.exe"),
        Some("abc"),
    );
    let integrity_diff = diff_integrity(&[baseline_integrity], &[current_integrity]);
    assert!(integrity_diff.changed.is_empty());
}

#[test]
fn diff_empareja_homonimos_solo_cuando_es_uno_a_uno() {
    let baseline = vec![normalized_process(
        r"c:\old\app.exe",
        "app.exe",
        Some(r"C:\Old\app.exe"),
        None,
        Some("h"),
    )];
    let current = vec![normalized_process(
        r"c:\new\app.exe",
        "app.exe",
        Some(r"C:\New\app.exe"),
        None,
        Some("h"),
    )];
    let paired = diff_processes(&baseline, &current);
    assert!(paired.added.is_empty());
    assert!(paired.removed.is_empty());
    assert_eq!(paired.changed.len(), 1);
    assert_eq!(paired.changed[0].field, "path");
    assert_eq!(paired.changed[0].before, json!(r"C:\Old\app.exe"));
    assert_eq!(paired.changed[0].after, json!(r"C:\New\app.exe"));

    let two_current = vec![
        normalized_process(
            r"c:\new\one\app.exe",
            "app.exe",
            Some(r"C:\New\One\app.exe"),
            None,
            Some("h"),
        ),
        normalized_process(
            r"c:\new\two\app.exe",
            "app.exe",
            Some(r"C:\New\Two\app.exe"),
            None,
            Some("h"),
        ),
    ];
    let ambiguous = diff_processes(&baseline, &two_current);
    assert_eq!(ambiguous.added.len(), 2);
    assert_eq!(ambiguous.removed.len(), 1);
    assert!(ambiguous.changed.is_empty());
}

#[test]
fn diff_surface_es_independiente_del_orden_de_claves() {
    assert!(deep_equal(
        &json!({ "a": 1, "nested": { "x": true, "y": false } }),
        &json!({ "nested": { "y": false, "x": true }, "a": 1 })
    ));

    let baseline = vec![defender_entry(
        Some(true),
        Some(true),
        Some("1.0"),
        Some("2026-12-01T00:00:00.000Z"),
    )];
    let equal = vec![defender_entry(
        Some(true),
        Some(true),
        Some("1.0"),
        Some("2026-12-01T00:00:00.000Z"),
    )];
    let no_changes = diff_surface(&baseline, &equal);
    assert!(no_changes.added.is_empty());
    assert!(no_changes.removed.is_empty());
    assert!(no_changes.changed.is_empty());

    let changed = vec![defender_entry(
        Some(true),
        Some(false),
        Some("2.0"),
        Some("2026-12-02T00:00:00.000Z"),
    )];
    let result = diff_surface(&baseline, &changed);
    assert_eq!(result.changed.len(), 1);
    assert_eq!(result.changed[0].field, "attributes");
    assert!(result.changed[0].before.get("key").is_none());
    assert!(result.changed[0].after.get("key").is_none());
    assert_eq!(result.changed[0].after["signatureVersion"], json!("2.0"));
}

#[test]
fn diff_omite_removidos_si_baseline_elevado_y_actual_standard() {
    let mut baseline = sample_baseline();
    baseline.privilege = PrivilegeLevel::Elevated;
    baseline.processes = vec![normalized_process(
        r"c:\program files\app\app.exe",
        "app.exe",
        Some(r"C:\Program Files\App\app.exe"),
        None,
        None,
    )];
    baseline.integrity = vec![normalized_integrity(
        r"c:\program files\app\app.exe",
        r"C:\Program Files\App\app.exe",
        None,
        Some("abc"),
    )];
    let snapshot = empty_snapshot();

    let standard_diff = compare_baseline(
        &baseline,
        &snapshot,
        "baseline.json",
        Profile::Full,
        PrivilegeLevel::Standard,
    );
    assert!(standard_diff.processes.removed.is_empty());
    assert!(standard_diff.integrity.removed.is_empty());
    assert_eq!(
        standard_diff.notes,
        vec![
            "El baseline fue creado con elevación; 2 entradas no se pudieron verificar sin UAC y se omiten del diff."
                .to_string()
        ]
    );

    let elevated_diff = compare_baseline(
        &baseline,
        &snapshot,
        "baseline.json",
        Profile::Full,
        PrivilegeLevel::Elevated,
    );
    assert_eq!(elevated_diff.processes.removed.len(), 1);
    assert_eq!(elevated_diff.integrity.removed.len(), 1);
    assert!(elevated_diff.notes.is_empty());
}

#[test]
fn diff_marca_skipped_segun_interseccion_de_modulos() {
    let mut baseline = sample_baseline();
    baseline.persistence = vec![NormalizedPersistence {
        key: "service:service:spooler:print spooler".to_string(),
        kind: PersistenceType::Service,
        location: "service:spooler".to_string(),
        name: "Print Spooler".to_string(),
        command_hash: None,
        enabled: true,
    }];
    baseline.integrity = vec![normalized_integrity(
        r"c:\apps\a.exe",
        r"C:\Apps\a.exe",
        None,
        Some("abc"),
    )];
    let snapshot = empty_snapshot();

    let diff = compare_baseline(
        &baseline,
        &snapshot,
        r"C:\data\baseline.json",
        Profile::Quick,
        PrivilegeLevel::Standard,
    );
    assert_eq!(
        diff.skipped,
        vec![ModuleId::Persistence, ModuleId::Integrity]
    );
    assert!(diff.persistence.removed.is_empty());
    assert!(diff.integrity.removed.is_empty());
    assert_eq!(diff.baseline_path, r"C:\data\baseline.json");
    assert_eq!(diff.baseline_created_at, baseline.created_at);
}
