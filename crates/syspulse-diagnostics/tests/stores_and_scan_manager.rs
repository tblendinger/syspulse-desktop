use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::tempdir;

use syspulse_diagnostics::baseline::BASELINE_SCHEMA_VERSION;
use syspulse_diagnostics::baseline_store::{BaselineStore, BaselineStoreError};
use syspulse_diagnostics::report_store::{
    ReportStore, ReportStoreError, parse_max_reports, summarize_report,
};
use syspulse_diagnostics::runner::CancelReason;
use syspulse_diagnostics::scan_manager::{
    ScanExecutor, ScanManager, ScanManagerOptions, ScanTimeouts, SecurityJobStatus,
    StartJobRequest, StartJobResult,
};
use syspulse_diagnostics::types::{
    Baseline, BaselineHost, CoverageEntry, CoverageStatus, ElevationInfo, Finding, HostInfo,
    ModuleId, NormalizedProcess, PrivilegeLevel, Profile, ScanReport, ScanResult, ScanSnapshot,
    Severity,
};
use syspulse_diagnostics::util::{WarnCallback, noop_warn};

const REPORT_ID_1: &str = "11111111-1111-4111-8111-111111111111";
const REPORT_ID_2: &str = "22222222-2222-4222-8222-222222222222";
const REPORT_ID_3: &str = "33333333-3333-4333-8333-333333333333";
const REPORT_ID_4: &str = "44444444-4444-4444-8444-444444444444";

fn capture_warnings() -> (WarnCallback, Arc<Mutex<Vec<String>>>) {
    let messages = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&messages);
    let warn: WarnCallback = Arc::new(move |message: &str| {
        sink.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(message.to_string());
    });
    (warn, messages)
}

fn sample_report(scan_id: &str, timestamp: &str) -> ScanReport {
    ScanReport {
        schema_version: 1,
        scan_id: scan_id.to_string(),
        timestamp: timestamp.to_string(),
        host: HostInfo {
            name: "TEST".to_string(),
            user: "tester".to_string(),
            domain: Some("TEST".to_string()),
            platform: "win32".to_string(),
            release: "10.0.26100".to_string(),
        },
        profile: Profile::Quick,
        elevation: ElevationInfo {
            requested: false,
            used: false,
            reason: None,
        },
        duration_ms: 42,
        coverage: vec![CoverageEntry {
            module: ModuleId::Processes,
            status: CoverageStatus::Complete,
            reason: None,
            details: Vec::new(),
        }],
        findings: vec![Finding {
            id: "proc-sample".to_string(),
            module: ModuleId::Processes,
            severity: Severity::Alta,
            title: "Hallazgo de prueba".to_string(),
            evidence: BTreeMap::new(),
            triggered_signal: "señal".to_string(),
            verification_recommendation: "verificar".to_string(),
        }],
        diff: None,
    }
}

fn sample_snapshot() -> ScanSnapshot {
    ScanSnapshot {
        processes: vec![NormalizedProcess {
            key: r"c:\programdata\syspulse\app.exe".to_string(),
            name: "app.exe".to_string(),
            path: Some(r"C:\ProgramData\SysPulse\app.exe".to_string()),
            parent_name: Some("explorer.exe".to_string()),
            command_hash: None,
        }],
        listening: Vec::new(),
        persistence: Vec::new(),
        integrity: Vec::new(),
        surface: Vec::new(),
    }
}

fn sample_scan_result(scan_id: &str, timestamp: &str) -> ScanResult {
    ScanResult {
        report: sample_report(scan_id, timestamp),
        snapshot: sample_snapshot(),
    }
}

fn sample_baseline(created_at: &str) -> Baseline {
    Baseline {
        schema_version: BASELINE_SCHEMA_VERSION,
        created_at: created_at.to_string(),
        host: BaselineHost {
            name: "TEST".to_string(),
            user: "tester".to_string(),
        },
        profile: Profile::Quick,
        modules: vec![ModuleId::Processes, ModuleId::Network],
        privilege: PrivilegeLevel::Standard,
        processes: Vec::new(),
        listening: Vec::new(),
        persistence: Vec::new(),
        integrity: Vec::new(),
        surface: Vec::new(),
    }
}

fn wait_until<F: Fn() -> bool>(timeout: Duration, predicate: F) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if predicate() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[derive(Clone)]
struct Gate {
    inner: Arc<(Mutex<bool>, Condvar)>,
}

impl Gate {
    fn new() -> Self {
        Self {
            inner: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    fn open(&self) {
        let (lock, cvar) = &*self.inner;
        let mut opened = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        *opened = true;
        cvar.notify_all();
    }

    fn wait(&self) {
        let (lock, cvar) = &*self.inner;
        let mut opened = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        while !*opened {
            opened = cvar
                .wait(opened)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

fn store_pair(dir: &Path) -> (Arc<ReportStore>, Arc<BaselineStore>) {
    (
        Arc::new(ReportStore::with_max_reports(
            dir.join("reports"),
            Some(50),
            noop_warn(),
        )),
        Arc::new(BaselineStore::new(dir.join("baselines"), noop_warn())),
    )
}

#[test]
fn parse_max_reports_values_and_warnings() {
    let (warn, messages) = capture_warnings();

    assert_eq!(parse_max_reports(None, &warn), Some(100));
    assert_eq!(parse_max_reports(Some(""), &warn), Some(100));
    assert_eq!(parse_max_reports(Some("   "), &warn), Some(100));
    assert_eq!(parse_max_reports(Some("0"), &warn), None);
    assert_eq!(parse_max_reports(Some(" off "), &warn), None);
    assert_eq!(parse_max_reports(Some("NONE"), &warn), None);
    assert_eq!(parse_max_reports(Some("7"), &warn), Some(7));
    assert!(messages.lock().unwrap().is_empty());

    for invalid in ["abc", "-3", "1.5", "12x"] {
        assert_eq!(parse_max_reports(Some(invalid), &warn), Some(100));
    }
    let messages = messages.lock().unwrap();
    assert_eq!(messages.len(), 4);
    assert!(
        messages
            .iter()
            .all(|message| message.contains("SYSPULSE_MAX_REPORTS inválido; se usa 100"))
    );
}

#[test]
fn report_store_save_read_read_text_and_list() {
    let dir = tempdir().unwrap();
    let (warn, messages) = capture_warnings();
    let store = ReportStore::with_max_reports(dir.path(), Some(10), warn);

    let report1 = sample_report(REPORT_ID_1, "2026-01-01T00:00:00.000Z");
    let report2 = sample_report(REPORT_ID_2, "2026-01-02T00:00:00.000Z");
    let summary1 = store.save(&report1).unwrap();
    let summary2 = store.save(&report2).unwrap();

    assert_eq!(summary1.id, REPORT_ID_1);
    assert_eq!(summary1.host, "TEST");
    assert_eq!(summary1.user, "tester");
    assert_eq!(summary1.duration_ms, 42);
    assert_eq!(summary1.findings, 1);
    assert_eq!(summary1.by_severity.critica, 0);
    assert_eq!(summary1.by_severity.alta, 1);
    assert_eq!(summary1.by_severity.media, 0);
    assert_eq!(summary1.by_severity.baja, 0);
    assert_eq!(summary1.by_severity.info, 0);
    assert_eq!(summary1.coverage.len(), 1);
    assert_eq!(summary1.coverage[0].module, ModuleId::Processes);
    assert_eq!(summary1.coverage[0].status, CoverageStatus::Complete);
    assert!(!summary1.has_diff);
    assert_eq!(summary2.id, REPORT_ID_2);

    let report_path = dir.path().join(format!("{REPORT_ID_1}.json"));
    let meta_path = dir.path().join(format!("{REPORT_ID_1}.meta.json"));
    assert!(report_path.is_file());
    assert!(meta_path.is_file());

    let raw_report = fs::read_to_string(&report_path).unwrap();
    assert!(raw_report.starts_with("{\n  "));
    assert!(raw_report.ends_with('\n'));
    let parsed_report: ScanReport = serde_json::from_str(&raw_report).unwrap();
    assert_eq!(parsed_report, report1);

    let raw_meta = fs::read_to_string(&meta_path).unwrap();
    assert!(raw_meta.starts_with("{\n  "));
    assert!(raw_meta.ends_with('\n'));
    let meta: serde_json::Value = serde_json::from_str(&raw_meta).unwrap();
    let by_severity = meta["bySeverity"].as_object().unwrap();
    assert_eq!(by_severity.len(), 5);
    assert_eq!(meta["bySeverity"]["critica"], 0);
    assert_eq!(meta["bySeverity"]["alta"], 1);
    assert_eq!(meta["bySeverity"]["media"], 0);
    assert_eq!(meta["bySeverity"]["baja"], 0);
    assert_eq!(meta["bySeverity"]["info"], 0);
    assert_eq!(meta["hasDiff"], false);

    assert_eq!(store.read(REPORT_ID_1).unwrap(), report1);
    assert_eq!(store.read_text(REPORT_ID_1).unwrap(), raw_report);

    let listed = store.list(10).unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|summary| summary.id.as_str())
            .collect::<Vec<_>>(),
        vec![REPORT_ID_2, REPORT_ID_1]
    );
    assert_eq!(store.list(0).unwrap().len(), 1);
    assert_eq!(store.list(0).unwrap()[0].id, REPORT_ID_2);
    assert!(messages.lock().unwrap().is_empty());
}

#[test]
fn report_store_list_clamps_limits() {
    let dir = tempdir().unwrap();
    let store = ReportStore::with_max_reports(dir.path(), None, noop_warn());
    for index in 0..105u32 {
        let id = format!("{index:08x}-1111-4111-8111-111111111111");
        let timestamp = format!("2026-01-01T00:{:02}:{:02}.000Z", index / 60, index % 60);
        let summary = summarize_report(&sample_report(&id, &timestamp));
        let text = serde_json::to_string(&summary).unwrap();
        fs::write(dir.path().join(format!("{index:03}.meta.json")), text).unwrap();
    }

    let expected_latest = format!("{:08x}-1111-4111-8111-111111111111", 104u32);
    let minimum = store.list(0).unwrap();
    assert_eq!(minimum.len(), 1);
    assert_eq!(minimum[0].id, expected_latest);

    let capped = store.list(1000).unwrap();
    assert_eq!(capped.len(), 100);
    assert_eq!(capped[0].id, expected_latest);
    let expected_oldest_kept = format!("{:08x}-1111-4111-8111-111111111111", 5u32);
    assert_eq!(capped[99].id, expected_oldest_kept);
}

#[test]
fn report_store_rejects_invalid_ids_and_path_traversal() {
    let dir = tempdir().unwrap();
    let store = ReportStore::with_max_reports(dir.path(), Some(10), noop_warn());
    let invalid_ids = [
        "not-a-uuid",
        "../11111111-1111-4111-8111-111111111111",
        r"..\11111111-1111-4111-8111-111111111111",
        r"C:\Windows\win.ini",
        "/etc/passwd",
        "11111111111141118111111111111111",
    ];

    for id in invalid_ids {
        let read_error = store.read(id).unwrap_err();
        assert!(
            matches!(read_error, ReportStoreError::InvalidId),
            "read({id}) devolvió {read_error:?}"
        );
        assert_eq!(read_error.to_string(), "ID de reporte inválido");
        let text_error = store.read_text(id).unwrap_err();
        assert!(
            matches!(text_error, ReportStoreError::InvalidId),
            "read_text({id}) devolvió {text_error:?}"
        );
        assert_eq!(text_error.to_string(), "ID de reporte inválido");
    }

    let invalid_report = sample_report("../escape", "2026-01-01T00:00:00.000Z");
    assert!(matches!(
        store.save(&invalid_report).unwrap_err(),
        ReportStoreError::InvalidId
    ));
    assert!(!dir.path().parent().unwrap().join("escape.json").exists());
}

#[test]
fn report_store_list_ignores_corrupt_metadata_with_warnings() {
    let dir = tempdir().unwrap();
    let (warn, messages) = capture_warnings();
    let store = ReportStore::with_max_reports(dir.path(), Some(10), warn);
    store
        .save(&sample_report(REPORT_ID_1, "2026-01-01T00:00:00.000Z"))
        .unwrap();

    fs::write(dir.path().join("corrupt.meta.json"), "{ no es json").unwrap();
    fs::write(
        dir.path().join("bad-id.meta.json"),
        r#"{"id":"../escape","timestamp":"2026-01-01T00:00:00.000Z"}"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("incomplete.meta.json"),
        r#"{"id":"55555555-5555-4555-8555-555555555555"}"#,
    )
    .unwrap();
    fs::write(dir.path().join("ignored.txt"), "texto").unwrap();

    let listed = store.list(10).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, REPORT_ID_1);

    let messages = messages.lock().unwrap();
    assert!(
        messages
            .iter()
            .any(|message| message.contains("No se pudo leer el metadata")),
        "warnings: {messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|message| message.contains("Metadata de reporte ignorada: id inválido")),
        "warnings: {messages:?}"
    );
}

#[test]
fn report_store_last_summary_cache_update_and_prune_recalculation() {
    let dir = tempdir().unwrap();
    let store = ReportStore::with_max_reports(dir.path(), None, noop_warn());
    assert_eq!(store.last_summary().unwrap(), None);

    store
        .save(&sample_report(REPORT_ID_1, "2026-01-01T00:00:00.000Z"))
        .unwrap();
    assert_eq!(
        store.last_summary().unwrap().map(|summary| summary.id),
        Some(REPORT_ID_1.to_string())
    );

    // Si la caché ya está cargada, no vuelve a leer el disco.
    fs::remove_file(dir.path().join(format!("{REPORT_ID_1}.meta.json"))).unwrap();
    assert_eq!(
        store.last_summary().unwrap().map(|summary| summary.id),
        Some(REPORT_ID_1.to_string())
    );

    store
        .save(&sample_report(REPORT_ID_2, "2026-01-02T00:00:00.000Z"))
        .unwrap();
    assert_eq!(
        store.last_summary().unwrap().map(|summary| summary.id),
        Some(REPORT_ID_2.to_string())
    );

    store
        .save(&sample_report(REPORT_ID_3, "2025-12-31T00:00:00.000Z"))
        .unwrap();
    assert_eq!(
        store.last_summary().unwrap().map(|summary| summary.id),
        Some(REPORT_ID_2.to_string())
    );

    let dir_prune = tempdir().unwrap();
    let live = ReportStore::with_max_reports(dir_prune.path(), Some(2), noop_warn());
    let other = ReportStore::with_max_reports(dir_prune.path(), None, noop_warn());
    let id_cached = "aaaaaaaa-1111-4111-8111-111111111111";
    let id_newer_1 = "bbbbbbbb-1111-4111-8111-111111111111";
    let id_newer_2 = "cccccccc-1111-4111-8111-111111111111";
    let id_older = "dddddddd-1111-4111-8111-111111111111";

    live.save(&sample_report(id_cached, "2026-01-05T00:00:00.000Z"))
        .unwrap();
    assert_eq!(
        live.last_summary().unwrap().map(|summary| summary.id),
        Some(id_cached.to_string())
    );

    // Otro store escribe reportes más nuevos sin tocar la caché del primero.
    other
        .save(&sample_report(id_newer_1, "2026-01-06T00:00:00.000Z"))
        .unwrap();
    other
        .save(&sample_report(id_newer_2, "2026-01-07T00:00:00.000Z"))
        .unwrap();

    // El reporte guardado es más viejo que el cacheado: la caché sigue siendo
    // el cacheado, pero la poda lo elimina y debe recalcularse al más nuevo.
    live.save(&sample_report(id_older, "2026-01-04T00:00:00.000Z"))
        .unwrap();
    assert!(
        !dir_prune
            .path()
            .join(format!("{id_cached}.meta.json"))
            .exists()
    );
    assert!(
        !dir_prune
            .path()
            .join(format!("{id_older}.meta.json"))
            .exists()
    );
    assert!(
        dir_prune
            .path()
            .join(format!("{id_newer_1}.meta.json"))
            .exists()
    );
    assert!(
        dir_prune
            .path()
            .join(format!("{id_newer_2}.meta.json"))
            .exists()
    );
    assert_eq!(
        live.last_summary().unwrap().map(|summary| summary.id),
        Some(id_newer_2.to_string())
    );
}

#[test]
fn report_store_prunes_oldest_json_and_meta() {
    let dir = tempdir().unwrap();
    let (warn, messages) = capture_warnings();
    let store = ReportStore::with_max_reports(dir.path(), Some(2), warn);

    store
        .save(&sample_report(REPORT_ID_1, "2026-01-01T00:00:00.000Z"))
        .unwrap();
    store
        .save(&sample_report(REPORT_ID_2, "2026-01-02T00:00:00.000Z"))
        .unwrap();
    store
        .save(&sample_report(REPORT_ID_3, "2026-01-03T00:00:00.000Z"))
        .unwrap();

    for extension in [".json", ".meta.json"] {
        assert!(
            !dir.path()
                .join(format!("{REPORT_ID_1}{extension}"))
                .exists()
        );
        assert!(
            dir.path()
                .join(format!("{REPORT_ID_2}{extension}"))
                .exists()
        );
        assert!(
            dir.path()
                .join(format!("{REPORT_ID_3}{extension}"))
                .exists()
        );
    }

    let listed = store.list(10).unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|summary| summary.id.as_str())
            .collect::<Vec<_>>(),
        vec![REPORT_ID_3, REPORT_ID_2]
    );
    assert!(messages.lock().unwrap().is_empty());
}

#[test]
fn baseline_store_path_for_rejects_invalid_names() {
    let dir = tempdir().unwrap();
    let store = BaselineStore::new(dir.path(), noop_warn());
    let long_name = "a".repeat(65);
    let invalid_names = [
        "",
        ".",
        "..",
        "../escape",
        r"..\escape",
        "a/b",
        r"a\b",
        ".hidden",
        "-dash",
        "with space",
        "nul\0byte",
        long_name.as_str(),
    ];

    for name in invalid_names {
        let error = store.path_for(name).unwrap_err();
        assert!(
            matches!(error, BaselineStoreError::InvalidName),
            "path_for({name:?}) devolvió {error:?}"
        );
        assert_eq!(error.to_string(), "Nombre de baseline inválido");
        assert!(matches!(
            store.exists(name).unwrap_err(),
            BaselineStoreError::InvalidName
        ));
    }

    let path = store.path_for("valid-name.v1_ok").unwrap();
    assert_eq!(
        path.file_name().and_then(|name| name.to_str()),
        Some("valid-name.v1_ok.json")
    );
    assert!(path.starts_with(dir.path()));
}

#[test]
fn baseline_store_exists_read_save_and_list_order() {
    let dir = tempdir().unwrap();
    let base_dir = dir.path().join("baselines");
    let store = BaselineStore::new(&base_dir, noop_warn());

    assert!(!store.exists("missing").unwrap());
    assert!(store.list().unwrap().is_empty());

    let alpha = sample_baseline("2026-01-01T00:00:00.000Z");
    let gamma = sample_baseline("2026-01-02T00:00:00.000Z");
    let beta = sample_baseline("2026-01-03T00:00:00.000Z");
    store.save("alpha", &alpha).unwrap();
    store.save("gamma", &gamma).unwrap();
    store.save("beta", &beta).unwrap();

    assert!(store.exists("alpha").unwrap());
    assert_eq!(store.read("alpha").unwrap(), alpha);

    let listed = store.list().unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|summary| summary.name.as_str())
            .collect::<Vec<_>>(),
        vec!["beta", "gamma", "alpha"]
    );
    assert_eq!(listed[0].created_at, "2026-01-03T00:00:00.000Z");
    assert_eq!(listed[0].host.name, "TEST");
    assert_eq!(listed[0].profile, Profile::Quick);
    assert_eq!(
        listed[0].modules,
        vec![ModuleId::Processes, ModuleId::Network]
    );
    assert_eq!(listed[0].privilege, PrivilegeLevel::Standard);
}

#[test]
fn baseline_store_list_omits_corrupt_with_warnings() {
    let dir = tempdir().unwrap();
    let (warn, messages) = capture_warnings();
    let store = BaselineStore::new(dir.path(), warn);
    store
        .save("good", &sample_baseline("2026-01-01T00:00:00.000Z"))
        .unwrap();

    fs::write(dir.path().join("broken.json"), "{ no es json").unwrap();
    fs::write(dir.path().join("invalid.json"), "{}").unwrap();
    fs::write(dir.path().join("ignore.txt"), "texto").unwrap();
    fs::write(dir.path().join("bad name.json"), "{}").unwrap();

    let listed = store.list().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "good");

    let messages = messages.lock().unwrap();
    assert_eq!(messages.len(), 2);
    assert!(
        messages
            .iter()
            .all(|message| message.contains("Baseline inválido")),
        "warnings: {messages:?}"
    );
}

#[test]
fn scan_manager_single_flight_busy_with_running_id() {
    let dir = tempdir().unwrap();
    let (reports, baselines) = store_pair(dir.path());
    let executions = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(AtomicBool::new(false));
    let gate = Gate::new();

    let execute_count = Arc::clone(&executions);
    let execute_started = Arc::clone(&started);
    let execute_gate = gate.clone();
    let execute: ScanExecutor = Arc::new(move |_request| {
        execute_count.fetch_add(1, Ordering::SeqCst);
        execute_started.store(true, Ordering::SeqCst);
        execute_gate.wait();
        Ok(sample_scan_result(REPORT_ID_1, "2026-12-27T00:00:00.000Z"))
    });
    let manager = ScanManager::new(
        Arc::clone(&reports),
        Arc::clone(&baselines),
        ScanManagerOptions::new(execute).with_warn(noop_warn()),
    );

    let accepted = manager
        .start(StartJobRequest::scan(Profile::Quick))
        .unwrap();
    let StartJobResult::Accepted(first_job) = accepted else {
        panic!("el primer start debía aceptarse: {accepted:?}");
    };
    assert!(wait_until(Duration::from_secs(2), || {
        started.load(Ordering::SeqCst)
    }));

    let second = manager.start(StartJobRequest::scan(Profile::Full)).unwrap();
    match second {
        StartJobResult::Busy { running_id } => assert_eq!(running_id, first_job.id),
        other => panic!("el segundo start debía devolver busy: {other:?}"),
    }
    let status = manager.get_status();
    assert!(status.running);
    assert_eq!(status.job.unwrap().id, first_job.id);
    assert_eq!(executions.load(Ordering::SeqCst), 1);

    gate.open();
    assert!(wait_until(Duration::from_secs(2), || {
        !manager.get_status().running
    }));
    let status = manager.get_status();
    let job = status.job.unwrap();
    assert_eq!(job.status, SecurityJobStatus::Completed);
    assert_eq!(job.report_id.as_deref(), Some(REPORT_ID_1));
    assert_eq!(executions.load(Ordering::SeqCst), 1);
    assert_eq!(reports.list(10).unwrap().len(), 1);
}

#[test]
fn scan_manager_baseline_exists_before_executor() {
    let dir = tempdir().unwrap();
    let (reports, baselines) = store_pair(dir.path());
    baselines
        .save("existing", &sample_baseline("2026-01-01T00:00:00.000Z"))
        .unwrap();

    let executions = Arc::new(AtomicUsize::new(0));
    let execute_count = Arc::clone(&executions);
    let execute: ScanExecutor = Arc::new(move |_request| {
        execute_count.fetch_add(1, Ordering::SeqCst);
        Ok(sample_scan_result(REPORT_ID_1, "2026-12-27T00:00:00.000Z"))
    });
    let manager = ScanManager::new(
        Arc::clone(&reports),
        Arc::clone(&baselines),
        ScanManagerOptions::new(execute).with_warn(noop_warn()),
    );

    let rejected = manager
        .start(StartJobRequest::baseline(Profile::Quick, "existing"))
        .unwrap();
    assert_eq!(
        rejected,
        StartJobResult::BaselineExists {
            name: "existing".to_string()
        }
    );
    assert_eq!(executions.load(Ordering::SeqCst), 0);
    let status = manager.get_status();
    assert!(!status.running);
    assert!(status.job.is_none());

    let mut overwrite = StartJobRequest::baseline(Profile::Quick, "existing");
    overwrite.overwrite = true;
    let accepted = manager.start(overwrite).unwrap();
    assert!(accepted.is_accepted());
    assert!(wait_until(Duration::from_secs(2), || {
        !manager.get_status().running
    }));
    assert_eq!(executions.load(Ordering::SeqCst), 1);
    let status = manager.get_status();
    assert_eq!(status.job.unwrap().status, SecurityJobStatus::Completed);
    let overwritten = baselines.read("existing").unwrap();
    assert_eq!(overwritten.created_at, "2026-12-27T00:00:00.000Z");
}

#[test]
fn scan_manager_cancel_lifecycle_is_idempotent_and_skips_persistence() {
    let dir = tempdir().unwrap();
    let (reports, baselines) = store_pair(dir.path());
    let started = Arc::new(AtomicBool::new(false));
    let reason_slot = Arc::new(Mutex::new(None::<CancelReason>));
    let release = Gate::new();

    let execute_started = Arc::clone(&started);
    let execute_reason = Arc::clone(&reason_slot);
    let execute_release = release.clone();
    let execute: ScanExecutor = Arc::new(move |request| {
        execute_started.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !request.cancel.is_cancelled() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        if !request.cancel.is_cancelled() {
            return Err("no se recibió la cancelación".to_string());
        }
        *execute_reason
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = request.cancel.reason();
        execute_release.wait();
        Ok(sample_scan_result(REPORT_ID_3, "2026-12-27T00:00:00.000Z"))
    });
    let manager = ScanManager::new(
        Arc::clone(&reports),
        Arc::clone(&baselines),
        ScanManagerOptions::new(execute).with_warn(noop_warn()),
    );

    let accepted = manager
        .start(StartJobRequest::baseline(Profile::Quick, "cancel-test"))
        .unwrap();
    let StartJobResult::Accepted(job) = accepted else {
        panic!("el start debía aceptarse: {accepted:?}");
    };
    assert!(wait_until(Duration::from_secs(2), || {
        started.load(Ordering::SeqCst)
    }));

    let cancelling = manager.cancel().expect("job activo cancelable");
    assert_eq!(cancelling.status, SecurityJobStatus::Cancelling);
    assert_eq!(
        cancelling.error.as_deref(),
        Some("Cancelación solicitada por el usuario")
    );

    let repeated = manager.cancel().expect("cancel idempotente");
    assert_eq!(repeated.id, job.id);
    assert_eq!(repeated.status, SecurityJobStatus::Cancelling);
    assert_eq!(
        repeated.error.as_deref(),
        Some("Cancelación solicitada por el usuario")
    );

    let status = manager.get_status();
    assert!(status.running);
    let active = status.job.unwrap();
    assert_eq!(active.status, SecurityJobStatus::Cancelling);
    assert!(active.finished_at.is_none());

    release.open();
    assert!(wait_until(Duration::from_secs(2), || {
        !manager.get_status().running
    }));
    let final_status = manager.get_status();
    assert!(!final_status.running);
    let final_job = final_status.job.unwrap();
    assert_eq!(final_job.status, SecurityJobStatus::Cancelled);
    assert_eq!(final_job.error.as_deref(), Some("Cancelado por el usuario"));
    assert!(final_job.report_id.is_none());
    assert!(final_job.finished_at.is_some());
    assert_eq!(*reason_slot.lock().unwrap(), Some(CancelReason::User));
    assert!(!baselines.exists("cancel-test").unwrap());
    assert!(reports.list(10).unwrap().is_empty());
    assert!(manager.cancel().is_none());
}

#[test]
fn scan_manager_timeout_aborts_with_formatted_reason() {
    let dir = tempdir().unwrap();
    let (reports, baselines) = store_pair(dir.path());
    let (warn, messages) = capture_warnings();
    let started = Arc::new(AtomicBool::new(false));
    let reason_slot = Arc::new(Mutex::new(None::<CancelReason>));

    let execute_started = Arc::clone(&started);
    let execute_reason = Arc::clone(&reason_slot);
    let execute: ScanExecutor = Arc::new(move |request| {
        execute_started.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !request.cancel.is_cancelled() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(2));
        }
        *execute_reason
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = request.cancel.reason();
        Err("abortado".to_string())
    });
    let manager = ScanManager::new(
        Arc::clone(&reports),
        Arc::clone(&baselines),
        ScanManagerOptions::new(execute)
            .with_timeouts(ScanTimeouts {
                quick_ms: 50,
                full_ms: 5_000,
            })
            .with_warn(warn),
    );

    let accepted = manager
        .start(StartJobRequest::scan(Profile::Quick))
        .unwrap();
    assert!(accepted.is_accepted());
    assert!(wait_until(Duration::from_secs(2), || {
        started.load(Ordering::SeqCst)
    }));
    assert!(wait_until(Duration::from_secs(2), || {
        !manager.get_status().running
    }));

    let status = manager.get_status();
    let job = status.job.unwrap();
    assert_eq!(job.status, SecurityJobStatus::Failed);
    assert_eq!(
        job.error.as_deref(),
        Some("Timeout global de seguridad (50ms)")
    );
    assert_eq!(
        *reason_slot.lock().unwrap(),
        Some(CancelReason::GlobalTimeout)
    );
    assert!(reports.list(10).unwrap().is_empty());
    assert!(
        messages
            .lock()
            .unwrap()
            .iter()
            .any(|message| message.contains("excedió el timeout"))
    );
}

#[test]
fn scan_manager_happy_baseline_flow_reports_completed() {
    let dir = tempdir().unwrap();
    let (reports, baselines) = store_pair(dir.path());
    let result = sample_scan_result(REPORT_ID_4, "2026-12-27T00:00:00.000Z");
    let expected_baseline = result.clone();
    let execute: ScanExecutor = Arc::new(move |_request| Ok(result.clone()));
    let manager = ScanManager::new(
        Arc::clone(&reports),
        Arc::clone(&baselines),
        ScanManagerOptions::new(execute).with_warn(noop_warn()),
    );

    let accepted = manager
        .start(StartJobRequest::baseline(Profile::Quick, "happy"))
        .unwrap();
    let StartJobResult::Accepted(job) = accepted else {
        panic!("el start debía aceptarse: {accepted:?}");
    };
    assert!(wait_until(Duration::from_secs(2), || {
        !manager.get_status().running
    }));

    let status = manager.get_status();
    assert!(!status.running);
    let finished = status.job.expect("job final");
    assert_eq!(finished.id, job.id);
    assert_eq!(finished.status, SecurityJobStatus::Completed);
    assert_eq!(finished.error, None);
    assert_eq!(finished.report_id.as_deref(), Some(REPORT_ID_4));
    assert_eq!(finished.baseline_name.as_deref(), Some("happy"));
    assert!(finished.finished_at.is_some());
    assert!(finished.started_at.ends_with('Z'));

    let baseline = baselines.read("happy").unwrap();
    assert_eq!(baseline.created_at, "2026-12-27T00:00:00.000Z");
    assert_eq!(baseline.profile, Profile::Quick);
    assert_eq!(
        baseline.modules,
        vec![ModuleId::Processes, ModuleId::Network, ModuleId::Surface]
    );
    assert_eq!(baseline.privilege, PrivilegeLevel::Standard);
    assert_eq!(baseline.processes, expected_baseline.snapshot.processes);

    let stored = reports.read(REPORT_ID_4).unwrap();
    assert_eq!(stored, expected_baseline.report);
    let last = reports.last_summary().unwrap().unwrap();
    assert_eq!(last.id, REPORT_ID_4);
}

#[test]
fn scan_manager_saves_baseline_before_report_attempt() {
    let dir = tempdir().unwrap();
    let (reports, baselines) = store_pair(dir.path());
    let invalid_result = ScanResult {
        report: sample_report("not-a-uuid", "2026-12-27T00:00:00.000Z"),
        snapshot: sample_snapshot(),
    };
    let execute: ScanExecutor = Arc::new(move |_request| Ok(invalid_result.clone()));
    let manager = ScanManager::new(
        Arc::clone(&reports),
        Arc::clone(&baselines),
        ScanManagerOptions::new(execute).with_warn(noop_warn()),
    );

    let accepted = manager
        .start(StartJobRequest::baseline(Profile::Quick, "orden"))
        .unwrap();
    assert!(accepted.is_accepted());
    assert!(wait_until(Duration::from_secs(2), || {
        !manager.get_status().running
    }));

    let job = manager.get_status().job.unwrap();
    assert_eq!(job.status, SecurityJobStatus::Failed);
    assert_eq!(job.error.as_deref(), Some("ID de reporte inválido"));
    assert_eq!(job.report_id, None);
    assert!(
        baselines.exists("orden").unwrap(),
        "el baseline debe guardarse antes de intentar el reporte"
    );
    assert_eq!(
        baselines.read("orden").unwrap().created_at,
        "2026-12-27T00:00:00.000Z"
    );
    assert!(reports.list(10).unwrap().is_empty());
}

#[test]
fn scan_manager_executor_failure_records_failed() {
    let dir = tempdir().unwrap();
    let (reports, baselines) = store_pair(dir.path());
    let (warn, messages) = capture_warnings();
    let execute: ScanExecutor = Arc::new(|_request| Err("fallo simulado de escaneo".to_string()));
    let manager = ScanManager::new(
        Arc::clone(&reports),
        Arc::clone(&baselines),
        ScanManagerOptions::new(execute).with_warn(warn),
    );

    let accepted = manager.start(StartJobRequest::scan(Profile::Full)).unwrap();
    let StartJobResult::Accepted(job) = accepted else {
        panic!("el start debía aceptarse: {accepted:?}");
    };
    assert!(wait_until(Duration::from_secs(2), || {
        !manager.get_status().running
    }));

    let status = manager.get_status();
    assert!(!status.running);
    let failed = status.job.unwrap();
    assert_eq!(failed.id, job.id);
    assert_eq!(failed.status, SecurityJobStatus::Failed);
    assert_eq!(failed.error.as_deref(), Some("fallo simulado de escaneo"));
    assert_eq!(failed.report_id, None);
    assert!(failed.finished_at.is_some());
    assert!(reports.list(10).unwrap().is_empty());
    assert!(
        messages
            .lock()
            .unwrap()
            .iter()
            .any(|message| message.contains("Trabajo de seguridad falló"))
    );
}
