use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use syspulse_diagnostics::baseline_store::BaselineStore;
use syspulse_diagnostics::process_lock::{
    AcquireLockResult, LockMode, PidLiveness, ProcessLockConfig, ProcessLockMetadata,
    acquire_process_lock,
};
use syspulse_diagnostics::report_store::ReportStore;
use syspulse_diagnostics::scan_manager::{
    ScanExecutor, ScanManager, ScanManagerError, ScanManagerOptions, StartJobRequest,
    StartJobResult,
};
use syspulse_diagnostics::types::Profile;
use syspulse_diagnostics::util::noop_warn;
use tempfile::tempdir;

struct FixedLiveness(bool);

impl PidLiveness for FixedLiveness {
    fn is_alive(&self, _pid: u32) -> bool {
        self.0
    }
}

fn config(alive: bool) -> ProcessLockConfig {
    ProcessLockConfig::new(Arc::new(FixedLiveness(alive)))
        .with_owner("test@host")
        .with_pid(std::process::id())
        .with_warn(noop_warn())
}

fn lock_metadata(pid: u32, token: &str) -> ProcessLockMetadata {
    ProcessLockMetadata {
        version: 1,
        pid,
        started_at: "2026-12-27T00:00:00.000Z".to_string(),
        owner: "other@host".to_string(),
        mode: LockMode::Scan,
        command: "scan".to_string(),
        token: token.to_string(),
    }
}

fn write_lock(path: &Path, metadata: &ProcessLockMetadata) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(
        path,
        format!("{}\n", serde_json::to_string(metadata).unwrap()),
    )
    .unwrap();
}

fn read_lock(path: &Path) -> ProcessLockMetadata {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if condition() {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    condition()
}

#[test]
fn adquisicion_exclusiva_y_release_libera() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("security.lock");
    let config = config(true);

    let first = acquire_process_lock(&path, LockMode::Scan, "scan", &config);
    let AcquireLockResult::Acquired(lock) = first else {
        panic!("la primera adquisición debía ganar: {first:?}");
    };
    assert_eq!(lock.path(), path.as_path());
    assert_eq!(lock.metadata().version, 1);
    assert_eq!(lock.metadata().pid, std::process::id());
    assert_eq!(lock.metadata().mode, LockMode::Scan);
    assert_eq!(lock.metadata().command, "scan");
    assert!(!lock.metadata().token.is_empty());
    assert!(lock.metadata().started_at.ends_with('Z'));
    assert!(path.is_file());

    let second = acquire_process_lock(&path, LockMode::Baseline, "baseline", &config);
    match second {
        AcquireLockResult::Busy { holder } => {
            let holder = holder.expect("el holder debía estar presente");
            assert_eq!(holder.pid, std::process::id());
            assert_eq!(holder.token, lock.metadata().token);
            assert_eq!(holder.mode, LockMode::Scan);
        }
        other => panic!("la segunda adquisición debía devolver busy: {other:?}"),
    }

    lock.release().unwrap();
    assert!(!path.exists());

    let third = acquire_process_lock(&path, LockMode::Baseline, "baseline", &config);
    assert!(matches!(third, AcquireLockResult::Acquired(_)));
}

#[test]
fn no_roba_lock_con_pid_vivo_aunque_sea_viejo() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("security.lock");
    let holder = lock_metadata(4242, "live-token");
    write_lock(&path, &holder);

    let config = config(true).with_stale_after_ms(0);
    let result = acquire_process_lock(&path, LockMode::Scan, "scan", &config);
    match result {
        AcquireLockResult::Busy { holder: current } => {
            assert_eq!(current.expect("holder").pid, 4242);
        }
        other => panic!("un PID vivo nunca debe robarse: {other:?}"),
    }
    assert_eq!(read_lock(&path).token, "live-token");
}

#[test]
fn reclama_lock_stale_con_pid_muerto() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("security.lock");
    write_lock(&path, &lock_metadata(4242, "dead-token"));

    let config = config(false);
    let result = acquire_process_lock(&path, LockMode::Baseline, "baseline", &config);
    let AcquireLockResult::Acquired(lock) = result else {
        panic!("el lock con PID muerto debía reclamarse: {result:?}");
    };
    assert_ne!(lock.metadata().token, "dead-token");
    assert_eq!(lock.metadata().pid, std::process::id());
    assert_eq!(read_lock(&path).token, lock.metadata().token);
    assert!(!Path::new(&format!("{}.reclaim", path.display())).exists());
}

#[test]
fn reclama_lock_sin_metadata_solo_si_es_viejo() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("security.lock");
    fs::write(&path, "contenido inválido\n").unwrap();

    let fresh = config(true).with_stale_after_ms(60_000);
    assert!(matches!(
        acquire_process_lock(&path, LockMode::Scan, "scan", &fresh),
        AcquireLockResult::Busy { holder: None }
    ));

    let future = Arc::new(|| chrono::Utc::now().timestamp_millis() + 120_000);
    let stale = config(true).with_stale_after_ms(60_000).with_now_ms(future);
    let acquired = acquire_process_lock(&path, LockMode::Scan, "scan", &stale);
    assert!(matches!(acquired, AcquireLockResult::Acquired(_)));
}

#[test]
fn release_no_borra_lock_con_token_distinto() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("security.lock");
    let AcquireLockResult::Acquired(lock) =
        acquire_process_lock(&path, LockMode::Scan, "scan", &config(true))
    else {
        panic!("la adquisición debía ganar");
    };

    let mut foreign = lock.metadata().clone();
    foreign.token = "token-ajeno".to_string();
    write_lock(&path, &foreign);

    lock.release().unwrap();
    assert!(path.is_file());
    assert_eq!(read_lock(&path).token, "token-ajeno");
}

#[test]
fn guard_fresco_bloquea_el_reclamo() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("security.lock");
    write_lock(&path, &lock_metadata(4242, "dead-token"));
    let guard = format!("{}.reclaim", path.display());
    fs::write(&guard, "").unwrap();

    let config = config(false);
    assert!(matches!(
        acquire_process_lock(&path, LockMode::Scan, "scan", &config),
        AcquireLockResult::Busy { holder: Some(_) }
    ));
    assert!(Path::new(&guard).is_file());

    fs::remove_file(&guard).unwrap();
    assert!(matches!(
        acquire_process_lock(&path, LockMode::Scan, "scan", &config),
        AcquireLockResult::Acquired(_)
    ));
}

fn manager_with_lock(dir: &Path, execute: ScanExecutor, lock_path: &Path) -> ScanManager {
    let reports = Arc::new(ReportStore::new(dir.join("reports"), noop_warn()));
    let baselines = Arc::new(BaselineStore::new(dir.join("baselines"), noop_warn()));
    ScanManager::new(
        reports,
        baselines,
        ScanManagerOptions::new(execute)
            .with_warn(noop_warn())
            .with_process_lock(lock_path, config(true)),
    )
}

#[test]
fn segundo_manager_devuelve_locked_mientras_el_primero_trabaja() {
    let dir = tempdir().unwrap();
    let lock_path = dir.path().join("security.lock");

    let started = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let execute_started = Arc::clone(&started);
    let execute_release = Arc::clone(&release);
    let first_execute: ScanExecutor = Arc::new(move |_request| {
        execute_started.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !execute_release.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        Err("fin simulado".to_string())
    });
    let first = manager_with_lock(dir.path(), first_execute, &lock_path);

    let accepted = first.start(StartJobRequest::scan(Profile::Quick)).unwrap();
    assert!(accepted.is_accepted());
    assert!(wait_until(Duration::from_secs(2), || {
        started.load(Ordering::SeqCst)
    }));
    assert!(lock_path.is_file());
    let holder_token = read_lock(&lock_path).token;

    let second_execute: ScanExecutor = Arc::new(|_| Err("no usado".to_string()));
    let second = manager_with_lock(dir.path(), second_execute, &lock_path);
    let blocked = second.start(StartJobRequest::baseline(Profile::Quick, "otro"));
    match blocked {
        Err(ScanManagerError::Locked { holder }) => {
            let holder = holder.expect("holder del otro proceso");
            assert_eq!(holder.token, holder_token);
            assert_eq!(holder.command, "scan");
        }
        other => panic!("el segundo manager debía quedar bloqueado: {other:?}"),
    }
    assert!(!second.get_status().running);

    release.store(true, Ordering::SeqCst);
    assert!(wait_until(Duration::from_secs(2), || {
        !first.get_status().running
    }));
    assert!(wait_until(Duration::from_secs(2), || !lock_path.exists()));

    let second_execute: ScanExecutor = Arc::new(|_| Err("fallo simulado".to_string()));
    let second = manager_with_lock(dir.path(), second_execute, &lock_path);
    let again = second.start(StartJobRequest::scan(Profile::Quick)).unwrap();
    assert!(matches!(again, StartJobResult::Accepted(_)));
    assert!(wait_until(Duration::from_secs(2), || {
        !second.get_status().running
    }));
    assert!(wait_until(Duration::from_secs(2), || !lock_path.exists()));
}
