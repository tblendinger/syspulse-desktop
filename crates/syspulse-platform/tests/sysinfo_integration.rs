use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use serde_json::json;
use syspulse_core::audit::{AuditPhase, AuditResult, MemoryAuditSink};
use syspulse_core::kill::{KillRequest, KillService, Platform};
use syspulse_core::metrics::collect_metrics;
use syspulse_platform::{SysinfoMetricsSource, SysinfoProcessControl};

#[test]
fn metricas_reales_cumplen_el_contrato() {
    let source = SysinfoMetricsSource::new().unwrap();

    let first = collect_metrics(&source, Utc::now()).unwrap();
    assert_eq!(first.partial, None, "issues: {:?}", first.issues);
    assert!(!first.cpu.cores.is_empty());
    assert!((0.0..=100.0).contains(&first.cpu.usage));
    assert!(
        first
            .cpu
            .cores
            .iter()
            .all(|core| (0.0..=100.0).contains(core))
    );
    assert!(first.memory.total > 0);
    assert!(first.memory.used <= first.memory.total);
    assert_eq!(
        first.memory.used + first.memory.free,
        first.memory.total,
        "used = total - available y free = available"
    );
    assert!((0.0..=100.0).contains(&first.memory.usage));
    assert!(first.disks.len() <= 4);
    for disk in &first.disks {
        assert!(!disk.fs.is_empty());
        assert!(disk.size > 0);
        assert!((0.0..=100.0).contains(&disk.usage));
    }
    assert!(
        !first.processes.is_empty(),
        "debe listar procesos del sistema"
    );
    assert!(first.processes.len() <= 10);
    for process in &first.processes {
        assert!(process.pid > 0);
        assert!(!process.name.is_empty());
        assert!((0.0..=100.0).contains(&process.cpu));
        assert!((0.0..=100.0).contains(&process.mem));
    }

    // Segunda medición: los deltas de CPU/procesos ya son reales.
    let second = collect_metrics(&source, Utc::now()).unwrap();
    assert_eq!(second.partial, None, "issues: {:?}", second.issues);
    assert!(!second.processes.is_empty());
    assert!(second.processes.len() <= 10);
}

fn spawn_child() -> std::process::Child {
    #[cfg(windows)]
    let mut command = {
        let mut command = Command::new("ping");
        command.args(["-n", "30", "127.0.0.1"]);
        command
    };
    #[cfg(not(windows))]
    let mut command = {
        let mut command = Command::new("sleep");
        command.arg("30");
        command
    };
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("debe poder lanzar un proceso hijo inocuo")
}

fn wait_until_listed(control: &SysinfoProcessControl, pid: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = syspulse_core::kill::ProcessControl::lookup(control, pid) {
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }
    false
}

#[test]
fn termina_un_proceso_hijo_real_y_lo_audita() {
    let mut child = spawn_child();
    let pid = u64::from(child.id());

    let control = SysinfoProcessControl::new().unwrap();
    let listed = wait_until_listed(&control, pid);
    if !listed {
        // Limpieza antes de fallar para no dejar el hijo colgado.
        let _ = child.kill();
        let _ = child.wait();
        panic!("el proceso hijo {pid} no apareció en sysinfo");
    }

    let audit = Arc::new(MemoryAuditSink::new());
    let service = KillService::with_defaults(
        Arc::new(SysinfoProcessControl::new().unwrap()),
        audit.clone(),
        Platform::current(),
    );

    let response = service.handle(KillRequest {
        raw_pid_segment: pid.to_string(),
        method: "POST".to_string(),
        body: Some(json!({ "confirm": true })),
    });

    if response.status != 200 {
        let _ = child.kill();
        let _ = child.wait();
        panic!("kill falló: {} {}", response.status, response.body);
    }
    assert_eq!(response.body["ok"], json!(true));
    assert_eq!(response.body["pid"], json!(pid));
    let name = response.body["name"].as_str().unwrap_or_default();
    assert!(!name.is_empty());

    // Si el SO terminó el proceso, `wait()` retorna enseguida.
    let exit = child.wait().expect("debe poder esperar al hijo");
    assert!(!exit.success() || exit.code().is_some());

    let entries = audit.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].phase, AuditPhase::Attempt);
    assert_eq!(entries[1].phase, AuditPhase::Outcome);
    assert_eq!(entries[1].result, Some(AuditResult::Killed));
    assert_eq!(entries[1].status, Some(200));
    assert_eq!(entries[1].name.as_deref(), Some(name));
    assert_eq!(entries[0].request_id, entries[1].request_id);
    assert_eq!(entries[0].origin, None);
}
