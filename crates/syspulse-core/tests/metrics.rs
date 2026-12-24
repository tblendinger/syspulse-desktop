use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::json;
use syspulse_core::contracts::{MetricsSnapshot, MetricsSourceId};
use syspulse_core::metrics::{
    Clock, MetricsCollector, MetricsSource, RawCpuLoad, RawDisk, RawMemory, RawProcess,
    collect_metrics,
};

struct FakeSource {
    cpu: Mutex<Result<RawCpuLoad, String>>,
    memory: Mutex<Result<RawMemory, String>>,
    disks: Mutex<Result<Vec<RawDisk>, String>>,
    processes: Mutex<Result<Vec<RawProcess>, String>>,
    collections: AtomicUsize,
    delay: Duration,
}

impl FakeSource {
    fn healthy() -> Self {
        Self {
            cpu: Mutex::new(Ok(RawCpuLoad {
                current_load: 10.0,
                cores: vec![5.0, 15.0],
            })),
            memory: Mutex::new(Ok(RawMemory {
                total: 1000,
                available: 500,
            })),
            disks: Mutex::new(Ok(vec![RawDisk {
                fs: "C:".to_string(),
                mount: "C:\\".to_string(),
                size: 1000,
                used: 250,
                usage: 25.0,
            }])),
            processes: Mutex::new(Ok(vec![RawProcess {
                pid: 42,
                name: "demo.exe".to_string(),
                cpu: 1.0,
                mem: 2.0,
            }])),
            collections: AtomicUsize::new(0),
            delay: Duration::ZERO,
        }
    }

    fn with_delay(delay: Duration) -> Self {
        let mut source = Self::healthy();
        source.delay = delay;
        source
    }

    fn collections(&self) -> usize {
        self.collections.load(Ordering::SeqCst)
    }

    fn set_all_failing(&self) {
        *self.cpu.lock().unwrap() = Err("cpu roto".to_string());
        *self.memory.lock().unwrap() = Err("mem roto".to_string());
        *self.disks.lock().unwrap() = Err("discos rotos".to_string());
        *self.processes.lock().unwrap() = Err("procesos rotos".to_string());
    }
}

impl MetricsSource for FakeSource {
    fn current_load(&self) -> Result<RawCpuLoad, String> {
        self.collections.fetch_add(1, Ordering::SeqCst);
        if !self.delay.is_zero() {
            thread::sleep(self.delay);
        }
        self.cpu.lock().unwrap().clone()
    }

    fn memory(&self) -> Result<RawMemory, String> {
        self.memory.lock().unwrap().clone()
    }

    fn disks(&self) -> Result<Vec<RawDisk>, String> {
        self.disks.lock().unwrap().clone()
    }

    fn processes(&self) -> Result<Vec<RawProcess>, String> {
        self.processes.lock().unwrap().clone()
    }
}

fn fixed_clock() -> (Clock, Arc<AtomicI64>) {
    let millis = Arc::new(AtomicI64::new(0));
    let shared = millis.clone();
    let clock: Clock =
        Arc::new(move || DateTime::from_timestamp_millis(shared.load(Ordering::SeqCst)).unwrap());
    (clock, millis)
}

fn fixed_now(millis: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(millis).unwrap()
}

#[test]
fn convierte_y_redondea_cpu_y_memoria() {
    let source = FakeSource::healthy();
    *source.cpu.lock().unwrap() = Ok(RawCpuLoad {
        current_load: 150.04,
        cores: vec![-5.0, 33.333, 99.96, f64::NAN],
    });
    *source.memory.lock().unwrap() = Ok(RawMemory {
        total: 1000,
        available: 250,
    });

    let snapshot = collect_metrics(&source, fixed_now(0)).unwrap();
    assert_eq!(snapshot.cpu.usage, 100.0);
    assert_eq!(snapshot.cpu.cores, vec![0.0, 33.3, 100.0, 0.0]);
    assert_eq!(snapshot.memory.total, 1000);
    assert_eq!(snapshot.memory.used, 750);
    assert_eq!(snapshot.memory.free, 250);
    assert_eq!(snapshot.memory.usage, 75.0);
    assert_eq!(snapshot.timestamp, "1970-01-01T00:00:00.000Z");
    assert_eq!(snapshot.partial, None);
    assert_eq!(snapshot.issues, None);
}

#[test]
fn memoria_sin_total_no_divide_por_cero() {
    let source = FakeSource::healthy();
    *source.memory.lock().unwrap() = Ok(RawMemory {
        total: 0,
        available: 100,
    });
    let snapshot = collect_metrics(&source, fixed_now(0)).unwrap();
    assert_eq!(snapshot.memory.total, 0);
    assert_eq!(snapshot.memory.used, 0);
    assert_eq!(snapshot.memory.free, 100);
    assert_eq!(snapshot.memory.usage, 0.0);
}

#[test]
fn discos_se_deduplican_por_fs_y_se_ordenan_hasta_cuatro() {
    let source = FakeSource::healthy();
    let disk = |fs: &str, size: u64, usage: f64| RawDisk {
        fs: fs.to_string(),
        mount: format!("{fs}\\"),
        size,
        used: size / 2,
        usage,
    };
    *source.disks.lock().unwrap() = Ok(vec![
        disk("D:", 500, 20.0),
        disk("", 100, 10.0),
        disk("C:", 4000, 55.55),
        disk("C:", 9999, 90.0),
        disk("Z:", 0, 99.0),
        disk("E:", 800, 120.0),
        disk("F:", 1200, -3.0),
        disk("G:", 300, 30.0),
        disk("H:", 50, 5.0),
    ]);

    let snapshot = collect_metrics(&source, fixed_now(0)).unwrap();
    let summary: Vec<(&str, u64, f64)> = snapshot
        .disks
        .iter()
        .map(|disk| (disk.fs.as_str(), disk.size, disk.usage))
        .collect();
    // El fs vacío usa el mount; el duplicado de C: conserva el primero; el
    // tamaño 0 se descarta; se ordena por tamaño descendente y se corta en 4.
    assert_eq!(
        summary,
        vec![
            ("C:", 4000, 55.6),
            ("F:", 1200, 0.0),
            ("E:", 800, 100.0),
            ("D:", 500, 20.0),
        ]
    );
}

#[test]
fn procesos_filtran_idle_y_toman_top_10_por_cpu_mas_mem() {
    let source = FakeSource::healthy();
    let proc = |pid: u32, name: &str, cpu: f64, mem: f64| RawProcess {
        pid,
        name: name.to_string(),
        cpu,
        mem,
    };
    *source.processes.lock().unwrap() = Ok(vec![
        proc(0, "System Idle Process", 98.0, 0.0),
        proc(4, "System", 0.5, 0.1),
        proc(5, "System Idle Process", 50.0, 0.0),
        proc(7, "", 1.0, 1.0),
        proc(100, "big.exe", 150.0, 5.0),
        proc(101, "mid.exe", 10.0, 10.0),
        proc(102, "low.exe", 0.1, 0.1),
        proc(103, "p8.exe", 2.0, 2.0),
        proc(104, "p9.exe", 3.0, 3.0),
        proc(105, "p10.exe", 4.0, 4.0),
        proc(106, "p11.exe", 5.0, 5.0),
        proc(107, "p12.exe", 6.0, 6.0),
        proc(108, "p13.exe", 7.0, 7.0),
    ]);

    let snapshot = collect_metrics(&source, fixed_now(0)).unwrap();
    assert_eq!(snapshot.processes.len(), 10);
    assert_eq!(snapshot.processes[0].pid, 100);
    assert_eq!(snapshot.processes[0].cpu, 100.0);
    let pids: Vec<u32> = snapshot.processes.iter().map(|proc| proc.pid).collect();
    assert!(!pids.contains(&0));
    assert!(!pids.contains(&5));
    assert!(!pids.contains(&102));
    assert!(pids.contains(&7));
    assert!(pids.contains(&101));
    let unnamed = snapshot
        .processes
        .iter()
        .find(|proc| proc.pid == 7)
        .unwrap();
    assert_eq!(unnamed.name, "pid 7");
    // Orden descendente por cpu + mem.
    for pair in snapshot.processes.windows(2) {
        assert!(pair[0].cpu + pair[0].mem >= pair[1].cpu + pair[1].mem);
    }
}

#[test]
fn degradacion_parcial_devuelve_200_con_mensaje_seguro() {
    let source = FakeSource::healthy();
    *source.processes.lock().unwrap() = Err("detalle crudo interno".to_string());

    let snapshot = collect_metrics(&source, fixed_now(0)).unwrap();
    assert_eq!(snapshot.partial, Some(true));
    let issues = snapshot.issues.as_ref().unwrap();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].source, MetricsSourceId::Processes);
    assert_eq!(issues[0].message, "No se pudieron leer los procesos");
    assert!(!issues[0].message.contains("detalle crudo"));
    assert!(snapshot.processes.is_empty());
    assert_eq!(snapshot.cpu.usage, 10.0);

    let value = serde_json::to_value(&snapshot).unwrap();
    assert_eq!(value["partial"], json!(true));
    assert_eq!(value["issues"][0]["source"], json!("processes"));
}

#[test]
fn fallo_total_devuelve_error_con_cuatro_issues() {
    let source = FakeSource::healthy();
    source.set_all_failing();
    let error = collect_metrics(&source, fixed_now(0)).unwrap_err();
    assert_eq!(error.issues.len(), 4);
    assert_eq!(error.to_string(), "No se pudo recolectar ninguna métrica");
    let sources: Vec<MetricsSourceId> = error.issues.iter().map(|issue| issue.source).collect();
    assert_eq!(
        sources,
        vec![
            MetricsSourceId::Cpu,
            MetricsSourceId::Memory,
            MetricsSourceId::Disks,
            MetricsSourceId::Processes,
        ]
    );
    assert_eq!(
        serde_json::to_value(&error).unwrap()["issues"][0]["message"],
        json!("No se pudo leer CPU")
    );
}

#[test]
fn cache_respeta_ttl_y_expira_en_el_borde() {
    let source = Arc::new(FakeSource::healthy());
    let (clock, millis) = fixed_clock();
    let collector = MetricsCollector::new(source.clone(), 1000, clock);

    let first: MetricsSnapshot = collector.get().unwrap();
    assert_eq!(source.collections(), 1);
    assert_eq!(first.timestamp, "1970-01-01T00:00:00.000Z");

    millis.store(600, Ordering::SeqCst);
    let cached = collector.get().unwrap();
    assert_eq!(source.collections(), 1);
    assert_eq!(cached.timestamp, "1970-01-01T00:00:00.000Z");

    // A los 1000 ms exactos ya expiró (la condición es now < expiresAt).
    millis.store(1000, Ordering::SeqCst);
    let refreshed = collector.get().unwrap();
    assert_eq!(source.collections(), 2);
    assert_eq!(refreshed.timestamp, "1970-01-01T00:00:01.000Z");
}

#[test]
fn ttl_cero_recolecta_siempre() {
    let source = Arc::new(FakeSource::healthy());
    let (clock, _) = fixed_clock();
    let collector = MetricsCollector::new(source.clone(), 0, clock);
    collector.get().unwrap();
    collector.get().unwrap();
    assert_eq!(source.collections(), 2);
}

#[test]
fn pedidos_concurrentes_comparten_una_sola_recoleccion() {
    let source = Arc::new(FakeSource::with_delay(Duration::from_millis(200)));
    let (clock, _) = fixed_clock();
    let collector = Arc::new(MetricsCollector::new(source.clone(), 1000, clock));

    let threads = 8;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::new();
    for _ in 0..threads {
        let collector = collector.clone();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            collector.get().unwrap()
        }));
    }
    let snapshots: Vec<MetricsSnapshot> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();

    assert_eq!(source.collections(), 1);
    for snapshot in &snapshots[1..] {
        assert_eq!(snapshot, &snapshots[0]);
    }

    // La siguiente llamada dentro del TTL también sale de caché.
    let cached = collector.get().unwrap();
    assert_eq!(cached, snapshots[0]);
    assert_eq!(source.collections(), 1);
}

#[test]
fn single_flight_comparte_tambien_con_ttl_cero() {
    let source = Arc::new(FakeSource::with_delay(Duration::from_millis(200)));
    let (clock, _) = fixed_clock();
    let collector = Arc::new(MetricsCollector::new(source.clone(), 0, clock));

    let threads = 6;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::new();
    for _ in 0..threads {
        let collector = collector.clone();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            collector.get().unwrap()
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    assert_eq!(source.collections(), 1);
    collector.get().unwrap();
    assert_eq!(source.collections(), 2);
}

#[test]
fn fallo_total_no_se_cachea() {
    let source = Arc::new(FakeSource::healthy());
    source.set_all_failing();
    let (clock, _) = fixed_clock();
    let collector = MetricsCollector::new(source.clone(), 60_000, clock);

    let error = collector.get().unwrap_err();
    assert_eq!(error.issues.len(), 4);
    assert_eq!(source.collections(), 1);

    *source.cpu.lock().unwrap() = Ok(RawCpuLoad {
        current_load: 5.0,
        cores: vec![5.0],
    });
    *source.memory.lock().unwrap() = Ok(RawMemory {
        total: 100,
        available: 50,
    });
    *source.disks.lock().unwrap() = Ok(Vec::new());
    *source.processes.lock().unwrap() = Ok(Vec::new());

    let snapshot = collector.get().unwrap();
    assert_eq!(source.collections(), 2);
    assert_eq!(snapshot.cpu.usage, 5.0);
}

#[test]
fn clear_invalida_cache_y_obliga_a_recolectar() {
    let source = Arc::new(FakeSource::healthy());
    let (clock, _) = fixed_clock();
    let collector = MetricsCollector::new(source.clone(), 60_000, clock);
    collector.get().unwrap();
    assert_eq!(source.collections(), 1);
    collector.clear();
    collector.get().unwrap();
    assert_eq!(source.collections(), 2);
}
