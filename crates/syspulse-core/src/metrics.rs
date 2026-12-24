//! Recolección de métricas con degradación parcial, caché TTL y single-flight
//! (paridad semántica con `src/metrics.ts` de v1).

use std::cmp::Ordering;
use std::collections::HashSet;
use std::sync::{Arc, Condvar, Mutex};

use chrono::{DateTime, SecondsFormat, Utc};

use crate::contracts::{
    CpuMetrics, DiskMetrics, MemoryMetrics, MetricsIssue, MetricsSnapshot, MetricsSourceId,
    ProcessInfo,
};
use crate::error::MetricsUnavailable;

/// Datos crudos que entrega cada fuente; las conversiones viven en el core.
#[derive(Debug, Clone, PartialEq)]
pub struct RawCpuLoad {
    pub current_load: f64,
    pub cores: Vec<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RawMemory {
    pub total: u64,
    pub available: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RawDisk {
    pub fs: String,
    pub mount: String,
    pub size: u64,
    pub used: u64,
    pub usage: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RawProcess {
    pub pid: u32,
    pub name: String,
    pub cpu: f64,
    pub mem: f64,
}

/// Fuentes del sistema. Cada método puede fallar por separado.
pub trait MetricsSource: Send + Sync {
    fn current_load(&self) -> Result<RawCpuLoad, String>;
    fn memory(&self) -> Result<RawMemory, String>;
    fn disks(&self) -> Result<Vec<RawDisk>, String>;
    fn processes(&self) -> Result<Vec<RawProcess>, String>;
}

pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(Utc::now)
}

fn round(value: f64, decimals: i32) -> f64 {
    if !value.is_finite() {
        return 0.0;
    }
    let factor = 10_f64.powi(decimals);
    (value * factor).round() / factor
}

fn clamp_pct(value: f64) -> f64 {
    round(value, 1).clamp(0.0, 100.0)
}

fn issue_message(source: MetricsSourceId) -> &'static str {
    match source {
        MetricsSourceId::Cpu => "No se pudo leer CPU",
        MetricsSourceId::Memory => "No se pudo leer memoria",
        MetricsSourceId::Disks => "No se pudieron leer los discos",
        MetricsSourceId::Processes => "No se pudieron leer los procesos",
    }
}

fn to_cpu(load: RawCpuLoad) -> CpuMetrics {
    CpuMetrics {
        usage: clamp_pct(load.current_load),
        cores: load.cores.into_iter().map(clamp_pct).collect(),
    }
}

fn to_memory(mem: RawMemory) -> MemoryMetrics {
    let total = mem.total;
    let available = mem.available;
    let used = total.saturating_sub(available);
    MemoryMetrics {
        total,
        used,
        free: available,
        usage: if total > 0 {
            clamp_pct((used as f64 / total as f64) * 100.0)
        } else {
            0.0
        },
    }
}

fn to_disks(raw: Vec<RawDisk>) -> Vec<DiskMetrics> {
    let mut seen = HashSet::new();
    let mut disks: Vec<DiskMetrics> = raw
        .into_iter()
        .filter(|disk| disk.size > 0)
        .map(|disk| DiskMetrics {
            fs: if disk.fs.is_empty() {
                disk.mount
            } else {
                disk.fs
            },
            size: disk.size,
            used: disk.used,
            usage: clamp_pct(disk.usage),
        })
        .filter(|disk| seen.insert(disk.fs.clone()))
        .collect();
    disks.sort_by_key(|disk| std::cmp::Reverse(disk.size));
    disks.truncate(4);
    disks
}

fn to_processes(raw: Vec<RawProcess>) -> Vec<ProcessInfo> {
    let mut processes: Vec<ProcessInfo> = raw
        .into_iter()
        // El proceso idle (PID 0) reporta el tiempo ocioso como CPU alta y no
        // aporta nada al ranking.
        .filter(|proc| proc.pid > 0 && !proc.name.eq_ignore_ascii_case("system idle process"))
        .map(|proc| ProcessInfo {
            pid: proc.pid,
            name: if proc.name.is_empty() {
                format!("pid {}", proc.pid)
            } else {
                proc.name
            },
            cpu: clamp_pct(proc.cpu),
            mem: clamp_pct(proc.mem),
        })
        .collect();
    processes.sort_by(|left, right| {
        let left_total = left.cpu + left.mem;
        let right_total = right.cpu + right.mem;
        right_total
            .partial_cmp(&left_total)
            .unwrap_or(Ordering::Equal)
    });
    processes.truncate(10);
    processes
}

/// Recolecta las cuatro fuentes de forma independiente. Si fallan todas,
/// devuelve `MetricsUnavailable`; si falla al menos una, `partial: true` con
/// los mensajes seguros de cada fuente (el detalle crudo va al log).
pub fn collect_metrics(
    source: &dyn MetricsSource,
    now: DateTime<Utc>,
) -> Result<MetricsSnapshot, MetricsUnavailable> {
    let mut issues: Vec<MetricsIssue> = Vec::new();
    let mut note = |source_id: MetricsSourceId, error: String| {
        tracing::warn!(
            source = source_id.as_str(),
            error = %error,
            "Fuente de métricas falló"
        );
        issues.push(MetricsIssue {
            source: source_id,
            message: issue_message(source_id).to_string(),
        });
    };

    let cpu = match source.current_load() {
        Ok(load) => to_cpu(load),
        Err(error) => {
            note(MetricsSourceId::Cpu, error);
            CpuMetrics {
                usage: 0.0,
                cores: Vec::new(),
            }
        }
    };

    let memory = match source.memory() {
        Ok(mem) => to_memory(mem),
        Err(error) => {
            note(MetricsSourceId::Memory, error);
            MemoryMetrics {
                total: 0,
                used: 0,
                free: 0,
                usage: 0.0,
            }
        }
    };

    let disks = match source.disks() {
        Ok(raw) => to_disks(raw),
        Err(error) => {
            note(MetricsSourceId::Disks, error);
            Vec::new()
        }
    };

    let processes = match source.processes() {
        Ok(raw) => to_processes(raw),
        Err(error) => {
            note(MetricsSourceId::Processes, error);
            Vec::new()
        }
    };

    if issues.len() == 4 {
        return Err(MetricsUnavailable::new(issues));
    }

    let (partial, issues) = if issues.is_empty() {
        (None, None)
    } else {
        (Some(true), Some(issues))
    };

    Ok(MetricsSnapshot {
        timestamp: now.to_rfc3339_opts(SecondsFormat::Millis, true),
        cpu,
        memory,
        disks,
        processes,
        partial,
        issues,
    })
}

struct Cached {
    snapshot: MetricsSnapshot,
    expires_at_ms: i64,
}

struct LastResult {
    generation: u64,
    flight_id: u64,
    result: Result<MetricsSnapshot, MetricsUnavailable>,
}

#[derive(Default)]
struct CollectorState {
    generation: u64,
    next_flight: u64,
    in_flight: Option<u64>,
    cached: Option<Cached>,
    last: Option<LastResult>,
}

/// Caché TTL + single-flight: pedidos concurrentes comparten una única
/// recolección. Los fallos totales no se cachean.
pub struct MetricsCollector {
    source: Arc<dyn MetricsSource>,
    ttl_ms: u64,
    clock: Clock,
    state: Mutex<CollectorState>,
    condvar: Condvar,
}

impl MetricsCollector {
    pub fn new(source: Arc<dyn MetricsSource>, ttl_ms: u64, clock: Clock) -> Self {
        Self {
            source,
            ttl_ms,
            clock,
            state: Mutex::new(CollectorState::default()),
            condvar: Condvar::new(),
        }
    }

    pub fn with_default_clock(source: Arc<dyn MetricsSource>, ttl_ms: u64) -> Self {
        Self::new(source, ttl_ms, system_clock())
    }

    fn now_ms(&self) -> i64 {
        (self.clock)().timestamp_millis()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CollectorState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Invalida caché y vuelo en curso: una colección vieja no repuebla nada.
    pub fn clear(&self) {
        let mut guard = self.lock();
        guard.generation = guard.generation.wrapping_add(1);
        guard.cached = None;
        guard.in_flight = None;
        guard.last = None;
        self.condvar.notify_all();
    }

    pub fn get(&self) -> Result<MetricsSnapshot, MetricsUnavailable> {
        let mut guard = self.lock();
        loop {
            let now_ms = self.now_ms();
            if let Some(cached) = &guard.cached
                && now_ms < cached.expires_at_ms
            {
                return Ok(cached.snapshot.clone());
            }

            if let Some(flight_id) = guard.in_flight {
                let generation = guard.generation;
                guard = self
                    .condvar
                    .wait(guard)
                    .unwrap_or_else(|error| error.into_inner());
                if guard.generation == generation
                    && let Some(last) = &guard.last
                    && last.generation == generation
                    && last.flight_id == flight_id
                {
                    return last.result.clone();
                }
                continue;
            }

            // Este hilo lidera la recolección; el resto espera el mismo vuelo.
            let generation = guard.generation;
            let flight_id = guard.next_flight;
            guard.next_flight = guard.next_flight.wrapping_add(1);
            guard.in_flight = Some(flight_id);
            drop(guard);

            let result = collect_metrics(self.source.as_ref(), (self.clock)());

            let mut guard = self.lock();
            if guard.generation == generation {
                guard.in_flight = None;
                if let Ok(snapshot) = &result
                    && self.ttl_ms > 0
                {
                    guard.cached = Some(Cached {
                        snapshot: snapshot.clone(),
                        expires_at_ms: self.now_ms().saturating_add(self.ttl_ms as i64),
                    });
                }
                guard.last = Some(LastResult {
                    generation,
                    flight_id,
                    result: result.clone(),
                });
            }
            self.condvar.notify_all();
            return result;
        }
    }
}
