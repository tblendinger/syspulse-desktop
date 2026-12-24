//! Fuente de métricas basada en `sysinfo`. Mantiene un `System` persistente
//! para que CPU y procesos tengan deltas reales entre mediciones.

use std::sync::Mutex;

use sysinfo::{
    CpuRefreshKind, Disks, MemoryRefreshKind, ProcessRefreshKind, ProcessesToUpdate, RefreshKind,
    System,
};
use syspulse_core::metrics::{MetricsSource, RawCpuLoad, RawDisk, RawMemory, RawProcess};

pub struct SysinfoMetricsSource {
    state: Mutex<Inner>,
}

struct Inner {
    system: System,
    warmed: bool,
}

fn process_refresh_kind() -> ProcessRefreshKind {
    ProcessRefreshKind::nothing().with_cpu().with_memory()
}

fn lock_error() -> String {
    "estado de métricas envenenado".to_string()
}

/// En Windows los puntos de montaje llegan como `C:\`; la API de v1 usa `C:`.
fn display_fs(mount: &str, name: &str) -> String {
    let trimmed = mount.trim_end_matches(['/', '\\']);
    if !trimmed.is_empty() {
        trimmed.to_string()
    } else if !mount.is_empty() {
        mount.to_string()
    } else {
        name.to_string()
    }
}

impl SysinfoMetricsSource {
    pub fn new() -> Result<Self, String> {
        let system = System::new_with_specifics(
            RefreshKind::nothing()
                .with_cpu(CpuRefreshKind::everything())
                .with_memory(MemoryRefreshKind::everything()),
        )
        .map_err(|error| format!("No se pudo inicializar sysinfo: {error}"))?;
        Ok(Self {
            state: Mutex::new(Inner {
                system,
                warmed: false,
            }),
        })
    }
}

impl MetricsSource for SysinfoMetricsSource {
    fn current_load(&self) -> Result<RawCpuLoad, String> {
        let mut guard = self.state.lock().map_err(|_| lock_error())?;
        if guard.warmed {
            guard.system.refresh_cpu_usage();
        } else {
            // Primera medición: dos refrescos separados por el intervalo mínimo.
            // Se aprovecha para calentar también los procesos y tener CPU de
            // procesos válida desde el primer payload.
            guard.system.refresh_processes_specifics(
                ProcessesToUpdate::All,
                true,
                process_refresh_kind(),
            );
            std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
            guard.system.refresh_cpu_usage();
            guard.system.refresh_processes_specifics(
                ProcessesToUpdate::All,
                true,
                process_refresh_kind(),
            );
            guard.warmed = true;
        }

        let usage = f64::from(guard.system.global_cpu_usage());
        let cores = guard
            .system
            .cpus()
            .iter()
            .map(|cpu| f64::from(cpu.usage()))
            .collect();
        Ok(RawCpuLoad {
            current_load: usage,
            cores,
        })
    }

    fn memory(&self) -> Result<RawMemory, String> {
        let mut guard = self.state.lock().map_err(|_| lock_error())?;
        guard.system.refresh_memory();
        Ok(RawMemory {
            total: guard.system.total_memory(),
            available: guard.system.available_memory(),
        })
    }

    fn disks(&self) -> Result<Vec<RawDisk>, String> {
        let disks = Disks::new_with_refreshed_list()
            .map_err(|error| format!("No se pudieron enumerar los discos: {error}"))?;
        let mut raw = Vec::new();
        for disk in &disks {
            let size = disk.total_space();
            let available = disk.available_space();
            let used = size.saturating_sub(available);
            let mount = disk.mount_point().to_string_lossy().into_owned();
            let name = disk.name().to_string_lossy().into_owned();
            let usage = if size > 0 {
                (used as f64 / size as f64) * 100.0
            } else {
                0.0
            };
            raw.push(RawDisk {
                fs: display_fs(&mount, &name),
                mount,
                size,
                used,
                usage,
            });
        }
        Ok(raw)
    }

    fn processes(&self) -> Result<Vec<RawProcess>, String> {
        let mut guard = self.state.lock().map_err(|_| lock_error())?;
        guard.system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            process_refresh_kind(),
        );
        let total_memory = guard.system.total_memory();
        let cpu_count = guard.system.cpus().len().max(1) as f64;
        let mut raw = Vec::with_capacity(guard.system.processes().len());
        for (pid, process) in guard.system.processes() {
            // sysinfo puede superar 100 en equipos multinúcleo; se normaliza al
            // total del equipo para que quede en 0..100 como el contrato de v1.
            let cpu = f64::from(process.cpu_usage()) / cpu_count;
            let mem = if total_memory > 0 {
                (process.memory() as f64 / total_memory as f64) * 100.0
            } else {
                0.0
            };
            raw.push(RawProcess {
                pid: pid.as_u32(),
                name: process.name().to_string_lossy().into_owned(),
                cpu,
                mem,
            });
        }
        Ok(raw)
    }
}
