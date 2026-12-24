//! Control de procesos basado en `sysinfo`.

use std::sync::Mutex;

use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, RefreshKind, System};
use syspulse_core::error::ControlError;
use syspulse_core::kill::{ProcessControl, ProcessTarget, TerminateOutcome};

pub struct SysinfoProcessControl {
    system: Mutex<System>,
    self_pid: u64,
    parent_pid: Option<u64>,
}

fn refresh_one(system: &mut System, pid: Pid) {
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing(),
    );
}

impl SysinfoProcessControl {
    pub fn new() -> Result<Self, String> {
        let system = System::new_with_specifics(
            RefreshKind::nothing().with_processes(ProcessRefreshKind::nothing()),
        )
        .map_err(|error| format!("No se pudo inicializar sysinfo para procesos: {error}"))?;
        let self_pid = u64::from(std::process::id());
        // El padre se consulta una sola vez para no repetir el lookup en cada kill.
        let mut system = system;
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[Pid::from_u32(self_pid as u32)]),
            false,
            ProcessRefreshKind::nothing(),
        );
        let parent_pid = system
            .process(Pid::from_u32(self_pid as u32))
            .and_then(|process| process.parent())
            .map(|parent| u64::from(parent.as_u32()));
        Ok(Self {
            system: Mutex::new(system),
            self_pid,
            parent_pid,
        })
    }
}

impl ProcessControl for SysinfoProcessControl {
    fn self_pid(&self) -> u64 {
        self.self_pid
    }

    fn parent_pid(&self) -> Option<u64> {
        self.parent_pid
    }

    fn lookup(&self, pid: u64) -> Result<Option<ProcessTarget>, ControlError> {
        let Ok(pid32) = u32::try_from(pid) else {
            return Ok(None);
        };
        let sys_pid = Pid::from_u32(pid32);
        let mut system = self
            .system
            .lock()
            .map_err(|_| ControlError::new("lock", "estado de procesos envenenado"))?;
        refresh_one(&mut system, sys_pid);
        Ok(system.process(sys_pid).map(|process| ProcessTarget {
            name: process.name().to_string_lossy().into_owned(),
        }))
    }

    fn terminate(&self, pid: u64) -> Result<TerminateOutcome, ControlError> {
        let Ok(pid32) = u32::try_from(pid) else {
            return Ok(TerminateOutcome::NotFound);
        };
        let sys_pid = Pid::from_u32(pid32);
        let mut system = self
            .system
            .lock()
            .map_err(|_| ControlError::new("lock", "estado de procesos envenenado"))?;
        refresh_one(&mut system, sys_pid);
        let Some(process) = system.process(sys_pid) else {
            return Ok(TerminateOutcome::NotFound);
        };
        if process.kill() {
            return Ok(TerminateOutcome::Killed);
        }
        // `kill()` devuelve false tanto si el proceso ya no existe como si el
        // SO negó el permiso; se desambigua consultando si sigue vivo.
        refresh_one(&mut system, sys_pid);
        if system.process(sys_pid).is_some() {
            Ok(TerminateOutcome::PermissionDenied)
        } else {
            Ok(TerminateOutcome::NotFound)
        }
    }
}
