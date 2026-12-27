//! Control de procesos basado en `sysinfo`.

use std::collections::HashSet;
use std::sync::Mutex;

use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, RefreshKind, System};
use syspulse_core::error::ControlError;
use syspulse_core::kill::{
    Platform, ProcessControl, ProcessTarget, TerminateOutcome, is_protected_name,
    normalize_process_name,
};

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

fn refresh_all(system: &mut System) {
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
}

/// Los shells del escritorio no forman parte de la aplicación elegida: si el
/// árbol llega a uno de ellos se corta ahí para no cerrar la sesión.
fn is_shell_boundary(name: &str) -> bool {
    let normalized = normalize_process_name(name);
    normalized == "explorer" || is_protected_name(name)
}

fn parent_pid_of(system: &System, pid: Pid) -> Option<Pid> {
    system.process(pid).and_then(|process| process.parent())
}

/// Averigua la raíz de la aplicación a la que pertenece `pid` subiendo por la
/// cadena de padres, sin atravesar el proceso actual, su padre, procesos
/// críticos ni shells del escritorio. Solo asciende cuando el padre tiene el
/// mismo nombre normalizado que el proceso elegido, para no arrastrar al
/// terminal o launcher que lo abrió.
fn application_root(system: &System, pid: Pid, self_pid: u64, parent_pid: Option<u64>) -> Pid {
    let Some(target) = system.process(pid) else {
        return pid;
    };
    let target_name = normalize_process_name(&target.name().to_string_lossy());
    let mut root = pid;
    let mut seen = HashSet::from([pid]);
    while let Some(parent) = parent_pid_of(system, root) {
        let parent_u64 = u64::from(parent.as_u32());
        if parent_u64 == self_pid || Some(parent_u64) == parent_pid {
            break;
        }
        if parent_u64 == 0 || parent_u64 == 4 || !seen.insert(parent) {
            break;
        }
        let Some(process) = system.process(parent) else {
            break;
        };
        let parent_name = process.name().to_string_lossy();
        if is_shell_boundary(&parent_name) || normalize_process_name(&parent_name) != target_name {
            break;
        }
        root = parent;
    }
    root
}

/// Reúne la raíz y todos sus descendientes vivos.
fn collect_tree(system: &System, root: Pid) -> Vec<Pid> {
    let mut collected = HashSet::new();
    let mut stack = vec![root];
    while let Some(current) = stack.pop() {
        if !collected.insert(current) {
            continue;
        }
        for (pid, process) in system.processes() {
            if process.parent() == Some(current) {
                stack.push(*pid);
            }
        }
    }
    let mut pids: Vec<Pid> = collected.into_iter().filter(|pid| *pid != root).collect();
    pids.push(root);
    pids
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
        refresh_all(&mut system);
        if system.process(sys_pid).is_none() {
            return Ok(TerminateOutcome::NotFound);
        }

        let critical = Platform::current().critical_pids();
        let root = application_root(&system, sys_pid, self.self_pid, self.parent_pid);
        let tree = collect_tree(&system, root);
        let mut target_killed = false;
        for tree_pid in tree {
            let tree_pid_u64 = u64::from(tree_pid.as_u32());
            if tree_pid_u64 == self.self_pid
                || Some(tree_pid_u64) == self.parent_pid
                || critical.contains(&tree_pid_u64)
            {
                continue;
            }
            let Some(process) = system.process(tree_pid) else {
                continue;
            };
            if tree_pid_u64 != pid && is_protected_name(&process.name().to_string_lossy()) {
                // Un ancestro o descendiente protegido no se toca.
                continue;
            }
            let killed = process.kill();
            if tree_pid == sys_pid {
                target_killed = killed;
            }
        }
        if target_killed {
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
