//! Liveness de PID para el lock entre procesos.
//!
//! En Windows se abre el proceso y se consulta su estado con
//! `WaitForSingleObject(..., 0)`: un proceso que ya terminó queda señalado y no
//! se confunde con un código de salida 259 (`STILL_ACTIVE`). Acceso denegado
//! significa que el proceso existe; `ERROR_INVALID_PARAMETER` que el PID no
//! existe.

use syspulse_diagnostics::process_lock::PidLiveness;

/// Implementación real de `PidLiveness` sobre el sistema operativo.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPidLiveness;

impl PidLiveness for SystemPidLiveness {
    fn is_alive(&self, pid: u32) -> bool {
        is_process_alive(pid)
    }
}

/// Devuelve `true` si el PID parece vivo (conservador ante errores distintos
/// de "no existe").
pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    platform_is_alive(pid)
}

#[cfg(windows)]
fn platform_is_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, GetLastError, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };

    // SAFETY: OpenProcess no requiere punteros; se le pasa un PID válido y un
    // acceso acotado de consulta/sincronización.
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if handle.is_null() {
        // SAFETY: GetLastError no tiene efectos adversos.
        let error = unsafe { GetLastError() };
        return match error {
            ERROR_INVALID_PARAMETER => false,
            ERROR_ACCESS_DENIED => true,
            // Otros errores: conservador, se asume vivo.
            _ => true,
        };
    }

    // SAFETY: `handle` es un handle válido devuelto por OpenProcess.
    let wait = unsafe { WaitForSingleObject(handle, 0) };
    // SAFETY: el handle se cerró una sola vez y ya no se usa.
    unsafe {
        CloseHandle(handle);
    }
    match wait {
        WAIT_TIMEOUT => true,
        WAIT_OBJECT_0 => false,
        // Cualquier otro estado: conservador.
        _ => true,
    }
}

#[cfg(all(unix, not(windows)))]
fn platform_is_alive(pid: u32) -> bool {
    if pid > i32::MAX as u32 {
        return false;
    }
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // SAFETY: kill con señal 0 solo consulta existencia y permisos.
    let result = unsafe { kill(pid as i32, 0) };
    if result == 0 {
        return true;
    }
    match std::io::Error::last_os_error().raw_os_error() {
        // ESRCH: el proceso no existe. EPERM u otros: conservador.
        Some(3) => false,
        _ => true,
    }
}

#[cfg(not(any(windows, unix)))]
fn platform_is_alive(pid: u32) -> bool {
    // Sin API del SO: conservador, se asume vivo.
    pid > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proceso_actual_esta_vivo_y_pid_cero_no() {
        assert!(is_process_alive(std::process::id()));
        assert!(!is_process_alive(0));
    }
}
