//! Adaptadores del sistema operativo para SysPulse. Implementan los traits
//! del core y del motor de diagnóstico usando `sysinfo` y APIs de Windows; ni
//! `syspulse-core` ni `syspulse-diagnostics` conocen esta crate.

pub mod command;
#[cfg(windows)]
mod command_windows;
pub mod host;
pub mod metrics_sysinfo;
pub mod process_liveness;
pub mod processes_sysinfo;

pub use command::SystemCommandRunner;
pub use host::get_host_info;
pub use metrics_sysinfo::SysinfoMetricsSource;
pub use process_liveness::{SystemPidLiveness, is_process_alive};
pub use processes_sysinfo::SysinfoProcessControl;
pub use syspulse_diagnostics::runner::CommandRunner;
