//! Adaptadores del sistema operativo para SysPulse. Implementan los traits
//! del core usando `sysinfo`; el core no conoce esta crate.

pub mod metrics_sysinfo;
pub mod processes_sysinfo;

pub use metrics_sysinfo::SysinfoMetricsSource;
pub use processes_sysinfo::SysinfoProcessControl;
