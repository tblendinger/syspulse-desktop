//! Motor de diagnóstico de SysPulse: dominio puro, colectores y ejecución de
//! comandos a través del trait `CommandRunner`. No conoce Tauri ni `sysinfo`.

pub mod baseline;
pub mod baseline_store;
pub mod collectors;
pub mod coverage;
pub mod diff;
pub mod elevated_job;
pub mod engine;
pub mod fsutil;
pub mod normalize;
pub mod paths;
pub mod process_lock;
pub mod profiles;
pub mod redact;
pub mod report_html;
pub mod report_store;
pub mod rules;
pub mod runner;
pub mod scan_manager;
pub mod schema;
pub mod store_paths;
pub mod types;
pub mod util;

pub use collectors::Collector;
pub use runner::{CancelReason, CancelToken, CommandRunner};
