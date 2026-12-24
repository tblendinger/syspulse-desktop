//! Dominio puro de SysPulse: contratos, métricas, política de terminación y
//! auditoría. No conoce Tauri, `sysinfo` ni el sistema operativo concreto.

pub mod audit;
pub mod config;
pub mod contracts;
pub mod error;
pub mod kill;
pub mod metrics;
