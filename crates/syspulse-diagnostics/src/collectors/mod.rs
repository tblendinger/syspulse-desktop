//! Colectores de evidencia del Hito 2. Cada módulo invoca PowerShell o
//! utilidades del sistema a través de `CommandRunner` y devuelve ítems con una
//! entrada de cobertura explícita.

pub mod integrity;
pub mod network;
pub mod persistence;
pub mod processes;
pub mod surface;

use crate::runner::CommandRunner;
use crate::types::{CollectorContext, CollectorResult, CommandOptions, CommandResult, ModuleId};

/// Contrato de un colector de módulo.
pub trait Collector<T> {
    fn id(&self) -> ModuleId;
    fn collect(&self, context: &CollectorContext<'_>) -> CollectorResult<T>;
}

/// Envuelve el script con la configuración UTF-8 de v1 y lo ejecuta con
/// `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass`.
pub fn run_powershell(
    runner: &dyn CommandRunner,
    script: &str,
    options: &CommandOptions,
) -> CommandResult {
    let wrapped = format!(
        "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $OutputEncoding=[System.Text.Encoding]::UTF8; {script}"
    );
    let args = [
        "-NoProfile".to_string(),
        "-NonInteractive".to_string(),
        "-ExecutionPolicy".to_string(),
        "Bypass".to_string(),
        "-Command".to_string(),
        wrapped,
    ];
    runner.run("powershell.exe", &args, options)
}

pub use integrity::{IntegrityCollector, IntegrityTarget};
pub use network::NetworkCollector;
pub use persistence::PersistenceCollector;
pub use processes::ProcessesCollector;
pub use surface::SurfaceCollector;
