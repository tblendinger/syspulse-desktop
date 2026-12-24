use std::path::PathBuf;

use tauri::{AppHandle, Manager};

/// Directorio de datos locales de la app (`%LOCALAPPDATA%\com.tblendinger.syspulse`).
/// Si Tauri no puede resolverlo se usa un fallback en el temporal del sistema y
/// se devuelve el detalle para loguearlo; el arranque no se aborta por esto.
pub fn data_dir(app: &AppHandle) -> (PathBuf, Option<String>) {
    match app.path().app_local_data_dir() {
        Ok(dir) => (dir, None),
        Err(error) => {
            let fallback = std::env::temp_dir().join("syspulse-desktop");
            let message = format!(
                "No se pudo resolver app_local_data_dir ({error}); se usa {}",
                fallback.display()
            );
            (fallback, Some(message))
        }
    }
}
