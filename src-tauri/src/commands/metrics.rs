use serde_json::json;
use syspulse_core::error::MetricsUnavailable;
use tauri::State;

use crate::bridge::BridgeResponse;
use crate::state::AppState;

/// `GET /api/metrics`: recolecta en un hilo bloqueante para no frenar la UI.
/// Los comandos async con `State<'_, _>` deben devolver `Result`; el error
/// externo solo se usa si el propio IPC falla, no para errores de negocio.
#[tauri::command]
pub async fn get_metrics(state: State<'_, AppState>) -> Result<BridgeResponse, String> {
    let collector = state.metrics.clone();
    let joined = tauri::async_runtime::spawn_blocking(move || collector.get()).await;

    let response = match joined {
        Ok(Ok(snapshot)) => match serde_json::to_value(&snapshot) {
            Ok(body) => BridgeResponse::json(200, body),
            Err(error) => {
                tracing::error!(error = %error, "No se pudo serializar el snapshot de métricas");
                BridgeResponse::error(500, "No se pudieron recolectar las métricas")
            }
        },
        Ok(Err(MetricsUnavailable { issues })) => {
            tracing::error!(?issues, "No se pudo recolectar ninguna métrica");
            BridgeResponse::json(
                503,
                json!({
                    "ok": false,
                    "error": "No se pudieron recolectar las métricas",
                    "issues": issues,
                }),
            )
        }
        Err(error) => {
            tracing::error!(error = %error, "La recolección de métricas abortó");
            BridgeResponse::error(500, "No se pudieron recolectar las métricas")
        }
    };
    Ok(response)
}
