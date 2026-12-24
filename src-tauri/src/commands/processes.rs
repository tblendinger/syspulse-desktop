use serde_json::Value;
use syspulse_core::kill::KillRequest;
use tauri::State;

use crate::bridge::BridgeResponse;
use crate::state::AppState;

/// `POST /api/processes/{rawPid}/kill`. El puente pasa el segmento crudo del
/// PID, el método HTTP original y el cuerpo JSON ya parseado.
#[tauri::command]
pub async fn kill_process(
    state: State<'_, AppState>,
    raw_pid: String,
    method: String,
    body: Option<Value>,
) -> Result<BridgeResponse, String> {
    let service = state.kills.clone();
    let request = KillRequest {
        raw_pid_segment: raw_pid,
        method,
        body,
    };

    let response = match tauri::async_runtime::spawn_blocking(move || service.handle(request)).await
    {
        Ok(response) => BridgeResponse::from(response),
        Err(error) => {
            tracing::error!(error = %error, "El servicio de kill abortó");
            BridgeResponse::internal_error()
        }
    };
    Ok(response)
}
