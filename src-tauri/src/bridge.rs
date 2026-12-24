//! Envelope `{ ok, status, body }` que consume `ui/bridge.js` y que replica la
//! forma del transporte HTTP de v1. `ok` es true solo para estados 2xx.

use serde::Serialize;
use serde_json::{Value, json};

use syspulse_core::kill::KillHttpResponse;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BridgeResponse {
    pub ok: bool,
    pub status: u16,
    pub body: Value,
}

impl BridgeResponse {
    pub fn json(status: u16, body: Value) -> Self {
        Self {
            ok: (200..300).contains(&status),
            status,
            body,
        }
    }

    pub fn error(status: u16, message: impl Into<String>) -> Self {
        Self::json(status, json!({ "ok": false, "error": message.into() }))
    }

    pub fn internal_error() -> Self {
        Self::error(500, "Error interno de la aplicación")
    }
}

impl From<KillHttpResponse> for BridgeResponse {
    fn from(response: KillHttpResponse) -> Self {
        Self::json(response.status, response.body)
    }
}
