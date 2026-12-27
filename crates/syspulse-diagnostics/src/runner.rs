//! Contrato de ejecución de comandos del sistema y token de cancelación
//! compartido entre el motor y el adaptador de plataforma.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::types::{CommandOptions, CommandResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelReason {
    User,
    GlobalTimeout,
}

#[derive(Debug, Default)]
struct CancelTokenInner {
    cancelled: AtomicBool,
    reason: Mutex<Option<CancelReason>>,
}

/// Token clonable y thread-safe. El primer motivo gana: un timeout posterior no
/// pisa una cancelación del usuario ya registrada.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    inner: Arc<CancelTokenInner>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Marca la cancelación si todavía no estaba activa. Devuelve `true` si
    /// esta llamada fue la que activó el token.
    pub fn cancel(&self, reason: CancelReason) -> bool {
        let mut slot = self.inner.reason.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            return false;
        }
        *slot = Some(reason);
        self.inner.cancelled.store(true, Ordering::Release);
        true
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    pub fn reason(&self) -> Option<CancelReason> {
        *self.inner.reason.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Corre un comando y devuelve siempre un resultado clasificado; los errores
/// de lanzamiento se traducen a `exitCode = 1`, igual que v1.
pub trait CommandRunner: Send + Sync {
    fn run(&self, file: &str, args: &[String], options: &CommandOptions) -> CommandResult;
}

pub fn command_args(args: &[&str]) -> Vec<String> {
    args.iter().map(|value| (*value).to_string()).collect()
}
