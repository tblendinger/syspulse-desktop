use std::path::{Component, Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum StorePathError {
    #[error("Ruta fuera del directorio permitido")]
    OutsideBase,
    #[error("Nombre inválido")]
    InvalidName,
    #[error("No se pudo resolver la ruta")]
    Resolve,
}

/// UUID estricto `8-4-4-4-12` hexadecimal, igual que `REPORT_ID_PATTERN` de v1.
pub fn is_valid_report_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(index, byte)| {
        if matches!(index, 8 | 13 | 18 | 23) {
            *byte == b'-'
        } else {
            byte.is_ascii_hexdigit()
        }
    })
}

/// `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` sin NUL, igual que `BASELINE_NAME_PATTERN`.
pub fn is_valid_baseline_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 || !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn absolute_lexical(path: &Path) -> Result<PathBuf, StorePathError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| StorePathError::Resolve)?
            .join(path)
    };

    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    Ok(normalized)
}

/// Resuelve `name + extension` dentro de `base_dir`, rechazando cualquier
/// escape. Se hace de forma léxica, sin seguir symlinks, como `path.resolve`.
pub fn safe_join(base_dir: &str, name: &str, extension: &str) -> Result<PathBuf, StorePathError> {
    let base = absolute_lexical(Path::new(base_dir))?;
    let candidate = absolute_lexical(&base.join(format!("{name}{extension}")))?;
    if candidate != base && !candidate.starts_with(&base) {
        return Err(StorePathError::OutsideBase);
    }
    Ok(candidate)
}

/// Decodifica un segmento percent-encoded; devuelve `None` si es inválido.
pub fn safe_decode_segment(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let high = *bytes.get(index + 1)?;
                let low = *bytes.get(index + 2)?;
                let high = (high as char).to_digit(16)?;
                let low = (low as char).to_digit(16)?;
                output.push((high * 16 + low) as u8);
                index += 3;
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(output).ok()
}
