//! Heurísticas compartidas: rutas de baja confianza e interfaz loopback.

/// Equivalentes a `/\\appdata\\local\\temp\\|\\windows\\temp\\|\\downloads\\|\\\$recycle\.bin\\|\\public\\/i`.
const UNUSUAL_PATH_NEEDLES: &[&str] = &[
    r"\appdata\local\temp\",
    r"\windows\temp\",
    r"\downloads\",
    r"\$recycle.bin\",
    r"\public\",
];

/// Rutas de baja confianza: temporales, descargas, públicas o papelera.
pub fn is_unusual_path(value: &str) -> bool {
    let lower = value.to_lowercase();
    UNUSUAL_PATH_NEEDLES
        .iter()
        .any(|needle| lower.contains(needle))
}

/// Quita un `[` inicial y un `]` final, como `address.replace(/^\[|\]$/g, '')`.
pub fn is_loopback(address: &str) -> bool {
    let value = address.strip_prefix('[').unwrap_or(address);
    let value = value.strip_suffix(']').unwrap_or(value);
    value == "::1" || value == "localhost" || value.starts_with("127.")
}
