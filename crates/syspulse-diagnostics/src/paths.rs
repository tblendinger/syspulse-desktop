//! Rutas Windows, extracción de ejecutables/payloads y detección de ejecución
//! inline. Port fiel de `src/security/paths.ts` sin depender del SO anfitrión.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::Serialize;

pub type PathResolver = dyn Fn(&str) -> String;

/// Resuelve junctions/symlinks con `canonicalize`; si falla, devuelve la ruta
/// original. Limpia el prefijo `\\?\` que agrega Windows.
pub fn resolve_real_path_sync(value: &str) -> String {
    match std::fs::canonicalize(Path::new(value)) {
        Ok(resolved) => {
            let text = resolved.to_string_lossy();
            if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
                format!(r"\\{rest}")
            } else if let Some(rest) = text.strip_prefix(r"\\?\") {
                rest.to_string()
            } else {
                text.into_owned()
            }
        }
        Err(_) => value.to_string(),
    }
}

pub struct CachedPathResolver {
    cache: HashMap<String, String>,
}

impl Default for CachedPathResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl CachedPathResolver {
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }

    pub fn resolve(&mut self, value: &str) -> String {
        if let Some(cached) = self.cache.get(value) {
            return cached.clone();
        }
        let resolved = resolve_real_path_sync(value);
        self.cache.insert(value.to_string(), resolved.clone());
        resolved
    }

    pub fn path_key(&mut self, input: &str) -> String {
        let normalized = normalize_windows_path(input);
        let resolved = self.resolve(&normalized);
        normalize_windows_path(&resolved).to_lowercase()
    }
}

fn expand_env(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && let Some(relative_end) = value[index + 1..].find('%')
        {
            let end = index + 1 + relative_end;
            if end > index + 1 {
                let name = &value[index + 1..end];
                if let Ok(replacement) = std::env::var(name) {
                    output.push_str(&replacement);
                    index = end + 1;
                    continue;
                }
                output.push_str(&value[index..=end]);
                index = end + 1;
                continue;
            }
        }
        let Some(ch) = value[index..].chars().next() else {
            break;
        };
        output.push(ch);
        index += ch.len_utf8();
    }
    output
}

fn ends_with_separator(value: &str) -> bool {
    value.ends_with('\\')
}

/// Implementación portable de `path.win32.normalize` para las rutas que usa
/// el motor (unidades, UNC, relativas y separadores mixtos).
fn normalize_win32(value: &str) -> String {
    if value.is_empty() {
        return ".".to_string();
    }
    let replaced = value.replace('/', "\\");
    let bytes = replaced.as_bytes();
    let mut root = String::new();
    let mut remainder = replaced.as_str();
    let mut rooted = false;

    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.get(2) == Some(&b'\\') {
            root = replaced[..3].to_string();
            remainder = &replaced[3..];
            rooted = true;
        } else {
            root = replaced[..2].to_string();
            remainder = &replaced[2..];
            rooted = false;
        }
    } else if let Some(after) = replaced.strip_prefix(r"\\") {
        let mut parts = after.splitn(3, '\\');
        let server = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        if !server.is_empty() && !share.is_empty() {
            root = format!(r"\\{server}\{share}");
            remainder = parts.next().unwrap_or("");
            rooted = true;
        } else {
            root = r"\\".to_string();
            remainder = after;
            rooted = true;
        }
    } else if let Some(after) = replaced.strip_prefix('\\') {
        root = "\\".to_string();
        remainder = after;
        rooted = true;
    }

    let mut stack: Vec<&str> = Vec::new();
    for segment in remainder.split('\\') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if let Some(last) = stack.last() {
                if *last != ".." {
                    stack.pop();
                } else if !rooted {
                    stack.push(segment);
                }
            } else if !rooted {
                stack.push(segment);
            }
            continue;
        }
        stack.push(segment);
    }

    let joined = stack.join("\\");
    let joined_empty = joined.is_empty();
    let mut result = if root.is_empty() {
        if joined_empty {
            ".".to_string()
        } else {
            joined
        }
    } else if joined_empty {
        root.clone()
    } else if root.ends_with('\\') || root.ends_with(':') {
        format!("{root}{joined}")
    } else {
        format!("{root}\\{joined}")
    };

    if ends_with_separator(&replaced)
        && result != "."
        && !result.ends_with('\\')
        && result != root
        && !(root.is_empty() && joined_empty)
    {
        result.push('\\');
    }
    result
}

/// Normaliza una ruta Windows aunque el proceso corra en otro SO.
pub fn normalize_windows_path(input: &str) -> String {
    let mut value = input.trim().trim_matches('"').to_string();
    if let Some(rest) = value.strip_prefix(r"\\?\") {
        value = rest.to_string();
    }
    value = expand_env(&value);
    normalize_win32(&value)
}

/// Clave estable: ruta normalizada, resuelta y en minúsculas.
pub fn path_key(input: &str) -> String {
    path_key_with(input, &resolve_real_path_sync)
}

pub fn path_key_with(input: &str, resolve: &PathResolver) -> String {
    let normalized = normalize_windows_path(input);
    let resolved = resolve(&normalized);
    normalize_windows_path(&resolved).to_lowercase()
}

pub fn is_windows_absolute(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.first() == Some(&b'\\') || bytes.first() == Some(&b'/') {
        return true;
    }
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

pub fn win32_basename(value: &str) -> String {
    let normalized = value.replace('/', "\\");
    normalized.rsplit('\\').next().unwrap_or("").to_string()
}

pub fn win32_extname(value: &str) -> String {
    let base = win32_basename(value);
    match base.rfind('.') {
        Some(index) if index > 0 => base[index..].to_lowercase(),
        _ => String::new(),
    }
}

/// Extrae best-effort el ejecutable de una línea de comando de persistencia.
pub fn extract_executable_path(command: Option<&str>) -> Option<String> {
    let command = command?;
    let value = command.trim();
    if value.is_empty() {
        return None;
    }

    if let Some(rest) = value.strip_prefix('"') {
        return match rest.find('"') {
            Some(end) if end > 0 => Some(rest[..end].to_string()),
            _ => None,
        };
    }

    const EXTENSIONS: &[&str] = &[
        ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".lnk",
    ];
    let mut boundaries: Vec<usize> = value
        .char_indices()
        .filter(|(_, ch)| ch.is_whitespace())
        .map(|(index, _)| index)
        .collect();
    boundaries.push(value.len());
    for boundary in boundaries {
        let prefix = &value[..boundary];
        let lower = prefix.to_lowercase();
        if let Some(extension) = EXTENSIONS.iter().find(|ext| lower.ends_with(**ext))
            && prefix.len() > extension.len()
        {
            return Some(prefix.to_string());
        }
    }

    value
        .split_whitespace()
        .next()
        .filter(|first| !first.is_empty())
        .map(str::to_string)
}

const INTERPRETER_NAMES: &[&str] = &[
    "powershell",
    "pwsh",
    "cmd",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
];

const PAYLOAD_EXTENSIONS: &[&str] = &[
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
    ".dll", ".exe",
];

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PersistenceTargets {
    pub executable: Option<String>,
    pub payloads: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InlineExecutionFlags {
    pub encoded_command: bool,
    pub download: bool,
    pub hidden: bool,
    pub url: Option<String>,
}

fn interpreter_name(executable: &str) -> String {
    let base = win32_basename(executable).to_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

fn has_payload_extension(value: &str) -> bool {
    PAYLOAD_EXTENSIONS.contains(&win32_extname(value).as_str())
}

fn clean_payload(raw: &str) -> Option<String> {
    let mut value = raw
        .trim()
        .trim_matches(|ch| ch == '"' || ch == '\'')
        .to_string();
    value = value.trim_end_matches([';', ')', ']', '}']).to_string();
    if value.is_empty() {
        return None;
    }
    let lower = value.to_ascii_lowercase();
    if let Some(index) = lower.find("://") {
        let scheme = &lower[..index];
        if !scheme.is_empty() && scheme.chars().all(|ch| ch.is_ascii_alphabetic()) {
            return None;
        }
    }

    if let Some(comma) = value.find(',') {
        let before = &value[..comma];
        if has_payload_extension(before) {
            value = before.to_string();
        }
    }

    has_payload_extension(&value).then_some(value)
}

fn path_like_token_starts(value: &str, index: usize) -> bool {
    let bytes = value.as_bytes();
    let rest = &value[index..];
    if rest.starts_with(r"\\") || rest.starts_with(r".\") {
        return true;
    }
    if index + 2 < bytes.len()
        && bytes[index].is_ascii_alphabetic()
        && bytes[index + 1] == b':'
        && bytes[index + 2] == b'\\'
    {
        return true;
    }
    if let Some(after_percent) = rest.strip_prefix('%')
        && let Some(close) = after_percent.find('%')
        && close > 0
        && after_percent.as_bytes().get(close + 1) == Some(&b'\\')
    {
        return true;
    }
    false
}

fn consume_path_token(value: &str, start: usize) -> usize {
    let mut end = start;
    while end < value.len() {
        let Some(ch) = value[end..].chars().next() else {
            break;
        };
        if ch.is_whitespace() || ch == '"' || ch == '\'' {
            break;
        }
        end += ch.len_utf8();
    }
    end
}

/// Si el comando arranca con un intérprete/LOLBin, devuelve también los
/// scripts/DLLs pasados por argumento (`-File`, `/c`, `//B`, etc.).
pub fn extract_persistence_targets(command: Option<&str>) -> PersistenceTargets {
    let executable = extract_executable_path(command);
    let Some(command) = command else {
        return PersistenceTargets {
            executable,
            payloads: Vec::new(),
        };
    };
    let Some(executable_ref) = executable.as_deref() else {
        return PersistenceTargets {
            executable,
            payloads: Vec::new(),
        };
    };
    if !INTERPRETER_NAMES.contains(&interpreter_name(executable_ref).as_str()) {
        return PersistenceTargets {
            executable,
            payloads: Vec::new(),
        };
    }

    let mut payloads = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |candidate: Option<String>| {
        let Some(candidate) = candidate else {
            return;
        };
        let key = normalize_windows_path(&candidate).to_lowercase();
        if seen.insert(key) {
            payloads.push(candidate);
        }
    };

    let mut search_from = 0;
    while let Some(offset) = command[search_from..].find('"') {
        let start = search_from + offset + 1;
        let Some(end_offset) = command[start..].find('"') else {
            break;
        };
        let end = start + end_offset;
        if end > start {
            push(clean_payload(&command[start..end]));
        }
        search_from = end + 1;
    }

    let mut index = 0;
    while index < command.len() {
        if path_like_token_starts(command, index) {
            let end = consume_path_token(command, index);
            push(clean_payload(&command[index..end]));
            index = end;
            continue;
        }
        let Some(ch) = command[index..].chars().next() else {
            break;
        };
        index += ch.len_utf8();
    }

    let primary_key = normalize_windows_path(executable_ref).to_lowercase();
    PersistenceTargets {
        executable,
        payloads: payloads
            .into_iter()
            .filter(|payload| normalize_windows_path(payload).to_lowercase() != primary_key)
            .collect(),
    }
}

pub fn extract_command_payloads(command: Option<&str>) -> Vec<String> {
    extract_persistence_targets(command).payloads
}

fn is_word_byte(byte: Option<u8>) -> bool {
    matches!(byte, Some(byte) if byte.is_ascii_alphanumeric() || byte == b'_')
}

fn is_boundary_before(text: &str, index: usize) -> bool {
    if index == 0 {
        return true;
    }
    let previous = text[..index].chars().next_back();
    previous.map(char::is_whitespace).unwrap_or(false)
}

fn skip_whitespace(text: &str, index: usize) -> (usize, bool) {
    let mut cursor = index;
    while cursor < text.len() {
        let Some(ch) = text[cursor..].chars().next() else {
            break;
        };
        if !ch.is_whitespace() {
            break;
        }
        cursor += ch.len_utf8();
    }
    (cursor, cursor > index)
}

fn starts_with_ci(haystack: &str, index: usize, needle: &str) -> bool {
    haystack
        .as_bytes()
        .get(index..index + needle.len())
        .is_some_and(|slice| slice.eq_ignore_ascii_case(needle.as_bytes()))
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    let haystack = haystack.to_ascii_lowercase();
    haystack.contains(&needle.to_ascii_lowercase())
}

fn has_bounded_word(lower: &str, word: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut from = 0;
    while let Some(offset) = lower[from..].find(word) {
        let start = from + offset;
        let end = start + word.len();
        let before_ok = start == 0 || !is_word_byte(bytes.get(start - 1).copied());
        let after_ok = end >= bytes.len() || !is_word_byte(bytes.get(end).copied());
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
        if from >= lower.len() {
            break;
        }
    }
    false
}

fn hidden_after_whitespace(text: &str, lower: &str, index: usize) -> bool {
    let (after_ws, had_ws) = skip_whitespace(text, index);
    if !had_ws || !starts_with_ci(lower, after_ws, "hidden") {
        return false;
    }
    let end = after_ws + "hidden".len();
    end >= lower.len() || !is_word_byte(lower.as_bytes().get(end).copied())
}

/// Señales de ejecución inline (sin archivo en disco) en una persistencia.
pub fn detect_inline_execution(command: Option<&str>) -> InlineExecutionFlags {
    let Some(command) = command else {
        return InlineExecutionFlags::default();
    };
    let lower = command.to_ascii_lowercase();

    let mut encoded_command = contains_ci(command, "frombase64string");
    if !encoded_command {
        let mut from = 0;
        while let Some(offset) = lower[from..].find("-enc") {
            let start = from + offset;
            if is_boundary_before(&lower, start) {
                // `-enc` y `-encodedcommand` con boundary al final.
                let after_enc = start + 4;
                if starts_with_ci(&lower, start, "-encodedcommand") {
                    let end = start + "-encodedcommand".len();
                    if end >= lower.len() || !is_word_byte(lower.as_bytes().get(end).copied()) {
                        encoded_command = true;
                        break;
                    }
                } else if after_enc >= lower.len()
                    || !is_word_byte(lower.as_bytes().get(after_enc).copied())
                {
                    encoded_command = true;
                    break;
                }
            }
            from = start + 1;
            if from >= lower.len() {
                break;
            }
        }
    }

    let download = contains_ci(command, "downloadstring")
        || contains_ci(command, "invoke-webrequest")
        || has_bounded_word(&lower, "iwr")
        || has_bounded_word(&lower, "curl")
        || has_bounded_word(&lower, "wget")
        || contains_ci(command, "net.webclient");

    let mut hidden = false;
    let mut scan_from = 0;
    while scan_from < lower.len() {
        let Some(offset) = lower[scan_from..].find('-') else {
            break;
        };
        let start = scan_from + offset;
        if is_boundary_before(&lower, start) {
            if starts_with_ci(&lower, start, "-windowstyle")
                && hidden_after_whitespace(command, &lower, start + "-windowstyle".len())
            {
                hidden = true;
                break;
            }
            if starts_with_ci(&lower, start, "-w")
                && hidden_after_whitespace(command, &lower, start + 2)
            {
                hidden = true;
                break;
            }
        }
        scan_from = start + 1;
        if scan_from >= lower.len() {
            break;
        }
    }
    if !hidden {
        let target = "-windowstyle";
        let mut from = 0;
        while let Some(offset) = lower[from..].find(target) {
            let start = from + offset;
            if hidden_after_whitespace(command, &lower, start + target.len()) {
                hidden = true;
                break;
            }
            from = start + 1;
            if from >= lower.len() {
                break;
            }
        }
    }

    let url = find_url(command);
    InlineExecutionFlags {
        encoded_command,
        download,
        hidden,
        url,
    }
}

fn find_url(command: &str) -> Option<String> {
    let lower = command.to_ascii_lowercase();
    let mut best: Option<usize> = None;
    for scheme in ["http://", "https://"] {
        if let Some(position) = lower.find(scheme) {
            best = Some(best.map_or(position, |current| current.min(position)));
        }
    }
    let start = best?;
    let mut end = start;
    while end < command.len() {
        let Some(ch) = command[end..].chars().next() else {
            break;
        };
        if ch.is_whitespace() || ch == '"' || ch == '\'' {
            break;
        }
        end += ch.len_utf8();
    }
    Some(command[start..end].to_string())
}
