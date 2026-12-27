//! Redacción de credenciales en líneas de comando, equivalente a
//! `redactCommand()` de v1. Se implementa sin `regex` para no sumar
//! dependencias.

const KEYWORDS: &[&str] = &[
    "password", "passwd", "apikey", "api_key", "api-key", "secret", "token", "pwd",
];

fn match_keyword(bytes: &[u8], start: usize, keyword: &[u8]) -> Option<usize> {
    let end = start.checked_add(keyword.len())?;
    let candidate = bytes.get(start..end)?;
    candidate
        .iter()
        .zip(keyword)
        .all(|(left, right)| left.eq_ignore_ascii_case(right))
        .then_some(end)
}

fn skip_whitespace(text: &str, mut index: usize) -> usize {
    while index < text.len() {
        let Some(ch) = text[index..].chars().next() else {
            break;
        };
        if !ch.is_whitespace() {
            break;
        }
        index += ch.len_utf8();
    }
    index
}

/// Devuelve `(fin_del_prefijo, fin_del_valor)` si en `start` empieza una
/// asignación sensible completa.
fn match_secret(text: &str, start: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut keyword_end = None;
    for keyword in KEYWORDS {
        if let Some(end) = match_keyword(bytes, start, keyword.as_bytes()) {
            keyword_end = Some(end);
            break;
        }
    }
    let keyword_end = keyword_end?;

    let after_keyword = skip_whitespace(text, keyword_end);
    let separator = *bytes.get(after_keyword)?;
    if separator != b'=' && separator != b':' {
        return None;
    }
    let prefix_end = skip_whitespace(text, after_keyword + 1);
    if prefix_end >= text.len() {
        return None;
    }

    let first = bytes[prefix_end];
    let value_end = if first == b'"' || first == b'\'' {
        match bytes[prefix_end + 1..]
            .iter()
            .position(|byte| *byte == first)
        {
            Some(offset) => prefix_end + 1 + offset + 1,
            None => {
                // La regex cae al alternative `\S+` si la comilla no cierra.
                let mut end = prefix_end;
                while end < text.len() {
                    let ch = text[end..].chars().next()?;
                    if ch.is_whitespace() {
                        break;
                    }
                    end += ch.len_utf8();
                }
                end
            }
        }
    } else {
        let mut end = prefix_end;
        while end < text.len() {
            let ch = text[end..].chars().next()?;
            if ch.is_whitespace() {
                break;
            }
            end += ch.len_utf8();
        }
        end
    };

    if value_end <= prefix_end {
        return None;
    }
    Some((prefix_end, value_end))
}

/// Reemplaza el valor de `password=...`, `token: ...`, `api_key=...`, etc. por
/// `[REDACTED]`, conservando el prefijo original (mayúsculas, espacios y `=`/`:`).
pub fn redact_command(command: Option<&str>) -> Option<String> {
    let command = command?;
    if command.is_empty() {
        return Some(String::new());
    }

    let mut output = String::with_capacity(command.len());
    let mut last = 0;
    let mut index = 0;
    while index < command.len() {
        if let Some((prefix_end, value_end)) = match_secret(command, index) {
            output.push_str(&command[last..index]);
            output.push_str(&command[index..prefix_end]);
            output.push_str("[REDACTED]");
            last = value_end;
            index = value_end;
            continue;
        }
        let Some(ch) = command[index..].chars().next() else {
            break;
        };
        index += ch.len_utf8();
    }
    output.push_str(&command[last..]);
    Some(output)
}
