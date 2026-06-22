use std::path::Path;

use sha2::Digest;

pub(crate) fn display_json_scalar(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(value) => sanitize(value),
        serde_json::Value::Number(value) => value.to_string(),
        serde_json::Value::Bool(value) => value.to_string(),
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => serde_json::to_string(value)
            .map(|value| sanitize(&value))
            .unwrap_or_else(|_| "(unrenderable)".to_string()),
        serde_json::Value::Null => "(absent)".to_string(),
    }
}

pub(crate) fn sha256_hex_prefix(value: &str) -> String {
    let digest = sha2::Sha256::digest(value.as_bytes());
    digest.iter().take(8).map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn sha256_bytes_hex_prefix(value: &[u8]) -> String {
    let digest = sha2::Sha256::digest(value);
    digest.iter().take(8).map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn sanitize_oauth_text(value: &str) -> String {
    sanitize(value)
        .split_whitespace()
        .map(|part| if looks_like_compact_jwt(part) { "[redacted]" } else { part })
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn looks_like_compact_jwt(value: &str) -> bool {
    let trimmed = value.trim_matches(|ch: char| {
        !(ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.')
    });
    trimmed.len() > 40 && trimmed.matches('.').count() == 2
}

pub(crate) fn display_optional(value: &Option<String>) -> String {
    value.as_deref().map(sanitize).unwrap_or_else(|| "(absent)".to_string())
}

pub(crate) fn sanitize(value: &str) -> String {
    const MAX_FIELD_LEN: usize = 120;
    let mut sanitized = String::new();
    for ch in value.chars().take(MAX_FIELD_LEN) {
        if ch.is_ascii_graphic() || ch == ' ' {
            sanitized.push(ch);
        } else {
            sanitized.push('?');
        }
    }
    if value.chars().count() > MAX_FIELD_LEN {
        sanitized.push_str("...");
    }
    sanitized
}

pub(crate) fn sanitize_path(path: &Path) -> String {
    sanitize(&path.display().to_string())
}
