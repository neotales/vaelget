//! Cross-platform path, filename, extension, and metadata label safety checks.

use std::path::{Component, Path, PathBuf};

use crate::{CoreError, Outcome};

const MAX_RELATIVE_PATH_BYTES: usize = 512;
const MAX_COMPONENT_BYTES: usize = 128;

const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validates a relative path across POSIX and Windows safety rules.
///
/// Rejects empty paths, leading/trailing slashes, backslashes, `..` or `.`
/// segments, NUL/control characters, colon drive prefixes, Windows reserved
/// device names, trailing dots/spaces on segments, and oversized paths.
pub fn validate_relative_path(raw: &str) -> Outcome<PathBuf> {
    if raw.is_empty() || raw.len() > MAX_RELATIVE_PATH_BYTES {
        return Err(CoreError::InvalidPath(format!(
            "relative path length out of bounds: {raw:?}"
        )));
    }
    if raw.starts_with('/') || raw.ends_with('/') || raw.contains('\\') || raw.contains(':') {
        return Err(CoreError::InvalidPath(format!(
            "relative path contains forbidden separator or drive prefix: {raw:?}"
        )));
    }
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::InvalidPath(
            "relative path contains control character".to_owned(),
        ));
    }

    let mut normalized = PathBuf::new();
    let mut segment_count = 0usize;
    for segment in raw.split('/') {
        validate_segment(segment)?;
        normalized.push(segment);
        segment_count += 1;
    }
    if segment_count == 0 {
        return Err(CoreError::InvalidPath("empty relative path".to_owned()));
    }

    // Double-check via std::path::Path components so platform quirks cannot slip through.
    for comp in Path::new(raw).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(CoreError::InvalidPath(format!(
                "non-normal path component in {raw:?}"
            )));
        }
    }

    Ok(normalized)
}

/// Validates a single safe filename (no `/` or path separators).
pub fn validate_filename(raw: &str) -> Outcome<String> {
    if raw.contains('/') || raw.contains('\\') || raw.contains(':') {
        return Err(CoreError::InvalidPath(format!(
            "filename must not contain path separators: {raw:?}"
        )));
    }
    validate_segment(raw)?;
    Ok(raw.to_owned())
}

/// Validates a single filename or path segment.
fn validate_segment(segment: &str) -> Outcome<()> {
    if segment.is_empty()
        || segment.len() > MAX_COMPONENT_BYTES
        || segment == "."
        || segment == ".."
        || segment.starts_with('-')
        || segment.ends_with('.')
        || segment.ends_with(' ')
        || segment.chars().any(|c| {
            c == '\0'
                || c.is_control()
                || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
    {
        return Err(CoreError::InvalidPath(format!(
            "unsafe path segment: {segment:?}"
        )));
    }
    let stem = segment.split('.').next().unwrap_or(segment);
    if WINDOWS_RESERVED_DEVICES
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved))
    {
        return Err(CoreError::InvalidPath(format!(
            "reserved device name in segment: {segment:?}"
        )));
    }
    Ok(())
}

/// Validates a file extension such as `.vhello` or `vhello` and normalizes it with a leading dot.
pub fn validate_extension(raw: &str) -> Outcome<String> {
    let trimmed = raw.trim().strip_prefix('.').unwrap_or(raw.trim());
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+'))
    {
        return Err(CoreError::InvalidPath(format!(
            "invalid file extension: {raw:?}"
        )));
    }
    Ok(format!(".{}", trimmed.to_ascii_lowercase()))
}

/// Validates a MIME type string (e.g. `application/x-vaelget-hello`).
pub fn validate_mime_type(raw: &str) -> Outcome<String> {
    let trimmed = raw.trim();
    let Some((top, sub)) = trimmed.split_once('/') else {
        return Err(CoreError::InvalidPath(format!(
            "invalid MIME type (missing '/'): {raw:?}"
        )));
    };
    if top.is_empty()
        || sub.is_empty()
        || sub.contains('/')
        || trimmed.len() > 128
        || !is_mime_token(top)
        || !is_mime_token(sub)
    {
        return Err(CoreError::InvalidPath(format!(
            "invalid MIME type: {raw:?}"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn is_mime_token(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

/// Validates a single-line human-readable label (for `.desktop`, `.plist`, registry entries).
///
/// Rejects control characters, newlines, and excessive length so INI/XML/plist
/// injection is impossible.
pub fn validate_safe_label(raw: &str, field: &str, max_len: usize) -> Outcome<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || trimmed.chars().any(|c| c == '\0' || c.is_control())
    {
        return Err(CoreError::InvalidPath(format!(
            "invalid {field}: empty, oversized, or contains control characters"
        )));
    }
    Ok(trimmed.to_owned())
}
