//! 线路上的相对路径与文本安全校验（L0 第一道防线，纯计算无 I/O）。
//!
//! 拒绝：`..`、`.`、空段、绝对路径、反斜杠、Windows 盘符与保留设备名（含带扩展名变体）、
//! 尾部点/空格（Windows 静默裁剪陷阱）、控制字符与 Unicode 双向文本控制符。

use crate::error::WireError;

/// 线路上允许的相对路径最大字节数。
pub const MAX_REL_PATH_BYTES: usize = 1024;
/// 相对路径最大目录深度。
pub const MAX_PATH_DEPTH: usize = 64;
/// 单个路径组件最大字节数。
pub const MAX_PATH_COMPONENT_BYTES: usize = 255;

/// Windows 保留设备名（不区分大小写，带扩展名如 `CON.txt` 同样非法）。
const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// 校验发送条目中的相对路径：只允许使用 `/` 分隔的干净相对路径。
pub fn validate_relative_path(path: &str) -> Result<(), WireError> {
    if path.is_empty() || path.len() > MAX_REL_PATH_BYTES {
        return Err(WireError::InvalidField("relative path length"));
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(WireError::InvalidField(
            "relative path must not start or end with `/`",
        ));
    }
    if path.contains('\\') || path.contains(':') {
        return Err(WireError::InvalidField(
            "relative path contains forbidden separator or drive colon",
        ));
    }
    if path.chars().any(is_forbidden_char) {
        return Err(WireError::InvalidField(
            "relative path contains control or bidi character",
        ));
    }

    let mut depth: usize = 0;
    for component in path.split('/') {
        depth = depth
            .checked_add(1)
            .ok_or(WireError::InvalidField("relative path too deep"))?;
        if depth > MAX_PATH_DEPTH {
            return Err(WireError::InvalidField("relative path exceeds max depth"));
        }
        validate_path_component(component)?;
    }
    Ok(())
}

fn validate_path_component(component: &str) -> Result<(), WireError> {
    if component.is_empty() || component.len() > MAX_PATH_COMPONENT_BYTES {
        return Err(WireError::InvalidField("path component length"));
    }
    if component == "." || component == ".." {
        return Err(WireError::InvalidField("path traversal component"));
    }
    if component.ends_with(' ') || component.ends_with('.') {
        return Err(WireError::InvalidField(
            "path component must not end with space or dot",
        ));
    }
    let stem = component.split('.').next().unwrap_or(component);
    if WINDOWS_RESERVED_NAMES
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved))
    {
        return Err(WireError::InvalidField(
            "Windows reserved device name in path",
        ));
    }
    Ok(())
}

/// 校验简短标识符（transfer_id、request_id、service 名等）：ASCII 安全字符、非空且有上限。
pub(crate) fn validate_identifier(
    value: &str,
    max_bytes: usize,
    field: &'static str,
) -> Result<(), WireError> {
    if value.is_empty() || value.len() > max_bytes {
        return Err(WireError::InvalidField(field));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(WireError::InvalidField(field));
    }
    Ok(())
}

/// 校验 64 字符十六进制哈希摘要（如 BLAKE3）。
pub(crate) fn validate_hex_digest_32(value: &str, field: &'static str) -> Result<(), WireError> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WireError::InvalidField(field));
    }
    Ok(())
}

/// 校验控制消息里的普通单行原因/说明文本。
pub(crate) fn validate_reason_text(
    value: &str,
    max_bytes: usize,
    field: &'static str,
) -> Result<(), WireError> {
    if value.len() > max_bytes || value.chars().any(is_forbidden_char) {
        return Err(WireError::InvalidField(field));
    }
    Ok(())
}

/// 拒绝 ASCII/Unicode 控制字符与双向文本覆盖符。
pub(crate) fn is_forbidden_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
        )
}
