use serde::{Deserialize, Serialize};

use crate::error::PluginError;

/// 单次插件调用最多返回的意图数量。
pub const MAX_INTENTS_PER_CALL: usize = 32;
/// 单条通知文本最大字节数。
pub const MAX_NOTIFY_TEXT_BYTES: usize = 256;
/// 单次 `tag` 意图最多标签数。
pub const MAX_TAGS_PER_INTENT: usize = 16;
/// 单个标签最大字节数。
pub const MAX_TAG_BYTES: usize = 32;
/// 相对路径最大字节数。
pub const MAX_INTENT_PATH_BYTES: usize = 256;

/// 插件返回的声明式意图（ADR 0008 / book/src/plugins.md）。
///
/// v1 刻意不提供「调用任意引擎命令」的通用意图，只支持 `move_to`、`tag`、`notify`；
/// 任何未知 `intent` 标签在反序列化时直接拒绝。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "intent", rename_all = "snake_case")]
pub enum PluginIntent {
    /// 将本次钩子交付的文件移动到已授权语义目录下的相对子路径。
    ///
    /// `dir` 格式为 `<slot>` 或 `<slot>/<subpath>`（例如 `pictures/2026/10`），
    /// 宿主必须检查 `<slot>` 已在安装时授予该插件。
    MoveTo { file: String, dir: String },
    /// 为本次钩子交付的文件打标签。
    Tag { file: String, tags: Vec<String> },
    /// 向用户展示一条简短通知（受长度与频率限制）。
    Notify { text: String },
}

/// 校验整批插件返回意图的格式、上限与路径安全性（防御路径穿越、控制字符与超长载荷）。
pub fn validate_intents(intents: &[PluginIntent]) -> Result<(), PluginError> {
    if intents.len() > MAX_INTENTS_PER_CALL {
        return Err(PluginError::IntentRejected(format!(
            "too many intents: {} (max {MAX_INTENTS_PER_CALL})",
            intents.len()
        )));
    }
    for intent in intents {
        match intent {
            PluginIntent::MoveTo { file, dir } => {
                validate_safe_rel_path(file, "move_to.file")?;
                validate_safe_rel_path(dir, "move_to.dir")?;
            }
            PluginIntent::Tag { file, tags } => {
                validate_safe_rel_path(file, "tag.file")?;
                if tags.is_empty() || tags.len() > MAX_TAGS_PER_INTENT {
                    return Err(PluginError::IntentRejected(
                        "tag count must be in 1..=16".to_string(),
                    ));
                }
                for tag in tags {
                    if tag.trim().is_empty()
                        || tag.len() > MAX_TAG_BYTES
                        || tag.chars().any(char::is_control)
                    {
                        return Err(PluginError::IntentRejected(format!(
                            "invalid tag value: {tag}"
                        )));
                    }
                }
            }
            PluginIntent::Notify { text } => {
                if text.trim().is_empty()
                    || text.len() > MAX_NOTIFY_TEXT_BYTES
                    || text.chars().any(char::is_control)
                {
                    return Err(PluginError::IntentRejected(
                        "notify.text must be non-empty, <=256 bytes, without control chars"
                            .to_string(),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// 从 `move_to.dir` 中拆分出语义根目录槽位（首段）与槽位内相对子路径。
pub fn split_semantic_dir(dir: &str) -> Result<(&str, Option<&str>), PluginError> {
    validate_safe_rel_path(dir, "move_to.dir")?;
    match dir.split_once('/') {
        Some((slot, rest)) if !rest.is_empty() => Ok((slot, Some(rest))),
        _ => Ok((dir, None)),
    }
}

fn validate_safe_rel_path(path: &str, field: &str) -> Result<(), PluginError> {
    if path.is_empty() || path.len() > MAX_INTENT_PATH_BYTES {
        return Err(PluginError::IntentRejected(format!(
            "{field} length out of bounds"
        )));
    }
    if path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\\')
        || path.contains(':')
        || path.chars().any(char::is_control)
    {
        return Err(PluginError::IntentRejected(format!(
            "{field} must be a clean relative forward-slash path: {path}"
        )));
    }
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(PluginError::IntentRejected(format!(
                "{field} contains illegal path segment: {path}"
            )));
        }
        let upper = comp.to_ascii_uppercase();
        let stem = upper.split('.').next().unwrap_or("");
        if matches!(
            stem,
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        ) {
            return Err(PluginError::IntentRejected(format!(
                "{field} uses reserved Windows device name: {comp}"
            )));
        }
    }
    Ok(())
}
