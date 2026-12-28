use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::PluginError;

/// 支持的插件 ABI 版本（book/src/plugins.md）。
pub const PLUGIN_ABI_VERSION: i32 = 1;
/// 单个插件最多声明的命令数。
pub const MAX_PLUGIN_COMMANDS: usize = 16;
/// 单个插件最多申请的语义目录能力数。
pub const MAX_MOVE_WITHIN_SLOTS: usize = 16;
/// 插件 ID 最大长度。
pub const MAX_PLUGIN_ID_LEN: usize = 48;
/// 插件名称与摘要最大长度。
pub const MAX_PLUGIN_TEXT_LEN: usize = 128;

/// 插件支持的事件钩子（v1 收窄为 `on_receive` 与 `on_folder_change`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginHook {
    OnReceive,
    OnFolderChange,
}

impl PluginHook {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OnReceive => "on_receive",
            Self::OnFolderChange => "on_folder_change",
        }
    }
}

/// 插件声明注册到引擎命令注册表的命令（实际注册为 `plugin.<plugin_id>.<name>`，永远只能是 `read` / `act`）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginCommandSpec {
    pub name: String,
    pub summary: String,
    #[serde(default = "default_params_schema")]
    pub params: Value,
}

fn default_params_schema() -> Value {
    serde_json::json!({"type": "object", "additionalProperties": true})
}

/// 插件声明申请的能力清单（安装时由人确认，且仅允许语义目录名而非绝对路径）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginCapabilities {
    /// 允许 `move_to` 移入的语义目录槽位（如 `inbox`、`pictures`、`documents`）。
    #[serde(default)]
    pub move_within: Vec<String>,
    /// 是否申请读取本次收到文件的前 64 KiB（默认 false，须安装时由人明确批准）。
    #[serde(default)]
    pub inspect_received_prefix: bool,
}

/// 嵌入 `.wasm` 并由 `aa4c_manifest()` 导出的插件清单（宿主只信模块导出，不读 sidecar）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub abi: i32,
    #[serde(default)]
    pub hooks: Vec<PluginHook>,
    #[serde(default)]
    pub commands: Vec<PluginCommandSpec>,
    #[serde(default)]
    pub capabilities: PluginCapabilities,
}

impl PluginManifest {
    /// 严格校验 manifest 所有字段，拒绝非法 ID、越界长度、绝对路径能力或重复命令。
    pub fn validate(&self) -> Result<(), PluginError> {
        if self.abi != PLUGIN_ABI_VERSION {
            return Err(PluginError::UnsupportedAbi(self.abi));
        }
        validate_slug(&self.id, MAX_PLUGIN_ID_LEN, "manifest.id")?;
        validate_display_text(&self.name, MAX_PLUGIN_TEXT_LEN, "manifest.name")?;
        validate_display_text(&self.version, 32, "manifest.version")?;

        if self.commands.len() > MAX_PLUGIN_COMMANDS {
            return Err(PluginError::InvalidManifest(
                "too many declared plugin commands".to_string(),
            ));
        }
        let mut cmd_names = BTreeSet::new();
        for cmd in &self.commands {
            validate_slug(&cmd.name, 48, "manifest.commands[].name")?;
            validate_display_text(
                &cmd.summary,
                MAX_PLUGIN_TEXT_LEN,
                "manifest.commands[].summary",
            )?;
            if !cmd.params.is_object() {
                return Err(PluginError::InvalidManifest(
                    "command params schema must be a JSON object".to_string(),
                ));
            }
            if !cmd_names.insert(cmd.name.as_str()) {
                return Err(PluginError::InvalidManifest(format!(
                    "duplicate plugin command name: {}",
                    cmd.name
                )));
            }
        }

        if self.capabilities.move_within.len() > MAX_MOVE_WITHIN_SLOTS {
            return Err(PluginError::InvalidManifest(
                "too many move_within capability slots".to_string(),
            ));
        }
        let mut slots = BTreeSet::new();
        for slot in &self.capabilities.move_within {
            validate_slug(slot, 32, "capabilities.move_within item")?;
            if !slots.insert(slot.as_str()) {
                return Err(PluginError::InvalidManifest(format!(
                    "duplicate move_within slot: {slot}"
                )));
            }
        }
        Ok(())
    }

    /// 返回该插件声明的第 `name` 条命令在引擎注册表里的完整 ID：`plugin.<id>.<name>`。
    pub fn full_command_id(&self, cmd_name: &str) -> String {
        format!("plugin.{}.{}", self.id, cmd_name)
    }
}

fn validate_slug(value: &str, max_len: usize, field: &str) -> Result<(), PluginError> {
    if value.is_empty() || value.len() > max_len {
        return Err(PluginError::InvalidManifest(format!(
            "{field} length must be in 1..={max_len}"
        )));
    }
    let Some(first) = value.bytes().next() else {
        return Err(PluginError::InvalidManifest(format!("{field} is empty")));
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(PluginError::InvalidManifest(format!(
            "{field} must start with lowercase ascii letter or digit"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(PluginError::InvalidManifest(format!(
            "{field} contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_display_text(value: &str, max_len: usize, field: &str) -> Result<(), PluginError> {
    if value.trim().is_empty() || value.len() > max_len {
        return Err(PluginError::InvalidManifest(format!(
            "{field} length must be in 1..={max_len}"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(PluginError::InvalidManifest(format!(
            "{field} contains control characters"
        )));
    }
    Ok(())
}
