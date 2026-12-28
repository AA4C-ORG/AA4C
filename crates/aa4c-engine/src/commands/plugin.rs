use std::collections::BTreeMap;

use aa4c_types::{CommandDescriptor, CommandError, Effect, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::CallerContext;
use crate::engine::{Command, Engine, Session};

struct PluginList(CommandDescriptor);

impl Command for PluginList {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({ "plugins": [], "file_tags": {} }));
        };
        live.list_plugins_json()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallParams {
    wasm_path: String,
    #[serde(default)]
    granted_dirs: BTreeMap<String, String>,
    #[serde(default)]
    grant_inspect_prefix: bool,
}

struct PluginInstall(CommandDescriptor);

impl Command for PluginInstall {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = InstallParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.install_plugin(
            &parsed.wasm_path,
            parsed.granted_dirs,
            parsed.grant_inspect_prefix,
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveParams {
    id: String,
}

struct PluginRemove(CommandDescriptor);

impl Command for PluginRemove {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = RemoveParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.remove_plugin(&parsed.id)
    }
}

pub(super) fn register(engine: &mut Engine) {
    engine.register(Box::new(PluginList(describe(
        "plugin.list",
        "列出已安装的 WebAssembly 沙箱插件、声明命令与授予的语义目录能力。",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object"}),
    ))));

    let mut install = describe(
        "plugin.install",
        "安装经零导入 Wasm 沙箱校验的插件并授予语义目录能力（信任级，仅本人可确认）。",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["wasm_path"],
            "properties": {
                "wasm_path": {"type": "string", "minLength": 1},
                "granted_dirs": {
                    "type": "object",
                    "additionalProperties": {"type": "string"}
                },
                "grant_inspect_prefix": {"type": "boolean"}
            },
            "additionalProperties": false
        }),
        json!({"type": "object"}),
    );
    install.effects = vec![Effect::Trust, Effect::LocalWrite];
    install.human_step = true;
    install.idempotent = false;
    engine.register(Box::new(PluginInstall(install)));

    let mut remove = describe(
        "plugin.remove",
        "卸载已安装的插件并移除其注册命令（信任级，仅本人可确认）。",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["id"],
            "properties": { "id": {"type": "string", "minLength": 1} },
            "additionalProperties": false
        }),
        json!({"type": "object"}),
    );
    remove.effects = vec![Effect::Trust, Effect::LocalWrite];
    remove.human_step = true;
    engine.register(Box::new(PluginRemove(remove)));
}
