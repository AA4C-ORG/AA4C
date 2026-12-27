use aa4c_types::{CommandDescriptor, CommandError, Effect, PathAccess, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::{CallerContext, RootScope};
use crate::engine::{Command, Engine, Session};

struct ConfigGet(CommandDescriptor);

impl Command for ConfigGet {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let cfg = match session.live() {
            Some(live) => live.config(),
            None => aa4c_state::AppConfig::default(),
        };
        serde_json::to_value(cfg).map_err(|e| CommandError::internal(e.to_string()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigSetParams {
    key: String,
    value: Value,
}

struct ConfigSet(CommandDescriptor);

impl Command for ConfigSet {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn authorize(&self, ctx: &CallerContext, params: &Value) -> Result<(), CommandError> {
        let parsed = ConfigSetParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        // 路径类配置（receive.save_to）受可写根目录策略约束；受限会话无权改到任意宿主机路径。
        if parsed.key == "receive.save_to" && matches!(ctx.write_roots, RootScope::Granted(_)) {
            return Err(CommandError::permission_denied(
                "restricted session cannot change receive.save_to to an arbitrary host path",
            )
            .with_hint("change receive.save_to from the app or CLI"));
        }
        Ok(())
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = ConfigSetParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let updated =
            live.update_config(|cfg| match parsed.key.as_str() {
                "me.device_name" => {
                    let s = parsed.value.as_str().ok_or_else(|| {
                        CommandError::invalid_params("me.device_name must be string")
                    })?;
                    cfg.me.device_name = s.to_string();
                    Ok(())
                }
                "receive.save_to" => {
                    let s = parsed.value.as_str().ok_or_else(|| {
                        CommandError::invalid_params("receive.save_to must be string")
                    })?;
                    cfg.receive.save_to = s.to_string();
                    Ok(())
                }
                "network.remote" => {
                    let b = parsed.value.as_bool().ok_or_else(|| {
                        CommandError::invalid_params("network.remote must be bool")
                    })?;
                    cfg.network.remote = b;
                    Ok(())
                }
                "network.port_mapping" => {
                    let b = parsed.value.as_bool().ok_or_else(|| {
                        CommandError::invalid_params("network.port_mapping must be bool")
                    })?;
                    cfg.network.port_mapping = b;
                    Ok(())
                }
                "agents.accept_from_my_devices" => {
                    let b = parsed.value.as_bool().ok_or_else(|| {
                        CommandError::invalid_params("agents.accept_from_my_devices must be bool")
                    })?;
                    cfg.agents.accept_from_my_devices = b;
                    Ok(())
                }
                "relay.max_bandwidth_mbps" => {
                    let n = parsed
                        .value
                        .as_u64()
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| {
                            CommandError::invalid_params("relay.max_bandwidth_mbps must be u32")
                        })?;
                    cfg.relay.max_bandwidth_mbps = n;
                    Ok(())
                }
                _ => Err(CommandError::invalid_params(format!(
                    "unknown or non-configurable key: {}",
                    parsed.key
                ))),
            })?;
        serde_json::to_value(updated).map_err(|e| CommandError::internal(e.to_string()))
    }
}

pub(super) fn register(engine: &mut Engine) {
    engine.register(Box::new(ConfigGet(describe(
        "config.get",
        "Read the current non-trust configuration.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object"}),
    ))));

    let mut set = describe(
        "config.set",
        "Update one non-trust configuration key atomically.",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["key", "value"],
            "additionalProperties": false,
            "properties": {
                "key": {"type": "string"},
                "value": {}
            }
        }),
        json!({"type": "object"}),
    );
    set.effects = vec![Effect::LocalWrite];
    set.path_access = PathAccess::Write;
    engine.register(Box::new(ConfigSet(set)));
}
