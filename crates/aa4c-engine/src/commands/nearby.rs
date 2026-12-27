use aa4c_state::{ReceiveMode, ReceivePolicy};
use aa4c_types::{CommandDescriptor, CommandError, Effect, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::CallerContext;
use crate::engine::{Command, Engine, Session};
use crate::runtime::now_secs;

/// 「所有人」模式最长允许时长：10 分钟（ADR 0003）。
const MAX_EVERYONE_SECS: u64 = 600;

struct NearbyList(CommandDescriptor);

impl Command for NearbyList {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({"peers": []}));
        };
        let peers = live.list_nearby();
        Ok(json!({"peers": peers}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetReceiveModeParams {
    mode: ReceiveMode,
    #[serde(default)]
    duration_secs: Option<u64>,
}

struct NearbyReceiveModeSet(CommandDescriptor);

impl Command for NearbyReceiveModeSet {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = SetReceiveModeParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let everyone_until = match parsed.mode {
            ReceiveMode::Everyone => {
                let secs = parsed.duration_secs.unwrap_or(MAX_EVERYONE_SECS);
                if secs == 0 || secs > MAX_EVERYONE_SECS {
                    return Err(CommandError::invalid_params(format!(
                        "duration_secs for everyone mode must be in 1..={MAX_EVERYONE_SECS}"
                    )));
                }
                Some(now_secs().saturating_add(secs))
            }
            ReceiveMode::ContactsOnly | ReceiveMode::Off => None,
        };
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let policy = ReceivePolicy {
            mode: parsed.mode,
            everyone_until,
        };
        live.set_receive_policy(&policy)?;
        Ok(json!({
            "mode": policy.mode,
            "everyone_until": policy.everyone_until,
        }))
    }
}

pub(super) fn register(engine: &mut Engine) {
    engine.register(Box::new(NearbyList(describe(
        "nearby.list",
        "List nearby people and devices discovered on local IP links.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["peers"], "properties": {"peers": {"type": "array"}}}),
    ))));

    let mut set_mode = describe(
        "nearby.receive_mode.set",
        "Set who can send to this device (contacts_only, everyone up to 10m, or off).",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["mode"],
            "additionalProperties": false,
            "properties": {
                "mode": {"type": "string", "enum": ["contacts_only", "everyone", "off"]},
                "duration_secs": {"type": "integer", "minimum": 1, "maximum": MAX_EVERYONE_SECS}
            }
        }),
        json!({"type": "object", "required": ["mode"], "properties": {"mode": {"type": "string"}}}),
    );
    set_mode.effects = vec![Effect::Trust, Effect::LocalWrite];
    set_mode.human_step = true;
    engine.register(Box::new(NearbyReceiveModeSet(set_mode)));
}
