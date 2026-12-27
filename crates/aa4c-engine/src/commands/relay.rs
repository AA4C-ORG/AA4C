use aa4c_types::{CommandDescriptor, CommandError, Effect, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::CallerContext;
use crate::engine::{Command, Engine, Session};

struct RelayStatus(CommandDescriptor);

impl Command for RelayStatus {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({
                "enabled": false,
                "reachability_note": "引擎未启动",
                "known_relays": [],
            }));
        };
        live.relay_status_json()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnableParams {
    #[serde(default)]
    public_addr: Option<String>,
    #[serde(default)]
    max_bandwidth_mbps: Option<u32>,
    #[serde(default)]
    max_circuits_total: Option<u32>,
}

struct RelayEnable(CommandDescriptor);

impl Command for RelayEnable {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = EnableParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.enable_relay(
            parsed.public_addr,
            parsed.max_bandwidth_mbps,
            parsed.max_circuits_total,
        )
    }
}

struct RelayDisable(CommandDescriptor);

impl Command for RelayDisable {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.disable_relay()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SocialSetParams {
    #[serde(default)]
    contact: Option<String>,
    #[serde(default)]
    space_id: Option<String>,
    allow: bool,
    #[serde(default)]
    social_max_circuits: Option<u32>,
    #[serde(default)]
    social_max_bandwidth_mbps: Option<u32>,
}

struct RelaySocialSet(CommandDescriptor);

impl Command for RelaySocialSet {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = SocialSetParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        match (parsed.contact.as_deref(), parsed.space_id.as_deref()) {
            (Some(c), None) => live.set_social_relay(
                c,
                parsed.allow,
                parsed.social_max_circuits,
                parsed.social_max_bandwidth_mbps,
            ),
            (None, Some(sp)) => live.set_social_relay_for_space(
                sp,
                parsed.allow,
                parsed.social_max_circuits,
                parsed.social_max_bandwidth_mbps,
            ),
            _ => Err(CommandError::invalid_params(
                "provide exactly one of contact or space_id",
            )),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayUseParams {
    device: String,
    control_addr: String,
    #[serde(default)]
    tcp_fallback_addr: Option<String>,
    #[serde(default)]
    person: Option<String>,
    #[serde(default)]
    is_social: bool,
}

struct RelayUse(CommandDescriptor);

impl Command for RelayUse {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = RelayUseParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.register_with_relay(
            &parsed.device,
            parsed.person.as_deref(),
            &parsed.control_addr,
            parsed.tcp_fallback_addr.as_deref(),
            parsed.is_social,
        )
    }
}

pub(super) fn register(engine: &mut Engine) {
    engine.register(Box::new(RelayStatus(describe(
        "relay.status",
        "Inspect local self-hosted relay status, reachability, limits, and aggregate usage.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["enabled", "reachability_note"]}),
    ))));

    let mut enable = describe(
        "relay.enable",
        "Enable this device as a self-hosted UDP relay for my devices (human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "public_addr": {"type": "string"},
                "max_bandwidth_mbps": {"type": "integer", "minimum": 1},
                "max_circuits_total": {"type": "integer", "minimum": 1}
            }
        }),
        json!({"type": "object", "required": ["enabled", "control_addr", "data_addr"]}),
    );
    enable.effects = vec![Effect::Trust, Effect::LocalWrite, Effect::Network];
    enable.human_step = true;
    engine.register(Box::new(RelayEnable(enable)));

    let mut disable = describe(
        "relay.disable",
        "Disable this device's relay and close active circuits (human only).",
        Tier::Trust,
        empty_object_schema(),
        json!({"type": "object", "required": ["enabled"]}),
    );
    disable.effects = vec![Effect::Trust, Effect::LocalWrite];
    disable.human_step = true;
    engine.register(Box::new(RelayDisable(disable)));

    let mut social = describe(
        "relay.social.set",
        "Allow or revoke social relay access for a specific contact or space with separate quota (human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["allow"],
            "additionalProperties": false,
            "properties": {
                "contact": {"type": "string"},
                "space_id": {"type": "string"},
                "allow": {"type": "boolean"},
                "social_max_circuits": {"type": "integer", "minimum": 0},
                "social_max_bandwidth_mbps": {"type": "integer", "minimum": 1}
            }
        }),
        json!({"type": "object", "required": ["allow_social_relay", "disclosure"]}),
    );
    social.effects = vec![Effect::Trust, Effect::LocalWrite];
    social.human_step = true;
    engine.register(Box::new(RelaySocialSet(social)));

    let mut use_relay = describe(
        "relay.use",
        "Register this device with a self-hosted or social relay for cross-network rendezvous and circuit fallback.",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["device", "control_addr"],
            "additionalProperties": false,
            "properties": {
                "device": {"type": "string"},
                "control_addr": {"type": "string"},
                "tcp_fallback_addr": {"type": "string"},
                "person": {"type": "string"},
                "is_social": {"type": "boolean"}
            }
        }),
        json!({"type": "object", "required": ["registered", "relay_data_addr"]}),
    );
    use_relay.effects = vec![Effect::Network, Effect::LocalWrite];
    engine.register(Box::new(RelayUse(use_relay)));
}
