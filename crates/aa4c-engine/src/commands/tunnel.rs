//! `tunnel.*`：在发起设备上开/关仅监听 `127.0.0.1` 的端口转发（ADR 0017）。
//!
//! 能力级别为 `act`，但 MCP 会话必须显式授予 `--allow-tunnel`（`ctx.allow_tunnel == true`）。

use aa4c_types::{CommandDescriptor, CommandError, Effect, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::CallerContext;
use crate::engine::{Command, Engine, Session};

struct TunnelList(CommandDescriptor);

impl Command for TunnelList {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({"tunnels": []}));
        };
        Ok(json!({"tunnels": live.list_tunnels()}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TunnelOpenParams {
    device: String,
    service: String,
    #[serde(default)]
    local_port: u16,
}

struct TunnelOpenCmd(CommandDescriptor);

impl Command for TunnelOpenCmd {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn authorize(&self, ctx: &CallerContext, params: &Value) -> Result<(), CommandError> {
        let parsed = TunnelOpenParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        if parsed.device.is_empty() || parsed.service.is_empty() {
            return Err(CommandError::invalid_params(
                "device and service must be non-empty",
            ));
        }
        if !ctx.allow_tunnel {
            return Err(CommandError::permission_denied(
                "opening tunnels is not granted to this session",
            )
            .with_hint("ask the user to start MCP with --allow-tunnel"));
        }
        if !ctx.allowed_targets.allows_my_device() {
            return Err(CommandError::permission_denied(
                "acting across my devices is disabled in this session",
            ));
        }
        Ok(())
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = TunnelOpenParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let (peer_key, peer_addr) = if parsed.device.contains('@') {
            live.resolve_target(&parsed.device)?
        } else {
            live.resolve_my_device(&parsed.device)?
        };
        let summary = live.open_tunnel(
            parsed.device,
            peer_key,
            peer_addr,
            parsed.service,
            parsed.local_port,
        )?;
        serde_json::to_value(summary).map_err(|e| CommandError::internal(e.to_string()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TunnelCloseParams {
    tunnel: String,
}

struct TunnelCloseCmd(CommandDescriptor);

impl Command for TunnelCloseCmd {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn authorize(&self, ctx: &CallerContext, params: &Value) -> Result<(), CommandError> {
        let parsed = TunnelCloseParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        if parsed.tunnel.is_empty() {
            return Err(CommandError::invalid_params("tunnel id cannot be empty"));
        }
        if !ctx.allow_tunnel {
            return Err(CommandError::permission_denied(
                "closing tunnels is not granted to this session",
            )
            .with_hint("ask the user to start MCP with --allow-tunnel"));
        }
        Ok(())
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = TunnelCloseParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.close_tunnel(&parsed.tunnel)?;
        Ok(json!({
            "closed": true,
            "tunnel": parsed.tunnel,
        }))
    }
}

pub(super) fn register(engine: &mut Engine) {
    engine.register(Box::new(TunnelList(describe(
        "tunnel.list",
        "List active local 127.0.0.1 port-forwarding tunnels.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["tunnels"]}),
    ))));

    let mut open = describe(
        "tunnel.open",
        "Open a local 127.0.0.1 TCP port forwarding to a service on one of my devices.",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["device", "service"],
            "additionalProperties": false,
            "properties": {
                "device": {"type": "string"},
                "service": {"type": "string"},
                "local_port": {"type": "integer", "minimum": 0, "maximum": 65535}
            }
        }),
        json!({"type": "object", "required": ["id", "device", "service", "local_addr"]}),
    );
    open.effects = vec![Effect::Network];
    open.idempotent = false;
    engine.register(Box::new(TunnelOpenCmd(open)));

    let mut close = describe(
        "tunnel.close",
        "Close an active local port-forwarding tunnel.",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["tunnel"],
            "additionalProperties": false,
            "properties": {"tunnel": {"type": "string"}}
        }),
        json!({"type": "object", "required": ["closed", "tunnel"]}),
    );
    close.effects = vec![Effect::Network];
    engine.register(Box::new(TunnelCloseCmd(close)));
}
