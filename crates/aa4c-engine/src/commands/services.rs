//! `services.*`：远程访问服务发布与管理（ADR 0017 / book/src/network/remote-access.md）。
//!
//! 默认无任何开放服务；开放与下线均属 `trust` + `human_step` 操作；
//! 目标地址默认仅允许回环地址（127.0.0.1 / ::1），禁止 0.0.0.0 / :: 与网段代理。

use std::net::SocketAddr;

use aa4c_state::PublishedService;
use aa4c_types::{CommandDescriptor, CommandError, Effect, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::CallerContext;
use crate::engine::{Command, Engine, Session};

const DEFAULT_MAX_CONNECTIONS: u32 = 16;
const DEFAULT_MAX_BANDWIDTH_MBPS: u32 = 100;

struct ServicesList(CommandDescriptor);

impl Command for ServicesList {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({"services": [], "audits": []}));
        };
        let (services, audits) = live.list_services()?;
        Ok(json!({
            "services": services,
            "audits": audits,
        }))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishParams {
    name: String,
    target_addr: String,
    #[serde(default)]
    allow_lan_ip: bool,
    #[serde(default)]
    max_connections: Option<u32>,
    #[serde(default)]
    max_bandwidth_mbps: Option<u32>,
}

struct ServicesPublish(CommandDescriptor);

impl Command for ServicesPublish {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = PublishParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        validate_service_name(&parsed.name)?;
        let target: SocketAddr = parsed.target_addr.parse().map_err(|_| {
            CommandError::invalid_params(
                "target_addr must be an exact IP:port (no hostnames or CIDR)",
            )
        })?;
        if target.port() == 0 || target.ip().is_unspecified() {
            return Err(CommandError::invalid_params(
                "target_addr must have a non-zero port and specific IP address",
            ));
        }
        if !target.ip().is_loopback() && !parsed.allow_lan_ip {
            return Err(CommandError::permission_denied(
                "non-loopback target_addr requires explicit allow_lan_ip=true",
            )
            .with_hint("use 127.0.0.1:<port> or pass allow_lan_ip=true for a specific LAN IP"));
        }

        let max_connections = parsed.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS);
        let max_bandwidth_mbps = parsed
            .max_bandwidth_mbps
            .unwrap_or(DEFAULT_MAX_BANDWIDTH_MBPS);
        if max_connections == 0 || max_bandwidth_mbps == 0 {
            return Err(CommandError::invalid_params(
                "max_connections and max_bandwidth_mbps must be >= 1",
            ));
        }

        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let service = PublishedService {
            name: parsed.name,
            target_addr: target.to_string(),
            max_connections,
            max_bandwidth_mbps,
        };
        live.publish_service(&service)?;
        serde_json::to_value(service).map_err(|e| CommandError::internal(e.to_string()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnpublishParams {
    name: String,
}

struct ServicesUnpublish(CommandDescriptor);

impl Command for ServicesUnpublish {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = UnpublishParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        validate_service_name(&parsed.name)?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let removed = live.unpublish_service(&parsed.name)?;
        Ok(json!({
            "unpublished": removed,
            "name": parsed.name,
        }))
    }
}

fn validate_service_name(name: &str) -> Result<(), CommandError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CommandError::invalid_params(
            "service name must be 1..=64 ASCII alphanumeric/dash/underscore/dot chars",
        ));
    }
    Ok(())
}

pub(super) fn register(engine: &mut Engine) {
    engine.register(Box::new(ServicesList(describe(
        "services.list",
        "List local TCP services published to my other devices and recent audit logs.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["services", "audits"]}),
    ))));

    let mut publish = describe(
        "services.publish",
        "Publish a local TCP service (e.g. SSH or remote desktop) to my other devices (human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["name", "target_addr"],
            "additionalProperties": false,
            "properties": {
                "name": {"type": "string"},
                "target_addr": {"type": "string"},
                "allow_lan_ip": {"type": "boolean"},
                "max_connections": {"type": "integer", "minimum": 1},
                "max_bandwidth_mbps": {"type": "integer", "minimum": 1}
            }
        }),
        json!({"type": "object", "required": ["name", "target_addr"]}),
    );
    publish.effects = vec![Effect::Trust, Effect::LocalWrite, Effect::Network];
    publish.human_step = true;
    engine.register(Box::new(ServicesPublish(publish)));

    let mut unpublish = describe(
        "services.unpublish",
        "Unpublish a local TCP service and disconnect active tunnels (human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["name"],
            "additionalProperties": false,
            "properties": {"name": {"type": "string"}}
        }),
        json!({"type": "object", "required": ["unpublished", "name"]}),
    );
    unpublish.effects = vec![Effect::Trust, Effect::LocalWrite, Effect::Network];
    unpublish.human_step = true;
    engine.register(Box::new(ServicesUnpublish(unpublish)));
}
