use std::net::SocketAddr;

use aa4c_id::PublicKey;
use aa4c_types::{CommandDescriptor, CommandError, Effect, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::CallerContext;
use crate::engine::{Command, Engine, Session};

struct DevicesList(CommandDescriptor);

impl Command for DevicesList {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({"devices": []}));
        };
        let devices: Vec<Value> = live
            .list_my_devices()
            .into_iter()
            .map(|d| {
                let tier = PublicKey::from_hex(&d.device_hex)
                    .ok()
                    .and_then(|k| live.peer_connection_tier(&k));
                json!({
                    "device_hex": d.device_hex,
                    "device_fingerprint": d.device_fingerprint,
                    "name": d.name,
                    "platform": d.platform,
                    "role": d.role,
                    "addr": d.addr,
                    "is_self": d.is_self,
                    "revoked": d.revoked,
                    "connection_tier": tier.map(|t| t.as_str()),
                    "connection_tier_label": tier.map(|t| t.label_zh()),
                })
            })
            .collect();
        Ok(json!({"devices": devices}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinAcceptParams {
    device_pubkey: String,
    name: String,
    platform: String,
    #[serde(default)]
    addr: Option<String>,
}

struct DevicesJoinAccept(CommandDescriptor);

impl Command for DevicesJoinAccept {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = JoinAcceptParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let key = PublicKey::from_hex(&parsed.device_pubkey)
            .map_err(|e| CommandError::invalid_params(format!("invalid device_pubkey: {e}")))?;
        let addr = match parsed.addr {
            Some(s) => Some(
                s.parse::<SocketAddr>()
                    .map_err(|e| CommandError::invalid_params(format!("invalid addr: {e}")))?,
            ),
            None => None,
        };
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let (local_id, cert) =
            live.issue_standard_device_join(key, &parsed.name, &parsed.platform, addr)?;
        Ok(json!({
            "person": local_id.person,
            "epoch_chain": local_id.epoch_chain,
            "device_cert": cert,
        }))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeParams {
    device: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    recovery_code: Option<String>,
}

struct DevicesRevoke(CommandDescriptor);

impl Command for DevicesRevoke {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = RevokeParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported(
                "devices.revoke is not implemented yet",
            ));
        };
        let needle = parsed.device.strip_prefix("my:").unwrap_or(&parsed.device);
        let target_key = if let Ok(k) = PublicKey::from_hex(needle) {
            k
        } else {
            let devices = live.list_my_devices();
            // 优先匹配唯一短指纹；按显示名查找时，若有多台同名设备必须报歧义并零吊销（P0-03）。
            let fp_matches: Vec<_> = devices
                .iter()
                .filter(|d| !d.is_self && d.device_fingerprint == needle)
                .collect();
            let chosen = if let [only] = fp_matches.as_slice() {
                *only
            } else {
                let name_matches: Vec<_> = devices
                    .iter()
                    .filter(|d| !d.is_self && !d.revoked && d.name == needle)
                    .collect();
                match name_matches.as_slice() {
                    [only] => *only,
                    [] => {
                        return Err(CommandError::not_found(format!(
                            "device `{}` not found",
                            parsed.device
                        )));
                    }
                    many => {
                        let candidates: Vec<String> = many
                            .iter()
                            .map(|d| format!("{} ({})", d.name, d.device_fingerprint))
                            .collect();
                        return Err(CommandError::invalid_params(format!(
                            "device `{}` is ambiguous ({} matching devices); refusing to revoke",
                            parsed.device,
                            many.len()
                        ))
                        .with_hint(format!(
                            "specify the exact device fingerprint: {}",
                            candidates.join(", ")
                        )));
                    }
                }
            };
            PublicKey::from_hex(&chosen.device_hex)
                .map_err(|_| CommandError::internal("corrupt device hex"))?
        };
        let rev = live.revoke_my_device(
            target_key,
            parsed.reason.as_deref().unwrap_or("revoked"),
            parsed.recovery_code.as_deref(),
        )?;
        Ok(json!({
            "revoked": true,
            "device_fingerprint": rev.target_device.fingerprint().short_hex(),
            "revocation": rev,
        }))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DevicesRunParams {
    device: String,
    command: String,
    #[serde(default)]
    params: Option<Value>,
}

struct DevicesRun(CommandDescriptor);

impl Command for DevicesRun {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn authorize(&self, ctx: &CallerContext, params: &Value) -> Result<(), CommandError> {
        let parsed = DevicesRunParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        if parsed.device.is_empty() || parsed.command.is_empty() {
            return Err(CommandError::invalid_params(
                "device and command must be non-empty",
            ));
        }
        if !ctx.allowed_targets.allows_my_device() {
            return Err(CommandError::permission_denied(
                "acting across my devices is disabled in this session",
            )
            .with_hint("remove --no-my-devices to allow devices.run"));
        }
        Ok(())
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = DevicesRunParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let (peer_key, peer_addr) = live.resolve_my_device(&parsed.device)?;
        let inner_params = parsed.params.unwrap_or_else(|| json!({}));
        let result = live.run_remote_command(peer_key, peer_addr, parsed.command, inner_params)?;
        Ok(json!({
            "device": parsed.device,
            "result": result,
        }))
    }
}

pub(super) fn register(engine: &mut Engine) {
    engine.register(Box::new(DevicesList(describe(
        "devices.list",
        "List my devices, their roles, addresses and revocation status.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["devices"]}),
    ))));

    let mut join = describe(
        "devices.join.accept",
        "Approve a new device joining as one of my standard devices (primary device & human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["device_pubkey", "name", "platform"],
            "additionalProperties": false,
            "properties": {
                "device_pubkey": {"type": "string"},
                "name": {"type": "string"},
                "platform": {"type": "string"},
                "addr": {"type": "string"}
            }
        }),
        json!({"type": "object", "required": ["person", "epoch_chain", "device_cert"]}),
    );
    join.effects = vec![Effect::Trust, Effect::LocalWrite];
    join.human_step = true;
    join.idempotent = false;
    engine.register(Box::new(DevicesJoinAccept(join)));

    let mut revoke = describe(
        "devices.revoke",
        "Revoke one of my devices.",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["device"],
            "additionalProperties": false,
            "properties": {
                "device": {"type": "string"},
                "reason": {"type": "string"},
                "recovery_code": {"type": "string"}
            }
        }),
        json!({"type": "object"}),
    );
    revoke.effects = vec![Effect::Trust, Effect::LocalWrite, Effect::Network];
    revoke.human_step = true;
    revoke.idempotent = true;
    engine.register(Box::new(DevicesRevoke(revoke)));

    let mut run_remote = describe(
        "devices.run",
        "Execute a read or act command on another one of my devices.",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["device", "command"],
            "additionalProperties": false,
            "properties": {
                "device": {"type": "string"},
                "command": {"type": "string"},
                "params": {"type": "object"}
            }
        }),
        json!({"type": "object", "required": ["device", "result"]}),
    );
    run_remote.effects = vec![Effect::Network];
    run_remote.idempotent = false;
    engine.register(Box::new(DevicesRun(run_remote)));
}
