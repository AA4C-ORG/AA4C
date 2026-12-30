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

fn default_true() -> bool {
    true
}

fn resolve_unique_non_self_device(
    live: &crate::runtime::LiveRuntime,
    raw: &str,
) -> Result<PublicKey, CommandError> {
    let needle = raw.strip_prefix("my:").unwrap_or(raw);
    if let Ok(k) = PublicKey::from_hex(needle) {
        return Ok(k);
    }
    let devices = live.list_my_devices();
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
                return Err(CommandError::not_found(format!("device `{raw}` not found")));
            }
            many => {
                let candidates: Vec<String> = many
                    .iter()
                    .map(|d| format!("{} ({})", d.name, d.device_fingerprint))
                    .collect();
                return Err(CommandError::invalid_params(format!(
                    "device `{raw}` is ambiguous ({} matching devices)",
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
        .map_err(|_| CommandError::internal("corrupt device hex"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinCodeParams {
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default = "default_true")]
    include_direct_addr: bool,
}

struct DevicesJoinCode(CommandDescriptor);

impl Command for DevicesJoinCode {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = JoinCodeParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.create_device_join_code(parsed.ttl_secs, parsed.include_direct_addr)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinCodeInputParams {
    code: String,
}

struct DevicesJoinPreview(CommandDescriptor);

impl Command for DevicesJoinPreview {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = JoinCodeInputParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.preview_device_join_code(&parsed.code)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinApproveParams {
    code: String,
    #[serde(default)]
    name: Option<String>,
}

struct DevicesJoinApprove(CommandDescriptor);

impl Command for DevicesJoinApprove {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = JoinApproveParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.approve_device_join(&parsed.code, parsed.name)
    }
}

struct DevicesJoinPending(CommandDescriptor);

impl Command for DevicesJoinPending {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({"requests": []}));
        };
        Ok(json!({"requests": live.list_pending_device_join_requests()}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinConfirmParams {
    approval_id: String,
    #[serde(default = "default_true")]
    approve: bool,
}

struct DevicesJoinConfirm(CommandDescriptor);

impl Command for DevicesJoinConfirm {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = JoinConfirmParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.confirm_device_join_request(&parsed.approval_id, parsed.approve)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryPromoteParams {
    device: String,
    #[serde(default)]
    recovery_code: Option<String>,
    #[serde(default)]
    cosigned_epoch: Option<Value>,
}

struct DevicesPrimaryPromote(CommandDescriptor);

impl Command for DevicesPrimaryPromote {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = PrimaryPromoteParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let target_key = resolve_unique_non_self_device(live, &parsed.device)?;
        live.promote_primary_device(
            target_key,
            parsed.recovery_code.as_deref(),
            parsed.cosigned_epoch,
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrimaryCosignParams {
    pending_epoch: Value,
}

struct DevicesPrimaryCosign(CommandDescriptor);

impl Command for DevicesPrimaryCosign {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = PrimaryCosignParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.cosign_primary_epoch(parsed.pending_epoch)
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
        let target_key = resolve_unique_non_self_device(live, &parsed.device)?;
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

    let mut join_code = describe(
        "devices.join.code",
        "Generate a one-time 5-minute join code on a new device so an existing primary device can add it.",
        Tier::Trust,
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "ttl_secs": {"type": "integer", "minimum": 60, "maximum": 900},
                "include_direct_addr": {"type": "boolean"}
            }
        }),
        json!({"type": "object", "required": ["join_code", "short_code", "device_fingerprint", "expires_at"]}),
    );
    join_code.effects = vec![Effect::Trust, Effect::Network];
    join_code.human_step = true;
    join_code.idempotent = false;
    engine.register(Box::new(DevicesJoinCode(join_code)));

    engine.register(Box::new(DevicesJoinPreview(describe(
        "devices.join.preview",
        "Preview a new device join code offline (name, platform, fingerprint, safety code) without connecting.",
        Tier::Read,
        json!({
            "type": "object",
            "required": ["code"],
            "additionalProperties": false,
            "properties": {"code": {"type": "string"}}
        }),
        json!({"type": "object", "required": ["new_device_name", "new_device_fingerprint", "safety_code"]}),
    ))));

    let mut join_approve = describe(
        "devices.join.approve",
        "Connect to a new device using its join code, issue a standard device certificate, and await confirmation.",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["code"],
            "additionalProperties": false,
            "properties": {
                "code": {"type": "string"},
                "name": {"type": "string"}
            }
        }),
        json!({"type": "object", "required": ["joined", "device_fingerprint", "safety_code"]}),
    );
    join_approve.effects = vec![Effect::Trust, Effect::LocalWrite, Effect::Network];
    join_approve.human_step = true;
    join_approve.idempotent = false;
    engine.register(Box::new(DevicesJoinApprove(join_approve)));

    engine.register(Box::new(DevicesJoinPending(describe(
        "devices.join.pending",
        "List incoming primary-device join requests awaiting confirmation on this new device.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["requests"]}),
    ))));

    let mut join_confirm = describe(
        "devices.join.confirm",
        "Confirm or reject an incoming join request on this new device after verifying the safety code.",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["approval_id"],
            "additionalProperties": false,
            "properties": {
                "approval_id": {"type": "string"},
                "approve": {"type": "boolean"}
            }
        }),
        json!({"type": "object", "required": ["approval_id", "approved"]}),
    );
    join_confirm.effects = vec![Effect::Trust, Effect::LocalWrite, Effect::Network];
    join_confirm.human_step = true;
    join_confirm.idempotent = false;
    engine.register(Box::new(DevicesJoinConfirm(join_confirm)));

    let mut promote = describe(
        "devices.primary.promote",
        "Promote one of my standard devices to primary (single-signed when 1 primary exists, or 2-of-N quorum / recovery code when >=2).",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["device"],
            "additionalProperties": false,
            "properties": {
                "device": {"type": "string"},
                "recovery_code": {"type": "string"},
                "cosigned_epoch": {"type": "object"}
            }
        }),
        json!({"type": "object", "required": ["promoted", "status", "device_fingerprint"]}),
    );
    promote.effects = vec![Effect::Trust, Effect::LocalWrite, Effect::Network];
    promote.human_step = true;
    promote.idempotent = false;
    engine.register(Box::new(DevicesPrimaryPromote(promote)));

    let mut cosign = describe(
        "devices.primary.cosign",
        "Cosign a pending primary epoch draft on a second primary device to satisfy 2-of-N quorum.",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["pending_epoch"],
            "additionalProperties": false,
            "properties": {
                "pending_epoch": {"type": "object"}
            }
        }),
        json!({"type": "object", "required": ["cosigned", "active_epoch", "primary_count", "epoch"]}),
    );
    cosign.effects = vec![Effect::Trust, Effect::LocalWrite, Effect::Network];
    cosign.human_step = true;
    cosign.idempotent = false;
    engine.register(Box::new(DevicesPrimaryCosign(cosign)));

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
