use aa4c_types::{CommandDescriptor, CommandError, Effect, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::CallerContext;
use crate::engine::{Command, Engine, Session};

struct StatusShow(CommandDescriptor);

impl Command for StatusShow {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({
                "version": env!("CARGO_PKG_VERSION"),
                "running": false
            }));
        };
        let identity = live.local_identity();
        let policy = live.receive_policy()?;
        let (pending, history) = live.inbox_snapshot();
        let queued_waiting = live
            .list_send_queue()
            .into_iter()
            .filter(|q| q.status == "waiting_peer" || q.status == "delivering")
            .count();
        let legacy_report = &live.startup_legacy_migration;
        let local_addr = live.local_addr();
        let advertise_addr = live.advertise_addr();
        let loopback_only = advertise_addr
            .map(|a| a.ip().is_loopback())
            .unwrap_or_else(|| local_addr.ip().is_loopback());
        Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "running": true,
            "person_fingerprint": identity.person.fingerprint().short_hex(),
            "device_fingerprint": identity.device.fingerprint().short_hex(),
            "device_name": identity.device_cert.name,
            "local_addr": local_addr.to_string(),
            "advertise_addr": advertise_addr.map(|a| a.to_string()),
            "loopback_only": loopback_only,
            "receive_mode": policy.mode,
            "remote_target_enabled": live.remote_target_enabled(),
            "in_background": live.in_background(),
            "nearby_count": live.list_nearby().len(),
            "pending_inbox_count": pending.len(),
            "received_count": history.len(),
            "queued_send_count": queued_waiting,
            "legacy_data_migration": legacy_report.status,
            "legacy_data_migration_report": legacy_report,
        }))
    }
}

struct MeShow(CommandDescriptor);

impl Command for MeShow {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let id = live.local_identity();
        let active_epoch = id.epoch_chain.last().map_or(0, |e| e.epoch);
        Ok(json!({
            "person_fingerprint": id.person.fingerprint().short_hex(),
            "device_fingerprint": id.device.fingerprint().short_hex(),
            "device_name": id.device_cert.name,
            "platform": id.device_cert.platform,
            "role": id.device_cert.role,
            "active_epoch": active_epoch,
            "root_offline": id.root_offline,
        }))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryExportParams {
    #[serde(default)]
    go_offline: bool,
}

struct MeRecoveryExport(CommandDescriptor);

impl Command for MeRecoveryExport {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = RecoveryExportParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let (recovery_code, root_offline) = live.export_recovery_code(parsed.go_offline)?;
        Ok(json!({
            "recovery_code": recovery_code,
            "root_offline": root_offline,
        }))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryRestoreParams {
    recovery_code: String,
    #[serde(default)]
    go_offline: bool,
    #[serde(default)]
    previous_epoch_chain: Option<Vec<aa4c_id::PrimaryEpoch>>,
}

struct MeRecoveryRestore(CommandDescriptor);

impl Command for MeRecoveryRestore {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = RecoveryRestoreParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.restore_from_recovery_code(
            &parsed.recovery_code,
            parsed.go_offline,
            parsed.previous_epoch_chain,
        )
    }
}

pub(super) fn register(engine: &mut Engine) {
    engine.register(Box::new(StatusShow(describe(
        "status.show",
        "Show the local engine status.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["version"], "properties": {"version": {"type": "string"}}}),
    ))));

    engine.register(Box::new(MeShow(describe(
        "me.show",
        "Show my identity fingerprint, device role and primary epoch.",
        Tier::Read,
        empty_object_schema(),
        json!({
            "type": "object",
            "required": ["person_fingerprint", "device_fingerprint", "device_name", "role"],
            "properties": {
                "person_fingerprint": {"type": "string"},
                "device_fingerprint": {"type": "string"},
                "device_name": {"type": "string"},
                "role": {"type": "string"}
            }
        }),
    ))));

    let mut recovery = describe(
        "me.recovery.export",
        "Export the offline recovery code for the identity root (human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "go_offline": {"type": "boolean"}
            }
        }),
        json!({"type": "object", "required": ["recovery_code", "root_offline"]}),
    );
    recovery.effects = vec![Effect::Trust, Effect::LocalWrite];
    recovery.human_step = true;
    recovery.idempotent = false;
    engine.register(Box::new(MeRecoveryExport(recovery)));

    let mut restore = describe(
        "me.recovery.restore",
        "Restore identity root control on a new device using an offline recovery code (human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["recovery_code"],
            "additionalProperties": false,
            "properties": {
                "recovery_code": {"type": "string"},
                "go_offline": {"type": "boolean"},
                "previous_epoch_chain": {"type": "array"}
            }
        }),
        json!({"type": "object", "required": ["restored", "person_fingerprint", "device_fingerprint", "role"]}),
    );
    restore.effects = vec![Effect::Trust, Effect::LocalWrite];
    restore.human_step = true;
    restore.idempotent = false;
    engine.register(Box::new(MeRecoveryRestore(restore)));
}
