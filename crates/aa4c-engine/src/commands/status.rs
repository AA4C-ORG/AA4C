use aa4c_types::{CommandDescriptor, CommandError, Tier};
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
        Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "running": true,
            "person_fingerprint": identity.person.fingerprint().short_hex(),
            "device_fingerprint": identity.device.fingerprint().short_hex(),
            "device_name": identity.device_cert.name,
            "local_addr": live.local_addr().to_string(),
            "receive_mode": policy.mode,
            "nearby_count": live.list_nearby().len(),
            "pending_inbox_count": pending.len(),
            "received_count": history.len(),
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
}
