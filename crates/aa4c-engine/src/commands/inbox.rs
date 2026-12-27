use aa4c_types::{CommandDescriptor, CommandError, Effect, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::CallerContext;
use crate::engine::{Command, Engine, Session};

struct InboxList(CommandDescriptor);

impl Command for InboxList {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({"pending": [], "received": []}));
        };
        let (pending, received) = live.inbox_snapshot();
        Ok(json!({"pending": pending, "received": received}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferIdParam {
    transfer: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RejectParams {
    transfer: String,
    #[serde(default)]
    reason: Option<String>,
}

struct InboxAccept {
    descriptor: CommandDescriptor,
    allow_stranger: bool,
}

impl Command for InboxAccept {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.descriptor
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = TransferIdParam::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.accept_inbox(&parsed.transfer, self.allow_stranger)?;
        Ok(json!({"accepted": true, "transfer": parsed.transfer}))
    }
}

struct InboxReject(CommandDescriptor);

impl Command for InboxReject {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = RejectParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.reject_inbox(&parsed.transfer, parsed.reason)?;
        Ok(json!({"rejected": true, "transfer": parsed.transfer}))
    }
}

pub(super) fn register(engine: &mut Engine) {
    engine.register(Box::new(InboxList(describe(
        "inbox.list",
        "List pending receive requests and completed inbox items.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["pending", "received"]}),
    ))));

    let mut accept = describe(
        "inbox.accept",
        "Accept a pending transfer from one of my devices or a contact.",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["transfer"],
            "additionalProperties": false,
            "properties": {"transfer": {"type": "string"}}
        }),
        json!({"type": "object", "required": ["accepted"]}),
    );
    accept.effects = vec![Effect::LocalWrite, Effect::Network];
    engine.register(Box::new(InboxAccept {
        descriptor: accept,
        allow_stranger: false,
    }));

    let mut accept_stranger = describe(
        "inbox.accept_stranger",
        "Accept a pending transfer from a nearby stranger (human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["transfer"],
            "additionalProperties": false,
            "properties": {"transfer": {"type": "string"}}
        }),
        json!({"type": "object", "required": ["accepted"]}),
    );
    accept_stranger.effects = vec![Effect::Trust, Effect::LocalWrite, Effect::Network];
    accept_stranger.human_step = true;
    engine.register(Box::new(InboxAccept {
        descriptor: accept_stranger,
        allow_stranger: true,
    }));

    let mut reject = describe(
        "inbox.reject",
        "Reject a pending transfer and start a 10-minute cooldown for that sender.",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["transfer"],
            "additionalProperties": false,
            "properties": {
                "transfer": {"type": "string"},
                "reason": {"type": "string"}
            }
        }),
        json!({"type": "object", "required": ["rejected"]}),
    );
    reject.effects = vec![Effect::Network];
    engine.register(Box::new(InboxReject(reject)));
}
