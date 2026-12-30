use aa4c_types::{CommandDescriptor, CommandError, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::CallerContext;
use crate::engine::{Command, Engine, Session};

struct TransfersList(CommandDescriptor);

impl Command for TransfersList {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({"transfers": []}));
        };
        Ok(json!({"transfers": live.list_transfers()}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferShowParams {
    transfer: String,
}

struct TransfersShow(CommandDescriptor);

impl Command for TransfersShow {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = TransferShowParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::not_found(format!(
                "transfer `{}` not found",
                parsed.transfer
            )));
        };
        let Some(rec) = live.get_transfer(&parsed.transfer) else {
            return Err(CommandError::not_found(format!(
                "transfer `{}` not found",
                parsed.transfer
            )));
        };
        let delivered = rec.status == "done";
        let delivery_evidence = if delivered {
            Some(json!({
                "transfer_id": rec.id,
                "peer_device": rec.peer_device,
                "direction": rec.direction,
                "bytes_done": rec.bytes_done,
                "bytes_total": rec.bytes_total,
                "verified": true,
            }))
        } else {
            None
        };
        let mut val =
            serde_json::to_value(&rec).map_err(|e| CommandError::internal(e.to_string()))?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("delivered".to_string(), json!(delivered));
            obj.insert("delivery_evidence".to_string(), json!(delivery_evidence));
        }
        Ok(val)
    }
}

pub(super) fn register(engine: &mut Engine) {
    engine.register(Box::new(TransfersList(describe(
        "transfers.list",
        "List active and finished transfers.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["transfers"]}),
    ))));

    engine.register(Box::new(TransfersShow(describe(
        "transfers.show",
        "Show the status and progress of one transfer.",
        Tier::Read,
        json!({
            "type": "object",
            "required": ["transfer"],
            "additionalProperties": false,
            "properties": {"transfer": {"type": "string"}}
        }),
        json!({"type": "object", "required": ["id", "status"]}),
    ))));
}
