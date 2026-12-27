use aa4c_types::{CommandDescriptor, CommandError, Effect, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::CallerContext;
use crate::engine::{Command, Engine, Session};

struct ContactsList(CommandDescriptor);

impl Command for ContactsList {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({"contacts": []}));
        };
        let list = live.list_contacts()?;
        let items: Vec<Value> = list
            .into_iter()
            .map(|c| {
                json!({
                    "person_fingerprint": c.person.fingerprint().short_hex(),
                    "remark": c.remark,
                    "auto_accept": c.auto_accept,
                    "allow_social_relay": c.allow_social_relay,
                    "added_at": c.added_at,
                })
            })
            .collect();
        Ok(json!({"contacts": items}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameParams {
    contact: String,
    remark: String,
}

struct ContactsRename(CommandDescriptor);

impl Command for ContactsRename {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = RenameParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        if parsed.remark.is_empty() || parsed.remark.len() > 128 {
            return Err(CommandError::invalid_params("invalid contact remark"));
        }
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let updated = live.update_contact(&parsed.contact, |c| {
            c.remark = parsed.remark.clone();
        })?;
        Ok(json!({
            "person_fingerprint": updated.person.fingerprint().short_hex(),
            "remark": updated.remark,
        }))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsParams {
    contact: String,
    #[serde(default)]
    auto_accept: Option<bool>,
    #[serde(default)]
    allow_social_relay: Option<bool>,
}

struct ContactsSettingsSet(CommandDescriptor);

impl Command for ContactsSettingsSet {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = SettingsParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let updated = live.update_contact(&parsed.contact, |c| {
            if let Some(v) = parsed.auto_accept {
                c.auto_accept = v;
            }
            if let Some(v) = parsed.allow_social_relay {
                c.allow_social_relay = v;
            }
        })?;
        Ok(json!({
            "person_fingerprint": updated.person.fingerprint().short_hex(),
            "auto_accept": updated.auto_accept,
            "allow_social_relay": updated.allow_social_relay,
        }))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveParams {
    contact: String,
}

struct ContactsRemove(CommandDescriptor);

impl Command for ContactsRemove {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = RemoveParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let removed = live.remove_contact(&parsed.contact)?;
        Ok(json!({"removed": removed}))
    }
}

pub(super) fn register(engine: &mut Engine) {
    engine.register(Box::new(ContactsList(describe(
        "contacts.list",
        "List contacts and their trust settings.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["contacts"]}),
    ))));

    let mut rename = describe(
        "contacts.rename",
        "Rename a contact's display remark.",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["contact", "remark"],
            "additionalProperties": false,
            "properties": {
                "contact": {"type": "string"},
                "remark": {"type": "string"}
            }
        }),
        json!({"type": "object", "required": ["person_fingerprint", "remark"]}),
    );
    rename.effects = vec![Effect::LocalWrite];
    engine.register(Box::new(ContactsRename(rename)));

    let mut settings = describe(
        "contacts.settings.set",
        "Update contact auto-accept and social relay permissions (human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["contact"],
            "additionalProperties": false,
            "properties": {
                "contact": {"type": "string"},
                "auto_accept": {"type": "boolean"},
                "allow_social_relay": {"type": "boolean"}
            }
        }),
        json!({"type": "object", "required": ["person_fingerprint", "auto_accept", "allow_social_relay"]}),
    );
    settings.effects = vec![Effect::Trust, Effect::LocalWrite];
    settings.human_step = true;
    engine.register(Box::new(ContactsSettingsSet(settings)));

    let mut remove = describe(
        "contacts.remove",
        "Remove a contact and erase its discovery secret (human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["contact"],
            "additionalProperties": false,
            "properties": {"contact": {"type": "string"}}
        }),
        json!({"type": "object", "required": ["removed"]}),
    );
    remove.effects = vec![Effect::Trust, Effect::LocalWrite];
    remove.human_step = true;
    engine.register(Box::new(ContactsRemove(remove)));
}
