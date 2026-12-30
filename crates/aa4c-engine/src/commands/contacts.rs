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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteCreateParams {
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default = "default_true")]
    include_direct_addr: bool,
}

fn default_true() -> bool {
    true
}

struct ContactsInviteCreate(CommandDescriptor);

impl Command for ContactsInviteCreate {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = InviteCreateParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.create_invite_link(parsed.ttl_secs, parsed.include_direct_addr)
    }
}

struct ContactsInviteList(CommandDescriptor);

impl Command for ContactsInviteList {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({"invites": []}));
        };
        let list = live.list_invites()?;
        let items: Vec<Value> = list
            .into_iter()
            .map(|i| {
                json!({
                    "id": i.id,
                    "created_at": i.created_at,
                    "expires_at": i.expires_at,
                    "used": i.used,
                    "revoked": i.revoked,
                    "has_relay_voucher": i.relay_control_addr.is_some(),
                })
            })
            .collect();
        Ok(json!({"invites": items}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteRevokeParams {
    id: String,
}

struct ContactsInviteRevoke(CommandDescriptor);

impl Command for ContactsInviteRevoke {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = InviteRevokeParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let revoked = live.revoke_invite(&parsed.id)?;
        Ok(json!({"revoked": revoked}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteAcceptParams {
    link: String,
    #[serde(default)]
    remark: Option<String>,
}

struct ContactsInviteAccept(CommandDescriptor);

impl Command for ContactsInviteAccept {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = InviteAcceptParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.accept_invite_link(&parsed.link, parsed.remark)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvitePreviewParams {
    link: String,
}

struct ContactsInvitePreview(CommandDescriptor);

impl Command for ContactsInvitePreview {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = InvitePreviewParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.preview_invite_link(&parsed.link)
    }
}

struct ContactsInvitePending(CommandDescriptor);

impl Command for ContactsInvitePending {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({"requests": []}));
        };
        Ok(json!({"requests": live.list_pending_contact_requests()}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteApproveParams {
    approval_id: String,
    #[serde(default = "default_true")]
    approve: bool,
    #[serde(default)]
    remark: Option<String>,
}

struct ContactsInviteApprove(CommandDescriptor);

impl Command for ContactsInviteApprove {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = InviteApproveParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.approve_contact_invite(&parsed.approval_id, parsed.approve, parsed.remark)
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

    let mut inv_create = describe(
        "contacts.invite.create",
        "Create a one-time remote contact invite link (https://aa4c.com/i/#..., human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "ttl_secs": {"type": "integer", "minimum": 60},
                "include_direct_addr": {"type": "boolean"}
            }
        }),
        json!({"type": "object", "required": ["id", "link", "expires_at"]}),
    );
    inv_create.effects = vec![Effect::Trust, Effect::LocalWrite, Effect::Network];
    inv_create.human_step = true;
    inv_create.idempotent = false;
    engine.register(Box::new(ContactsInviteCreate(inv_create)));

    engine.register(Box::new(ContactsInviteList(describe(
        "contacts.invite.list",
        "List contact invite links without exposing secret tokens.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["invites"]}),
    ))));

    engine.register(Box::new(ContactsInvitePending(describe(
        "contacts.invite.pending",
        "List incoming contact invite requests awaiting inviter confirmation with safety codes.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["requests"]}),
    ))));

    engine.register(Box::new(ContactsInvitePreview(describe(
        "contacts.invite.preview",
        "Preview a contact invite link offline (inviter name, fingerprint, safety code) without redeeming it.",
        Tier::Read,
        json!({
            "type": "object",
            "required": ["link"],
            "additionalProperties": false,
            "properties": {"link": {"type": "string"}}
        }),
        json!({"type": "object", "required": ["inviter_name", "inviter_fingerprint", "safety_code"]}),
    ))));

    let mut inv_approve = describe(
        "contacts.invite.approve",
        "Approve or reject an incoming contact invite request after verifying name and safety code (human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["approval_id"],
            "additionalProperties": false,
            "properties": {
                "approval_id": {"type": "string"},
                "approve": {"type": "boolean"},
                "remark": {"type": "string"}
            }
        }),
        json!({"type": "object", "required": ["approval_id", "approved"]}),
    );
    inv_approve.effects = vec![Effect::Trust, Effect::LocalWrite, Effect::Network];
    inv_approve.human_step = true;
    inv_approve.idempotent = false;
    engine.register(Box::new(ContactsInviteApprove(inv_approve)));

    let mut inv_revoke = describe(
        "contacts.invite.revoke",
        "Revoke an unused contact invite link (human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["id"],
            "additionalProperties": false,
            "properties": {"id": {"type": "string"}}
        }),
        json!({"type": "object", "required": ["revoked"]}),
    );
    inv_revoke.effects = vec![Effect::Trust, Effect::LocalWrite];
    inv_revoke.human_step = true;
    engine.register(Box::new(ContactsInviteRevoke(inv_revoke)));

    let mut inv_accept = describe(
        "contacts.invite.accept",
        "Accept a remote contact invite link over direct or relayed connection (human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["link"],
            "additionalProperties": false,
            "properties": {
                "link": {"type": "string"},
                "remark": {"type": "string"}
            }
        }),
        json!({"type": "object", "required": ["added", "person_fingerprint", "safety_code"]}),
    );
    inv_accept.effects = vec![Effect::Trust, Effect::Network, Effect::LocalWrite];
    inv_accept.human_step = true;
    inv_accept.idempotent = false;
    engine.register(Box::new(ContactsInviteAccept(inv_accept)));
}
