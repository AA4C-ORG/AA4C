use aa4c_types::{CommandDescriptor, CommandError, Effect, PathAccess, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::{CallerContext, RootScope};
use crate::engine::{Command, Engine, Session};
use crate::policy::{PathSpec, check_read_file_len};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareCreateParams {
    #[serde(default)]
    paths: Vec<PathSpec>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default = "default_true")]
    include_direct_addr: bool,
}

fn default_true() -> bool {
    true
}

struct ShareCreate(CommandDescriptor);

impl Command for ShareCreate {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        ctx: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        if !ctx.allow_share {
            return Err(CommandError::permission_denied(
                "creating share links is disabled in this session",
            )
            .with_hint("start the session with --allow-share to permit share.create"));
        }
        let parsed = ShareCreateParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        if parsed.paths.is_empty() && parsed.text.is_none() {
            return Err(CommandError::invalid_params(
                "share.create requires at least one path or text",
            ));
        }

        let mut total_bytes = parsed.text.as_ref().map_or(0, |t| t.len() as u64);
        let mut raw_paths = Vec::with_capacity(parsed.paths.len());
        for spec in &parsed.paths {
            let len = check_read_file_len(ctx, spec)?;
            total_bytes = total_bytes.saturating_add(len);
            match (&ctx.read_roots, spec) {
                (RootScope::Unrestricted, PathSpec::Raw(p)) => raw_paths.push(p.clone()),
                (RootScope::Granted(_), PathSpec::Rooted { .. }) => {
                    // 受限上下文下校验已通过句柄沙箱完成；只记录内联文字或在需要时仅允许显式批准路径。
                    return Err(CommandError::unsupported(
                        "share.create with granted roots requires materializing or CLI/UI path",
                    ));
                }
                _ => {}
            }
        }
        if let Some(budget) = ctx.max_send_bytes
            && total_bytes > budget
        {
            return Err(
                CommandError::permission_denied("request exceeds the byte budget")
                    .with_hint("ask the user to raise it with --max-send-bytes"),
            );
        }
        if let Some(session_budget) = ctx.max_session_send_bytes
            && total_bytes > session_budget
        {
            return Err(
                CommandError::permission_denied("request exceeds the session byte budget")
                    .with_hint("start a new session or raise the session budget"),
            );
        }

        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.create_share_link(
            raw_paths,
            parsed.text,
            total_bytes,
            parsed.ttl_secs,
            parsed.include_direct_addr,
        )
    }
}

struct ShareList(CommandDescriptor);

impl Command for ShareList {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({"shares": []}));
        };
        let list = live.list_shares()?;
        let items: Vec<Value> = list
            .into_iter()
            .map(|s| {
                json!({
                    "id": s.id,
                    "created_at": s.created_at,
                    "expires_at": s.expires_at,
                    "used": s.used,
                    "revoked": s.revoked,
                    "state": s.state,
                    "last_delivery_id": s.last_delivery_id,
                    "entries_count": s.paths.len(),
                    "has_text": s.text.is_some(),
                    "total_bytes": s.total_bytes,
                    "has_relay_voucher": s.relay_control_addr.is_some(),
                })
            })
            .collect();
        Ok(json!({"shares": items}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareRevokeParams {
    id: String,
}

struct ShareRevoke(CommandDescriptor);

impl Command for ShareRevoke {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = ShareRevokeParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let revoked = live.revoke_share(&parsed.id)?;
        Ok(json!({"revoked": revoked}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareAcceptParams {
    link: String,
}

struct ShareAccept(CommandDescriptor);

impl Command for ShareAccept {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = ShareAcceptParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.accept_share_link(&parsed.link)
    }
}

struct SharePreview(CommandDescriptor);

impl Command for SharePreview {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = ShareAcceptParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.preview_share_link(&parsed.link)
    }
}

pub(super) fn register(engine: &mut Engine) {
    let mut create = describe(
        "share.create",
        "Create a one-time encrypted share link (https://aa4c.com/s/#...) without cloud storage.",
        Tier::Act,
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "paths": {"type": "array", "items": {}},
                "text": {"type": "string"},
                "ttl_secs": {"type": "integer", "minimum": 60},
                "include_direct_addr": {"type": "boolean"}
            }
        }),
        json!({"type": "object", "required": ["id", "link", "expires_at"]}),
    );
    create.effects = vec![Effect::LocalWrite, Effect::Network];
    create.path_access = PathAccess::Read;
    create.idempotent = false;
    engine.register(Box::new(ShareCreate(create)));

    engine.register(Box::new(ShareList(describe(
        "share.list",
        "List active, used, and revoked one-time share links (without revealing secret tokens).",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["shares"]}),
    ))));

    engine.register(Box::new(SharePreview(describe(
        "share.preview",
        "Preview a one-time share link offline (sender, file count, size) without consuming it.",
        Tier::Read,
        json!({
            "type": "object",
            "required": ["link"],
            "additionalProperties": false,
            "properties": {"link": {"type": "string"}}
        }),
        json!({"type": "object", "required": ["sender_name", "entries_count", "total_bytes"]}),
    ))));

    let mut revoke = describe(
        "share.revoke",
        "Revoke a one-time share link immediately.",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["id"],
            "additionalProperties": false,
            "properties": {"id": {"type": "string"}}
        }),
        json!({"type": "object", "required": ["revoked"]}),
    );
    revoke.effects = vec![Effect::LocalWrite];
    engine.register(Box::new(ShareRevoke(revoke)));

    let mut accept = describe(
        "share.accept",
        "Redeem a one-time share link and receive its files/text without creating a contact (human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["link"],
            "additionalProperties": false,
            "properties": {"link": {"type": "string"}}
        }),
        json!({"type": "object", "required": ["accepted", "transfer_id", "connection_tier"]}),
    );
    accept.effects = vec![Effect::Trust, Effect::Network, Effect::LocalWrite];
    accept.human_step = true;
    accept.idempotent = false;
    engine.register(Box::new(ShareAccept(accept)));
}
