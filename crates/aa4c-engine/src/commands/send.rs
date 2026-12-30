//! `send.*`：完成目标、句柄级文件根与字节预算授权；运行时启动后走真实 QUIC 传输。

use std::path::PathBuf;
use std::sync::Arc;

use aa4c_files::SendPlan;
use aa4c_types::{CommandDescriptor, CommandError, Effect, ErrorCode, PathAccess, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::{CallerContext, RootScope};
use crate::engine::{Command, Engine, Session};
use crate::policy::{self, PathSpec};

/// 单次请求最多带多少个路径。
const MAX_PATHS: usize = 1000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendFiles {
    paths: Vec<PathSpec>,
    to: String,
}

struct SendFilesCommand(CommandDescriptor);

impl SendFilesCommand {
    fn parse(params: &Value) -> Result<SendFiles, CommandError> {
        let parsed = SendFiles::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        if parsed.paths.is_empty() || parsed.paths.len() > MAX_PATHS {
            return Err(CommandError::invalid_params(format!(
                "paths must hold 1 to {MAX_PATHS} entries"
            )));
        }
        Ok(parsed)
    }
}

impl Command for SendFilesCommand {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn authorize(&self, ctx: &CallerContext, params: &Value) -> Result<(), CommandError> {
        let parsed = Self::parse(params)?;
        policy::check_target(ctx, &parsed.to)?;
        let mut total: u64 = 0;
        for spec in &parsed.paths {
            let len = policy::check_read_file_len(ctx, spec)?;
            total = total.saturating_add(len);
        }
        if let Some(budget) = ctx.max_send_bytes
            && total > budget
        {
            return Err(
                CommandError::permission_denied("request exceeds the byte budget")
                    .with_hint("ask the user to raise it with --max-send-bytes"),
            );
        }
        if let Some(session_budget) = ctx.max_session_send_bytes
            && total > session_budget
        {
            return Err(
                CommandError::permission_denied("request exceeds the session byte budget")
                    .with_hint("start a new session or raise the session budget"),
            );
        }
        Ok(())
    }

    fn run(
        &self,
        session: &Session,
        ctx: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported(
                "send.files is not implemented yet",
            ));
        };
        let parsed = Self::parse(params)?;
        let (peer_key, peer_addr) = live.resolve_target(&parsed.to)?;
        let transfer_id = live.next_transfer_id();

        let plan = match &ctx.read_roots {
            RootScope::Granted(roots) => {
                let mut granted_files = Vec::with_capacity(parsed.paths.len());
                for spec in &parsed.paths {
                    let PathSpec::Rooted { root, path } = spec else {
                        return Err(CommandError::permission_denied(
                            "restricted caller must pass rooted paths",
                        ));
                    };
                    let Some(handle) = roots.get(root) else {
                        return Err(CommandError::permission_denied("unknown read root"));
                    };
                    granted_files.push((Arc::clone(handle), path.clone()));
                }
                SendPlan::from_granted_files(&transfer_id, granted_files)
                    .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
            }
            RootScope::Unrestricted => {
                let mut host_paths = Vec::with_capacity(parsed.paths.len());
                for spec in &parsed.paths {
                    let PathSpec::Raw(raw) = spec else {
                        return Err(CommandError::invalid_params(
                            "unrestricted caller must pass host paths",
                        ));
                    };
                    host_paths.push(PathBuf::from(raw));
                }
                SendPlan::from_host_paths(&transfer_id, &host_paths)
                    .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
            }
        };

        let id = live.start_send(peer_key, peer_addr, plan)?;
        Ok(json!({"transfer": id}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendText {
    text: String,
    to: String,
}

struct SendTextCommand(CommandDescriptor);

impl Command for SendTextCommand {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn authorize(&self, ctx: &CallerContext, params: &Value) -> Result<(), CommandError> {
        let parsed = SendText::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        policy::check_target(ctx, &parsed.to)
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported(
                "send.text is not implemented yet",
            ));
        };
        let parsed = SendText::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let (peer_key, peer_addr) = live.resolve_target(&parsed.to)?;
        let transfer_id = live.next_transfer_id();
        let plan = SendPlan::text(&transfer_id, parsed.text)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let id = live.start_send(peer_key, peer_addr, plan)?;
        Ok(json!({"transfer": id}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendCancelParams {
    transfer: String,
}

struct SendCancelCommand(CommandDescriptor);

impl Command for SendCancelCommand {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = SendCancelParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.cancel_transfer(&parsed.transfer)?;
        Ok(json!({"cancelled": true, "transfer": parsed.transfer}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendQueueParams {
    to: String,
    #[serde(default)]
    paths: Vec<PathSpec>,
    #[serde(default)]
    text: Option<String>,
}

struct SendQueueCommand(CommandDescriptor);

impl SendQueueCommand {
    fn parse(params: &Value) -> Result<SendQueueParams, CommandError> {
        let parsed = SendQueueParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let has_paths = !parsed.paths.is_empty();
        let has_text = parsed.text.as_ref().is_some_and(|t| !t.is_empty());
        if has_paths == has_text {
            return Err(CommandError::invalid_params(
                "provide either non-empty `paths` or non-empty `text` (exclusively)",
            ));
        }
        if parsed.paths.len() > MAX_PATHS {
            return Err(CommandError::invalid_params(format!(
                "paths must hold at most {MAX_PATHS} entries"
            )));
        }
        Ok(parsed)
    }
}

impl Command for SendQueueCommand {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn authorize(&self, ctx: &CallerContext, params: &Value) -> Result<(), CommandError> {
        let parsed = Self::parse(params)?;
        policy::check_target(ctx, &parsed.to)?;
        if !parsed.paths.is_empty() {
            let mut total: u64 = 0;
            for spec in &parsed.paths {
                let len = policy::check_read_file_len(ctx, spec)?;
                total = total.saturating_add(len);
            }
            if let Some(budget) = ctx.max_send_bytes
                && total > budget
            {
                return Err(
                    CommandError::permission_denied("request exceeds the byte budget")
                        .with_hint("ask the user to raise it with --max-send-bytes"),
                );
            }
            if let Some(session_budget) = ctx.max_session_send_bytes
                && total > session_budget
            {
                return Err(CommandError::permission_denied(
                    "request exceeds the session byte budget",
                )
                .with_hint("start a new session or raise the session budget"));
            }
        }
        Ok(())
    }

    fn run(
        &self,
        session: &Session,
        ctx: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let parsed = Self::parse(params)?;
        let (peer_key, peer_addr, relation) = live.resolve_queue_target(&parsed.to)?;
        let transfer_id = live.next_transfer_id();
        let (plan, persist_host_paths) = if let Some(text) = parsed.text {
            let p = SendPlan::text(&transfer_id, text)
                .map_err(|e| CommandError::invalid_params(e.to_string()))?;
            let persist = matches!(ctx.read_roots, RootScope::Unrestricted).then(Vec::new);
            (p, persist)
        } else {
            match &ctx.read_roots {
                RootScope::Granted(roots) => {
                    let mut granted_files = Vec::with_capacity(parsed.paths.len());
                    for spec in &parsed.paths {
                        let PathSpec::Rooted { root, path } = spec else {
                            return Err(CommandError::permission_denied(
                                "restricted caller must pass rooted paths",
                            ));
                        };
                        let Some(handle) = roots.get(root) else {
                            return Err(CommandError::permission_denied("unknown read root"));
                        };
                        granted_files.push((Arc::clone(handle), path.clone()));
                    }
                    let p = SendPlan::from_granted_files(&transfer_id, granted_files)
                        .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
                    // 受限会话（如 MCP 临时授权根）排队不跨重启持久化，避免会话结束后悄悄留存目录权限。
                    (p, None)
                }
                RootScope::Unrestricted => {
                    let mut host_paths = Vec::with_capacity(parsed.paths.len());
                    let mut raw_strings = Vec::with_capacity(parsed.paths.len());
                    for spec in &parsed.paths {
                        let PathSpec::Raw(raw) = spec else {
                            return Err(CommandError::invalid_params(
                                "unrestricted caller must pass host paths",
                            ));
                        };
                        host_paths.push(PathBuf::from(raw));
                        raw_strings.push(raw.clone());
                    }
                    let p = SendPlan::from_host_paths(&transfer_id, &host_paths)
                        .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
                    (p, Some(raw_strings))
                }
            }
        };

        let summary = live.enqueue_send(
            parsed.to,
            peer_key,
            relation,
            peer_addr,
            plan,
            persist_host_paths,
        )?;
        serde_json::to_value(summary).map_err(|e| CommandError::internal(e.to_string()))
    }
}

struct SendQueueListCommand(CommandDescriptor);

impl Command for SendQueueListCommand {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({"items": []}));
        };
        Ok(json!({"items": live.list_send_queue()}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendQueueFlushParams {
    #[serde(default)]
    queue_id: Option<String>,
    #[serde(default)]
    to: Option<String>,
}

struct SendQueueFlushCommand(CommandDescriptor);

impl Command for SendQueueFlushCommand {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = SendQueueFlushParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let (started, still_waiting) =
            live.flush_send_queue(parsed.queue_id.as_deref(), parsed.to.as_deref());
        Ok(json!({
            "attempted": started.len(),
            "started": started,
            "still_waiting": still_waiting,
        }))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendQueueCancelParams {
    queue_id: String,
}

struct SendQueueCancelCommand(CommandDescriptor);

impl Command for SendQueueCancelCommand {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = SendQueueCancelParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let summary = live.cancel_send_queue(&parsed.queue_id)?;
        Ok(json!({
            "cancelled": true,
            "queue_id": summary.id,
        }))
    }
}

pub(super) fn register(engine: &mut Engine) {
    let mut files = describe(
        "send.files",
        "Send files to one of my devices or a contact.",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["paths", "to"],
            "additionalProperties": false,
            "properties": {
                "paths": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_PATHS,
                    "items": {
                        "oneOf": [
                            {
                                "type": "object",
                                "required": ["root", "path"],
                                "additionalProperties": false,
                                "properties": {
                                    "root": {"type": "string"},
                                    "path": {"type": "string"}
                                }
                            },
                            {"type": "string"}
                        ]
                    }
                },
                "to": {"type": "string"}
            }
        }),
        json!({"type": "object", "required": ["transfer"], "properties": {"transfer": {"type": "string"}}}),
    );
    files.effects = vec![Effect::Network];
    files.path_access = PathAccess::Read;
    files.long_running = true;
    files.idempotent = false;
    engine.register(Box::new(SendFilesCommand(files)));

    let mut text = describe(
        "send.text",
        "Send a piece of text to one of my devices or a contact.",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["text", "to"],
            "additionalProperties": false,
            "properties": {"text": {"type": "string"}, "to": {"type": "string"}}
        }),
        json!({"type": "object", "required": ["transfer"], "properties": {"transfer": {"type": "string"}}}),
    );
    text.effects = vec![Effect::Network];
    text.long_running = true;
    text.idempotent = false;
    engine.register(Box::new(SendTextCommand(text)));

    let mut cancel = describe(
        "send.cancel",
        "Cancel an active transfer and clean up unfinished partial files.",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["transfer"],
            "additionalProperties": false,
            "properties": {"transfer": {"type": "string"}}
        }),
        json!({"type": "object", "required": ["cancelled"], "properties": {"cancelled": {"type": "boolean"}}}),
    );
    cancel.effects = vec![Effect::Network];
    engine.register(Box::new(SendCancelCommand(cancel)));

    let mut queue = describe(
        "send.queue",
        "Queue files or text for one of my devices or a contact; delivers automatically once the peer opens AA4C.",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["to"],
            "additionalProperties": false,
            "properties": {
                "to": {"type": "string"},
                "paths": {
                    "type": "array",
                    "maxItems": MAX_PATHS,
                    "items": {
                        "oneOf": [
                            {
                                "type": "object",
                                "required": ["root", "path"],
                                "additionalProperties": false,
                                "properties": {
                                    "root": {"type": "string"},
                                    "path": {"type": "string"}
                                }
                            },
                            {"type": "string"}
                        ]
                    }
                },
                "text": {"type": "string"}
            }
        }),
        json!({
            "type": "object",
            "required": ["id", "status", "peer_device"],
            "properties": {
                "id": {"type": "string"},
                "status": {"type": "string"},
                "peer_device": {"type": "string"}
            }
        }),
    );
    queue.effects = vec![Effect::Network];
    queue.path_access = PathAccess::Read;
    queue.long_running = true;
    queue.idempotent = false;
    engine.register(Box::new(SendQueueCommand(queue)));

    engine.register(Box::new(SendQueueListCommand(describe(
        "send.queue.list",
        "List queued sends waiting for a peer device (such as an iOS device) to come online.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["items"]}),
    ))));

    let mut flush = describe(
        "send.queue.flush",
        "Retry delivering waiting queued sends immediately.",
        Tier::Act,
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "queue_id": {"type": "string"},
                "to": {"type": "string"}
            }
        }),
        json!({"type": "object", "required": ["attempted", "started", "still_waiting"]}),
    );
    flush.effects = vec![Effect::Network];
    flush.idempotent = false;
    engine.register(Box::new(SendQueueFlushCommand(flush)));

    let mut q_cancel = describe(
        "send.queue.cancel",
        "Cancel a queued send that has not yet been delivered.",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["queue_id"],
            "additionalProperties": false,
            "properties": {
                "queue_id": {"type": "string"}
            }
        }),
        json!({"type": "object", "required": ["cancelled", "queue_id"]}),
    );
    q_cancel.effects = vec![Effect::Network];
    engine.register(Box::new(SendQueueCancelCommand(q_cancel)));
}
