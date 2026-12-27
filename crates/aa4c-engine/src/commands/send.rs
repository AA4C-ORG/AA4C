//! `send.*`：完成目标、句柄级文件根与字节预算授权；运行时启动后走真实 QUIC 传输。

use std::path::PathBuf;
use std::sync::Arc;

use aa4c_files::SendPlan;
use aa4c_types::{CommandDescriptor, CommandError, Effect, ErrorCode, PathAccess, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::describe;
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
}
