//! `send.*`：完成目标、句柄级文件根与字节预算授权；真实发送在 S5/S6 接入。

use aa4c_types::{CommandDescriptor, CommandError, Effect, PathAccess, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::describe;
use crate::context::CallerContext;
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

    fn run(&self, _: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        Err(CommandError::unsupported(
            "send.files is not implemented yet",
        ))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendText {
    #[allow(dead_code)]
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

    fn run(&self, _: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        Err(CommandError::unsupported(
            "send.text is not implemented yet",
        ))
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
}
