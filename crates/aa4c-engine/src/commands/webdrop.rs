use std::net::SocketAddr;
use std::path::PathBuf;

use aa4c_files::{
    DEFAULT_MAX_UPLOAD_BYTES, DEFAULT_WEBDROP_TTL_SECS, MAX_WEBDROP_TTL_SECS, WebDropMode,
    WebDropSharedFile,
};
use aa4c_types::{CommandDescriptor, CommandError, Effect, PathAccess, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::{CallerContext, RootScope};
use crate::engine::{Command, Engine, Session};
use crate::policy::{PathSpec, check_read_file_len};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebDropStartParams {
    mode: String,
    #[serde(default)]
    paths: Vec<PathSpec>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    max_upload_bytes: Option<u64>,
    #[serde(default)]
    bind_addr: Option<String>,
    #[serde(default)]
    auto_close_after_done: bool,
}

struct WebDropStart(CommandDescriptor);

impl Command for WebDropStart {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        ctx: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = WebDropStartParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let mode = match parsed.mode.as_str() {
            "send" => WebDropMode::Send,
            "receive" => WebDropMode::Receive,
            _ => {
                return Err(CommandError::invalid_params(
                    "mode must be `send` or `receive`",
                ));
            }
        };

        let ttl = parsed.ttl_secs.unwrap_or(DEFAULT_WEBDROP_TTL_SECS);
        if ttl == 0 || ttl > MAX_WEBDROP_TTL_SECS {
            return Err(CommandError::invalid_params(format!(
                "ttl_secs must be in 1..={MAX_WEBDROP_TTL_SECS}"
            )));
        }

        let bind_addr = match parsed.bind_addr {
            Some(raw) => Some(
                raw.parse::<SocketAddr>()
                    .map_err(|e| CommandError::invalid_params(format!("invalid bind_addr: {e}")))?,
            ),
            None => None,
        };

        let mut shared_files = Vec::new();
        if mode == WebDropMode::Send {
            if parsed.paths.is_empty() {
                return Err(CommandError::invalid_params(
                    "webdrop.start in send mode requires at least one file path",
                ));
            }
            for spec in &parsed.paths {
                let len = check_read_file_len(ctx, spec)?;
                match (&ctx.read_roots, spec) {
                    (RootScope::Unrestricted, PathSpec::Raw(raw)) => {
                        let pb = PathBuf::from(raw);
                        let display = pb
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("file.bin")
                            .to_string();
                        shared_files.push(WebDropSharedFile {
                            display_name: display,
                            host_path: pb,
                            size: len,
                        });
                    }
                    _ => {
                        return Err(CommandError::permission_denied(
                            "webdrop.start must be invoked by a human with direct file selection",
                        ));
                    }
                }
            }
        }

        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let max_upload = parsed
            .max_upload_bytes
            .unwrap_or(DEFAULT_MAX_UPLOAD_BYTES)
            .max(1024);
        live.start_webdrop(
            mode,
            shared_files,
            ttl,
            max_upload,
            bind_addr,
            parsed.auto_close_after_done,
        )
    }
}

struct WebDropList(CommandDescriptor);

impl Command for WebDropList {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({"sessions": []}));
        };
        let items: Vec<Value> = live
            .list_webdrops()
            .into_iter()
            .map(|s| {
                json!({
                    "session_id": s.session_id,
                    "mode": s.mode.as_str(),
                    "listen_addr": s.listen_addr.to_string(),
                    "expires_at": s.expires_at,
                    "active": s.active,
                    "files_count": s.files_count,
                    "downloads_completed": s.downloads_completed,
                    "uploads_staged": s.uploads_staged,
                    "bytes_transferred": s.bytes_transferred,
                })
            })
            .collect();
        Ok(json!({"sessions": items}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebDropStopParams {
    session_id: String,
}

struct WebDropStop(CommandDescriptor);

impl Command for WebDropStop {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = WebDropStopParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        let stopped = live.stop_webdrop(&parsed.session_id)?;
        Ok(json!({"stopped": stopped}))
    }
}

struct ProximityRoutes(CommandDescriptor);

impl Command for ProximityRoutes {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        if let Some(live) = session.live() {
            Ok(live.proximity_routes_json())
        } else {
            Ok(json!({"routes": []}))
        }
    }
}

pub(super) fn register(engine: &mut Engine) {
    engine.register(Box::new(ProximityRoutes(describe(
        "proximity.routes",
        "List available local proximity delivery paths with explicit security semantics.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["routes"]}),
    ))));

    let mut start = describe(
        "webdrop.start",
        "Start a temporary local pure-HTML Web drop HTTP session (no JS, up to 10m, human only).",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["mode"],
            "additionalProperties": false,
            "properties": {
                "mode": {"type": "string", "enum": ["send", "receive"]},
                "paths": {"type": "array", "items": {}},
                "ttl_secs": {"type": "integer", "minimum": 1, "maximum": MAX_WEBDROP_TTL_SECS},
                "max_upload_bytes": {"type": "integer", "minimum": 1024},
                "bind_addr": {"type": "string"},
                "auto_close_after_done": {"type": "boolean"}
            }
        }),
        json!({"type": "object", "required": ["session_id", "mode", "url", "expires_at", "security_warning"]}),
    );
    start.effects = vec![Effect::Trust, Effect::Network, Effect::LocalWrite];
    start.path_access = PathAccess::Read;
    start.human_step = true;
    start.idempotent = false;
    engine.register(Box::new(WebDropStart(start)));

    engine.register(Box::new(WebDropList(describe(
        "webdrop.list",
        "List active and finished local Web drop sessions without exposing secret URLs.",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object", "required": ["sessions"]}),
    ))));

    let mut stop = describe(
        "webdrop.stop",
        "Stop a local Web drop session immediately and discard unaccepted staged uploads.",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["session_id"],
            "additionalProperties": false,
            "properties": {"session_id": {"type": "string"}}
        }),
        json!({"type": "object", "required": ["stopped"]}),
    );
    stop.effects = vec![Effect::Network, Effect::LocalWrite];
    engine.register(Box::new(WebDropStop(stop)));
}
