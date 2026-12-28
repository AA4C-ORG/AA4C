use std::net::SocketAddr;
use std::path::PathBuf;

use aa4c_files::{
    DEFAULT_MAX_UPLOAD_BYTES, DEFAULT_WEBDROP_TTL_SECS, MAX_WEBDROP_TTL_SECS, SendPlan,
    WebDropMode, WebDropSharedFile,
};
use aa4c_types::{CommandDescriptor, CommandError, Effect, ErrorCode, PathAccess, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::{CallerContext, RootScope};
use crate::engine::{Command, Engine, Session};
use crate::policy::{PathSpec, check_read_file_len, check_target};
use crate::proximity::LocalLinkKind;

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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProximitySendParams {
    route_id: String,
    paths: Vec<PathSpec>,
    #[serde(default)]
    to: Option<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    auto_close_after_done: bool,
}

struct ProximitySend(CommandDescriptor);

impl Command for ProximitySend {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        ctx: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = ProximitySendParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        if parsed.route_id == "auto" {
            return Err(CommandError::invalid_params(
                "proximity.send does not accept `auto`; specify an explicit route_id from proximity.routes",
            ));
        }
        if parsed.paths.is_empty() {
            return Err(CommandError::invalid_params(
                "proximity.send requires at least one file path",
            ));
        }
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };

        let caps = live.proximity_adapter().capabilities();
        match parsed.route_id.as_str() {
            "aa4c_direct" => {
                // 严禁把加密的 AA4C 直连静默降级到明文扫码收发或系统直传。
                if !caps.lan_available {
                    return Err(CommandError::unsupported(
                        "aa4c_direct 路径当前不可用（已拒绝静默降级到明文路径）",
                    ));
                }
                let to = parsed.to.as_deref().ok_or_else(|| {
                    CommandError::invalid_params("aa4c_direct requires target `to`")
                })?;
                check_target(ctx, to)?;
                let mut total = 0u64;
                for spec in &parsed.paths {
                    let len = check_read_file_len(ctx, spec)?;
                    total = total.saturating_add(len);
                }
                check_byte_budgets(ctx, total)?;
                let (peer_key, peer_addr) = live.resolve_target(to)?;
                let transfer_id = live.next_transfer_id();
                let plan = build_send_plan(&transfer_id, ctx, &parsed.paths)?;
                let started = live.start_send(peer_key, peer_addr, plan)?;
                Ok(json!({
                    "route_id": "aa4c_direct",
                    "transfer": started,
                    "total_bytes": total,
                }))
            }
            "web_drop" | "web_drop_wifi_direct" | "web_drop_hotspot" => {
                let prepared = match parsed.route_id.as_str() {
                    "web_drop" => {
                        if !caps.lan_available {
                            return Err(CommandError::unsupported(
                                "web_drop 路径当前不可用（无共同局域网）",
                            ));
                        }
                        None
                    }
                    "web_drop_wifi_direct" => {
                        Some(live.prepare_proximity_local_link(LocalLinkKind::WifiDirect)?)
                    }
                    "web_drop_hotspot" => {
                        Some(live.prepare_proximity_local_link(LocalLinkKind::LocalHotspot)?)
                    }
                    _ => None,
                };
                let mut shared_files = Vec::new();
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
                                "web_drop proximity route requires direct human file selection",
                            ));
                        }
                    }
                }
                let ttl = parsed.ttl_secs.unwrap_or(DEFAULT_WEBDROP_TTL_SECS);
                if ttl == 0 || ttl > MAX_WEBDROP_TTL_SECS {
                    return Err(CommandError::invalid_params(format!(
                        "ttl_secs must be in 1..={MAX_WEBDROP_TTL_SECS}"
                    )));
                }
                let bind_addr = prepared.as_ref().map(|p| p.bind_addr);
                let mut res = live.start_webdrop(
                    WebDropMode::Send,
                    shared_files,
                    ttl,
                    DEFAULT_MAX_UPLOAD_BYTES,
                    bind_addr,
                    parsed.auto_close_after_done,
                )?;
                if let Some(obj) = res.as_object_mut() {
                    obj.insert("route_id".to_string(), json!(parsed.route_id));
                    if let Some(link) = prepared {
                        obj.insert(
                            "local_link".to_string(),
                            json!({
                                "network_name": link.network_name,
                                "passphrase": link.passphrase,
                                "instructions_zh": link.instructions_zh,
                            }),
                        );
                    }
                }
                Ok(res)
            }
            "system_handoff" => Err(CommandError::invalid_params(
                "system_handoff must be invoked via `proximity.handoff` (requires human_step)",
            )),
            other => Err(CommandError::unsupported(format!(
                "unknown proximity route_id: {other}"
            ))),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProximityHandoffParams {
    paths: Vec<PathSpec>,
}

struct ProximityHandoff(CommandDescriptor);

impl Command for ProximityHandoff {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        ctx: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = ProximityHandoffParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        if parsed.paths.is_empty() {
            return Err(CommandError::invalid_params(
                "proximity.handoff requires at least one file path",
            ));
        }
        let mut raw_paths = Vec::with_capacity(parsed.paths.len());
        let mut total = 0u64;
        for spec in &parsed.paths {
            let len = check_read_file_len(ctx, spec)?;
            total = total.saturating_add(len);
            match (&ctx.read_roots, spec) {
                (RootScope::Unrestricted, PathSpec::Raw(raw)) => raw_paths.push(PathBuf::from(raw)),
                _ => {
                    return Err(CommandError::permission_denied(
                        "proximity.handoff requires direct human file selection",
                    ));
                }
            }
        }
        check_byte_budgets(ctx, total)?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.run_proximity_handoff(&raw_paths)
    }
}

fn check_byte_budgets(ctx: &CallerContext, total: u64) -> Result<(), CommandError> {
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

fn build_send_plan(
    transfer_id: &str,
    ctx: &CallerContext,
    paths: &[PathSpec],
) -> Result<SendPlan, CommandError> {
    match &ctx.read_roots {
        RootScope::Granted(roots) => {
            let mut granted_files = Vec::with_capacity(paths.len());
            for spec in paths {
                let PathSpec::Rooted { root, path } = spec else {
                    return Err(CommandError::permission_denied(
                        "restricted caller must pass rooted paths",
                    ));
                };
                let Some(handle) = roots.get(root) else {
                    return Err(CommandError::permission_denied("unknown read root"));
                };
                granted_files.push((std::sync::Arc::clone(handle), path.clone()));
            }
            SendPlan::from_granted_files(transfer_id, granted_files)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))
        }
        RootScope::Unrestricted => {
            let mut raw_paths = Vec::with_capacity(paths.len());
            for spec in paths {
                let PathSpec::Raw(raw) = spec else {
                    return Err(CommandError::invalid_params(
                        "rooted path requires a granted root id",
                    ));
                };
                raw_paths.push(PathBuf::from(raw));
            }
            SendPlan::from_host_paths(transfer_id, &raw_paths)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))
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

    let mut psend = describe(
        "proximity.send",
        "Send files over an explicit proximity route (aa4c_direct or web_drop*; never accepts `auto` or silently downgrades).",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["route_id", "paths"],
            "additionalProperties": false,
            "properties": {
                "route_id": {"type": "string"},
                "paths": {"type": "array", "items": {}},
                "to": {"type": "string"},
                "ttl_secs": {"type": "integer", "minimum": 1, "maximum": MAX_WEBDROP_TTL_SECS},
                "auto_close_after_done": {"type": "boolean"}
            }
        }),
        json!({"type": "object", "required": ["route_id"]}),
    );
    psend.effects = vec![Effect::Network, Effect::LocalWrite];
    psend.path_access = PathAccess::Read;
    psend.idempotent = false;
    engine.register(Box::new(ProximitySend(psend)));

    let mut handoff = describe(
        "proximity.handoff",
        "Hand off selected files to the operating system share/proximity sheet (AirDrop, Quick Share, Bluetooth; human_step = true).",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["paths"],
            "additionalProperties": false,
            "properties": {
                "paths": {"type": "array", "items": {}}
            }
        }),
        json!({"type": "object", "required": ["route_id", "status", "delivered_verified"]}),
    );
    handoff.effects = vec![Effect::Network];
    handoff.path_access = PathAccess::Read;
    handoff.human_step = true;
    handoff.idempotent = false;
    engine.register(Box::new(ProximityHandoff(handoff)));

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
