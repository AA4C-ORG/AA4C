//! `aa4c mcp`：基于命令注册表的标准 JSON-RPC 2.0 over stdio MCP 服务（ADR 0011 / ADR 0018 / ADR 0020）。

use std::collections::BTreeSet;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aa4c_engine::{CallerContext, Engine, EngineOptions};
use aa4c_state::GrantedRoot;
use serde_json::{Value, json};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;

pub(crate) fn run_mcp(args: &[&str]) -> ExitCode {
    let mut home: Option<PathBuf> = None;
    let mut ctx = CallerContext::mcp();
    let mut seen_read_ids = BTreeSet::new();
    let mut seen_write_ids = BTreeSet::new();
    let mut idx = 0;

    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--home") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--home requires a directory path");
                    return ExitCode::from(2);
                };
                home = Some(PathBuf::from(v));
                idx += 2;
            }
            Some("--read-root") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--read-root requires <dir> or <id=dir>");
                    return ExitCode::from(2);
                };
                let (id, path) = match parse_root_arg(v) {
                    Ok(pair) => pair,
                    Err(msg) => {
                        eprintln!("{msg}");
                        return ExitCode::from(2);
                    }
                };
                if !seen_read_ids.insert(id.clone()) {
                    eprintln!("duplicate --read-root id `{id}`; disambiguate with id=path");
                    return ExitCode::from(2);
                }
                let handle = match GrantedRoot::open_ambient(&path) {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("cannot open --read-root `{id}`: {e}");
                        return ExitCode::from(1);
                    }
                };
                ctx = ctx.with_read_root(id, handle);
                idx += 2;
            }
            Some("--write-root") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--write-root requires <dir> or <id=dir>");
                    return ExitCode::from(2);
                };
                let (id, path) = match parse_root_arg(v) {
                    Ok(pair) => pair,
                    Err(msg) => {
                        eprintln!("{msg}");
                        return ExitCode::from(2);
                    }
                };
                if !seen_write_ids.insert(id.clone()) {
                    eprintln!("duplicate --write-root id `{id}`; disambiguate with id=path");
                    return ExitCode::from(2);
                }
                let handle = match GrantedRoot::open_ambient(&path) {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("cannot open --write-root `{id}`: {e}");
                        return ExitCode::from(1);
                    }
                };
                ctx = ctx.with_write_root(id, handle);
                idx += 2;
            }
            Some("--allow-to") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--allow-to requires a contact name or fingerprint");
                    return ExitCode::from(2);
                };
                ctx = ctx.with_allowed_target(v);
                idx += 2;
            }
            Some("--no-my-devices") => {
                ctx = ctx.with_no_my_devices();
                idx += 1;
            }
            Some("--max-send-bytes") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--max-send-bytes requires an integer");
                    return ExitCode::from(2);
                };
                match v.parse::<u64>() {
                    Ok(n) => ctx = ctx.with_max_send_bytes(n),
                    Err(e) => {
                        eprintln!("invalid --max-send-bytes: {e}");
                        return ExitCode::from(2);
                    }
                }
                idx += 2;
            }
            Some("--allow-share") => {
                ctx = ctx.with_allow_share(true);
                idx += 1;
            }
            Some("--allow-tunnel") => {
                ctx = ctx.with_allow_tunnel(true);
                idx += 1;
            }
            Some("--allow-trust") => {
                ctx = ctx.allow_trust();
                idx += 1;
            }
            Some(other) => {
                eprintln!("unknown option for aa4c mcp: {other}");
                return ExitCode::from(2);
            }
            None => break,
        }
    }

    let engine = match home {
        Some(dir) => match Engine::start(EngineOptions::new(dir)) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("failed to start engine: {}", e.message);
                return ExitCode::from(1);
            }
        },
        None => Engine::new(),
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());

    let mut line = String::new();
    loop {
        line.clear();
        let read = match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                eprintln!("mcp stdin read error: {e}");
                engine.shutdown();
                return ExitCode::from(1);
            }
        };
        if read > MAX_LINE_BYTES {
            let err = jsonrpc_error(Value::Null, -32600, "request exceeds 2 MiB line limit");
            let _ = write_json_line(&mut writer, &err);
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(response) = handle_jsonrpc_line(&engine, &ctx, trimmed)
            && write_json_line(&mut writer, &response).is_err()
        {
            break;
        }
    }

    engine.shutdown();
    ExitCode::SUCCESS
}

fn handle_jsonrpc_line(engine: &Engine, ctx: &CallerContext, line: &str) -> Option<Value> {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(jsonrpc_error(
                Value::Null,
                -32700,
                &format!("parse error: {e}"),
            ));
        }
    };
    let Some(obj) = req.as_object() else {
        return Some(jsonrpc_error(Value::Null, -32600, "invalid request"));
    };
    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return id.map(|id| jsonrpc_error(id, -32600, "missing method"));
    };
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    // JSON-RPC 通知没有 id，按规范不发送响应。
    let id = id?;

    let response = match method {
        "initialize" => jsonrpc_ok(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {},
                    "resources": {}
                },
                "serverInfo": {
                    "name": "aa4c",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "ping" => jsonrpc_ok(id, json!({})),
        "tools/list" => {
            let tools: Vec<Value> = engine
                .visible_descriptors(ctx)
                .into_iter()
                .filter(|d| {
                    ctx.allow_tunnel || !matches!(d.id.as_str(), "tunnel.open" | "tunnel.close")
                })
                .map(|d| {
                    json!({
                        "name": d.id,
                        "description": d.summary,
                        "inputSchema": d.params,
                    })
                })
                .collect();
            jsonrpc_ok(id, json!({ "tools": tools }))
        }
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_error(id, -32602, "tools/call requires `name`"));
            };
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match engine.run(ctx, name, arguments) {
                Ok(result) => {
                    let text = serde_json::to_string(&result).unwrap_or_else(|_| "{}".to_string());
                    jsonrpc_ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }),
                    )
                }
                Err(err) => {
                    let text = serde_json::to_string(&json!({"error": err}))
                        .unwrap_or_else(|_| "{}".to_string());
                    jsonrpc_ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "isError": true
                        }),
                    )
                }
            }
        }
        "resources/list" => jsonrpc_ok(
            id,
            json!({
                "resources": [
                    {
                        "uri": "aa4c://status",
                        "name": "AA4C Status",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "aa4c://devices",
                        "name": "My Devices",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "aa4c://contacts",
                        "name": "Contacts",
                        "mimeType": "application/json"
                    }
                ]
            }),
        ),
        "resources/read" => {
            let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                return Some(jsonrpc_error(id, -32602, "resources/read requires `uri`"));
            };
            let cmd = match uri {
                "aa4c://status" => "status.show",
                "aa4c://devices" => "devices.list",
                "aa4c://contacts" => "contacts.list",
                _ => {
                    return Some(jsonrpc_error(
                        id,
                        -32602,
                        &format!("unknown resource uri: {uri}"),
                    ));
                }
            };
            match engine.run(ctx, cmd, json!({})) {
                Ok(val) => {
                    let text = serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_string());
                    jsonrpc_ok(
                        id,
                        json!({
                            "contents": [{
                                "uri": uri,
                                "mimeType": "application/json",
                                "text": text
                            }]
                        }),
                    )
                }
                Err(err) => jsonrpc_error(id, -32000, &err.message),
            }
        }
        _ => jsonrpc_error(id, -32601, &format!("method not found: {method}")),
    };
    Some(response)
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn write_json_line(writer: &mut impl Write, val: &Value) -> io::Result<()> {
    let text = serde_json::to_string(val).unwrap_or_else(|_| "{}".to_string());
    writeln!(writer, "{text}")?;
    writer.flush()
}

fn parse_root_arg(raw: &str) -> Result<(String, PathBuf), String> {
    if let Some((id, dir)) = raw.split_once('=') {
        if id.is_empty() || dir.is_empty() {
            return Err(format!("invalid root specification: {raw}"));
        }
        return Ok((id.to_string(), PathBuf::from(dir)));
    }
    let path = Path::new(raw);
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("cannot infer root id from `{raw}`; use id=path"))?;
    Ok((name.to_string(), path.to_path_buf()))
}
