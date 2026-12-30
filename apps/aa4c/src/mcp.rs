//! `aa4c mcp`：基于命令注册表的标准 JSON-RPC 2.0 over stdio MCP 服务（ADR 0011 / ADR 0018 / ADR 0020）。

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aa4c_engine::{EngineClient, EngineOptions, IpcSessionConfig};
use aa4c_state::GrantedRoot;
use serde_json::{Value, json};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;

pub(crate) fn run_mcp(args: &[&str]) -> ExitCode {
    let mut home: Option<PathBuf> = None;
    let mut read_roots: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut write_roots: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut allow_my_devices = true;
    let mut allowed_contacts: BTreeSet<String> = BTreeSet::new();
    let mut allow_share = false;
    let mut allow_tunnel = false;
    let mut allow_trust = false;
    let mut max_send_bytes: Option<u64> = None;
    let mut max_session_send_bytes: Option<u64> = None;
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
                if read_roots.contains_key(&id) {
                    eprintln!("duplicate --read-root id `{id}`; disambiguate with id=path");
                    return ExitCode::from(2);
                }
                let abs_path = match resolve_root_path(&path) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("cannot resolve --read-root `{id}`: {e}");
                        return ExitCode::from(1);
                    }
                };
                if let Err(e) = GrantedRoot::open_ambient(&abs_path) {
                    eprintln!("cannot open --read-root `{id}`: {e}");
                    return ExitCode::from(1);
                }
                read_roots.insert(id, abs_path);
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
                if write_roots.contains_key(&id) {
                    eprintln!("duplicate --write-root id `{id}`; disambiguate with id=path");
                    return ExitCode::from(2);
                }
                let abs_path = match resolve_root_path(&path) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("cannot resolve --write-root `{id}`: {e}");
                        return ExitCode::from(1);
                    }
                };
                if let Err(e) = GrantedRoot::open_ambient(&abs_path) {
                    eprintln!("cannot open --write-root `{id}`: {e}");
                    return ExitCode::from(1);
                }
                write_roots.insert(id, abs_path);
                idx += 2;
            }
            Some("--allow-to") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--allow-to requires a contact name or fingerprint");
                    return ExitCode::from(2);
                };
                allowed_contacts.insert(v.to_string());
                idx += 2;
            }
            Some("--no-my-devices") => {
                allow_my_devices = false;
                idx += 1;
            }
            Some("--max-send-bytes") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--max-send-bytes requires an integer");
                    return ExitCode::from(2);
                };
                match v.parse::<u64>() {
                    Ok(n) => max_send_bytes = Some(n),
                    Err(e) => {
                        eprintln!("invalid --max-send-bytes: {e}");
                        return ExitCode::from(2);
                    }
                }
                idx += 2;
            }
            Some("--max-session-send-bytes") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--max-session-send-bytes requires an integer");
                    return ExitCode::from(2);
                };
                match v.parse::<u64>() {
                    Ok(n) => max_session_send_bytes = Some(n),
                    Err(e) => {
                        eprintln!("invalid --max-session-send-bytes: {e}");
                        return ExitCode::from(2);
                    }
                }
                idx += 2;
            }
            Some("--allow-share") => {
                allow_share = true;
                idx += 1;
            }
            Some("--allow-tunnel") => {
                allow_tunnel = true;
                idx += 1;
            }
            Some("--allow-trust") => {
                allow_trust = true;
                idx += 1;
            }
            Some(other) => {
                eprintln!("unknown option for aa4c mcp: {other}");
                return ExitCode::from(2);
            }
            None => break,
        }
    }

    let data_dir = home.unwrap_or_else(aa4c_engine::default_data_dir);
    let session = IpcSessionConfig::Mcp {
        read_roots,
        write_roots,
        allow_my_devices,
        allowed_contacts,
        allow_share,
        allow_tunnel,
        allow_trust,
        max_send_bytes,
        max_session_send_bytes,
    };

    // 优先通过本地 IPC 连接同一数据目录上已运行的常驻引擎（桌面版或 `aa4c up`）。
    // 若 MCP 先启动并作为本地引擎宿主，仅在本机回环开放受 0600 令牌保护的本地 IPC（不静默扩大对外网络监听），
    // 使后续同一数据目录的 CLI / 桌面入口能共享身份而不再报数据库锁占用（P0-06）。
    let client = match EngineClient::connect_or_start(
        EngineOptions::new(data_dir).with_ipc(true),
        session,
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to connect or start engine: {}", e.message);
            return ExitCode::from(1);
        }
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
                client.shutdown();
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
        if let Some(response) = handle_jsonrpc_line(&client, trimmed)
            && write_json_line(&mut writer, &response).is_err()
        {
            break;
        }
    }

    client.shutdown();
    ExitCode::SUCCESS
}

fn handle_jsonrpc_line(client: &EngineClient, line: &str) -> Option<Value> {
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
            let allow_tunnel = client.allow_tunnel();
            let allow_share = client.allow_share();
            let descriptors = match client.visible_descriptors() {
                Ok(d) => d,
                Err(err) => return Some(jsonrpc_error(id, -32000, &err.message)),
            };
            let tools: Vec<Value> = descriptors
                .into_iter()
                .filter(|d| {
                    (allow_tunnel || !matches!(d.id.as_str(), "tunnel.open" | "tunnel.close"))
                        && (allow_share
                            || !matches!(d.id.as_str(), "share.create" | "share.revoke"))
                })
                .map(|d| {
                    let description = if d.human_step {
                        format!(
                            "{} [Human confirmation required in AA4C app; MCP cannot complete directly]",
                            d.summary
                        )
                    } else {
                        d.summary
                    };
                    json!({
                        "name": d.id,
                        "description": description,
                        "inputSchema": d.params,
                        "annotations": {
                            "aa4c_tier": d.tier,
                            "aa4c_human_step": d.human_step,
                            "aa4c_callable_directly": !d.human_step,
                        }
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
            match client.run(name, arguments) {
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
                    },
                    {
                        "uri": "aa4c://session",
                        "name": "Current MCP Session Capability Boundaries",
                        "mimeType": "application/json"
                    }
                ]
            }),
        ),
        "resources/read" => {
            let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                return Some(jsonrpc_error(id, -32602, "resources/read requires `uri`"));
            };
            let val_res = match uri {
                "aa4c://status" => client.run("status.show", json!({})),
                "aa4c://devices" => client.run("devices.list", json!({})),
                "aa4c://contacts" => client.run("contacts.list", json!({})),
                "aa4c://session" => client.session_summary(),
                _ => {
                    return Some(jsonrpc_error(
                        id,
                        -32602,
                        &format!("unknown resource uri: {uri}"),
                    ));
                }
            };
            match val_res {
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

fn resolve_root_path(path: &Path) -> io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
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
