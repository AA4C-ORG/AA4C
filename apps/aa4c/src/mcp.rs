//! `aa4c mcp`：基于命令注册表的标准 JSON-RPC 2.0 over stdio MCP 服务（ADR 0011 / ADR 0018 / ADR 0020）。

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aa4c_engine::{EngineClient, EngineOptions, IpcSessionConfig};
use aa4c_state::GrantedRoot;
use aa4c_types::CommandError;
use serde_json::{Value, json};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;

pub(crate) fn print_mcp_help() {
    println!(
        "AA4C MCP server (JSON-RPC 2.0 over stdio)

USAGE:
  aa4c mcp [OPTIONS]
  aa4c mcp config --client <codex|claude> [OPTIONS]

OPTIONS:
  --home <dir>                    Use explicit AA4C data directory
  --read-only                     Enforce read-only mode in the engine (only tier=read commands visible & callable)
  --read-root <dir|id=dir>        Grant read-only directory handle (repeatable)
  --write-root <dir|id=dir>       Grant writable directory handle (repeatable; incompatible with --read-only)
  --allow-to <contact>            Allow sending to a specific contact name or fingerprint (repeatable)
  --no-my-devices                 Disable default sending to your own devices
  --max-send-bytes <bytes>        Per-call send byte limit
  --max-session-send-bytes <n>    Cumulative session send byte limit across tool calls
  --allow-share                   Expose share.create / share.revoke tools
  --allow-tunnel                  Expose tunnel.open / tunnel.close tools
  --allow-trust                   List trust-tier tools (execution still requires human_present=true)
  --fresh-identity                Allow creating a fresh identity even if legacy default data directories exist
  -h, --help                      Print this help without touching disk or network

SUBCOMMANDS:
  config --client <codex|claude>  Print a minimal, copy-ready MCP registration command without editing any client config"
    );
}

fn wants_json(args: &[&str]) -> bool {
    args.contains(&"--json")
}

fn emit_mcp_error(err: &CommandError, as_json: bool) -> ExitCode {
    if as_json {
        if let Ok(text) = serde_json::to_string(&json!({ "error": err })) {
            println!("{text}");
        }
    } else {
        eprintln!("error ({:?}): {}", err.code, err.message);
        if let Some(hint) = &err.hint {
            eprintln!("hint: {hint}");
        }
    }
    match err.code {
        aa4c_types::ErrorCode::InvalidParams => ExitCode::from(2),
        aa4c_types::ErrorCode::NotFound => ExitCode::from(3),
        aa4c_types::ErrorCode::Unreachable => ExitCode::from(4),
        aa4c_types::ErrorCode::NeedsHuman | aa4c_types::ErrorCode::PermissionDenied => {
            ExitCode::from(5)
        }
        _ => ExitCode::from(1),
    }
}

fn shell_quote(raw: &str) -> String {
    if raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'='))
        && !raw.is_empty()
    {
        raw.to_string()
    } else {
        let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    }
}

fn run_mcp_config(args: &[&str]) -> ExitCode {
    if args.iter().any(|a| matches!(*a, "-h" | "--help" | "help")) {
        println!(
            "Print minimal MCP client registration command (read-only, never edits client config files).

USAGE:
  aa4c mcp config --client <codex|claude> [OPTIONS]

OPTIONS:
  --client <codex|claude>         Target MCP client syntax (required)
  --home <dir>                    Pass explicit --home <dir> to the MCP server
  --read-only                     Include --read-only (default when no write/send grants are passed)
  --writable                      Omit --read-only to allow act-tier commands within granted scopes
  --no-my-devices                 Include --no-my-devices
  --read-root <id=dir>            Include --read-root <id=dir> (repeatable)
  --write-root <id=dir>           Include --write-root <id=dir> (repeatable)
  --allow-to <contact>            Include --allow-to <contact> (repeatable)
  --max-send-bytes <bytes>        Include --max-send-bytes <bytes>
  --max-session-send-bytes <n>    Include --max-session-send-bytes <n>
  --allow-share                   Include --allow-share
  --allow-tunnel                  Include --allow-tunnel
  --json                          Output structured JSON"
        );
        return ExitCode::SUCCESS;
    }

    let as_json = wants_json(args);
    let mut client_name: Option<&str> = None;
    let mut home: Option<String> = None;
    let mut explicit_read_only = false;
    let mut explicit_writable = false;
    let mut no_my_devices = false;
    let mut read_roots: Vec<String> = Vec::new();
    let mut write_roots: Vec<String> = Vec::new();
    let mut allow_to: Vec<String> = Vec::new();
    let mut max_send_bytes: Option<u64> = None;
    let mut max_session_send_bytes: Option<u64> = None;
    let mut allow_share = false;
    let mut allow_tunnel = false;
    let mut idx = 0;

    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--client") => {
                let Some(&v) = args.get(idx + 1) else {
                    return emit_mcp_error(
                        &CommandError::invalid_params("--client requires `codex` or `claude`"),
                        as_json,
                    );
                };
                client_name = Some(v);
                idx += 2;
            }
            Some("--home") => {
                let Some(&v) = args.get(idx + 1) else {
                    return emit_mcp_error(
                        &CommandError::invalid_params("--home requires a directory path"),
                        as_json,
                    );
                };
                home = Some(v.to_string());
                idx += 2;
            }
            Some("--read-only") => {
                explicit_read_only = true;
                idx += 1;
            }
            Some("--writable") => {
                explicit_writable = true;
                idx += 1;
            }
            Some("--no-my-devices") => {
                no_my_devices = true;
                idx += 1;
            }
            Some("--read-root") => {
                let Some(&v) = args.get(idx + 1) else {
                    return emit_mcp_error(
                        &CommandError::invalid_params("--read-root requires <dir> or <id=dir>"),
                        as_json,
                    );
                };
                read_roots.push(v.to_string());
                idx += 2;
            }
            Some("--write-root") => {
                let Some(&v) = args.get(idx + 1) else {
                    return emit_mcp_error(
                        &CommandError::invalid_params("--write-root requires <dir> or <id=dir>"),
                        as_json,
                    );
                };
                write_roots.push(v.to_string());
                idx += 2;
            }
            Some("--allow-to") => {
                let Some(&v) = args.get(idx + 1) else {
                    return emit_mcp_error(
                        &CommandError::invalid_params("--allow-to requires a contact identifier"),
                        as_json,
                    );
                };
                allow_to.push(v.to_string());
                idx += 2;
            }
            Some("--max-send-bytes") => {
                let Some(&v) = args.get(idx + 1) else {
                    return emit_mcp_error(
                        &CommandError::invalid_params("--max-send-bytes requires an integer"),
                        as_json,
                    );
                };
                match v.parse::<u64>() {
                    Ok(n) => max_send_bytes = Some(n),
                    Err(e) => {
                        return emit_mcp_error(
                            &CommandError::invalid_params(format!("invalid --max-send-bytes: {e}")),
                            as_json,
                        );
                    }
                }
                idx += 2;
            }
            Some("--max-session-send-bytes") => {
                let Some(&v) = args.get(idx + 1) else {
                    return emit_mcp_error(
                        &CommandError::invalid_params(
                            "--max-session-send-bytes requires an integer",
                        ),
                        as_json,
                    );
                };
                match v.parse::<u64>() {
                    Ok(n) => max_session_send_bytes = Some(n),
                    Err(e) => {
                        return emit_mcp_error(
                            &CommandError::invalid_params(format!(
                                "invalid --max-session-send-bytes: {e}"
                            )),
                            as_json,
                        );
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
            Some("--json") => {
                idx += 1;
            }
            Some(other) => {
                return emit_mcp_error(
                    &CommandError::invalid_params(format!(
                        "unknown option for `aa4c mcp config`: {other}"
                    )),
                    as_json,
                );
            }
            None => break,
        }
    }

    let Some(client) = client_name else {
        return emit_mcp_error(
            &CommandError::invalid_params("`aa4c mcp config` requires `--client <codex|claude>`")
                .with_hint("example: aa4c mcp config --client codex"),
            as_json,
        );
    };
    if !matches!(client, "codex" | "claude") {
        return emit_mcp_error(
            &CommandError::invalid_params(format!(
                "unsupported --client `{client}`; supported values are `codex` and `claude`"
            )),
            as_json,
        );
    }

    let has_act_grants = !read_roots.is_empty()
        || !write_roots.is_empty()
        || !allow_to.is_empty()
        || allow_share
        || allow_tunnel
        || max_send_bytes.is_some()
        || max_session_send_bytes.is_some();

    if explicit_read_only
        && (explicit_writable || !write_roots.is_empty() || allow_share || allow_tunnel)
    {
        return emit_mcp_error(
            &CommandError::invalid_params(
                "--read-only cannot be combined with --writable, --write-root, --allow-share, or --allow-tunnel",
            ),
            as_json,
        );
    }
    let read_only = explicit_read_only || !(explicit_writable || has_act_grants);

    let exe_path = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok().or(Some(p)))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "aa4c".to_string());

    let mut mcp_args: Vec<String> = vec!["mcp".to_string()];
    if let Some(dir) = home {
        mcp_args.push("--home".to_string());
        mcp_args.push(dir);
    }
    if read_only {
        mcp_args.push("--read-only".to_string());
    }
    if no_my_devices {
        mcp_args.push("--no-my-devices".to_string());
    }
    for r in read_roots {
        mcp_args.push("--read-root".to_string());
        mcp_args.push(r);
    }
    for w in write_roots {
        mcp_args.push("--write-root".to_string());
        mcp_args.push(w);
    }
    for t in allow_to {
        mcp_args.push("--allow-to".to_string());
        mcp_args.push(t);
    }
    if let Some(limit) = max_send_bytes {
        mcp_args.push("--max-send-bytes".to_string());
        mcp_args.push(limit.to_string());
    }
    if let Some(limit) = max_session_send_bytes {
        mcp_args.push("--max-session-send-bytes".to_string());
        mcp_args.push(limit.to_string());
    }
    if allow_share {
        mcp_args.push("--allow-share".to_string());
    }
    if allow_tunnel {
        mcp_args.push("--allow-tunnel".to_string());
    }

    let rendered_server_args = mcp_args
        .iter()
        .map(|s| shell_quote(s))
        .collect::<Vec<_>>()
        .join(" ");
    let prefix = match client {
        "codex" => "codex mcp add aa4c --",
        _ => "claude mcp add --transport stdio aa4c --",
    };
    let command = format!("{prefix} {} {rendered_server_args}", shell_quote(&exe_path));

    if as_json {
        let out = json!({
            "client": client,
            "writes_config": false,
            "binary_path": exe_path,
            "server_args": mcp_args,
            "read_only": read_only,
            "command": command,
            "notice": "只打印推荐配置命令，未修改任何客户端配置文件。建议先启动桌面版或 `aa4c up` 后再由用户确认执行该命令。",
        });
        if let Ok(text) = serde_json::to_string_pretty(&out) {
            println!("{text}");
        }
    } else {
        println!("{command}");
        eprintln!(
            "# 注意：上述命令仅打印供核对，未修改任何配置文件（当前为{}模式）。如需授予特定测试目录，请改用 --writable 并显式指定 --read-root。",
            if read_only {
                "引擎强只读"
            } else {
                "受限操作"
            }
        );
    }
    ExitCode::SUCCESS
}

pub(crate) fn run_mcp(args: &[&str]) -> ExitCode {
    if let Some((&"config", rest)) = args.split_first() {
        return run_mcp_config(rest);
    }
    if args.iter().any(|a| matches!(*a, "-h" | "--help" | "help")) {
        print_mcp_help();
        return ExitCode::SUCCESS;
    }

    let mut home: Option<PathBuf> = None;
    let mut read_only = false;
    let mut fresh_identity = false;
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
            Some("--read-only") => {
                read_only = true;
                idx += 1;
            }
            Some("--fresh-identity") => {
                fresh_identity = true;
                idx += 1;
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

    if read_only && (allow_trust || allow_share || allow_tunnel || !write_roots.is_empty()) {
        eprintln!(
            "error: --read-only cannot be combined with --allow-trust, --allow-share, --allow-tunnel, or --write-root"
        );
        return ExitCode::from(2);
    }

    let using_default_home = home.is_none()
        && std::env::var("AA4C_HOME")
            .map(|v| v.trim().is_empty())
            .unwrap_or(true);
    let data_dir = home.unwrap_or_else(aa4c_engine::default_data_dir);
    let session = IpcSessionConfig::Mcp {
        read_only,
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
        EngineOptions::new(data_dir)
            .with_ipc(true)
            .with_legacy_migration_guard(using_default_home && !fresh_identity),
        session,
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to connect or start engine: {}", e.message);
            if let Some(hint) = e.hint {
                eprintln!("hint: {hint}");
            }
            return match e.code {
                aa4c_types::ErrorCode::NeedsHuman | aa4c_types::ErrorCode::PermissionDenied => {
                    ExitCode::from(5)
                }
                _ => ExitCode::from(1),
            };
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
                "aa4c://session" => client.session_summary().map(|mut summary| {
                    // 3.5 P1：在会话能力清单中清晰补充当前宿主引擎是否仅回环监听，区分「在线」与「对外可达」。
                    let status = client.run("status.show", json!({})).ok();
                    let loopback_only = status
                        .as_ref()
                        .and_then(|s| s.get("loopback_only"))
                        .and_then(Value::as_bool);
                    let advertise_addr = status
                        .as_ref()
                        .and_then(|s| s.get("advertise_addr"))
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let host_mode = if client.is_remote() {
                        if loopback_only == Some(true) {
                            "connected_resident_loopback_only"
                        } else {
                            "connected_resident_external"
                        }
                    } else {
                        "mcp_hosted_loopback_only"
                    };
                    if let Some(obj) = summary.as_object_mut() {
                        obj.insert("engine_host_mode".to_string(), json!(host_mode));
                        obj.insert("loopback_only".to_string(), json!(loopback_only));
                        obj.insert("advertise_addr".to_string(), json!(advertise_addr));
                        if loopback_only == Some(true) {
                            obj.insert(
                                "switch_to_resident_hint".to_string(),
                                json!("当前引擎由 MCP 在本机回环托管，无法直接接受局域网入站连接；如需跨设备直连或生成可达链接，请先确认无在途任务后退出 MCP，启动桌面版或 `aa4c up`，再重连 MCP。"),
                            );
                        }
                    }
                    summary
                }),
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
