//! AA4C 无界面版：常驻、CLI、本地 IPC、MCP、中转站（book/src/surfaces/cli.md）。

mod mcp;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use aa4c_engine::{CallerContext, Engine, EngineClient, EngineOptions, IpcSessionConfig};
use aa4c_types::{CommandError, ErrorCode};
use serde_json::{Value, json};

fn exit_code_for(code: ErrorCode) -> ExitCode {
    match code {
        ErrorCode::InvalidParams => ExitCode::from(2),
        ErrorCode::NotFound => ExitCode::from(3),
        ErrorCode::Unreachable => ExitCode::from(4),
        ErrorCode::NeedsHuman | ErrorCode::PermissionDenied => ExitCode::from(5),
        ErrorCode::Rejected
        | ErrorCode::Busy
        | ErrorCode::Unsupported
        | ErrorCode::Io
        | ErrorCode::Internal => ExitCode::from(1),
    }
}

fn print_error(err: &CommandError, as_json: bool) -> ExitCode {
    if as_json {
        let body = json!({ "error": err });
        if let Ok(text) = serde_json::to_string(&body) {
            println!("{text}");
        }
    } else {
        eprintln!("error ({:?}): {}", err.code, err.message);
        if let Some(hint) = &err.hint {
            eprintln!("hint: {hint}");
        }
    }
    exit_code_for(err.code)
}

fn default_home() -> PathBuf {
    aa4c_engine::default_data_dir()
}

fn commands(json_out: bool) -> Result<(), String> {
    let engine = Engine::new();
    let descriptors = engine.descriptors();
    if json_out {
        let text = serde_json::to_string_pretty(&descriptors).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        for d in &descriptors {
            let tier = serde_json::to_value(d.tier)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            println!("{:<26}{:<7}{}", d.id, tier, d.summary);
        }
    }
    Ok(())
}

/// 需要进程在单次 CLI 返回后继续常驻在线提供连接/取件的命令。
fn requires_resident_engine(cmd_id: &str) -> bool {
    matches!(
        cmd_id,
        "share.create"
            | "webdrop.start"
            | "contacts.invite.create"
            | "devices.join.code"
            | "tunnel.open"
            | "services.publish"
    )
}

/// 以调用方 CLI 进程的当前工作目录将相对路径解析为绝对路径（P0-01）。
/// 绝不退回常驻进程的工作目录猜测。
fn resolve_relative_to_cwd(raw: &str) -> Result<String, CommandError> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Ok(raw.to_string());
    }
    let cwd = std::env::current_dir().map_err(|e| {
        CommandError::new(
            ErrorCode::Io,
            format!(
                "cannot resolve relative path `{raw}`: current working directory unavailable ({e})"
            ),
        )
    })?;
    Ok(cwd.join(path).to_string_lossy().into_owned())
}

/// 仅对命令契约中明确接受本机原始路径的字段执行客户端工作目录规范化，
/// 不对 `{root, path}` 句柄对象、任意 JSON 字符串或 `devices.run` 远端内层参数做替换。
fn resolve_cli_local_paths(cmd_id: &str, params: &mut Value) -> Result<(), CommandError> {
    let Some(obj) = params.as_object_mut() else {
        return Ok(());
    };
    match cmd_id {
        "send.files" | "send.queue" | "share.create" | "proximity.send" | "proximity.handoff"
        | "webdrop.start" => {
            if let Some(Value::Array(items)) = obj.get_mut("paths") {
                for item in items {
                    if let Value::String(s) = item {
                        *s = resolve_relative_to_cwd(s)?;
                    }
                }
            }
        }
        "folders.create" => {
            if let Some(Value::String(s)) = obj.get_mut("local_path") {
                *s = resolve_relative_to_cwd(s)?;
            }
        }
        "plugin.install" => {
            for field in ["wasm_path", "manifest_path"] {
                if let Some(Value::String(s)) = obj.get_mut(field) {
                    *s = resolve_relative_to_cwd(s)?;
                }
            }
        }
        "config.set" => {
            let is_path_key = obj.get("key").and_then(Value::as_str) == Some("receive.save_to");
            if is_path_key
                && let Some(Value::String(s)) = obj.get_mut("value")
                && !s.starts_with('~')
            {
                *s = resolve_relative_to_cwd(s)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn run_single_command(args: &[&str]) -> ExitCode {
    let Some(&cmd_id) = args.first() else {
        eprintln!("usage: aa4c run <command-id> [--params '<json>'] [--home <dir>] [--json]");
        return ExitCode::from(2);
    };

    let mut params_str: Option<&str> = None;
    let mut home: Option<PathBuf> = None;
    let mut as_json = false;
    let mut idx = 1;
    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--params") => {
                let Some(&val) = args.get(idx + 1) else {
                    eprintln!("--params requires a JSON argument");
                    return ExitCode::from(2);
                };
                params_str = Some(val);
                idx += 2;
            }
            Some("--home") => {
                let Some(&val) = args.get(idx + 1) else {
                    eprintln!("--home requires a directory path");
                    return ExitCode::from(2);
                };
                home = Some(PathBuf::from(val));
                idx += 2;
            }
            Some("--json") => {
                as_json = true;
                idx += 1;
            }
            Some(other) => {
                eprintln!("unknown option: {other}");
                return ExitCode::from(2);
            }
            None => break,
        }
    }

    let mut params: Value = match params_str {
        Some(raw) => match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(e) => {
                return print_error(
                    &CommandError::invalid_params(format!("invalid --params JSON: {e}")),
                    as_json,
                );
            }
        },
        None => json!({}),
    };

    if let Err(err) = resolve_cli_local_paths(cmd_id, &mut params) {
        return print_error(&err, as_json);
    }

    let data_dir = home.unwrap_or_else(default_home);
    let client =
        match EngineClient::connect_or_start(EngineOptions::new(data_dir), IpcSessionConfig::cli())
        {
            Ok(c) => c,
            Err(err) => return print_error(&err, as_json),
        };

    // P0-06：需要持续在线提供取件/邀请/转发的命令不得在单次短命 CLI 进程上假成功。
    if !client.is_remote() && requires_resident_engine(cmd_id) {
        client.shutdown();
        return print_error(
            &CommandError::new(
                ErrorCode::Unreachable,
                format!(
                    "{cmd_id} requires a running resident engine so peers can connect after this command exits"
                ),
            )
            .with_hint(
                "start `aa4c up` or open the AA4C desktop app on the same data directory first",
            ),
            as_json,
        );
    }

    let result = client.run(cmd_id, params);
    client.shutdown();
    match result {
        Ok(value) => {
            if let Ok(text) = serde_json::to_string_pretty(&value) {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => print_error(&err, as_json),
    }
}

fn run_simple_read(cmd_id: &str, args: &[&str]) -> ExitCode {
    let mut home = default_home();
    let mut as_json = false;
    let mut idx = 0;
    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--home") => {
                let Some(&val) = args.get(idx + 1) else {
                    eprintln!("--home requires a directory path");
                    return ExitCode::from(2);
                };
                home = PathBuf::from(val);
                idx += 2;
            }
            Some("--json") => {
                as_json = true;
                idx += 1;
            }
            Some(other) => {
                eprintln!("unknown option: {other}");
                return ExitCode::from(2);
            }
            None => break,
        }
    }
    let client =
        match EngineClient::connect_or_start(EngineOptions::new(home), IpcSessionConfig::cli()) {
            Ok(c) => c,
            Err(err) => return print_error(&err, as_json),
        };
    let result = client.run(cmd_id, json!({}));
    client.shutdown();
    match result {
        Ok(value) => {
            if let Ok(text) = serde_json::to_string_pretty(&value) {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => print_error(&err, as_json),
    }
}

fn run_events(args: &[&str]) -> ExitCode {
    let mut home = default_home();
    let mut idx = 0;
    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--home") => {
                let Some(&val) = args.get(idx + 1) else {
                    eprintln!("--home requires a directory path");
                    return ExitCode::from(2);
                };
                home = PathBuf::from(val);
                idx += 2;
            }
            Some(other) => {
                eprintln!("unknown option: {other}");
                return ExitCode::from(2);
            }
            None => break,
        }
    }
    let client = match EngineClient::connect(&home, IpcSessionConfig::cli()) {
        Ok(c) => c,
        Err(err) => {
            return print_error(
                &err.with_hint("start a resident engine with `aa4c up` or open the desktop app"),
                false,
            );
        }
    };
    let events = match client.subscribe() {
        Ok(rx) => rx,
        Err(err) => {
            client.shutdown();
            return print_error(&err, false);
        }
    };
    for ev in events {
        if let Ok(text) = serde_json::to_string(&ev) {
            println!("{text}");
        }
    }
    client.shutdown();
    ExitCode::SUCCESS
}

fn run_send(args: &[&str]) -> ExitCode {
    let mut to: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut text: Option<String> = None;
    let mut home = default_home();
    let mut as_json = false;
    let mut idx = 0;

    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--to") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--to requires <device_pubkey_hex>@<ip:port>");
                    return ExitCode::from(2);
                };
                to = Some(v.to_string());
                idx += 2;
            }
            Some("--file") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--file requires a path");
                    return ExitCode::from(2);
                };
                files.push(v.to_string());
                idx += 2;
            }
            Some("--text") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--text requires a string");
                    return ExitCode::from(2);
                };
                text = Some(v.to_string());
                idx += 2;
            }
            Some("--home") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--home requires a directory path");
                    return ExitCode::from(2);
                };
                home = PathBuf::from(v);
                idx += 2;
            }
            Some("--json") => {
                as_json = true;
                idx += 1;
            }
            Some(other) => {
                eprintln!("unknown option: {other}");
                return ExitCode::from(2);
            }
            None => break,
        }
    }

    let Some(target) = to else {
        eprintln!(
            "usage: aa4c send --to <pubkey_hex>@<ip:port> (--file <path>... | --text <str>) [--home <dir>] [--json]"
        );
        return ExitCode::from(2);
    };
    if files.is_empty() == text.is_none() {
        eprintln!("specify either --file or --text (not both)");
        return ExitCode::from(2);
    }

    let mut resolved_files = Vec::with_capacity(files.len());
    for raw in &files {
        match resolve_relative_to_cwd(raw) {
            Ok(abs) => resolved_files.push(abs),
            Err(err) => return print_error(&err, as_json),
        }
    }

    let client =
        match EngineClient::connect_or_start(EngineOptions::new(home), IpcSessionConfig::cli()) {
            Ok(c) => c,
            Err(err) => return print_error(&err, as_json),
        };
    let events = match client.subscribe() {
        Ok(rx) => rx,
        Err(err) => {
            client.shutdown();
            return print_error(&err, as_json);
        }
    };

    let started = if let Some(msg) = text {
        client.run("send.text", json!({"text": msg, "to": target}))
    } else {
        client.run("send.files", json!({"paths": resolved_files, "to": target}))
    };

    let tx_id = match started {
        Ok(val) => match val.get("transfer").and_then(Value::as_str) {
            Some(id) => id.to_string(),
            None => {
                client.shutdown();
                return print_error(
                    &CommandError::internal("missing transfer id in response"),
                    as_json,
                );
            }
        },
        Err(err) => {
            client.shutdown();
            return print_error(&err, as_json);
        }
    };

    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(ev) = events.recv_timeout(left) else {
            break;
        };
        if ev.data.get("transfer").and_then(Value::as_str) != Some(tx_id.as_str()) {
            continue;
        }
        if ev.kind == "transfer.done" {
            if let Ok(line) = serde_json::to_string(&ev.data) {
                println!("{line}");
            }
            client.shutdown();
            return ExitCode::SUCCESS;
        }
        if ev.kind == "transfer.failed" {
            let msg = ev
                .data
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("transfer failed");
            client.shutdown();
            return print_error(&CommandError::new(ErrorCode::Unreachable, msg), as_json);
        }
    }

    client.shutdown();
    print_error(
        &CommandError::new(ErrorCode::Unreachable, "timed out waiting for transfer"),
        as_json,
    )
}

fn run_up(args: &[&str]) -> ExitCode {
    let mut home = default_home();
    let mut bind: SocketAddr = SocketAddr::from(([0, 0, 0, 0], 0));
    let mut relay_udp_bind: Option<SocketAddr> = None;
    let mut relay_tcp_bind: Option<SocketAddr> = None;
    let mut everyone = false;
    let mut enable_relay = false;
    let mut public_addr: Option<String> = None;
    let mut idx = 0;

    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--home") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--home requires a directory path");
                    return ExitCode::from(2);
                };
                home = PathBuf::from(v);
                idx += 2;
            }
            Some("--bind") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--bind requires <ip:port>");
                    return ExitCode::from(2);
                };
                match v.parse::<SocketAddr>() {
                    Ok(addr) => bind = addr,
                    Err(e) => {
                        eprintln!("invalid --bind address: {e}");
                        return ExitCode::from(2);
                    }
                }
                idx += 2;
            }
            Some("--relay-udp-bind") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--relay-udp-bind requires <ip:port>");
                    return ExitCode::from(2);
                };
                match v.parse::<SocketAddr>() {
                    Ok(addr) => relay_udp_bind = Some(addr),
                    Err(e) => {
                        eprintln!("invalid --relay-udp-bind address: {e}");
                        return ExitCode::from(2);
                    }
                }
                idx += 2;
            }
            Some("--relay-tcp-bind") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--relay-tcp-bind requires <ip:port>");
                    return ExitCode::from(2);
                };
                match v.parse::<SocketAddr>() {
                    Ok(addr) => relay_tcp_bind = Some(addr),
                    Err(e) => {
                        eprintln!("invalid --relay-tcp-bind address: {e}");
                        return ExitCode::from(2);
                    }
                }
                idx += 2;
            }
            Some("--everyone") => {
                everyone = true;
                idx += 1;
            }
            Some("--relay") => {
                enable_relay = true;
                idx += 1;
            }
            Some("--public-addr") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--public-addr requires <host:port>");
                    return ExitCode::from(2);
                };
                public_addr = Some(v.to_string());
                idx += 2;
            }
            Some(other) => {
                eprintln!("unknown option: {other}");
                return ExitCode::from(2);
            }
            None => break,
        }
    }

    // 若同一数据目录已有常驻引擎在运行，给出明确提示而非落入原始数据库锁报错。
    if EngineClient::connect(&home, IpcSessionConfig::cli()).is_ok() {
        return print_error(
            &CommandError::new(
                ErrorCode::Busy,
                format!("an AA4C resident engine is already running for {}", home.display()),
            )
            .with_hint(
                "use `aa4c status`, `aa4c events`, `aa4c run`, or `aa4c mcp` to share the running engine",
            ),
            true,
        );
    }

    let mut opts = EngineOptions::new(home)
        .with_bind_addr(bind)
        .with_lan_discovery(!bind.ip().is_loopback())
        .with_ipc(true);
    if let Some(addr) = relay_udp_bind {
        opts = opts.with_relay_udp_bind(addr);
    }
    if let Some(addr) = relay_tcp_bind {
        opts = opts.with_relay_tcp_bind(addr);
    }
    if let Ok(name) = std::env::var("AA4C_DEVICE_NAME")
        && !name.is_empty()
    {
        opts = opts.with_device_name(name);
    }

    let engine = match Engine::start(opts) {
        Ok(e) => e,
        Err(err) => return print_error(&err, true),
    };
    if everyone {
        let _ = engine.run(
            &CallerContext::ui(true),
            "nearby.receive_mode.set",
            json!({"mode": "everyone", "duration_secs": 600}),
        );
    }
    // `aa4c up --relay` 是本地运维人员在终端显式发起的人工开关（MCP 严禁调用 trust 级命令）。
    let relay_info = if enable_relay {
        let mut params = serde_json::Map::new();
        if let Some(addr) = public_addr {
            params.insert("public_addr".to_string(), Value::String(addr));
        }
        match engine.run(
            &CallerContext::ui(true),
            "relay.enable",
            Value::Object(params),
        ) {
            Ok(val) => Some(val),
            Err(err) => {
                engine.shutdown();
                return print_error(&err, true);
            }
        }
    } else {
        engine
            .run(&CallerContext::cli(), "relay.status", json!({}))
            .ok()
    };

    let events = engine.subscribe();
    if let (Some(id), Some(addr)) = (engine.local_identity(), engine.local_addr()) {
        // 按 security.md 日志规范仅输出指纹与监听/可达地址，不向 stdout 倾倒完整原始公钥与 IPC 令牌。
        let ready = json!({
            "type": "engine.ready",
            "person_fingerprint": id.person.fingerprint().short_hex(),
            "device_fingerprint": id.device.fingerprint().short_hex(),
            "local_addr": addr.to_string(),
            "advertise_addr": engine.advertise_addr().map(|a| a.to_string()),
            "ipc": engine.ipc_active(),
            "relay": relay_info,
        });
        if let Ok(text) = serde_json::to_string(&ready) {
            println!("{text}");
        }
    }

    for ev in events {
        if let Ok(text) = serde_json::to_string(&ev) {
            println!("{text}");
        }
    }
    ExitCode::SUCCESS
}

fn run_connect(args: &[&str]) -> ExitCode {
    let mut positional: Vec<&str> = Vec::new();
    let mut home = default_home();
    let mut idx = 0;
    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--home") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--home requires a directory path");
                    return ExitCode::from(2);
                };
                home = PathBuf::from(v);
                idx += 2;
            }
            Some(other) if other.starts_with("--") => {
                eprintln!("unknown option: {other}");
                return ExitCode::from(2);
            }
            Some(v) => {
                positional.push(v);
                idx += 1;
            }
            None => break,
        }
    }
    let [device, service] = positional.as_slice() else {
        eprintln!("usage: aa4c connect <device> <service> [--home <dir>]");
        return ExitCode::from(2);
    };
    let client =
        match EngineClient::connect_or_start(EngineOptions::new(home), IpcSessionConfig::cli()) {
            Ok(c) => c,
            Err(err) => return print_error(&err, false),
        };
    let res = client.connect_stdio(device, service);
    client.shutdown();
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => print_error(&err, false),
    }
}

fn run_ssh_config(args: &[&str]) -> ExitCode {
    let mut home = default_home();
    let mut idx = 0;
    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--home") => {
                let Some(&v) = args.get(idx + 1) else {
                    eprintln!("--home requires a directory path");
                    return ExitCode::from(2);
                };
                home = PathBuf::from(v);
                idx += 2;
            }
            Some(other) => {
                eprintln!("unknown option: {other}");
                return ExitCode::from(2);
            }
            None => break,
        }
    }
    let client =
        match EngineClient::connect_or_start(EngineOptions::new(home), IpcSessionConfig::cli()) {
            Ok(c) => c,
            Err(err) => return print_error(&err, false),
        };
    let res = client.run("devices.list", json!({}));
    client.shutdown();
    match res {
        Ok(val) => {
            if let Some(devices) = val.get("devices").and_then(Value::as_array) {
                for dev in devices {
                    if dev.get("is_self").and_then(Value::as_bool) == Some(true)
                        || dev.get("revoked").and_then(Value::as_bool) == Some(true)
                    {
                        continue;
                    }
                    let name = dev.get("name").and_then(Value::as_str).unwrap_or("device");
                    let host: String = name
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                                c.to_ascii_lowercase()
                            } else {
                                '-'
                            }
                        })
                        .collect();
                    println!("Host {host}");
                    println!("  ProxyCommand aa4c connect {name} ssh");
                    println!();
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => print_error(&err, false),
    }
}

fn run_relay(args: &[&str]) -> ExitCode {
    let Some(&action) = args.first() else {
        eprintln!(
            "usage: aa4c relay <status|enable|disable> [--home <dir>] [--public-addr <addr>] [--max-bandwidth-mbps <n>] [--json]"
        );
        return ExitCode::from(2);
    };
    let cmd_id = match action {
        "status" => "relay.status",
        "enable" => "relay.enable",
        "disable" => "relay.disable",
        other => {
            eprintln!("unknown relay action: {other}");
            return ExitCode::from(2);
        }
    };

    let mut home = default_home();
    let mut public_addr: Option<String> = None;
    let mut max_bw: Option<u32> = None;
    let mut as_json = false;
    let mut idx = 1;
    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--home") => {
                let Some(&val) = args.get(idx + 1) else {
                    eprintln!("--home requires a directory path");
                    return ExitCode::from(2);
                };
                home = PathBuf::from(val);
                idx += 2;
            }
            Some("--public-addr") => {
                let Some(&val) = args.get(idx + 1) else {
                    eprintln!("--public-addr requires an address");
                    return ExitCode::from(2);
                };
                public_addr = Some(val.to_string());
                idx += 2;
            }
            Some("--max-bandwidth-mbps") => {
                let Some(&val) = args.get(idx + 1) else {
                    eprintln!("--max-bandwidth-mbps requires an integer");
                    return ExitCode::from(2);
                };
                let Ok(parsed) = val.parse::<u32>() else {
                    eprintln!("invalid --max-bandwidth-mbps: {val}");
                    return ExitCode::from(2);
                };
                max_bw = Some(parsed);
                idx += 2;
            }
            Some("--json") => {
                as_json = true;
                idx += 1;
            }
            Some(other) => {
                eprintln!("unknown option: {other}");
                return ExitCode::from(2);
            }
            None => break,
        }
    }

    let session = if cmd_id == "relay.status" {
        IpcSessionConfig::cli()
    } else {
        // `aa4c relay enable/disable` 是本地终端人工显式启停中转站命令。
        IpcSessionConfig::ui(true)
    };
    let client = match EngineClient::connect_or_start(EngineOptions::new(home), session) {
        Ok(c) => c,
        Err(err) => return print_error(&err, as_json),
    };
    let mut params = serde_json::Map::new();
    if cmd_id == "relay.enable" {
        if let Some(addr) = public_addr {
            params.insert("public_addr".to_string(), Value::String(addr));
        }
        if let Some(bw) = max_bw {
            params.insert("max_bandwidth_mbps".to_string(), Value::from(bw));
        }
    }
    let res = client.run(cmd_id, Value::Object(params));
    client.shutdown();
    match res {
        Ok(val) => {
            if let Ok(text) = serde_json::to_string_pretty(&val) {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => print_error(&err, as_json),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["commands"] => match commands(false) {
            Ok(()) => ExitCode::SUCCESS,
            Err(m) => {
                eprintln!("{m}");
                ExitCode::FAILURE
            }
        },
        ["commands", "--json"] => match commands(true) {
            Ok(()) => ExitCode::SUCCESS,
            Err(m) => {
                eprintln!("{m}");
                ExitCode::FAILURE
            }
        },
        ["status", rest @ ..] => run_simple_read("status.show", rest),
        ["me", rest @ ..] => run_simple_read("me.show", rest),
        ["nearby", rest @ ..] => run_simple_read("nearby.list", rest),
        ["events", rest @ ..] => run_events(rest),
        ["run", rest @ ..] => run_single_command(rest),
        ["send", rest @ ..] => run_send(rest),
        ["up", rest @ ..] => run_up(rest),
        ["connect", rest @ ..] => run_connect(rest),
        ["ssh-config", rest @ ..] => run_ssh_config(rest),
        ["relay", rest @ ..] => run_relay(rest),
        ["mcp", rest @ ..] => mcp::run_mcp(rest),
        _ => {
            eprintln!(
                "usage: aa4c <commands [--json] | status | me | nearby | events | run <id> ... | send ... | up ... | connect ... | ssh-config | relay ... | mcp ...>"
            );
            ExitCode::from(2)
        }
    }
}
