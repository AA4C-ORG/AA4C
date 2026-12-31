//! AA4C 无界面版：常驻、CLI、本地 IPC、MCP、中转站（book/src/surfaces/cli.md）。

mod mcp;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use aa4c_engine::{CallerContext, Engine, EngineClient, EngineOptions, IpcSessionConfig};
use aa4c_types::{CommandError, ErrorCode};
use serde_json::{Value, json};

const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");
const GIT_COMMIT: &str = env!("AA4C_GIT_COMMIT");
const BUILD_TARGET: &str = env!("AA4C_BUILD_TARGET");

fn short_commit() -> &'static str {
    GIT_COMMIT.get(..12).unwrap_or(GIT_COMMIT)
}

fn release_channel() -> &'static str {
    if PKG_VERSION.starts_with("0.") || PKG_VERSION.contains('-') {
        "preview"
    } else {
        "stable"
    }
}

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

fn wants_json(args: &[&str]) -> bool {
    args.contains(&"--json")
}

fn wants_help(args: &[&str]) -> bool {
    args.iter().any(|a| matches!(*a, "-h" | "--help"))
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

fn is_default_home(home_override: &Option<PathBuf>) -> bool {
    home_override.is_none()
        && std::env::var("AA4C_HOME")
            .map(|v| v.trim().is_empty())
            .unwrap_or(true)
}

fn print_root_help() {
    println!(
        "aa4c {} ({}, {}) — AA4C headless CLI, resident engine, relay, and MCP server

USAGE:
  aa4c <SUBCOMMAND> [OPTIONS]

OFFLINE / ZERO-SIDE-EFFECT COMMANDS (never create a database, identity, or listener):
  version [--json]                Print version, git commit, target, channel, and registry fingerprint
  doctor [--home <dir>] [--json]  Inspect binary source, PATH conflicts, data dir, legacy migration, and resident status
  commands [--json] [--id <id>]   List registered engine commands or inspect one command contract
  mcp config --client <c>         Print a minimal MCP client registration command without editing configs
  help [subcommand]               Show help

ENGINE & TRANSFER COMMANDS:
  up [OPTIONS]                    Start resident node (and optional self-hosted UDP + TLS/TCP relay)
  status [--home <dir>] [--json]  Query engine status (connects to resident or starts transient local engine)
  me [--home <dir>] [--json]      Show local person/device identity and role
  nearby [--home <dir>] [--json]  List nearby discovered peers
  events [--home <dir>]           Stream live NDJSON events from a running resident engine
  run <cmd-id> [OPTIONS]          Invoke any registered engine command by ID
  send [OPTIONS]                  Send files or text (supports --no-wait and --timeout-secs)
  connect <dev> <svc>             Proxy stdio to a published service on one of your devices
  ssh-config [--home <dir>]       Generate SSH ProxyCommand entries for your devices
  relay <status|enable|disable>   Inspect or toggle self-hosted relay
  migrate --from <dir> [OPTIONS]  Safely stage-copy and verify a legacy data directory without overwriting
  mcp [OPTIONS]                   Run JSON-RPC 2.0 MCP server over stdio (supports --read-only)

GLOBAL FLAGS:
  -h, --help                      Show help and exit 0
  -V, --version                   Show version and exit 0",
        PKG_VERSION,
        short_commit(),
        BUILD_TARGET
    );
}

fn print_subcommand_help(subcmd: &str) -> ExitCode {
    match subcmd {
        "version" => println!(
            "Print version, git commit, build target, release channel, and registry BLAKE3 without touching disk.\n\nUSAGE:\n  aa4c version [--json]"
        ),
        "doctor" => println!(
            "Run an offline, zero-side-effect installation and runtime check.\n\nUSAGE:\n  aa4c doctor [--home <dir>] [--json]"
        ),
        "commands" => println!(
            "Inspect registered engine commands without touching disk.\n\nUSAGE:\n  aa4c commands [--json]\n  aa4c commands --id <command-id> [--json]"
        ),
        "migrate" => println!(
            "Safely migrate a legacy AA4C data directory via staging + fingerprint verification (keeps legacy source intact).\n\nUSAGE:\n  aa4c migrate --from <legacy-dir> [--to <target-dir>] [--copy-inbox] [--json]"
        ),
        "run" => println!(
            "Invoke any registered engine command.\n\nUSAGE:\n  aa4c run <command-id> [--params '<json>'] [--home <dir>] [--fresh-identity] [--json]"
        ),
        "send" => println!(
            "Send files or text to a target device.\n\nUSAGE:\n  aa4c send --to <target> (--file <path>... | --text <str>) [--no-wait | --timeout-secs <n>] [--home <dir>] [--fresh-identity] [--json]"
        ),
        "up" => println!(
            "Start resident AA4C engine with local IPC and optional self-hosted relay.\n\nUSAGE:\n  aa4c up [--home <dir>] [--bind <ip:port>] [--relay] [--public-addr <host:port>] [--relay-udp-bind <ip:port>] [--relay-tcp-bind <ip:port>] [--everyone] [--fresh-identity]"
        ),
        "status" | "me" | "nearby" => println!(
            "Query `{subcmd}` from the resident or local engine.\n\nUSAGE:\n  aa4c {subcmd} [--home <dir>] [--fresh-identity] [--json]"
        ),
        "events" => println!(
            "Subscribe to NDJSON events from an already running resident engine.\n\nUSAGE:\n  aa4c events [--home <dir>]"
        ),
        "connect" => println!(
            "Proxy stdin/stdout to a published service on one of your devices.\n\nUSAGE:\n  aa4c connect <device> <service> [--home <dir>] [--fresh-identity]"
        ),
        "ssh-config" => println!(
            "Print OpenSSH ProxyCommand snippets for your devices.\n\nUSAGE:\n  aa4c ssh-config [--home <dir>] [--fresh-identity]"
        ),
        "relay" => println!(
            "Inspect or toggle the self-hosted relay.\n\nUSAGE:\n  aa4c relay <status|enable|disable> [--home <dir>] [--public-addr <addr>] [--max-bandwidth-mbps <n>] [--fresh-identity] [--json]"
        ),
        "mcp" => mcp::print_mcp_help(),
        other => {
            eprintln!("unknown subcommand: {other}");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn version_payload() -> Value {
    let engine = Engine::new();
    let count = engine.descriptors().len();
    json!({
        "name": "aa4c",
        "version": PKG_VERSION,
        "commit": GIT_COMMIT,
        "target": BUILD_TARGET,
        "channel": release_channel(),
        "command_count": count,
        "registry_blake3": aa4c_engine::registry_fingerprint(),
    })
}

fn run_version(args: &[&str]) -> ExitCode {
    if wants_help(args) {
        return print_subcommand_help("version");
    }
    let as_json = wants_json(args);
    for &arg in args {
        if arg != "--json" {
            return print_error(
                &CommandError::invalid_params(format!("unknown option for `aa4c version`: {arg}")),
                as_json,
            );
        }
    }
    if as_json {
        if let Ok(text) = serde_json::to_string_pretty(&version_payload()) {
            println!("{text}");
        }
    } else {
        println!(
            "aa4c {} (commit {}, target {}, channel {})",
            PKG_VERSION,
            &GIT_COMMIT[..GIT_COMMIT.len().min(12)],
            BUILD_TARGET,
            release_channel()
        );
    }
    ExitCode::SUCCESS
}

fn detect_install_source(exe: &Path) -> &'static str {
    let s = exe.to_string_lossy();
    if s.contains("/.cargo/bin/") || s.contains("\\.cargo\\bin\\") {
        "cargo"
    } else if s.contains("/.local/bin/") || s.contains("\\Programs\\AA4C\\") {
        "user_local_bin"
    } else if s.contains("/target/debug/") || s.contains("/target/release/") {
        "workspace_build"
    } else if s.contains("/homebrew/") || s.contains("/usr/local/bin/") || s.contains("/usr/bin/") {
        "system_or_package_manager"
    } else {
        "custom"
    }
}

fn find_path_binaries() -> Vec<String> {
    let mut found = Vec::new();
    let Some(path_var) = std::env::var_os("PATH") else {
        return found;
    };
    let exe_name = if cfg!(windows) { "aa4c.exe" } else { "aa4c" };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            let display = candidate
                .canonicalize()
                .unwrap_or(candidate)
                .to_string_lossy()
                .into_owned();
            if !found.contains(&display) {
                found.push(display);
            }
        }
    }
    found
}

fn run_doctor(args: &[&str]) -> ExitCode {
    if wants_help(args) {
        return print_subcommand_help("doctor");
    }
    let as_json = wants_json(args);
    let mut home_override: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--home") => {
                let Some(&val) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--home requires a directory path"),
                        as_json,
                    );
                };
                home_override = Some(PathBuf::from(val));
                idx += 2;
            }
            Some("--json") => {
                idx += 1;
            }
            Some(other) => {
                return print_error(
                    &CommandError::invalid_params(format!(
                        "unknown option for `aa4c doctor`: {other}"
                    )),
                    as_json,
                );
            }
            None => break,
        }
    }

    let is_default = is_default_home(&home_override);
    let data_dir = home_override.unwrap_or_else(default_home);
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("aa4c"));
    let exe_canon = exe.canonicalize().unwrap_or(exe);
    let install_source = detect_install_source(&exe_canon);
    let path_entries = find_path_binaries();
    let exe_str = exe_canon.to_string_lossy().into_owned();
    let path_conflicts: Vec<String> = path_entries
        .iter()
        .filter(|p| *p != &exe_str)
        .cloned()
        .collect();

    // 纯只读检查磁盘状态与全部历史默认目录，绝不创建任何目录或数据库。
    let dir_exists = data_dir.is_dir();
    let has_state_db = data_dir.join("state.redb").is_file();
    let has_secrets = data_dir.join("secrets").is_dir();
    let has_config = data_dir.join("config.toml").is_file();
    let has_inbox = data_dir.join("inbox").is_dir();
    let ipc_descriptor_present = data_dir.join("engine.ipc.json").is_file();
    let legacy_migration = aa4c_state::inspect_default_legacy_data_migration(&data_dir);

    // 仅尝试连接已运行的常驻引擎，绝不启动新引擎或新建数据库。
    let (resident_json, resident_state) = if ipc_descriptor_present
        && let Ok(client) = EngineClient::connect(&data_dir, IpcSessionConfig::cli())
    {
        let status = client.run("status.show", json!({})).ok();
        client.shutdown();
        let loopback_only = status
            .as_ref()
            .and_then(|s| s.get("loopback_only"))
            .and_then(Value::as_bool);
        let advertise_addr = status
            .as_ref()
            .and_then(|s| s.get("advertise_addr"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let state_str = if loopback_only == Some(true) {
            "resident_loopback_only"
        } else {
            "resident_external_listener"
        };
        (
            json!({
                "connected": true,
                "state": state_str,
                "ipc_descriptor_present": true,
                "loopback_only": loopback_only,
                "advertise_addr": advertise_addr,
                "person_fingerprint": status.as_ref().and_then(|s| s.get("person_fingerprint")).cloned().unwrap_or(Value::Null),
                "device_fingerprint": status.as_ref().and_then(|s| s.get("device_fingerprint")).cloned().unwrap_or(Value::Null),
            }),
            state_str,
        )
    } else {
        (
            json!({
                "connected": false,
                "state": "not_running",
                "ipc_descriptor_present": ipc_descriptor_present,
                "loopback_only": Value::Null,
                "advertise_addr": Value::Null,
                "person_fingerprint": Value::Null,
                "device_fingerprint": Value::Null,
            }),
            "not_running",
        )
    };

    let mut next_steps: Vec<String> = Vec::new();
    if !path_conflicts.is_empty() {
        next_steps.push(format!(
            "PATH 中发现其他 aa4c 可执行文件（{}），请核对路径来源避免混用不同版本。",
            path_conflicts.join(", ")
        ));
    }
    match legacy_migration.status {
        aa4c_state::LegacyDataMigrationStatus::LegacyOnly => {
            if let Some(cand) = legacy_migration.candidates.first() {
                next_steps.push(format!(
                    "检测到旧版数据目录 {}，请运行 `aa4c migrate --from \"{}\"` 安全暂存迁移，或加 `--home \"{}\"` 继续使用。",
                    cand.path.display(),
                    cand.path.display(),
                    cand.path.display()
                ));
            }
        }
        aa4c_state::LegacyDataMigrationStatus::MultipleLegacyCandidates => {
            next_steps.push(
                "检测到多个历史旧数据目录，请逐一核对后显式用 `aa4c migrate --from <选定目录>` 迁移其一，严禁静默合并。"
                    .to_string(),
            );
        }
        aa4c_state::LegacyDataMigrationStatus::ConflictBothExist => {
            next_steps.push(
                "当前目录与历史旧目录同时存在独立身份库，请先确认正在使用的指纹再决定是否清理旧目录。"
                    .to_string(),
            );
        }
        aa4c_state::LegacyDataMigrationStatus::None => {}
    }
    match resident_state {
        "not_running" => next_steps.push(
            "当前未运行常驻引擎（仅验证已安装）；如需收发文件或接入 MCP，请启动桌面版或 `aa4c up`。"
                .to_string(),
        ),
        "resident_loopback_only" => next_steps.push(
            "当前常驻引擎仅监听本机回环（通常由 MCP 先启动）；如需跨设备直连，请先退出当前会话，再启动桌面版或 `aa4c up`。"
                .to_string(),
        ),
        _ => next_steps.push("常驻引擎运行正常，可直接使用 CLI 或接入只读 MCP 检查。".to_string()),
    }

    let report = json!({
        "ok": true,
        "side_effects": "none",
        "version": version_payload(),
        "binary": {
            "path": exe_str,
            "install_source": install_source,
            "in_path": path_entries,
            "path_conflicts": path_conflicts,
        },
        "data_dir": {
            "path": data_dir.to_string_lossy(),
            "is_default": is_default,
            "exists": dir_exists,
            "has_state_db": has_state_db,
            "has_secrets": has_secrets,
            "has_config": has_config,
            "has_inbox": has_inbox,
        },
        "legacy_migration": legacy_migration,
        "resident": resident_json,
        "next_steps": next_steps,
    });

    if as_json {
        if let Ok(text) = serde_json::to_string_pretty(&report) {
            println!("{text}");
        }
    } else {
        println!(
            "AA4C {} ({}, {})",
            PKG_VERSION,
            &GIT_COMMIT[..GIT_COMMIT.len().min(12)],
            BUILD_TARGET
        );
        println!("binary: {} ({})", exe_str, install_source);
        println!(
            "data_dir: {} (exists={}, state_db={})",
            data_dir.display(),
            dir_exists,
            has_state_db
        );
        println!("resident: {resident_state}");
        for step in &next_steps {
            println!("next: {step}");
        }
    }
    ExitCode::SUCCESS
}

fn run_migrate(args: &[&str]) -> ExitCode {
    if wants_help(args) {
        return print_subcommand_help("migrate");
    }
    let as_json = wants_json(args);
    let mut from_dir: Option<PathBuf> = None;
    let mut to_dir: Option<PathBuf> = None;
    let mut copy_inbox = false;
    let mut idx = 0;

    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--from") => {
                let Some(&v) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--from requires a legacy directory path"),
                        as_json,
                    );
                };
                from_dir = Some(PathBuf::from(v));
                idx += 2;
            }
            Some("--to") => {
                let Some(&v) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--to requires a target directory path"),
                        as_json,
                    );
                };
                to_dir = Some(PathBuf::from(v));
                idx += 2;
            }
            Some("--copy-inbox") => {
                copy_inbox = true;
                idx += 1;
            }
            Some("--json") => {
                idx += 1;
            }
            Some(other) => {
                return print_error(
                    &CommandError::invalid_params(format!(
                        "unknown option for `aa4c migrate`: {other}"
                    )),
                    as_json,
                );
            }
            None => break,
        }
    }

    let Some(legacy_dir) = from_dir else {
        return print_error(
            &CommandError::invalid_params("`aa4c migrate` requires `--from <legacy-dir>`")
                .with_hint("run `aa4c doctor --json` first to inspect detected legacy directories"),
            as_json,
        );
    };
    let target_dir = to_dir.unwrap_or_else(default_home);
    match aa4c_state::migrate_legacy_data_staged(&legacy_dir, &target_dir, copy_inbox) {
        Ok(outcome) => {
            if as_json {
                let body = json!({
                    "migrated": true,
                    "from": outcome.from.to_string_lossy(),
                    "to": outcome.to.to_string_lossy(),
                    "person_fingerprint": outcome.person_fingerprint,
                    "device_fingerprint": outcome.device_fingerprint,
                    "copied_inbox_files": outcome.copied_inbox_files,
                    "source_preserved": true,
                });
                if let Ok(text) = serde_json::to_string_pretty(&body) {
                    println!("{text}");
                }
            } else {
                println!(
                    "已通过暂存校验迁移 {} -> {}（原目录保留未删，设备指纹：{:?}）",
                    outcome.from.display(),
                    outcome.to.display(),
                    outcome.device_fingerprint
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            let code = match err {
                aa4c_state::StateError::NotFound(_) => ErrorCode::NotFound,
                aa4c_state::StateError::AlreadyExists(_) => ErrorCode::Busy,
                aa4c_state::StateError::InvalidData(_) => ErrorCode::InvalidParams,
                _ => ErrorCode::Io,
            };
            print_error(&CommandError::new(code, err.to_string()), as_json)
        }
    }
}

fn local_path_fields_for(cmd_id: &str) -> &'static [&'static str] {
    match cmd_id {
        "send.files" | "send.queue" | "share.create" | "proximity.send" | "proximity.handoff"
        | "webdrop.start" => &["paths"],
        "folders.create" => &["local_path"],
        "plugin.install" => &["wasm_path", "manifest_path"],
        "config.set" => &["value (when key == receive.save_to)"],
        _ => &[],
    }
}

fn success_evidence_for(cmd_id: &str) -> &'static str {
    match cmd_id {
        "send.files" | "send.text" | "send.queue" => {
            "Confirm terminal status via `transfers.show` / `send.queue.list` and verify received content on the peer; submission or queue ID alone is not delivery."
        }
        "folders.sync" => {
            "Check `delivery_status` (`acked_all_required` / `acked_partial` / `local_scanned_only`) and read back files on the target device."
        }
        "share.create" | "contacts.invite.create" | "devices.join.code" => {
            "Verify `has_relay_voucher` and `reachability_warning`, and keep the resident engine running until the peer completes redemption."
        }
        _ => "Check the returned structured JSON and exit code 0.",
    }
}

fn run_commands(args: &[&str]) -> ExitCode {
    if wants_help(args) {
        return print_subcommand_help("commands");
    }
    let as_json = wants_json(args);
    let mut query_id: Option<&str> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--json") => idx += 1,
            Some("--id") => {
                let Some(&v) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--id requires a command ID"),
                        as_json,
                    );
                };
                query_id = Some(v);
                idx += 2;
            }
            Some(other) => {
                return print_error(
                    &CommandError::invalid_params(format!(
                        "unknown option for `aa4c commands`: {other}"
                    )),
                    as_json,
                );
            }
            None => break,
        }
    }

    let engine = Engine::new();
    let descriptors = engine.descriptors();

    if let Some(id) = query_id {
        let Some(desc) = descriptors.into_iter().find(|d| d.id == id) else {
            return print_error(
                &CommandError::not_found(format!("unknown command: {id}"))
                    .with_hint("run `aa4c commands --json` to list all registered command IDs"),
                as_json,
            );
        };
        let detail = json!({
            "schema_version": 1,
            "command": desc,
            "requires_resident_engine": requires_resident_engine(id),
            "local_path_fields": local_path_fields_for(id),
            "success_evidence": success_evidence_for(id),
            "cli_example": format!("aa4c run {id} --params '{{}}' --json"),
        });
        if as_json {
            if let Ok(text) = serde_json::to_string_pretty(&detail) {
                println!("{text}");
            }
        } else {
            println!("{} — {}", desc.id, desc.summary);
            println!("  tier: {:?}", desc.tier);
            println!("  human_step: {}", desc.human_step);
            println!(
                "  requires_resident_engine: {}",
                requires_resident_engine(id)
            );
            println!("  success_evidence: {}", success_evidence_for(id));
        }
        return ExitCode::SUCCESS;
    }

    if as_json {
        match serde_json::to_string_pretty(&descriptors) {
            Ok(text) => println!("{text}"),
            Err(e) => return print_error(&CommandError::internal(e.to_string()), true),
        }
    } else {
        for d in &descriptors {
            let tier = serde_json::to_value(d.tier)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            println!("{:<26}{:<7}{}", d.id, tier, d.summary);
        }
    }
    ExitCode::SUCCESS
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
    if wants_help(args) {
        return print_subcommand_help("run");
    }
    let as_json = wants_json(args);
    let mut cmd_id: Option<&str> = None;
    let mut params_str: Option<&str> = None;
    let mut home: Option<PathBuf> = None;
    let mut fresh_identity = false;
    let mut idx = 0;

    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--params") => {
                let Some(&val) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--params requires a JSON argument"),
                        as_json,
                    );
                };
                params_str = Some(val);
                idx += 2;
            }
            Some("--home") => {
                let Some(&val) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--home requires a directory path"),
                        as_json,
                    );
                };
                home = Some(PathBuf::from(val));
                idx += 2;
            }
            Some("--fresh-identity") => {
                fresh_identity = true;
                idx += 1;
            }
            Some("--json") => {
                idx += 1;
            }
            Some(other) if other.starts_with('-') => {
                return print_error(
                    &CommandError::invalid_params(format!("unknown option: {other}")),
                    as_json,
                );
            }
            Some(positional) => {
                if cmd_id.is_some() {
                    return print_error(
                        &CommandError::invalid_params(format!(
                            "unexpected positional argument: {positional}"
                        )),
                        as_json,
                    );
                }
                cmd_id = Some(positional);
                idx += 1;
            }
            None => break,
        }
    }

    let Some(cmd_id) = cmd_id else {
        return print_error(
            &CommandError::invalid_params("missing <command-id> for `aa4c run`").with_hint(
                "usage: aa4c run <command-id> [--params '<json>'] [--home <dir>] [--json]",
            ),
            as_json,
        );
    };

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

    let use_legacy_guard = is_default_home(&home) && !fresh_identity;
    let data_dir = home.unwrap_or_else(default_home);
    let client = match EngineClient::connect_or_start(
        EngineOptions::new(data_dir).with_legacy_migration_guard(use_legacy_guard),
        IpcSessionConfig::cli(),
    ) {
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

fn run_simple_read(subcmd: &str, cmd_id: &str, args: &[&str]) -> ExitCode {
    if wants_help(args) {
        return print_subcommand_help(subcmd);
    }
    let as_json = wants_json(args);
    let mut home_override: Option<PathBuf> = None;
    let mut fresh_identity = false;
    let mut idx = 0;
    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--home") => {
                let Some(&val) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--home requires a directory path"),
                        as_json,
                    );
                };
                home_override = Some(PathBuf::from(val));
                idx += 2;
            }
            Some("--fresh-identity") => {
                fresh_identity = true;
                idx += 1;
            }
            Some("--json") => {
                idx += 1;
            }
            Some(other) => {
                return print_error(
                    &CommandError::invalid_params(format!("unknown option: {other}")),
                    as_json,
                );
            }
            None => break,
        }
    }
    let use_legacy_guard = is_default_home(&home_override) && !fresh_identity;
    let home = home_override.unwrap_or_else(default_home);
    let client = match EngineClient::connect_or_start(
        EngineOptions::new(home).with_legacy_migration_guard(use_legacy_guard),
        IpcSessionConfig::cli(),
    ) {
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
    if wants_help(args) {
        return print_subcommand_help("events");
    }
    let as_json = wants_json(args);
    let mut home = default_home();
    let mut idx = 0;
    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--home") => {
                let Some(&val) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--home requires a directory path"),
                        as_json,
                    );
                };
                home = PathBuf::from(val);
                idx += 2;
            }
            Some("--json") => idx += 1,
            Some(other) => {
                return print_error(
                    &CommandError::invalid_params(format!("unknown option: {other}")),
                    as_json,
                );
            }
            None => break,
        }
    }
    let client = match EngineClient::connect(&home, IpcSessionConfig::cli()) {
        Ok(c) => c,
        Err(err) => {
            return print_error(
                &err.with_hint("start a resident engine with `aa4c up` or open the desktop app"),
                as_json,
            );
        }
    };
    let events = match client.subscribe() {
        Ok(rx) => rx,
        Err(err) => {
            client.shutdown();
            return print_error(&err, as_json);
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
    if wants_help(args) {
        return print_subcommand_help("send");
    }
    let as_json = wants_json(args);
    let mut to: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut text: Option<String> = None;
    let mut home_override: Option<PathBuf> = None;
    let mut fresh_identity = false;
    let mut no_wait = false;
    let mut timeout_secs: u64 = 60;
    let mut idx = 0;

    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--to") => {
                let Some(&v) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--to requires a target device identifier"),
                        as_json,
                    );
                };
                to = Some(v.to_string());
                idx += 2;
            }
            Some("--file") => {
                let Some(&v) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--file requires a path"),
                        as_json,
                    );
                };
                files.push(v.to_string());
                idx += 2;
            }
            Some("--text") => {
                let Some(&v) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--text requires a string"),
                        as_json,
                    );
                };
                text = Some(v.to_string());
                idx += 2;
            }
            Some("--home") => {
                let Some(&v) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--home requires a directory path"),
                        as_json,
                    );
                };
                home_override = Some(PathBuf::from(v));
                idx += 2;
            }
            Some("--no-wait") => {
                no_wait = true;
                idx += 1;
            }
            Some("--timeout-secs") => {
                let Some(&v) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--timeout-secs requires a positive integer"),
                        as_json,
                    );
                };
                match v.parse::<u64>() {
                    Ok(n) if n > 0 => timeout_secs = n,
                    _ => {
                        return print_error(
                            &CommandError::invalid_params(format!("invalid --timeout-secs: {v}")),
                            as_json,
                        );
                    }
                }
                idx += 2;
            }
            Some("--fresh-identity") => {
                fresh_identity = true;
                idx += 1;
            }
            Some("--json") => {
                idx += 1;
            }
            Some(other) => {
                return print_error(
                    &CommandError::invalid_params(format!("unknown option: {other}")),
                    as_json,
                );
            }
            None => break,
        }
    }

    let Some(target) = to else {
        return print_error(
            &CommandError::invalid_params("missing `--to <target>` for `aa4c send`").with_hint(
                "usage: aa4c send --to <target> (--file <path>... | --text <str>) [--no-wait | --timeout-secs <n>] [--home <dir>] [--json]",
            ),
            as_json,
        );
    };
    if files.is_empty() == text.is_none() {
        return print_error(
            &CommandError::invalid_params("specify either --file or --text (not both)"),
            as_json,
        );
    }

    let mut resolved_files = Vec::with_capacity(files.len());
    for raw in &files {
        match resolve_relative_to_cwd(raw) {
            Ok(abs) => resolved_files.push(abs),
            Err(err) => return print_error(&err, as_json),
        }
    }

    let use_legacy_guard = is_default_home(&home_override) && !fresh_identity;
    let home = home_override.unwrap_or_else(default_home);
    let client = match EngineClient::connect_or_start(
        EngineOptions::new(home.clone()).with_legacy_migration_guard(use_legacy_guard),
        IpcSessionConfig::cli(),
    ) {
        Ok(c) => c,
        Err(err) => return print_error(&err, as_json),
    };

    if no_wait && !client.is_remote() {
        client.shutdown();
        return print_error(
            &CommandError::new(
                ErrorCode::Unreachable,
                "`--no-wait` requires an already running resident engine so the transfer can continue after this command exits",
            )
            .with_hint("start `aa4c up` or open the AA4C desktop app first, or omit `--no-wait`"),
            as_json,
        );
    }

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

    let poll_cmd = format!(
        "aa4c run transfers.show --params '{{\"id\":\"{tx_id}\"}}' --home \"{}\" --json",
        home.display()
    );

    if no_wait {
        let out = json!({
            "transfer": tx_id,
            "status": "submitted",
            "delivered": false,
            "poll_command": poll_cmd,
            "notice": "已提交给常驻引擎，但尚未确认送达；请使用 poll_command 查询终态，切勿重复发送。",
        });
        if let Ok(line) = serde_json::to_string_pretty(&out) {
            println!("{line}");
        }
        client.shutdown();
        return ExitCode::SUCCESS;
    }

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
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

    let latest_state = client
        .run("transfers.show", json!({"id": tx_id}))
        .ok()
        .and_then(|v| v.get("status").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| "unknown".to_string());
    client.shutdown();
    print_error(
        &CommandError::new(
            ErrorCode::Unreachable,
            format!(
                "timed out after {timeout_secs}s waiting for transfer `{tx_id}` (latest status: {latest_state})"
            ),
        )
        .with_hint(format!(
            "do not resend automatically; inspect status with: {poll_cmd}"
        )),
        as_json,
    )
}

fn run_up(args: &[&str]) -> ExitCode {
    if wants_help(args) {
        return print_subcommand_help("up");
    }
    let mut home_override: Option<PathBuf> = None;
    let mut bind: SocketAddr = SocketAddr::from(([0, 0, 0, 0], 0));
    let mut relay_udp_bind: Option<SocketAddr> = None;
    let mut relay_tcp_bind: Option<SocketAddr> = None;
    let mut everyone = false;
    let mut enable_relay = false;
    let mut public_addr: Option<String> = None;
    let mut fresh_identity = false;
    let mut idx = 0;

    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--home") => {
                let Some(&v) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--home requires a directory path"),
                        true,
                    );
                };
                home_override = Some(PathBuf::from(v));
                idx += 2;
            }
            Some("--bind") => {
                let Some(&v) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--bind requires <ip:port>"),
                        true,
                    );
                };
                match v.parse::<SocketAddr>() {
                    Ok(addr) => bind = addr,
                    Err(e) => {
                        return print_error(
                            &CommandError::invalid_params(format!("invalid --bind address: {e}")),
                            true,
                        );
                    }
                }
                idx += 2;
            }
            Some("--relay-udp-bind") => {
                let Some(&v) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--relay-udp-bind requires <ip:port>"),
                        true,
                    );
                };
                match v.parse::<SocketAddr>() {
                    Ok(addr) => relay_udp_bind = Some(addr),
                    Err(e) => {
                        return print_error(
                            &CommandError::invalid_params(format!(
                                "invalid --relay-udp-bind address: {e}"
                            )),
                            true,
                        );
                    }
                }
                idx += 2;
            }
            Some("--relay-tcp-bind") => {
                let Some(&v) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--relay-tcp-bind requires <ip:port>"),
                        true,
                    );
                };
                match v.parse::<SocketAddr>() {
                    Ok(addr) => relay_tcp_bind = Some(addr),
                    Err(e) => {
                        return print_error(
                            &CommandError::invalid_params(format!(
                                "invalid --relay-tcp-bind address: {e}"
                            )),
                            true,
                        );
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
                    return print_error(
                        &CommandError::invalid_params("--public-addr requires <host:port>"),
                        true,
                    );
                };
                public_addr = Some(v.to_string());
                idx += 2;
            }
            Some("--fresh-identity") => {
                fresh_identity = true;
                idx += 1;
            }
            Some(other) => {
                return print_error(
                    &CommandError::invalid_params(format!("unknown option: {other}")),
                    true,
                );
            }
            None => break,
        }
    }

    let use_legacy_guard = is_default_home(&home_override) && !fresh_identity;
    let home = home_override.unwrap_or_else(default_home);

    // 若同一数据目录已有常驻引擎在运行，给出明确提示而非落入原始数据库锁报错。
    if EngineClient::connect(&home, IpcSessionConfig::cli()).is_ok() {
        return print_error(
            &CommandError::new(
                ErrorCode::Busy,
                format!(
                    "an AA4C resident engine is already running for {}",
                    home.display()
                ),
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
        .with_ipc(true)
        .with_legacy_migration_guard(use_legacy_guard);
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
    if wants_help(args) {
        return print_subcommand_help("connect");
    }
    let as_json = wants_json(args);
    let mut positional: Vec<&str> = Vec::new();
    let mut home_override: Option<PathBuf> = None;
    let mut fresh_identity = false;
    let mut idx = 0;
    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--home") => {
                let Some(&v) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--home requires a directory path"),
                        as_json,
                    );
                };
                home_override = Some(PathBuf::from(v));
                idx += 2;
            }
            Some("--fresh-identity") => {
                fresh_identity = true;
                idx += 1;
            }
            Some("--json") => idx += 1,
            Some(other) if other.starts_with('-') => {
                return print_error(
                    &CommandError::invalid_params(format!("unknown option: {other}")),
                    as_json,
                );
            }
            Some(v) => {
                positional.push(v);
                idx += 1;
            }
            None => break,
        }
    }
    let [device, service] = positional.as_slice() else {
        return print_error(
            &CommandError::invalid_params("usage: aa4c connect <device> <service> [--home <dir>]"),
            as_json,
        );
    };
    let use_legacy_guard = is_default_home(&home_override) && !fresh_identity;
    let home = home_override.unwrap_or_else(default_home);
    let client = match EngineClient::connect_or_start(
        EngineOptions::new(home).with_legacy_migration_guard(use_legacy_guard),
        IpcSessionConfig::cli(),
    ) {
        Ok(c) => c,
        Err(err) => return print_error(&err, as_json),
    };
    let res = client.connect_stdio(device, service);
    client.shutdown();
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => print_error(&err, as_json),
    }
}

fn run_ssh_config(args: &[&str]) -> ExitCode {
    if wants_help(args) {
        return print_subcommand_help("ssh-config");
    }
    let as_json = wants_json(args);
    let mut home_override: Option<PathBuf> = None;
    let mut fresh_identity = false;
    let mut idx = 0;
    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--home") => {
                let Some(&v) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--home requires a directory path"),
                        as_json,
                    );
                };
                home_override = Some(PathBuf::from(v));
                idx += 2;
            }
            Some("--fresh-identity") => {
                fresh_identity = true;
                idx += 1;
            }
            Some("--json") => idx += 1,
            Some(other) => {
                return print_error(
                    &CommandError::invalid_params(format!("unknown option: {other}")),
                    as_json,
                );
            }
            None => break,
        }
    }
    let use_legacy_guard = is_default_home(&home_override) && !fresh_identity;
    let home = home_override.unwrap_or_else(default_home);
    let client = match EngineClient::connect_or_start(
        EngineOptions::new(home).with_legacy_migration_guard(use_legacy_guard),
        IpcSessionConfig::cli(),
    ) {
        Ok(c) => c,
        Err(err) => return print_error(&err, as_json),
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
                    let target_id = dev
                        .get("device_hex")
                        .and_then(Value::as_str)
                        .unwrap_or(name);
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
                    println!("  ProxyCommand aa4c connect my:{target_id} ssh");
                    println!();
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => print_error(&err, as_json),
    }
}

fn run_relay(args: &[&str]) -> ExitCode {
    if wants_help(args) {
        return print_subcommand_help("relay");
    }
    let as_json = wants_json(args);
    let mut action: Option<&str> = None;
    let mut home_override: Option<PathBuf> = None;
    let mut public_addr: Option<String> = None;
    let mut max_bw: Option<u32> = None;
    let mut fresh_identity = false;
    let mut idx = 0;

    while idx < args.len() {
        match args.get(idx).copied() {
            Some("--home") => {
                let Some(&val) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--home requires a directory path"),
                        as_json,
                    );
                };
                home_override = Some(PathBuf::from(val));
                idx += 2;
            }
            Some("--public-addr") => {
                let Some(&val) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--public-addr requires an address"),
                        as_json,
                    );
                };
                public_addr = Some(val.to_string());
                idx += 2;
            }
            Some("--max-bandwidth-mbps") => {
                let Some(&val) = args.get(idx + 1) else {
                    return print_error(
                        &CommandError::invalid_params("--max-bandwidth-mbps requires an integer"),
                        as_json,
                    );
                };
                let Ok(parsed) = val.parse::<u32>() else {
                    return print_error(
                        &CommandError::invalid_params(format!(
                            "invalid --max-bandwidth-mbps: {val}"
                        )),
                        as_json,
                    );
                };
                max_bw = Some(parsed);
                idx += 2;
            }
            Some("--fresh-identity") => {
                fresh_identity = true;
                idx += 1;
            }
            Some("--json") => idx += 1,
            Some(other) if other.starts_with('-') => {
                return print_error(
                    &CommandError::invalid_params(format!("unknown option: {other}")),
                    as_json,
                );
            }
            Some(pos) => {
                if action.is_some() {
                    return print_error(
                        &CommandError::invalid_params(format!(
                            "unexpected positional argument: {pos}"
                        )),
                        as_json,
                    );
                }
                action = Some(pos);
                idx += 1;
            }
            None => break,
        }
    }

    let Some(action) = action else {
        return print_error(
            &CommandError::invalid_params(
                "usage: aa4c relay <status|enable|disable> [--home <dir>] [--public-addr <addr>] [--max-bandwidth-mbps <n>] [--json]",
            ),
            as_json,
        );
    };
    let cmd_id = match action {
        "status" => "relay.status",
        "enable" => "relay.enable",
        "disable" => "relay.disable",
        other => {
            return print_error(
                &CommandError::invalid_params(format!("unknown relay action: {other}")),
                as_json,
            );
        }
    };

    let session = if cmd_id == "relay.status" {
        IpcSessionConfig::cli()
    } else {
        // `aa4c relay enable/disable` 是本地终端人工显式启停中转站命令。
        IpcSessionConfig::ui(true)
    };
    let use_legacy_guard = is_default_home(&home_override) && !fresh_identity;
    let home = home_override.unwrap_or_else(default_home);
    let client = match EngineClient::connect_or_start(
        EngineOptions::new(home).with_legacy_migration_guard(use_legacy_guard),
        session,
    ) {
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
        [] => {
            print_root_help();
            ExitCode::from(2)
        }
        ["-h" | "--help"] | ["help"] => {
            print_root_help();
            ExitCode::SUCCESS
        }
        ["help", subcmd] => print_subcommand_help(subcmd),
        ["-V" | "--version"] => run_version(&[]),
        ["version", rest @ ..] => run_version(rest),
        ["doctor", rest @ ..] => run_doctor(rest),
        ["migrate", rest @ ..] => run_migrate(rest),
        ["commands", rest @ ..] => run_commands(rest),
        ["status", rest @ ..] => run_simple_read("status", "status.show", rest),
        ["me", rest @ ..] => run_simple_read("me", "me.show", rest),
        ["nearby", rest @ ..] => run_simple_read("nearby", "nearby.list", rest),
        ["events", rest @ ..] => run_events(rest),
        ["run", rest @ ..] => run_single_command(rest),
        ["send", rest @ ..] => run_send(rest),
        ["up", rest @ ..] => run_up(rest),
        ["connect", rest @ ..] => run_connect(rest),
        ["ssh-config", rest @ ..] => run_ssh_config(rest),
        ["relay", rest @ ..] => run_relay(rest),
        ["mcp", rest @ ..] => mcp::run_mcp(rest),
        other => {
            let as_json = wants_json(other);
            let unknown = other.first().copied().unwrap_or("");
            print_error(
                &CommandError::invalid_params(format!("unknown subcommand: `{unknown}`"))
                    .with_hint("run `aa4c --help` to see all supported subcommands"),
                as_json,
            )
        }
    }
}
