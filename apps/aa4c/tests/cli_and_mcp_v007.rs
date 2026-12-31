#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! v0.0.7 CLI 无副作用安装自检、统一 JSON 错误、安全迁移、send --no-wait 与引擎层强只读 MCP 端到端测试。

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::tempdir;

fn aa4c_bin() -> &'static str {
    env!("CARGO_BIN_EXE_aa4c")
}

#[test]
fn cli_zero_side_effect_commands_keep_empty_data_dir_untouched() {
    let dir = tempdir().unwrap();
    let untouched_home = dir.path().join("must-not-be-created");

    for args in [
        vec!["--help"],
        vec!["help"],
        vec!["help", "doctor"],
        vec!["mcp", "--help"],
        vec!["--version"],
        vec!["version"],
        vec!["version", "--json"],
        vec!["commands", "--json"],
        vec!["commands", "--id", "send.files", "--json"],
        vec!["doctor", "--json"],
        vec!["mcp", "config", "--client", "codex", "--json"],
        vec!["mcp", "config", "--client", "claude", "--json"],
    ] {
        let out = Command::new(aa4c_bin())
            .env("AA4C_HOME", &untouched_home)
            .args(&args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "args {:?} should exit 0, got {:?}\nstdout={}\nstderr={}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !untouched_home.exists(),
            "args {:?} must NOT create data dir or state.redb",
            args
        );
    }

    // 详细校验 version --json 字段。
    let ver_out = Command::new(aa4c_bin())
        .env("AA4C_HOME", &untouched_home)
        .args(["version", "--json"])
        .output()
        .unwrap();
    let ver: Value = serde_json::from_slice(&ver_out.stdout).unwrap();
    assert_eq!(ver["name"], "aa4c");
    assert_eq!(ver["version"], env!("CARGO_PKG_VERSION"));
    assert!(!ver["commit"].as_str().unwrap_or("").is_empty());
    assert!(!ver["target"].as_str().unwrap_or("").is_empty());
    assert_eq!(ver["command_count"], 81);
    assert_eq!(ver["registry_blake3"].as_str().unwrap().len(), 64);

    // 详细校验 doctor --json 在未启动常驻引擎时返回 not_running 且零副作用。
    let doc_out = Command::new(aa4c_bin())
        .env("AA4C_HOME", &untouched_home)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    let doc: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["side_effects"], "none");
    assert_eq!(doc["data_dir"]["exists"], false);
    assert_eq!(doc["data_dir"]["has_state_db"], false);
    assert_eq!(doc["resident"]["connected"], false);
    assert_eq!(doc["resident"]["state"], "not_running");
    assert!(!untouched_home.exists());

    // 详细校验 mcp config 不写任何配置文件且默认带 --read-only。
    let cfg_out = Command::new(aa4c_bin())
        .args(["mcp", "config", "--client", "codex", "--json"])
        .output()
        .unwrap();
    let cfg: Value = serde_json::from_slice(&cfg_out.stdout).unwrap();
    assert_eq!(cfg["client"], "codex");
    assert_eq!(cfg["writes_config"], false);
    assert_eq!(cfg["read_only"], true);
    assert!(
        cfg["command"]
            .as_str()
            .unwrap()
            .contains("codex mcp add aa4c -- ")
    );
    assert!(cfg["command"].as_str().unwrap().contains("--read-only"));
}

#[test]
fn cli_unified_json_errors_and_exit_codes() {
    // 1. `aa4c run --json` 缺少命令名，绝不把 `--json` 当作命令名。
    let out = Command::new(aa4c_bin())
        .args(["run", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["error"]["code"], "invalid_params");

    // 2. 未知顶层子命令 + --json 退出 2 并返回合法 JSON 错误。
    let out2 = Command::new(aa4c_bin())
        .args(["does-not-exist", "--json"])
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(2));
    let val2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(val2["error"]["code"], "invalid_params");

    // 3. `aa4c commands --id unknown.cmd --json` 退出 3 并返回 not_found JSON。
    let out3 = Command::new(aa4c_bin())
        .args(["commands", "--id", "unknown.cmd", "--json"])
        .output()
        .unwrap();
    assert_eq!(out3.status.code(), Some(3));
    let val3: Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert_eq!(val3["error"]["code"], "not_found");
}

#[test]
fn cli_migrate_subcommand_staged_copy_and_idempotency() {
    let dir = tempdir().unwrap();
    let old_dir = dir.path().join("legacy-aa4c-home");
    let new_dir = dir.path().join("migrated-home");

    // 先用显式 --home 在旧目录建立真实身份。
    let init = Command::new(aa4c_bin())
        .args(["me", "--home", old_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(init.status.success());
    let old_me: Value = serde_json::from_slice(&init.stdout).unwrap();
    fs::write(old_dir.join("inbox").join("note.txt"), b"hello-migrate").unwrap();

    // 运行 `aa4c migrate --from <old> --to <new> --copy-inbox --json`。
    let mig = Command::new(aa4c_bin())
        .args([
            "migrate",
            "--from",
            old_dir.to_str().unwrap(),
            "--to",
            new_dir.to_str().unwrap(),
            "--copy-inbox",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        mig.status.success(),
        "migrate failed: {}",
        String::from_utf8_lossy(&mig.stdout)
    );
    let mig_val: Value = serde_json::from_slice(&mig.stdout).unwrap();
    assert_eq!(mig_val["migrated"], true);
    assert_eq!(mig_val["device_fingerprint"], old_me["device_fingerprint"]);
    assert_eq!(mig_val["copied_inbox_files"], 1);
    assert_eq!(mig_val["source_preserved"], true);

    // 重复执行必须失败且不覆盖。
    let dup = Command::new(aa4c_bin())
        .args([
            "migrate",
            "--from",
            old_dir.to_str().unwrap(),
            "--to",
            new_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!dup.status.success());
    let dup_val: Value = serde_json::from_slice(&dup.stdout).unwrap();
    assert_eq!(dup_val["error"]["code"], "busy");
}

#[test]
fn mcp_read_only_enforced_by_engine_and_doctor_distinguishes_loopback_host() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("mcp-ro-home");

    // 1. 互斥参数检验：`--read-only --allow-share` 必须立刻退出 2。
    let bad = Command::new(aa4c_bin())
        .args(["mcp", "--read-only", "--allow-share"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));

    // 2. 启动引擎层强制只读 MCP 服务。
    let mut child = Command::new(aa4c_bin())
        .args(["mcp", "--home", home.to_str().unwrap(), "--read-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let mut rpc = |req: Value| -> Value {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    let init = rpc(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}));
    assert_eq!(init["result"]["serverInfo"]["name"], "aa4c");

    // tools/list 只能暴露 tier=read 的命令，零 act、零 trust！
    let tools_resp = rpc(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}));
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    assert!(!tools.is_empty());
    for t in tools {
        assert_eq!(
            t["annotations"]["aa4c_tier"], "read",
            "non-read tool leaked in --read-only MCP: {t}"
        );
    }

    // 只读命令可正常调用。
    let st_resp = rpc(json!({
        "jsonrpc":"2.0",
        "id":3,
        "method":"tools/call",
        "params":{"name":"status.show","arguments":{}}
    }));
    assert_eq!(st_resp["result"]["isError"], false);

    // 绕过 tools/list 强行调用 act 命令（如 config.set / send.text）：引擎必须强制拒绝！
    let denied = rpc(json!({
        "jsonrpc":"2.0",
        "id":4,
        "method":"tools/call",
        "params":{"name":"config.set","arguments":{"key":"me.device_name","value":"hacked"}}
    }));
    assert_eq!(denied["result"]["isError"], true);
    let err_text = denied["result"]["content"][0]["text"].as_str().unwrap();
    let err_json: Value = serde_json::from_str(err_text).unwrap();
    assert_eq!(err_json["error"]["code"], "permission_denied");

    // 读取 aa4c://session：明确报告 read_only=true 以及 mcp_hosted_loopback_only。
    let sess = rpc(json!({
        "jsonrpc":"2.0",
        "id":5,
        "method":"resources/read",
        "params":{"uri":"aa4c://session"}
    }));
    let sess_text = sess["result"]["contents"][0]["text"].as_str().unwrap();
    let sess_json: Value = serde_json::from_str(sess_text).unwrap();
    assert_eq!(sess_json["read_only"], true);
    assert_eq!(sess_json["engine_host_mode"], "mcp_hosted_loopback_only");
    assert_eq!(sess_json["loopback_only"], true);

    // MCP 仍在运行时，调用 `aa4c doctor --home <home> --json` 应明确识别为 resident_loopback_only！
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if home.join("engine.ipc.json").is_file() {
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    let doc_out = Command::new(aa4c_bin())
        .args(["doctor", "--home", home.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(doc_out.status.success());
    let doc: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc["resident"]["connected"], true);
    assert_eq!(doc["resident"]["state"], "resident_loopback_only");
    assert_eq!(doc["resident"]["loopback_only"], true);

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}
