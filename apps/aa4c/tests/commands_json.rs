#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::process::Command;

fn aa4c(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn commands_json_lists_every_command_description() {
    let output = aa4c(&["commands", "--json"]);
    assert_eq!(output.status.code(), Some(0));
    let list: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let status = list
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == "status.show")
        .expect("status.show is listed");
    assert_eq!(status["tier"], "read");
    assert!(status["params"].is_object());
}

#[test]
fn commands_without_json_prints_one_line_per_command() {
    let output = aa4c(&["commands"]);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.lines().any(|l| l.starts_with("status.show")));
}

#[test]
fn unknown_subcommand_is_a_usage_error() {
    let output = aa4c(&["frobnicate"]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn run_command_returns_json_and_stable_exit_codes() {
    let tmp = tempfile::tempdir().unwrap();
    let run_with_env = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_aa4c"))
            .env("AA4C_HOME", tmp.path())
            .args(args)
            .output()
            .unwrap()
    };

    let ok = run_with_env(&["run", "status.show", "--json"]);
    assert_eq!(ok.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert!(val["version"].is_string());
    assert_eq!(val["running"], true);

    // 找不到命令 -> 退出码 3
    let nf = run_with_env(&["run", "no.such.command", "--json"]);
    assert_eq!(nf.status.code(), Some(3));
    let err: serde_json::Value = serde_json::from_slice(&nf.stdout).unwrap();
    assert_eq!(err["error"]["code"], "not_found");

    // 信任级命令（devices.revoke）CLI 权限不足 -> 退出码 5
    let denied = run_with_env(&[
        "run",
        "devices.revoke",
        "--params",
        r#"{"device":"abc"}"#,
        "--json",
    ]);
    assert_eq!(denied.status.code(), Some(5));

    // 无效 JSON 参数 -> 退出码 2
    let bad_json = run_with_env(&["run", "status.show", "--params", "{bad", "--json"]);
    assert_eq!(bad_json.status.code(), Some(2));
}

#[test]
fn up_with_relay_flag_starts_successfully_without_permission_denied() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let tmp = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .args([
            "up",
            "--home",
            &tmp.path().to_string_lossy(),
            "--bind",
            "127.0.0.1:0",
            "--relay",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let read_bytes = reader.read_line(&mut line).unwrap();
    let _ = child.kill();
    let _ = child.wait();

    assert!(
        read_bytes > 0,
        "expected engine.ready line from `aa4c up --relay`"
    );
    let ready: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(ready["type"], "engine.ready");
    assert_eq!(ready["relay"]["enabled"], true);
    assert!(ready["relay"]["tcp_fallback_addr"].as_str().is_some());
    assert!(
        ready.get("device_pubkey").is_none(),
        "ready log should not dump raw device pubkey"
    );
}
