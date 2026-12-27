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
    let ok = aa4c(&["run", "status.show", "--json"]);
    assert_eq!(ok.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert!(val["version"].is_string());

    // 找不到命令 -> 退出码 3
    let nf = aa4c(&["run", "no.such.command", "--json"]);
    assert_eq!(nf.status.code(), Some(3));
    let err: serde_json::Value = serde_json::from_slice(&nf.stdout).unwrap();
    assert_eq!(err["error"]["code"], "not_found");

    // 信任级命令（devices.revoke）CLI 权限不足 -> 退出码 5
    let denied = aa4c(&[
        "run",
        "devices.revoke",
        "--params",
        r#"{"device":"abc"}"#,
        "--json",
    ]);
    assert_eq!(denied.status.code(), Some(5));

    // 无效 JSON 参数 -> 退出码 2
    let bad_json = aa4c(&["run", "status.show", "--params", "{bad", "--json"]);
    assert_eq!(bad_json.status.code(), Some(2));
}
