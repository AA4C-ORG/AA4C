//! P0-3 真实多子进程（`aa4c up` + `aa4c run` + `aa4c status`/`me` + `aa4c mcp`）并发共用同一数据目录集成测试。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

#[test]
fn up_cli_and_mcp_share_same_resident_engine_without_redb_lock_conflict() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let docs = tmp.path().join("docs");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::write(docs.join("hello.txt"), b"shared ipc").unwrap();

    // 1. 启动常驻 `aa4c up`
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .args([
            "up",
            "--home",
            &home.to_string_lossy(),
            "--bind",
            "127.0.0.1:0",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let daemon_stdout = daemon.stdout.take().unwrap();
    let mut daemon_reader = BufReader::new(daemon_stdout);
    let mut ready_line = String::new();
    let n = daemon_reader.read_line(&mut ready_line).unwrap();
    assert!(n > 0, "expected engine.ready line from `aa4c up`");
    let ready: Value = serde_json::from_str(ready_line.trim()).unwrap();
    assert_eq!(ready["type"], "engine.ready");
    assert_eq!(ready["ipc"], true);
    assert!(ready.get("token").is_none());
    let daemon_person_fp = ready["person_fingerprint"].as_str().unwrap().to_string();
    let daemon_device_fp = ready["device_fingerprint"].as_str().unwrap().to_string();

    // 2. 在 `aa4c up` 运行期间并发执行 `aa4c run relay.status` 与 `aa4c status`/`me`（绝不报 Database already open）
    let relay_out = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .args([
            "run",
            "relay.status",
            "--home",
            &home.to_string_lossy(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        relay_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&relay_out.stderr)
    );
    let relay_json: Value = serde_json::from_slice(&relay_out.stdout).unwrap();
    assert_eq!(relay_json["enabled"], false);

    let me_out = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .args(["me", "--home", &home.to_string_lossy(), "--json"])
        .output()
        .unwrap();
    assert_eq!(me_out.status.code(), Some(0));
    let me_json: Value = serde_json::from_slice(&me_out.stdout).unwrap();
    assert_eq!(me_json["person_fingerprint"], daemon_person_fp);
    assert_eq!(me_json["device_fingerprint"], daemon_device_fp);

    // 3. 同一 `--home` 再起第二个 `aa4c up` 必须报清晰的 busy 冲突（不覆盖不破坏第一个常驻引擎）
    let second_up = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .args([
            "up",
            "--home",
            &home.to_string_lossy(),
            "--bind",
            "127.0.0.1:0",
        ])
        .output()
        .unwrap();
    assert_eq!(second_up.status.code(), Some(1));
    let second_err: Value = serde_json::from_slice(&second_up.stdout).unwrap();
    assert_eq!(second_err["error"]["code"], "busy");

    // 4. 在 `aa4c up` 运行期间并发运行 `aa4c mcp`（省略 `--home`，经 `AA4C_HOME` 指向同一目录！）
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .env("AA4C_HOME", &home)
        .args([
            "mcp",
            "--read-root",
            &format!("docs={}", docs.to_string_lossy()),
            "--max-send-bytes",
            "2048",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mcp_reqs = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "status.show", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "me.show", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "devices.revoke", "arguments": {"device": "abc"}}}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "send.files", "arguments": {"paths": [{"root": "docs", "path": "../outside"}], "to": "my:phone"}}}),
    ];
    {
        let stdin = mcp.stdin.as_mut().unwrap();
        for req in &mcp_reqs {
            writeln!(stdin, "{}", serde_json::to_string(req).unwrap()).unwrap();
        }
    }
    let mcp_out = mcp.wait_with_output().unwrap();
    assert!(
        mcp_out.status.success(),
        "mcp stderr: {}",
        String::from_utf8_lossy(&mcp_out.stderr)
    );
    let lines: Vec<Value> = String::from_utf8(mcp_out.stdout)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4);

    let mcp_status: Value =
        serde_json::from_str(lines[0]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(mcp_status["running"], true);

    let mcp_me: Value =
        serde_json::from_str(lines[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(mcp_me["person_fingerprint"], daemon_person_fp);
    assert_eq!(mcp_me["device_fingerprint"], daemon_device_fp);

    assert_eq!(lines[2]["result"]["isError"], true);
    let mcp_revoke_err: Value =
        serde_json::from_str(lines[2]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(mcp_revoke_err["error"]["code"], "permission_denied");

    assert_eq!(lines[3]["result"]["isError"], true);
    let mcp_escape_err: Value =
        serde_json::from_str(lines[3]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(mcp_escape_err["error"]["code"], "permission_denied");

    // 5. MCP 与 CLI 全部退出后，常驻 `aa4c up` 依然存活且正常响应！
    let status_after = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .args(["status", "--home", &home.to_string_lossy(), "--json"])
        .output()
        .unwrap();
    assert_eq!(status_after.status.code(), Some(0));
    let status_json: Value = serde_json::from_slice(&status_after.stdout).unwrap();
    assert_eq!(status_json["running"], true);

    let _ = daemon.kill();
    let _ = daemon.wait();
}
