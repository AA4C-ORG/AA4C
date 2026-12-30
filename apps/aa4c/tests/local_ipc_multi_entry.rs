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

#[test]
fn p0_01_ipc_relative_paths_resolve_against_caller_cwd_not_daemon_cwd() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let dir_a = tmp.path().join("dir_a");
    let dir_b = tmp.path().join("dir_b");
    let dir_b_sub = dir_b.join("sub_docs");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b_sub).unwrap();

    // 目录 A（常驻进程工作目录）放 10 字节文件；目录 B（CLI 调用方工作目录）放 4 字节同名文件，以及带空格和中文名文件。
    std::fs::write(dir_a.join("report.txt"), b"0123456789").unwrap();
    std::fs::write(dir_b.join("report.txt"), b"from").unwrap();
    std::fs::write(dir_a.join("测试 报告.txt"), b"AAAAAAAAAA").unwrap();
    std::fs::write(dir_b.join("测试 报告.txt"), "中文".as_bytes()).unwrap();
    std::fs::write(dir_b_sub.join("note.txt"), b"ok").unwrap();

    // 1. 在目录 A 启动常驻引擎
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .current_dir(&dir_a)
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

    let mut daemon_reader = BufReader::new(daemon.stdout.take().unwrap());
    let mut ready_line = String::new();
    let n = daemon_reader.read_line(&mut ready_line).unwrap();
    assert!(n > 0);

    // 2. 在目录 B 用相对路径调用 `share.create`：必须命中 B 的 4 字节文件，绝不是 A 的 10 字节文件！
    let rel_out = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .current_dir(&dir_b)
        .args([
            "run",
            "share.create",
            "--home",
            &home.to_string_lossy(),
            "--params",
            r#"{"paths":["report.txt"]}"#,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        rel_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&rel_out.stderr)
    );
    let rel_json: Value = serde_json::from_slice(&rel_out.stdout).unwrap();
    assert_eq!(rel_json["total_bytes"], 4);

    // 3. 在目录 B 用绝对路径同样返回 4 字节
    let abs_path = dir_b.join("report.txt");
    let abs_params = json!({ "paths": [abs_path.to_string_lossy()] }).to_string();
    let abs_out = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .current_dir(&dir_b)
        .args([
            "run",
            "share.create",
            "--home",
            &home.to_string_lossy(),
            "--params",
            &abs_params,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(abs_out.status.code(), Some(0));
    let abs_json: Value = serde_json::from_slice(&abs_out.stdout).unwrap();
    assert_eq!(abs_json["total_bytes"], 4);

    // 4. 在目录 B 用带空格中文文件名相对路径：必须命中 B 的 6 字节文件，而非 A 的 10 字节
    let zh_out = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .current_dir(&dir_b)
        .args([
            "run",
            "share.create",
            "--home",
            &home.to_string_lossy(),
            "--params",
            r#"{"paths":["测试 报告.txt"]}"#,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(zh_out.status.code(), Some(0));
    let zh_json: Value = serde_json::from_slice(&zh_out.stdout).unwrap();
    assert_eq!(zh_json["total_bytes"], "中文".len() as u64);

    // 5. 删除 B 中 report.txt（保留 A 中同名文件），在 B 中执行相对路径 `share.create` 必须明确失败，绝不回退选 A！
    std::fs::remove_file(dir_b.join("report.txt")).unwrap();
    let missing_out = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .current_dir(&dir_b)
        .args([
            "run",
            "share.create",
            "--home",
            &home.to_string_lossy(),
            "--params",
            r#"{"paths":["report.txt"]}"#,
            "--json",
        ])
        .output()
        .unwrap();
    assert_ne!(
        missing_out.status.code(),
        Some(0),
        "missing file in caller cwd must fail instead of falling back to daemon cwd"
    );

    // 6. 测试 MCP 使用相对 `--read-root` 参数时按 MCP 自身工作目录解析，且仍禁止越界读取
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .current_dir(&dir_b)
        .env("AA4C_HOME", &home)
        .args(["mcp", "--read-root", "docs=sub_docs", "--allow-share"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = mcp.stdin.as_mut().unwrap();
        let reqs = [
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "status.show", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "send.files", "arguments": {"paths": [{"root": "docs", "path": "../report.txt"}], "to": "my:phone"}}}),
        ];
        for r in &reqs {
            writeln!(stdin, "{}", serde_json::to_string(r).unwrap()).unwrap();
        }
    }
    let mcp_out = mcp.wait_with_output().unwrap();
    assert!(
        mcp_out.status.success(),
        "mcp with relative --read-root failed: {}",
        String::from_utf8_lossy(&mcp_out.stderr)
    );
    let lines: Vec<Value> = String::from_utf8(mcp_out.stdout)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[1]["result"]["isError"], true);

    let _ = daemon.kill();
    let _ = daemon.wait();
}

#[test]
fn p0_06_mcp_started_first_shares_ipc_and_short_lived_cli_blocks_share_create() {
    let tmp = tempfile::tempdir().unwrap();
    let home_short = tmp.path().join("home_short");
    let home_mcp_first = tmp.path().join("home_mcp_first");

    // 1. 无常驻引擎时，短命单次 `aa4c run share.create` 必须被拒绝（防止退出即失效的假链接）
    let short_share = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .args([
            "run",
            "share.create",
            "--home",
            &home_short.to_string_lossy(),
            "--params",
            r#"{"text":"ephemeral"}"#,
            "--json",
        ])
        .output()
        .unwrap();
    assert_ne!(
        short_share.status.code(),
        Some(0),
        "short-lived CLI must reject share.create without a resident engine"
    );
    let short_err: Value = serde_json::from_slice(&short_share.stdout).unwrap();
    assert_eq!(short_err["error"]["code"], "unreachable");

    // 2. 先启动 `aa4c mcp` 并保持 stdin 打开，随后同一数据目录执行 CLI `status` / `me` 必须共享 IPC 且指纹一致，不再报占库！
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .env("AA4C_HOME", &home_mcp_first)
        .args(["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut mcp_stdin = mcp.stdin.take().unwrap();
    let mut mcp_reader = BufReader::new(mcp.stdout.take().unwrap());

    writeln!(
        mcp_stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "me.show", "arguments": {}}})
    )
    .unwrap();
    mcp_stdin.flush().unwrap();

    let mut mcp_resp_line = String::new();
    let read_n = mcp_reader.read_line(&mut mcp_resp_line).unwrap();
    assert!(read_n > 0);
    let mcp_resp: Value = serde_json::from_str(mcp_resp_line.trim()).unwrap();
    let mcp_me: Value =
        serde_json::from_str(mcp_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let mcp_fp = mcp_me["device_fingerprint"].as_str().unwrap().to_string();

    // 在 MCP 存活期间，同一数据目录的 CLI `me` 与 `status` 必须无缝经 IPC 共享身份（0 退出，绝不报 busy / Database already open）
    let cli_me_out = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .args(["me", "--home", &home_mcp_first.to_string_lossy(), "--json"])
        .output()
        .unwrap();
    assert_eq!(
        cli_me_out.status.code(),
        Some(0),
        "CLI after MCP failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&cli_me_out.stdout),
        String::from_utf8_lossy(&cli_me_out.stderr)
    );
    let cli_me: Value = serde_json::from_slice(&cli_me_out.stdout).unwrap();
    assert_eq!(cli_me["device_fingerprint"], mcp_fp);

    drop(mcp_stdin);
    let _ = mcp.wait();
}
