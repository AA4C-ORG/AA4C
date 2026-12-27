//! S7 `aa4c mcp` 真实子进程 stdio JSON-RPC 2.0 端到端测试。
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

#[test]
fn mcp_stdio_initializes_hides_trust_tools_reads_resources_and_enforces_sandbox() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let docs = tmp.path().join("docs");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::write(docs.join("hello.txt"), b"from mcp").unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_aa4c"))
        .args([
            "mcp",
            "--home",
            &home.to_string_lossy(),
            "--read-root",
            &format!("docs={}", docs.to_string_lossy()),
            "--max-send-bytes",
            "4096",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let requests = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "clientInfo": {"name": "test"}}
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}}),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "resources/read",
            "params": {"uri": "aa4c://status"}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "status.show", "arguments": {}}
        }),
        // 试图越权调用 trust 命令 devices.revoke -> 必须被拒绝。
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "devices.revoke", "arguments": {"device": "abc"}}
        }),
        // 试图越界发送未授权路径 -> 必须被拒绝。
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "send.files",
                "arguments": {"paths": [{"root": "docs", "path": "../secret"}], "to": "my:phone"}
            }
        }),
    ];

    {
        let stdin = child.stdin.as_mut().unwrap();
        for req in &requests {
            writeln!(stdin, "{}", serde_json::to_string(req).unwrap()).unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "mcp stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let lines: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    // 7 条带 id 的请求应恰好返回 7 条响应（notifications/initialized 无响应）。
    assert_eq!(lines.len(), 7);

    // 1. initialize
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "aa4c");

    // 2. tools/list：包含 read/act 工具，彻底隐藏全部 trust 工具。
    let tools = lines[1]["result"]["tools"].as_array().unwrap();
    let tool_names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(tool_names.contains(&"status.show"));
    assert!(tool_names.contains(&"send.files"));
    assert!(tool_names.contains(&"devices.run"));
    for hidden in [
        "devices.revoke",
        "devices.join.accept",
        "me.recovery.export",
        "inbox.accept_stranger",
        "nearby.receive_mode.set",
        "contacts.remove",
        "contacts.settings.set",
    ] {
        assert!(
            !tool_names.contains(&hidden),
            "trust tool `{hidden}` must not be exposed in default MCP"
        );
    }

    // 3. resources/list & resources/read
    assert_eq!(lines[2]["result"]["resources"].as_array().unwrap().len(), 3);
    let status_res_text = lines[3]["result"]["contents"][0]["text"].as_str().unwrap();
    let status_res_json: Value = serde_json::from_str(status_res_text).unwrap();
    assert_eq!(status_res_json["running"], true);

    // 4. tools/call status.show 成功
    assert_eq!(lines[4]["result"]["isError"], false);

    // 5. tools/call devices.revoke 被拒
    assert_eq!(lines[5]["result"]["isError"], true);
    let err_revoke: Value =
        serde_json::from_str(lines[5]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(err_revoke["error"]["code"], "permission_denied");

    // 6. tools/call 越界路径被拒
    assert_eq!(lines[6]["result"]["isError"], true);
    let err_path: Value =
        serde_json::from_str(lines[6]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(err_path["error"]["code"], "permission_denied");
}
