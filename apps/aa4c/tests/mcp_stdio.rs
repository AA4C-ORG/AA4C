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

    // 3. resources/list & resources/read（含 P1-05 新增的 aa4c://session）
    let resources = lines[2]["result"]["resources"].as_array().unwrap();
    assert_eq!(resources.len(), 4);
    assert!(resources.iter().any(|r| r["uri"] == "aa4c://session"));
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

fn run_mcp_session(extra_args: &[&str], requests: &[Value]) -> Vec<Value> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_aa4c"));
    cmd.arg("mcp");
    cmd.args(extra_args);
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for req in requests {
            writeln!(stdin, "{}", serde_json::to_string(req).unwrap()).unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "mcp stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn p1_05_mcp_stdio_session_matrix_distinguishes_visibility_flags_and_human_step() {
    let tmp = tempfile::tempdir().unwrap();
    let home_default = tmp.path().join("home-default");
    let home_share = tmp.path().join("home-share");
    let home_tunnel = tmp.path().join("home-tunnel");
    let home_trust = tmp.path().join("home-trust");

    let inspect_reqs = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/read",
            "params": {"uri": "aa4c://session"}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "proximity.handoff", "arguments": {"paths": []}}
        }),
    ];

    // 1. 默认会话：隐藏 trust、share.create/revoke、tunnel.open/close；human_step 工具明确标示且调用返 needs_human
    let default_out = run_mcp_session(&["--home", &home_default.to_string_lossy()], &inspect_reqs);
    let default_tools = default_out[0]["result"]["tools"].as_array().unwrap();
    let default_names: Vec<&str> = default_tools
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(!default_names.contains(&"share.create"));
    assert!(!default_names.contains(&"share.revoke"));
    assert!(!default_names.contains(&"tunnel.open"));
    assert!(!default_names.contains(&"tunnel.close"));
    assert!(!default_names.contains(&"devices.revoke"));
    let handoff_tool = default_tools
        .iter()
        .find(|t| t["name"] == "proximity.handoff")
        .unwrap();
    assert_eq!(handoff_tool["annotations"]["aa4c_human_step"], true);
    assert_eq!(handoff_tool["annotations"]["aa4c_callable_directly"], false);
    assert!(
        handoff_tool["description"]
            .as_str()
            .unwrap()
            .contains("Human confirmation required")
    );

    let default_sess: Value = serde_json::from_str(
        default_out[1]["result"]["contents"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(default_sess["human_present"], false);
    assert_eq!(default_sess["allow_share"], false);
    assert_eq!(default_sess["allow_tunnel"], false);
    assert_eq!(default_sess["allow_trust_listing"], false);

    assert_eq!(default_out[2]["result"]["isError"], true);
    let handoff_err: Value = serde_json::from_str(
        default_out[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(handoff_err["error"]["code"], "needs_human");
    assert!(
        handoff_err["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("do not switch to CLI")
    );

    // 2. --allow-share：仅暴露 share.create/revoke，仍隐藏 tunnel 与 trust
    let share_out = run_mcp_session(
        &["--home", &home_share.to_string_lossy(), "--allow-share"],
        &[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})],
    );
    let share_names: Vec<&str> = share_out[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(share_names.contains(&"share.create"));
    assert!(share_names.contains(&"share.revoke"));
    assert!(!share_names.contains(&"tunnel.open"));
    assert!(!share_names.contains(&"devices.revoke"));

    // 3. --allow-tunnel：仅暴露 tunnel.open/close，仍隐藏 share.create 与 trust
    let tunnel_out = run_mcp_session(
        &["--home", &home_tunnel.to_string_lossy(), "--allow-tunnel"],
        &[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})],
    );
    let tunnel_names: Vec<&str> = tunnel_out[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(tunnel_names.contains(&"tunnel.open"));
    assert!(tunnel_names.contains(&"tunnel.close"));
    assert!(!tunnel_names.contains(&"share.create"));
    assert!(!tunnel_names.contains(&"devices.revoke"));

    // 4. --allow-trust：可见 trust 工具但标明不可由 MCP 直接完成，调用 devices.revoke 仍被 needs_human 拦截！
    let trust_out = run_mcp_session(
        &["--home", &home_trust.to_string_lossy(), "--allow-trust"],
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "devices.revoke", "arguments": {"device": "abc"}}
            }),
        ],
    );
    let revoke_tool = trust_out[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "devices.revoke")
        .expect("trust tool visible when --allow-trust is set");
    assert_eq!(revoke_tool["annotations"]["aa4c_tier"], "trust");
    assert_eq!(revoke_tool["annotations"]["aa4c_human_step"], true);
    assert_eq!(revoke_tool["annotations"]["aa4c_callable_directly"], false);

    assert_eq!(trust_out[1]["result"]["isError"], true);
    let trust_call_err: Value = serde_json::from_str(
        trust_out[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(trust_call_err["error"]["code"], "needs_human");
}
