//! P0-3 本地 IPC 多入口共用同一常驻引擎的端到端集成测试。
//!
//! 覆盖：
//! 1. 同一数据目录上宿主引擎 + UI / CLI / MCP 远程客户端并发共享同一指纹、设备与事件流；
//! 2. 权限隔离与零提权（CLI/MCP 无法调 trust 命令，MCP 无法越界读根或注入保留字，错 token 拒绝）；
//! 3. 退出任意远程客户端绝不打断常驻引擎（CLI 创建的一次性取件链接退出后仍可被另一台设备接收）；
//! 4. 僵尸 `engine.ipc.json` 自动清理与重新接管启动。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;

use aa4c_engine::{CallerContext, Engine, EngineClient, EngineOptions, IpcSessionConfig};
use aa4c_types::ErrorCode;
use serde_json::{Value, json};

#[test]
fn local_ipc_shares_identity_enforces_sandbox_broadcasts_events_and_survives_client_exit() {
    let host_dir = tempfile::tempdir().unwrap();
    let receiver_dir = tempfile::tempdir().unwrap();
    let docs_dir = tempfile::tempdir().unwrap();
    fs::write(docs_dir.path().join("note.txt"), b"hello ipc").unwrap();

    // 1. 启动常驻宿主引擎并启用本地 IPC。
    let host = Engine::start(
        EngineOptions::new(host_dir.path())
            .with_device_name("Host-Mac")
            .with_ipc(true),
    )
    .unwrap();
    assert!(host.ipc_active());
    let host_me = host
        .run(&CallerContext::cli(), "me.show", json!({}))
        .unwrap();

    // 2. UI、CLI、MCP 三个客户端并发接入同一数据目录。
    let ui_client = EngineClient::connect_or_start(
        EngineOptions::new(host_dir.path()),
        IpcSessionConfig::ui(true),
    )
    .unwrap();
    assert!(ui_client.is_remote());

    let cli_client = EngineClient::connect_or_start(
        EngineOptions::new(host_dir.path()),
        IpcSessionConfig::cli(),
    )
    .unwrap();
    assert!(cli_client.is_remote());

    let mut read_roots = BTreeMap::new();
    read_roots.insert("docs".to_string(), docs_dir.path().to_path_buf());
    let mcp_client = EngineClient::connect_or_start(
        EngineOptions::new(host_dir.path()),
        IpcSessionConfig::Mcp {
            read_only: false,
            read_roots,
            write_roots: BTreeMap::new(),
            allow_my_devices: true,
            allowed_contacts: BTreeSet::new(),
            allow_share: false,
            allow_tunnel: false,
            allow_trust: false,
            max_send_bytes: Some(4096),
            max_session_send_bytes: None,
        },
    )
    .unwrap();
    assert!(mcp_client.is_remote());

    // 三方看到完全一致的个人/设备指纹与在线状态。
    for client in [&ui_client, &cli_client, &mcp_client] {
        let me = client.run("me.show", json!({})).unwrap();
        assert_eq!(me["person_fingerprint"], host_me["person_fingerprint"]);
        assert_eq!(me["device_fingerprint"], host_me["device_fingerprint"]);
        let st = client.run("status.show", json!({})).unwrap();
        assert_eq!(st["running"], true);
    }

    // 3. 严格权限隔离：CLI / MCP 无法提权，MCP 看不到 trust 工具且不能越界读目录或注保留字。
    let cli_revoke = cli_client
        .run("devices.revoke", json!({"device": "abc"}))
        .unwrap_err();
    assert_eq!(cli_revoke.code, ErrorCode::PermissionDenied);

    let mcp_tools = mcp_client.visible_descriptors().unwrap();
    assert!(!mcp_tools.iter().any(|d| d.id == "devices.revoke"));
    assert!(!mcp_tools.iter().any(|d| d.id == "me.recovery.export"));

    let mcp_revoke = mcp_client
        .run("devices.revoke", json!({"device": "abc"}))
        .unwrap_err();
    assert_eq!(mcp_revoke.code, ErrorCode::PermissionDenied);

    let mcp_escape = mcp_client
        .run(
            "send.files",
            json!({"paths": [{"root": "docs", "path": "../secret"}], "to": "my:phone"}),
        )
        .unwrap_err();
    assert_eq!(mcp_escape.code, ErrorCode::PermissionDenied);

    let mcp_forged = mcp_client
        .run("status.show", json!({"human_present": true}))
        .unwrap_err();
    assert_eq!(mcp_forged.code, ErrorCode::InvalidParams);

    // 4. 实时事件经 IPC 推送到订阅端。
    let events_rx = cli_client.subscribe().unwrap();
    ui_client
        .run("spaces.create", json!({"name": "IPC 测试空间"}))
        .unwrap();
    let ev = events_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("remote ipc subscriber should receive space.changed event");
    assert_eq!(ev.kind, "space.changed");

    // 5. CLI 通过 IPC 创建一次性取件链接后立刻退出，常驻宿主引擎继续在线提供取件！
    let created = cli_client
        .run("share.create", json!({"text": "survives cli exit"}))
        .unwrap();
    let share_link = created["link"].as_str().unwrap().to_string();

    // 退出 CLI 与 MCP 客户端，绝不能关停宿主。
    cli_client.shutdown();
    drop(cli_client);
    mcp_client.shutdown();
    drop(mcp_client);

    // 另一台独立设备成功从常驻宿主引擎取件。
    let receiver =
        Engine::start(EngineOptions::new(receiver_dir.path()).with_device_name("Receiver-Phone"))
            .unwrap();
    let accepted = receiver
        .run(
            &CallerContext::ui(true),
            "share.accept",
            json!({"link": share_link}),
        )
        .unwrap();
    assert_eq!(accepted["accepted"], true);

    // UI 客户端也仍正常在线。
    let st_after = ui_client.run("status.show", json!({})).unwrap();
    assert_eq!(st_after["running"], true);
    ui_client.shutdown();
    drop(ui_client);

    receiver.shutdown();
    host.shutdown();
    drop(host);

    // 宿主关停后清理干净 `engine.ipc.json`。
    assert!(
        !host_dir.path().join("engine.ipc.json").exists(),
        "ipc descriptor should be removed on clean host shutdown"
    );
}

#[test]
fn local_ipc_rejects_wrong_token_and_recovers_from_stale_descriptor() {
    let dir = tempfile::tempdir().unwrap();
    let host = Engine::start(EngineOptions::new(dir.path()).with_ipc(true)).unwrap();

    // 读出底层端点并故意使用伪造 token 发起连接，必须被拒绝。
    let desc: Value =
        serde_json::from_slice(&fs::read(dir.path().join("engine.ipc.json")).unwrap()).unwrap();
    let transport = desc["transport"].as_str().unwrap();
    let endpoint = desc["endpoint"].as_str().unwrap();
    let fake_hello = json!({
        "mode": "rpc",
        "token": "0000000000000000000000000000000000000000000000000000000000000000",
        "session": {"kind": "ui", "human_present": true}
    });
    let reply: Value = match transport {
        #[cfg(unix)]
        "unix" => {
            let mut s = std::os::unix::net::UnixStream::connect(endpoint).unwrap();
            writeln!(s, "{}", serde_json::to_string(&fake_hello).unwrap()).unwrap();
            let mut line = String::new();
            BufReader::new(s).read_line(&mut line).unwrap();
            serde_json::from_str(line.trim()).unwrap()
        }
        _ => {
            let mut s = TcpStream::connect(endpoint).unwrap();
            writeln!(s, "{}", serde_json::to_string(&fake_hello).unwrap()).unwrap();
            let mut line = String::new();
            BufReader::new(s).read_line(&mut line).unwrap();
            serde_json::from_str(line.trim()).unwrap()
        }
    };
    assert_eq!(reply["ok"], false);
    assert_eq!(reply["error"]["code"], "permission_denied");

    host.shutdown();
    drop(host);

    // 模拟崩溃残留的僵尸 engine.ipc.json（指向已关闭的死端口），connect_or_start 必须自动恢复启动。
    fs::write(
        dir.path().join("engine.ipc.json"),
        serde_json::to_vec(&json!({
            "version": 1,
            "pid": 999_999,
            "transport": "tcp",
            "endpoint": "127.0.0.1:1",
            "token": "deadbeef"
        }))
        .unwrap(),
    )
    .unwrap();

    let recovered = EngineClient::connect_or_start(
        EngineOptions::new(dir.path()).with_ipc(true),
        IpcSessionConfig::cli(),
    )
    .unwrap();
    assert!(!recovered.is_remote());
    let status = recovered.run("status.show", json!({})).unwrap();
    assert_eq!(status["running"], true);
    recovered.shutdown();
}
