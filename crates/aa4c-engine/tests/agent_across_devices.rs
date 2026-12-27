//! S7 端到端测试：恢复码离线托管、普通设备加入与权限隔离、AI Agent 跨我的设备发文件与 `devices.run` 接力处理（ADR 0018 / ADR 0021）。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use aa4c_engine::{CallerContext, Engine, EngineOptions, MyDeviceSummary};
use aa4c_id::{DeviceCert, DeviceKey, DeviceRole, PrimaryEpoch, PublicKey, decode_recovery_code};
use aa4c_state::{ContactRecord, DiscoverySecret, GrantedRoot};
use aa4c_types::{ErrorCode, Event};
use serde_json::json;

fn wait_event<F>(rx: &Receiver<Event>, budget: Duration, mut pred: F) -> Event
where
    F: FnMut(&Event) -> bool,
{
    let deadline = Instant::now() + budget;
    loop {
        assert!(Instant::now() < deadline, "timed out waiting for event");
        let left = deadline.saturating_duration_since(Instant::now());
        let ev = rx.recv_timeout(left).expect("event recv failed");
        if pred(&ev) {
            return ev;
        }
    }
}

#[test]
fn agent_sends_to_my_nas_and_runs_remote_commands_while_trust_and_sandbox_boundaries_hold() {
    let laptop_dir = tempfile::tempdir().unwrap();
    let nas_dir = tempfile::tempdir().unwrap();
    let docs_dir = tempfile::tempdir().unwrap();
    let host_secret = tempfile::tempdir().unwrap();

    fs::write(docs_dir.path().join("report.md"), b"# Q4 Report").unwrap();
    let host_secret_file = host_secret.path().join("private.txt");
    fs::write(&host_secret_file, b"do-not-exfiltrate").unwrap();

    // 1. 主设备（电脑）启动，导出恢复码并把身份根转离线托管。
    let laptop =
        Engine::start(EngineOptions::new(laptop_dir.path()).with_device_name("Laptop")).unwrap();
    let exported = laptop
        .run(
            &CallerContext::ui(true),
            "me.recovery.export",
            json!({"go_offline": true}),
        )
        .unwrap();
    let recovery_code = exported["recovery_code"].as_str().unwrap().to_string();
    assert_eq!(exported["root_offline"], true);
    let restored_root = decode_recovery_code(&recovery_code).unwrap();
    assert_eq!(
        restored_root.public_key(),
        laptop.local_identity().unwrap().person
    );
    // 离线后再次从本机导出应找不到私钥。
    assert_eq!(
        laptop
            .run(&CallerContext::ui(true), "me.recovery.export", json!({}))
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );

    // 2. 电脑（主设备）为 NAS 签发普通设备证书（不复制任何私钥），NAS 启动入网。
    let nas_key = DeviceKey::generate().unwrap();
    let join_pkg = laptop
        .run(
            &CallerContext::ui(true),
            "devices.join.accept",
            json!({
                "device_pubkey": nas_key.public_key().to_hex(),
                "name": "Home-NAS",
                "platform": "linux"
            }),
        )
        .unwrap();
    let person: PublicKey = serde_json::from_value(join_pkg["person"].clone()).unwrap();
    let epoch_chain: Vec<PrimaryEpoch> =
        serde_json::from_value(join_pkg["epoch_chain"].clone()).unwrap();
    let nas_cert: DeviceCert = serde_json::from_value(join_pkg["device_cert"].clone()).unwrap();

    let nas = Engine::start_joined(
        EngineOptions::new(nas_dir.path()).with_device_name("Home-NAS"),
        person,
        epoch_chain,
        nas_cert,
        nas_key,
    )
    .unwrap();
    let nas_id = nas.local_identity().unwrap();
    let nas_addr = nas.local_addr().unwrap();

    // 更新电脑已知的 NAS 地址。
    laptop
        .register_my_device(MyDeviceSummary {
            device_hex: nas_id.device.to_hex(),
            device_fingerprint: nas_id.device.fingerprint().short_hex(),
            name: "Home-NAS".into(),
            platform: "linux".into(),
            role: DeviceRole::Standard,
            addr: Some(nas_addr),
            is_self: false,
            revoked: false,
        })
        .unwrap();

    // 3. 安全边界：NAS（普通设备）试图签发新设备或吊销主设备 -> 全部被拒！
    let rogue_key = DeviceKey::generate().unwrap();
    assert_eq!(
        nas.run(
            &CallerContext::ui(true),
            "devices.join.accept",
            json!({
                "device_pubkey": rogue_key.public_key().to_hex(),
                "name": "Evil",
                "platform": "linux"
            }),
        )
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        nas.run(
            &CallerContext::ui(true),
            "devices.revoke",
            json!({"device": laptop.local_identity().unwrap().device.to_hex()}),
        )
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );

    // 4. AI Agent 经 MCP 在我的设备之间直接动手（不配置任何 --allow-to！）。
    let mcp_ctx = CallerContext::mcp()
        .with_read_root("docs", GrantedRoot::open_ambient(docs_dir.path()).unwrap())
        .with_max_send_bytes(100_000);
    let laptop_events = laptop.subscribe();
    let nas_events = nas.subscribe();

    // 4a. MCP 直接发文件给 my:Home-NAS（免确认自动落盘到 NAS 收件箱）。
    let sent = laptop
        .run(
            &mcp_ctx,
            "send.files",
            json!({
                "paths": [{"root": "docs", "path": "report.md"}],
                "to": "my:Home-NAS"
            }),
        )
        .unwrap();
    let tx_id = sent["transfer"].as_str().unwrap().to_string();
    wait_event(&laptop_events, Duration::from_secs(10), |e| {
        e.kind == "transfer.done" && e.data["transfer"] == tx_id
    });
    wait_event(&nas_events, Duration::from_secs(10), |e| {
        e.kind == "transfer.done" && e.data["transfer"] == tx_id
    });
    assert_eq!(
        fs::read(nas.save_dir().unwrap().join("report.md")).unwrap(),
        b"# Q4 Report"
    );

    // 4b. 同一 MCP 经 devices.run 在 NAS 上直接查询收件箱，确认文件已到！
    let remote_inbox = laptop
        .run(
            &mcp_ctx,
            "devices.run",
            json!({
                "device": "Home-NAS",
                "command": "inbox.list",
                "params": {}
            }),
        )
        .unwrap();
    let received = remote_inbox["result"]["received"].as_array().unwrap();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0]["files"][0], "report.md");

    // 4c. 跨设备越权拦截：MCP 试图通过 devices.run 在 NAS 上执行 trust 级命令 -> 被拒！
    assert_eq!(
        laptop
            .run(
                &mcp_ctx,
                "devices.run",
                json!({
                    "device": "Home-NAS",
                    "command": "nearby.receive_mode.set",
                    "params": {"mode": "everyone"}
                }),
            )
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // 4d. 跨设备沙箱拦截：MCP 试图通过 devices.run 让 NAS 读宿主机非 inbox 路径 -> 被拒！
    assert_eq!(
        laptop
            .run(
                &mcp_ctx,
                "devices.run",
                json!({
                    "device": "Home-NAS",
                    "command": "send.files",
                    "params": {
                        "paths": [host_secret_file.to_string_lossy()],
                        "to": "my:Laptop"
                    }
                }),
            )
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // 4e. NAS 关闭 accept_from_my_devices 后，devices.run 立刻被拒。
    nas.run(
        &CallerContext::cli(),
        "config.set",
        json!({"key": "agents.accept_from_my_devices", "value": false}),
    )
    .unwrap();
    assert_eq!(
        laptop
            .run(
                &mcp_ctx,
                "devices.run",
                json!({"device": "Home-NAS", "command": "status.show", "params": {}}),
            )
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // 5. 联系人管理命令（列表 / 改备注 / 改信任设置 / 删除并擦除发现密钥）。
    let friend = aa4c_id::IdentityRootKey::from_seed([77; 32]);
    laptop
        .add_contact(
            &ContactRecord {
                person: friend.public_key(),
                remark: "老王".into(),
                auto_accept: false,
                allow_social_relay: false,
                added_at: 100,
            },
            &DiscoverySecret::from_bytes([0x99; 32]),
        )
        .unwrap();
    let clist = laptop
        .run(&CallerContext::cli(), "contacts.list", json!({}))
        .unwrap();
    assert_eq!(clist["contacts"].as_array().unwrap().len(), 1);

    laptop
        .run(
            &CallerContext::cli(),
            "contacts.rename",
            json!({"contact": "老王", "remark": "王哥"}),
        )
        .unwrap();
    laptop
        .run(
            &CallerContext::ui(true),
            "contacts.settings.set",
            json!({"contact": "王哥", "auto_accept": true}),
        )
        .unwrap();
    laptop
        .run(
            &CallerContext::ui(true),
            "contacts.remove",
            json!({"contact": "王哥"}),
        )
        .unwrap();
    assert!(
        laptop
            .run(&CallerContext::cli(), "contacts.list", json!({}))
            .unwrap()["contacts"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 6. 主设备吊销普通设备 NAS 后，devices.list 标记为 revoked 且无法再 devices.run。
    let revoked = laptop
        .run(
            &CallerContext::ui(true),
            "devices.revoke",
            json!({"device": "Home-NAS", "reason": "retired"}),
        )
        .unwrap();
    assert_eq!(revoked["revoked"], true);
    assert_eq!(
        laptop
            .run(
                &mcp_ctx,
                "devices.run",
                json!({"device": "Home-NAS", "command": "status.show"}),
            )
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );

    laptop.shutdown();
    nas.shutdown();
}
