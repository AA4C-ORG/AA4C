//! S6 第一条端到端纵向切片测试台：全部通过 `Engine::run` 命令注册表驱动真实 QUIC 与持久化节点。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use aa4c_engine::{CallerContext, Engine, EngineOptions, NearbyPeer};
use aa4c_state::{ContactRecord, DiscoverySecret, GrantedRoot};
use aa4c_types::{ErrorCode, Event};
use serde_json::json;

/// 用墙钟预算等待满足条件的事件（lessons.md：绝不用固定循环次数）。
fn wait_event<F>(rx: &Receiver<Event>, budget: Duration, mut pred: F) -> Event
where
    F: FnMut(&Event) -> bool,
{
    let deadline = Instant::now() + budget;
    loop {
        let now = Instant::now();
        assert!(now < deadline, "timed out waiting for expected event");
        let left = deadline.saturating_duration_since(now);
        let ev = rx
            .recv_timeout(left)
            .expect("event channel closed or timed out");
        if pred(&ev) {
            return ev;
        }
    }
}

#[test]
fn end_to_end_contact_auto_accept_mcp_granted_root_and_stranger_human_confirmation() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_s = tempfile::tempdir().unwrap();
    let docs_dir = tempfile::tempdir().unwrap();

    let report_path = docs_dir.path().join("report.txt");
    fs::write(&report_path, b"quarterly report from alice").unwrap();

    let alice =
        Engine::start(EngineOptions::new(dir_a.path()).with_device_name("Alice-Mac")).unwrap();
    let bob = Engine::start(EngineOptions::new(dir_b.path()).with_device_name("Bob-PC")).unwrap();
    let stranger =
        Engine::start(EngineOptions::new(dir_s.path()).with_device_name("Stranger-Phone")).unwrap();

    let alice_id = alice.local_identity().unwrap();
    let bob_id = bob.local_identity().unwrap();
    let bob_addr = bob.local_addr().unwrap();

    // 验证 status.show 与 me.show。
    let st = alice
        .run(&CallerContext::cli(), "status.show", json!({}))
        .unwrap();
    assert_eq!(st["running"], true);
    let me = alice
        .run(&CallerContext::cli(), "me.show", json!({}))
        .unwrap();
    assert_eq!(me["device_name"], "Alice-Mac");
    assert_eq!(me["role"], "primary");

    // 1. Alice 与 Bob 互加联系人（Bob 对 Alice 开启免确认自动接收）。
    let shared_secret = DiscoverySecret::from_bytes([0x42; 32]);
    alice
        .add_contact(
            &ContactRecord {
                person: bob_id.person,
                remark: "Bob".into(),
                auto_accept: true,
                allow_social_relay: false,
                added_at: 100,
            },
            &shared_secret,
        )
        .unwrap();
    bob.add_contact(
        &ContactRecord {
            person: alice_id.person,
            remark: "Alice".into(),
            auto_accept: true,
            allow_social_relay: false,
            added_at: 100,
        },
        &shared_secret,
    )
    .unwrap();

    alice
        .register_nearby_peer(NearbyPeer {
            device_hex: bob_id.device.to_hex(),
            device_fingerprint: bob_id.device.fingerprint().short_hex(),
            addr: bob_addr,
            display_name: "Bob".into(),
            relation: "contact".into(),
            last_seen: 100,
        })
        .unwrap();

    let nearby = alice
        .run(&CallerContext::cli(), "nearby.list", json!({}))
        .unwrap();
    assert_eq!(nearby["peers"].as_array().unwrap().len(), 1);

    // 2. MCP 经 GrantedRoot 预打开句柄向已授权联系人 Bob 真实发送文件！
    let alice_events = alice.subscribe();
    let bob_events = bob.subscribe();
    let mcp_ctx = CallerContext::mcp()
        .with_read_root("docs", GrantedRoot::open_ambient(docs_dir.path()).unwrap())
        .with_allowed_target("Bob")
        .with_max_send_bytes(10_000);

    let send_res = alice
        .run(
            &mcp_ctx,
            "send.files",
            json!({
                "paths": [{"root": "docs", "path": "report.txt"}],
                "to": "Bob"
            }),
        )
        .unwrap();
    let tx_id = send_res["transfer"].as_str().unwrap().to_string();

    wait_event(&alice_events, Duration::from_secs(10), |e| {
        e.kind == "transfer.done" && e.data["transfer"] == tx_id
    });
    wait_event(&bob_events, Duration::from_secs(10), |e| {
        e.kind == "transfer.done" && e.data["transfer"] == tx_id
    });

    assert_eq!(
        fs::read(bob.save_dir().unwrap().join("report.txt")).unwrap(),
        b"quarterly report from alice"
    );
    let shown = alice
        .run(
            &CallerContext::cli(),
            "transfers.show",
            json!({"transfer": tx_id}),
        )
        .unwrap();
    assert_eq!(shown["status"], "done");

    // 3. 纯内联文字发送。
    let text_res = alice
        .run(
            &CallerContext::cli(),
            "send.text",
            json!({"text": "晚上 7 点见", "to": "Bob"}),
        )
        .unwrap();
    let text_tx = text_res["transfer"].as_str().unwrap().to_string();
    let done_ev = wait_event(&bob_events, Duration::from_secs(10), |e| {
        e.kind == "transfer.done" && e.data["transfer"] == text_tx
    });
    assert_eq!(done_ev.data["text"], "晚上 7 点见");

    // 4. 陌生人默认被 ContactsOnly 拦截；MCP 不能偷偷打开 Everyone 模式。
    let stranger_events = stranger.subscribe();
    let direct_bob = format!("{}@{}", bob_id.device.to_hex(), bob_addr);
    let blocked_tx = stranger
        .run(
            &CallerContext::cli(),
            "send.text",
            json!({"text": "spam", "to": direct_bob}),
        )
        .unwrap()["transfer"]
        .as_str()
        .unwrap()
        .to_string();
    wait_event(&stranger_events, Duration::from_secs(10), |e| {
        e.kind == "transfer.failed" && e.data["transfer"] == blocked_tx
    });

    assert_eq!(
        bob.run(
            &CallerContext::mcp(),
            "nearby.receive_mode.set",
            json!({"mode": "everyone"})
        )
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );

    // Bob 本人在界面开启「所有人」模式（5 分钟），陌生人发来文件进入待确认。
    bob.run(
        &CallerContext::ui(true),
        "nearby.receive_mode.set",
        json!({"mode": "everyone", "duration_secs": 300}),
    )
    .unwrap();

    let stranger_file = dir_s.path().join("photo.txt");
    fs::write(&stranger_file, b"stranger-pic").unwrap();
    let s_tx = stranger
        .run(
            &CallerContext::cli(),
            "send.files",
            json!({"paths": [stranger_file.to_string_lossy()], "to": direct_bob}),
        )
        .unwrap()["transfer"]
        .as_str()
        .unwrap()
        .to_string();

    wait_event(&bob_events, Duration::from_secs(10), |e| {
        e.kind == "inbox.request" && e.data["transfer"] == s_tx && e.data["relation"] == "stranger"
    });

    // 普通 act 级 inbox.accept 不能接受陌生人请求！
    assert_eq!(
        bob.run(
            &CallerContext::cli(),
            "inbox.accept",
            json!({"transfer": s_tx})
        )
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );
    // MCP 即使带 allow_trust 也没法绕过 human_step！
    assert_eq!(
        bob.run(
            &CallerContext::mcp().allow_trust(),
            "inbox.accept_stranger",
            json!({"transfer": s_tx})
        )
        .unwrap_err()
        .code,
        ErrorCode::NeedsHuman
    );
    // 只有人在界面确认 inbox.accept_stranger 才落盘。
    bob.run(
        &CallerContext::ui(true),
        "inbox.accept_stranger",
        json!({"transfer": s_tx}),
    )
    .unwrap();
    wait_event(&bob_events, Duration::from_secs(10), |e| {
        e.kind == "transfer.done" && e.data["transfer"] == s_tx
    });
    assert_eq!(
        fs::read(bob.save_dir().unwrap().join("photo.txt")).unwrap(),
        b"stranger-pic"
    );

    // 5. 配置修改与 MCP 路径越权保护。
    assert_eq!(
        bob.run(
            &CallerContext::mcp(),
            "config.set",
            json!({"key": "receive.save_to", "value": "/tmp/evil"})
        )
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );
    let updated_cfg = bob
        .run(
            &CallerContext::cli(),
            "config.set",
            json!({"key": "me.device_name", "value": "Bob-Workstation"}),
        )
        .unwrap();
    assert_eq!(updated_cfg["me"]["device_name"], "Bob-Workstation");

    alice.shutdown();
    bob.shutdown();
    stranger.shutdown();
}
