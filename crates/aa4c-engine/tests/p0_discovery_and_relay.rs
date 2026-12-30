//! P0-1 & P0-2 端到端回归测试：
//! 1. 不调用 `register_nearby_peer`，两台全新设备经真实 UDP 组播信标自动互相发现并完成传输；
//! 2. 显式非回环端口下中转站 UDP 数据面（P+1）与 TLS/TCP 回退（P）端口对齐，且重启自动恢复开启状态；
//! 3. `default_data_dir()` 默认不落进系统临时目录。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::thread;
use std::time::{Duration, Instant};

use aa4c_engine::{CallerContext, Engine, EngineOptions, default_data_dir};
use aa4c_id::{DeviceCert, DeviceKey, PrimaryEpoch, PublicKey};
use serde_json::json;

fn wait_until<F>(timeout: Duration, mut cond: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        thread::sleep(Duration::from_millis(40));
    }
    false
}

#[test]
fn real_lan_beacon_discovers_my_device_and_stranger_without_manual_injection() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();

    // 使用独立测试组播端口避免并发测试互串。
    let group = SocketAddrV4::new(Ipv4Addr::new(239, 255, 41, 99), 41936);

    let dev_a = Engine::start(
        EngineOptions::new(dir_a.path())
            .with_device_name("MacBook-A")
            .with_bind_addr(SocketAddr::from(([0, 0, 0, 0], 0)))
            .with_lan_discovery(true)
            .with_beacon_group(group),
    )
    .unwrap();

    // 签发设备 B 作为我的第二台设备，但不注入任何地址或附近记录！
    let b_key = DeviceKey::generate().unwrap();
    let join_pkg = dev_a
        .run(
            &CallerContext::ui(true),
            "devices.join.accept",
            json!({
                "device_pubkey": b_key.public_key().to_hex(),
                "name": "Linux-B",
                "platform": "linux"
            }),
        )
        .unwrap();
    let person: PublicKey = serde_json::from_value(join_pkg["person"].clone()).unwrap();
    let epoch_chain: Vec<PrimaryEpoch> =
        serde_json::from_value(join_pkg["epoch_chain"].clone()).unwrap();
    let b_cert: DeviceCert = serde_json::from_value(join_pkg["device_cert"].clone()).unwrap();

    let dev_b = Engine::start_joined(
        EngineOptions::new(dir_b.path())
            .with_device_name("Linux-B")
            .with_bind_addr(SocketAddr::from(([0, 0, 0, 0], 0)))
            .with_lan_discovery(true)
            .with_beacon_group(group),
        person,
        epoch_chain,
        b_cert,
        b_key,
    )
    .unwrap();

    // 1. 我的两台设备应在默认私密信标模式下自动发现彼此（绝未调用 register_nearby_peer）。
    let b_fp = dev_b
        .local_identity()
        .unwrap()
        .device
        .fingerprint()
        .short_hex();
    let found_b = wait_until(Duration::from_secs(8), || {
        let list = dev_a
            .run(&CallerContext::ui(true), "nearby.list", json!({}))
            .unwrap();
        list["peers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["device_fingerprint"] == b_fp && p["relation"] == "my_device")
    });
    assert!(
        found_b,
        "device A failed to auto-discover my device B over LAN multicast beacon"
    );

    // 2. 直接用自动发现的指纹发送文字，验证端到端真实到达设备 B 收件箱。
    let sent = dev_a
        .run(
            &CallerContext::ui(true),
            "send.text",
            json!({"to": b_fp, "text": "hello-over-real-beacon"}),
        )
        .unwrap();
    assert!(sent["transfer"].as_str().is_some());

    let arrived = wait_until(Duration::from_secs(8), || {
        let inbox = dev_b
            .run(&CallerContext::ui(true), "inbox.list", json!({}))
            .unwrap();
        inbox["received"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["text"] == "hello-over-real-beacon")
    });
    if !arrived {
        let tx_list = dev_a
            .run(&CallerContext::ui(true), "transfers.list", json!({}))
            .unwrap();
        let nearby_a = dev_a
            .run(&CallerContext::ui(true), "nearby.list", json!({}))
            .unwrap();
        panic!(
            "text sent to auto-discovered peer did not arrive; transfers={tx_list}, nearby={nearby_a}"
        );
    }

    // 3. 陌生设备 C 开启 Everyone 模式后，设备 A 应通过公开签名卡片自动发现它为 stranger。
    let dev_c = Engine::start(
        EngineOptions::new(dir_c.path())
            .with_device_name("Guest-C")
            .with_bind_addr(SocketAddr::from(([0, 0, 0, 0], 0)))
            .with_lan_discovery(true)
            .with_beacon_group(group),
    )
    .unwrap();
    dev_c
        .run(
            &CallerContext::ui(true),
            "nearby.receive_mode.set",
            json!({"mode": "everyone", "duration_secs": 300}),
        )
        .unwrap();
    let c_fp = dev_c
        .local_identity()
        .unwrap()
        .device
        .fingerprint()
        .short_hex();
    let found_c = wait_until(Duration::from_secs(8), || {
        let list = dev_a
            .run(&CallerContext::ui(true), "nearby.list", json!({}))
            .unwrap();
        list["peers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["device_fingerprint"] == c_fp && p["relation"] == "stranger")
    });
    assert!(
        found_c,
        "device A failed to auto-discover Everyone-mode stranger C"
    );

    dev_a.shutdown();
    dev_b.shutdown();
    dev_c.shutdown();
}

#[test]
fn relay_ports_align_on_explicit_non_loopback_bind_and_persist_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    // 先挑一个当前系统空闲的基端口（P 与 P+1 均可绑）。
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let base_port = probe.local_addr().unwrap().port();
    drop(probe);

    let ctrl_bind = SocketAddr::from(([0, 0, 0, 0], base_port));
    let udp_bind = SocketAddr::from(([0, 0, 0, 0], 0));
    let tcp_bind = SocketAddr::from(([0, 0, 0, 0], base_port));

    let relay = Engine::start(
        EngineOptions::new(dir.path())
            .with_device_name("NAS-Relay")
            .with_bind_addr(ctrl_bind)
            .with_relay_udp_bind(udp_bind)
            .with_relay_tcp_bind(tcp_bind),
    )
    .unwrap();

    let enabled = relay
        .run(&CallerContext::ui(true), "relay.enable", json!({}))
        .unwrap();
    assert_eq!(enabled["enabled"], true);
    let tcp_addr: SocketAddr = enabled["tcp_fallback_addr"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let data_addr: SocketAddr = enabled["data_addr"].as_str().unwrap().parse().unwrap();
    assert_eq!(tcp_addr.port(), base_port);
    assert!(!tcp_addr.ip().is_loopback());
    assert!(!data_addr.ip().is_loopback());
    relay.shutdown();
    drop(relay);

    // 关停后重启同一数据目录，无需再调 relay.enable，中转站应自动恢复为开启状态。
    let restarted = Engine::start(EngineOptions::new(dir.path())).unwrap();
    let status = restarted
        .run(&CallerContext::cli(), "relay.status", json!({}))
        .unwrap();
    assert_eq!(status["enabled"], true);
    restarted.shutdown();
}

#[test]
fn default_data_dir_is_not_system_temp_dir() {
    let dir = default_data_dir();
    assert!(
        !dir.starts_with(std::env::temp_dir()),
        "default data dir should be persistent user directory, got {}",
        dir.display()
    );
}

#[test]
fn my_devices_and_send_queue_survive_engine_restart_and_deliver_on_reconnect() {
    let mac_dir = tempfile::tempdir().unwrap();
    let iphone_dir = tempfile::tempdir().unwrap();

    // 1. 首次启动：签发离线普通设备证书并排队一条文字，确认计数后正常关停。
    let mac =
        Engine::start(EngineOptions::new(mac_dir.path()).with_device_name("MacBook")).unwrap();
    let mac_fp_before = mac
        .local_identity()
        .unwrap()
        .device
        .fingerprint()
        .short_hex();
    let iphone_key = DeviceKey::generate().unwrap();
    let join_pkg = mac
        .run(
            &CallerContext::ui(true),
            "devices.join.accept",
            json!({
                "device_pubkey": iphone_key.public_key().to_hex(),
                "name": "Pocket-iPhone",
                "platform": "ios"
            }),
        )
        .unwrap();
    let person: PublicKey = serde_json::from_value(join_pkg["person"].clone()).unwrap();
    let epoch_chain: Vec<PrimaryEpoch> =
        serde_json::from_value(join_pkg["epoch_chain"].clone()).unwrap();
    let iphone_cert: DeviceCert = serde_json::from_value(join_pkg["device_cert"].clone()).unwrap();

    let queued = mac
        .run(
            &CallerContext::ui(true),
            "send.queue",
            json!({ "to": "my:Pocket-iPhone", "text": "survive-restart-note" }),
        )
        .unwrap();
    let qid = queued["id"].as_str().unwrap().to_string();
    assert_eq!(queued["status"], "waiting_peer");

    let dev_before = mac
        .run(&CallerContext::cli(), "devices.list", json!({}))
        .unwrap();
    assert_eq!(dev_before["devices"].as_array().unwrap().len(), 2);
    let st_before = mac
        .run(&CallerContext::cli(), "status.show", json!({}))
        .unwrap();
    assert_eq!(st_before["queued_send_count"], 1);

    mac.shutdown();
    drop(mac);

    // 2. 重启同一数据目录：身份不变，我的设备仍为 2 台，待发送队列仍为 1 条！
    let mac_restarted =
        Engine::start(EngineOptions::new(mac_dir.path()).with_device_name("MacBook")).unwrap();
    assert_eq!(
        mac_restarted
            .local_identity()
            .unwrap()
            .device
            .fingerprint()
            .short_hex(),
        mac_fp_before
    );
    let dev_after = mac_restarted
        .run(&CallerContext::cli(), "devices.list", json!({}))
        .unwrap();
    assert_eq!(
        dev_after["devices"].as_array().unwrap().len(),
        2,
        "my_devices must persist across restart"
    );
    let st_after = mac_restarted
        .run(&CallerContext::cli(), "status.show", json!({}))
        .unwrap();
    assert_eq!(
        st_after["queued_send_count"], 1,
        "queued send must persist across restart"
    );

    // 3. 离线设备此时启动上线，重启后的队列自动重投并完整送达。
    let iphone = Engine::start_joined(
        EngineOptions::new(iphone_dir.path())
            .with_device_name("Pocket-iPhone")
            .with_remote_target_enabled(false),
        person,
        epoch_chain,
        iphone_cert,
        iphone_key,
    )
    .unwrap();
    let iphone_id = iphone.local_identity().unwrap();
    mac_restarted
        .register_nearby_peer(aa4c_engine::NearbyPeer {
            device_hex: iphone_id.device.to_hex(),
            device_fingerprint: iphone_id.device.fingerprint().short_hex(),
            addr: iphone.local_addr().unwrap(),
            display_name: "Pocket-iPhone".into(),
            relation: "my_device".into(),
            last_seen: 1_700_000_005,
        })
        .unwrap();

    let delivered = wait_until(Duration::from_secs(8), || {
        let q = mac_restarted
            .run(&CallerContext::cli(), "send.queue.list", json!({}))
            .unwrap();
        q["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|it| it["id"] == qid && it["status"] == "delivered")
    });
    assert!(
        delivered,
        "restored queue item should auto-deliver when peer comes online"
    );
    let received = wait_until(Duration::from_secs(5), || {
        let inbox = iphone
            .run(&CallerContext::cli(), "inbox.list", json!({}))
            .unwrap();
        inbox["received"]
            .as_array()
            .unwrap()
            .iter()
            .any(|it| it["text"] == "survive-restart-note")
    });
    assert!(received);

    mac_restarted.shutdown();
    iphone.shutdown();
}

#[test]
fn contact_invite_rejection_blocks_adding_and_share_link_survives_missing_source_retry() {
    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let alice =
        Engine::start(EngineOptions::new(alice_dir.path()).with_device_name("Alice")).unwrap();
    let bob = Engine::start(EngineOptions::new(bob_dir.path()).with_device_name("Bob")).unwrap();

    // 1. Alice 创建邀请链接；Bob 尝试接受时，Alice 人工拒绝 -> 双方均不得写入联系人。
    let inv = alice
        .run(
            &CallerContext::ui(true),
            "contacts.invite.create",
            json!({ "include_direct_addr": true }),
        )
        .unwrap();
    let link = inv["link"].as_str().unwrap().to_string();
    let alice_events = alice.subscribe();
    let link_clone = link.clone();
    let bob_thread = thread::spawn(move || {
        let err = bob
            .run(
                &CallerContext::ui(true),
                "contacts.invite.accept",
                json!({ "link": link_clone }),
            )
            .unwrap_err();
        (bob, err)
    });

    let deadline = Instant::now() + Duration::from_secs(8);
    let mut approval_id = None;
    while Instant::now() < deadline {
        if let Ok(ev) = alice_events.recv_timeout(Duration::from_millis(50))
            && ev.kind == "contact.request"
        {
            approval_id = ev.data["approval_id"].as_str().map(str::to_owned);
            break;
        }
    }
    let approval_id = approval_id.expect("Alice must receive contact.request");
    alice
        .run(
            &CallerContext::ui(true),
            "contacts.invite.approve",
            json!({ "approval_id": approval_id, "approve": false }),
        )
        .unwrap();
    let (bob, err) = bob_thread.join().unwrap();
    assert_eq!(err.code, aa4c_types::ErrorCode::PermissionDenied);

    let alice_contacts = alice
        .run(&CallerContext::cli(), "contacts.list", json!({}))
        .unwrap();
    let bob_contacts = bob
        .run(&CallerContext::cli(), "contacts.list", json!({}))
        .unwrap();
    assert!(alice_contacts["contacts"].as_array().unwrap().is_empty());
    assert!(bob_contacts["contacts"].as_array().unwrap().is_empty());

    // 2. 一次性发送链接：先预览不消耗；临时移走源文件导致取件失败时不得提前作废，放回后重试应成功。
    let src_file = alice_dir.path().join("report.txt");
    let moved_file = alice_dir.path().join("report.txt.moved");
    std::fs::write(&src_file, b"important-share-data").unwrap();
    let share = alice
        .run(
            &CallerContext::cli(),
            "share.create",
            json!({ "paths": [src_file.to_string_lossy()], "include_direct_addr": true }),
        )
        .unwrap();
    let share_link = share["link"].as_str().unwrap().to_string();

    let preview = bob
        .run(
            &CallerContext::cli(),
            "share.preview",
            json!({ "link": share_link }),
        )
        .unwrap();
    assert_eq!(preview["entries_count"], 1);
    assert_eq!(preview["total_bytes"], 20);

    // 移走源文件：第一次兑现失败，但不应提前把链接标为 used。
    std::fs::rename(&src_file, &moved_file).unwrap();
    assert!(
        bob.run(
            &CallerContext::ui(true),
            "share.accept",
            json!({ "link": share_link })
        )
        .is_err()
    );

    // 放回源文件后重试应完整成功，且成功之后再次重放必须被拒。
    std::fs::rename(&moved_file, &src_file).unwrap();
    let ok = bob
        .run(
            &CallerContext::ui(true),
            "share.accept",
            json!({ "link": share_link }),
        )
        .unwrap();
    assert_eq!(ok["accepted"], true);
    assert_eq!(
        std::fs::read(bob.save_dir().unwrap().join("report.txt")).unwrap(),
        b"important-share-data"
    );
    assert!(
        bob.run(
            &CallerContext::ui(true),
            "share.accept",
            json!({ "link": share_link })
        )
        .is_err()
    );

    alice.shutdown();
    bob.shutdown();
}
