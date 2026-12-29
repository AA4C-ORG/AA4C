//! S15 引擎测试（结项 #15 iOS 后台接收与前台远程发起端边界）：
//! 1. iPhone 放口袋离线时 Mac 通过 `send.queue` 排队，iPhone 打开 AA4C 上线后自动重投送达；
//! 2. iOS 引擎显式关闭远程服务发布（`remote_target_enabled = false`），拒绝 `services.publish`，
//!    但可作为前台发起端经 `tunnel.open` 访问家里设备发布的 TCP 服务，切入后台自动关闭临时隧道；
//! 3. 陌生人禁止静默排队，待发队列支持随时撤销。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use aa4c_engine::{CallerContext, Engine, EngineOptions, MyDeviceSummary, NearbyPeer};
use aa4c_id::{DeviceCert, DeviceKey, DeviceRole, PrimaryEpoch, PublicKey};
use aa4c_types::ErrorCode;
use serde_json::json;

fn spawn_local_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else {
                break;
            };
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = stream.shutdown(Shutdown::Write);
            });
        }
    });
    addr
}

fn wait_until<F>(timeout: Duration, mut cond: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    false
}

#[test]
fn queued_send_delivers_automatically_when_iphone_opens_app() {
    let mac_dir = tempfile::tempdir().unwrap();
    let iphone_dir = tempfile::tempdir().unwrap();
    let payload_path = mac_dir.path().join("boarding-pass.txt");
    let payload_bytes = b"AA4C iOS foreground receive queue payload - 2026";
    fs::write(&payload_path, payload_bytes).unwrap();

    // 1. Mac 启动并提前签发 iPhone 设备证书（此时 iPhone 还在口袋里，未启动也无地址）。
    let mac =
        Engine::start(EngineOptions::new(mac_dir.path()).with_device_name("MacBook")).unwrap();
    let iphone_key = DeviceKey::generate().unwrap();
    let join_pkg = mac
        .run(
            &CallerContext::ui(true),
            "devices.join.accept",
            json!({
                "device_pubkey": iphone_key.public_key().to_hex(),
                "name": "My-iPhone",
                "platform": "ios"
            }),
        )
        .unwrap();
    let person: PublicKey = serde_json::from_value(join_pkg["person"].clone()).unwrap();
    let epoch_chain: Vec<PrimaryEpoch> =
        serde_json::from_value(join_pkg["epoch_chain"].clone()).unwrap();
    let iphone_cert: DeviceCert = serde_json::from_value(join_pkg["device_cert"].clone()).unwrap();

    // 2. Mac 向口袋里离线的 iPhone 排队发送文件：应立即进入 waiting_peer 而非丢失。
    let queued = mac
        .run(
            &CallerContext::ui(true),
            "send.queue",
            json!({
                "to": "my:My-iPhone",
                "paths": [payload_path.to_string_lossy()]
            }),
        )
        .unwrap();
    assert_eq!(queued["status"], "waiting_peer");
    let queue_id = queued["id"].as_str().unwrap().to_string();

    let status_before = mac
        .run(&CallerContext::ui(true), "status.show", json!({}))
        .unwrap();
    assert_eq!(status_before["queued_send_count"], 1);

    // 3. 此时用户拿出 iPhone 打开 AA4C 前台（配置 remote_target_enabled = false）。
    let iphone = Engine::start_joined(
        EngineOptions::new(iphone_dir.path())
            .with_device_name("My-iPhone")
            .with_remote_target_enabled(false),
        person,
        epoch_chain,
        iphone_cert,
        iphone_key,
    )
    .unwrap();
    let iphone_id = iphone.local_identity().unwrap();
    let iphone_addr = iphone.local_addr().unwrap();

    // 4. Mac 收到 iPhone 局域网信标上线，无需再次手工发送，引擎自动重投队列！
    mac.register_nearby_peer(NearbyPeer {
        device_hex: iphone_id.device.to_hex(),
        device_fingerprint: iphone_id.device.fingerprint().short_hex(),
        addr: iphone_addr,
        display_name: "My-iPhone".into(),
        relation: "my_device".into(),
        last_seen: 1_700_000_001,
    })
    .unwrap();

    let delivered = wait_until(Duration::from_secs(10), || {
        let list = mac
            .run(&CallerContext::ui(true), "send.queue.list", json!({}))
            .unwrap();
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == queue_id && item["status"] == "delivered")
    });
    assert!(
        delivered,
        "queued send was not automatically delivered when iPhone came online"
    );

    // 5. 校验 iPhone 收件箱真实落盘且字节完全一致。
    let saved_file = iphone.save_dir().unwrap().join("boarding-pass.txt");
    let arrived = wait_until(Duration::from_secs(5), || saved_file.exists());
    assert!(arrived, "received file missing on iPhone inbox");
    assert_eq!(fs::read(&saved_file).unwrap(), payload_bytes);
}

#[test]
fn ios_rejects_publishing_services_acts_as_foreground_initiator_and_closes_tunnels_in_background() {
    let echo_addr = spawn_local_echo_server();
    let mac_dir = tempfile::tempdir().unwrap();
    let iphone_dir = tempfile::tempdir().unwrap();

    let mac =
        Engine::start(EngineOptions::new(mac_dir.path()).with_device_name("Home-Mac")).unwrap();
    let iphone_key = DeviceKey::generate().unwrap();
    let join_pkg = mac
        .run(
            &CallerContext::ui(true),
            "devices.join.accept",
            json!({
                "device_pubkey": iphone_key.public_key().to_hex(),
                "name": "iPhone-16",
                "platform": "ios"
            }),
        )
        .unwrap();
    let person: PublicKey = serde_json::from_value(join_pkg["person"].clone()).unwrap();
    let epoch_chain: Vec<PrimaryEpoch> =
        serde_json::from_value(join_pkg["epoch_chain"].clone()).unwrap();
    let iphone_cert: DeviceCert = serde_json::from_value(join_pkg["device_cert"].clone()).unwrap();

    // iPhone 启动为仅前台发起端模式（remote_target_enabled = false）。
    let iphone = Engine::start_joined(
        EngineOptions::new(iphone_dir.path())
            .with_device_name("iPhone-16")
            .with_remote_target_enabled(false),
        person,
        epoch_chain,
        iphone_cert,
        iphone_key,
    )
    .unwrap();
    let iphone_events = iphone.subscribe();

    // 1. iPhone 尝试发布本地远程服务必须被明确拒绝为 Unsupported。
    let err = iphone
        .run(
            &CallerContext::ui(true),
            "services.publish",
            json!({"name": "ssh", "target_addr": echo_addr.to_string()}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Unsupported);

    let status = iphone
        .run(&CallerContext::ui(true), "status.show", json!({}))
        .unwrap();
    assert_eq!(status["remote_target_enabled"], false);
    assert_eq!(status["in_background"], false);

    // 2. Home-Mac 发布回环 TCP 服务，iPhone 在前台打开本地 127.0.0.1 转发并实测读写。
    mac.run(
        &CallerContext::ui(true),
        "services.publish",
        json!({"name": "ssh-demo", "target_addr": echo_addr.to_string()}),
    )
    .unwrap();
    let mac_id = mac.local_identity().unwrap();
    let mac_addr = mac.local_addr().unwrap();
    iphone
        .register_my_device(MyDeviceSummary {
            device_hex: mac_id.device.to_hex(),
            device_fingerprint: mac_id.device.fingerprint().short_hex(),
            name: "Home-Mac".into(),
            platform: "macos".into(),
            role: DeviceRole::Primary,
            addr: Some(mac_addr),
            is_self: false,
            revoked: false,
        })
        .unwrap();

    let tun = iphone
        .run(
            &CallerContext::ui(true),
            "tunnel.open",
            json!({"device": "Home-Mac", "service": "ssh-demo"}),
        )
        .unwrap();
    let local_addr: SocketAddr = tun["local_addr"].as_str().unwrap().parse().unwrap();
    assert!(local_addr.ip().is_loopback());

    let mut client = TcpStream::connect(local_addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client.write_all(b"hello-from-ios-foreground").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"hello-from-ios-foreground");

    // 3. iPhone 切入后台：自动关闭前台临时隧道，并广播 lifecycle.background 事件。
    let closed = iphone.enter_background();
    assert_eq!(closed, 1);
    let tunnels_after = iphone
        .run(&CallerContext::ui(true), "tunnel.list", json!({}))
        .unwrap();
    assert_eq!(tunnels_after["tunnels"].as_array().unwrap().len(), 0);

    let bg_status = iphone
        .run(&CallerContext::ui(true), "status.show", json!({}))
        .unwrap();
    assert_eq!(bg_status["in_background"], true);

    // 4. 回到前台：恢复状态并广播 lifecycle.foreground 事件。
    iphone.enter_foreground();
    let fg_status = iphone
        .run(&CallerContext::ui(true), "status.show", json!({}))
        .unwrap();
    assert_eq!(fg_status["in_background"], false);

    let mut saw_bg = false;
    let mut saw_fg = false;
    while let Ok(ev) = iphone_events.try_recv() {
        if ev.kind == "lifecycle.background" {
            saw_bg = true;
        }
        if ev.kind == "lifecycle.foreground" {
            saw_fg = true;
        }
    }
    assert!(saw_bg, "expected lifecycle.background event");
    assert!(saw_fg, "expected lifecycle.foreground event");
}

#[test]
fn send_queue_rejects_strangers_and_supports_cancellation() {
    let mac_dir = tempfile::tempdir().unwrap();
    let mac = Engine::start(EngineOptions::new(mac_dir.path()).with_device_name("Mac")).unwrap();

    // 1. 陌生人设备公钥严禁静默排队。
    let stranger_key = DeviceKey::generate().unwrap();
    let err = mac
        .run(
            &CallerContext::ui(true),
            "send.queue",
            json!({
                "to": stranger_key.public_key().to_hex(),
                "text": "should be rejected"
            }),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);

    // 2. 给离线「我的设备」排入一条文字后可随时取消。
    let offline_key = DeviceKey::generate().unwrap();
    mac.run(
        &CallerContext::ui(true),
        "devices.join.accept",
        json!({
            "device_pubkey": offline_key.public_key().to_hex(),
            "name": "Pocket-iPhone",
            "platform": "ios"
        }),
    )
    .unwrap();

    let queued = mac
        .run(
            &CallerContext::ui(true),
            "send.queue",
            json!({
                "to": "my:Pocket-iPhone",
                "text": "meeting note"
            }),
        )
        .unwrap();
    let qid = queued["id"].as_str().unwrap().to_string();
    assert_eq!(queued["status"], "waiting_peer");

    let cancelled = mac
        .run(
            &CallerContext::ui(true),
            "send.queue.cancel",
            json!({"queue_id": qid}),
        )
        .unwrap();
    assert_eq!(cancelled["cancelled"], true);

    let list = mac
        .run(&CallerContext::ui(true), "send.queue.list", json!({}))
        .unwrap();
    let item = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == qid)
        .unwrap();
    assert_eq!(item["status"], "cancelled");
}
