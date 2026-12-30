//! S8 跨网连接阶梯、自建中转站、社交中转、远程邀请链接与一次性发送链接端到端测试。
//! 全部经命令注册表（`Engine::run`）驱动真实多节点 QUIC + UDP 中转站。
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

use aa4c_engine::{CallerContext, Engine, EngineOptions, MyDeviceSummary};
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

fn join_standard_device(
    primary: &Engine,
    dir: &std::path::Path,
    name: &str,
) -> (Engine, PublicKey) {
    let key = DeviceKey::generate().unwrap();
    let pubkey = key.public_key();
    let pkg = primary
        .run(
            &CallerContext::ui(true),
            "devices.join.accept",
            json!({
                "device_pubkey": pubkey.to_hex(),
                "name": name,
                "platform": "linux",
            }),
        )
        .unwrap();
    let person = PublicKey::from_hex(pkg["person"].as_str().unwrap()).unwrap();
    let epoch_chain: Vec<PrimaryEpoch> =
        serde_json::from_value(pkg["epoch_chain"].clone()).unwrap();
    let cert: DeviceCert = serde_json::from_value(pkg["device_cert"].clone()).unwrap();
    let dev = Engine::start_joined(
        EngineOptions::new(dir).with_device_name(name),
        person,
        epoch_chain,
        cert,
        key,
    )
    .unwrap();
    (dev, pubkey)
}

fn wait_until<F>(timeout: Duration, mut cond: F)
where
    F: FnMut() -> bool,
{
    let start = Instant::now();
    while start.elapsed() < timeout {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(30));
    }
    panic!("condition not satisfied within {timeout:?}");
}

#[test]
fn my_devices_cross_network_file_transfer_and_remote_tunnel_over_self_hosted_relay() {
    let echo_addr = spawn_local_echo_server();

    let nas_dir = tempfile::tempdir().unwrap();
    let laptop_dir = tempfile::tempdir().unwrap();
    let desktop_dir = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();

    // 1. 家里常开 NAS 开启自建中转站；笔记本与台式机作为普通设备加入「我」。
    let nas =
        Engine::start(EngineOptions::new(nas_dir.path()).with_device_name("Home-NAS")).unwrap();
    let relay_info = nas
        .run(
            &CallerContext::ui(true),
            "relay.enable",
            json!({ "max_bandwidth_mbps": 50 }),
        )
        .unwrap();
    assert_eq!(relay_info["enabled"], json!(true));
    let relay_ctrl = relay_info["control_addr"].as_str().unwrap().to_string();
    let nas_dev_hex = nas.local_identity().unwrap().device.to_hex();

    let (laptop, laptop_key) = join_standard_device(&nas, laptop_dir.path(), "Office-Laptop");
    let (desktop, desktop_key) = join_standard_device(&nas, desktop_dir.path(), "Home-Desktop");

    // 2. 笔记本与台式机彼此不登记直连地址（addr: None，模拟双侧对称 NAT 无直连可达），仅登记到 NAS 中转站。
    laptop
        .register_my_device(MyDeviceSummary {
            device_hex: desktop_key.to_hex(),
            device_fingerprint: desktop_key.fingerprint().short_hex(),
            name: "Home-Desktop".to_string(),
            platform: "linux".to_string(),
            role: DeviceRole::Standard,
            addr: None,
            is_self: false,
            revoked: false,
        })
        .unwrap();
    desktop
        .register_my_device(MyDeviceSummary {
            device_hex: laptop_key.to_hex(),
            device_fingerprint: laptop_key.fingerprint().short_hex(),
            name: "Office-Laptop".to_string(),
            platform: "linux".to_string(),
            role: DeviceRole::Standard,
            addr: None,
            is_self: false,
            revoked: false,
        })
        .unwrap();

    for dev in [&laptop, &desktop] {
        let reg = dev
            .run(
                &CallerContext::cli(),
                "relay.use",
                json!({
                    "device": nas_dev_hex,
                    "control_addr": relay_ctrl,
                }),
            )
            .unwrap();
        assert_eq!(reg["registered"], json!(true));
    }

    // 3. 经 NAS 中转站 circuit 跨网传文件（端到端加密 QUIC + BLAKE3 校验）。
    let payload = b"cross-network relayed file payload over e2e raw-key QUIC!";
    let src_file = src_dir.path().join("report.txt");
    fs::write(&src_file, payload).unwrap();

    let sent = laptop
        .run(
            &CallerContext::cli(),
            "send.files",
            json!({
                "to": "my:Home-Desktop",
                "paths": [src_file.to_string_lossy()],
            }),
        )
        .unwrap();
    let tx_id = sent["transfer"].as_str().unwrap().to_string();

    wait_until(Duration::from_secs(10), || {
        let res = laptop
            .run(
                &CallerContext::cli(),
                "transfers.show",
                json!({ "transfer": tx_id }),
            )
            .unwrap();
        res["status"] == json!("done")
    });
    let received_path = desktop.save_dir().unwrap().join("report.txt");
    assert_eq!(fs::read(&received_path).unwrap(), payload);

    // 验证 devices.list 如实汇报该设备最近连接档位为 Relayed（经中转站（较慢））。
    let devs = laptop
        .run(&CallerContext::cli(), "devices.list", json!({}))
        .unwrap();
    let desktop_entry = devs["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == json!("Home-Desktop"))
        .unwrap();
    assert_eq!(desktop_entry["connection_tier"], json!("relayed"));
    assert_eq!(
        desktop_entry["connection_tier_label"],
        json!("经中转站（较慢）")
    );

    // 4. 在台式机发布 TCP 回显服务，笔记本经 NAS 中转站跑通 S9 端口转发（tunnel.open）！
    desktop
        .run(
            &CallerContext::ui(true),
            "services.publish",
            json!({
                "name": "echo",
                "target_addr": echo_addr.to_string(),
            }),
        )
        .unwrap();

    let tun = laptop
        .run(
            &CallerContext::cli(),
            "tunnel.open",
            json!({
                "device": "my:Home-Desktop",
                "service": "echo",
                "local_port": 0,
            }),
        )
        .unwrap();
    let local_tunnel_addr: SocketAddr = tun["local_addr"].as_str().unwrap().parse().unwrap();
    assert!(local_tunnel_addr.ip().is_loopback());

    let mut tcp = TcpStream::connect(local_tunnel_addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.write_all(b"hello-over-relayed-tunnel").unwrap();
    tcp.shutdown(Shutdown::Write).unwrap();
    let mut echoed = Vec::new();
    tcp.read_to_end(&mut echoed).unwrap();
    assert_eq!(echoed, b"hello-over-relayed-tunnel");

    // 5. 验证 NAS 中转站聚合统计增长且不泄露隐私内容。
    let stats = nas
        .run(&CallerContext::cli(), "relay.status", json!({}))
        .unwrap();
    assert!(stats["stats"]["total_circuits_created"].as_u64().unwrap() >= 2);
    assert!(stats["stats"]["total_bytes_forwarded"].as_u64().unwrap() > 0);

    laptop.shutdown();
    desktop.shutdown();
    nas.shutdown();
}

#[test]
fn invite_link_social_relay_and_one_time_share_link_end_to_end() {
    let nas_dir = tempfile::tempdir().unwrap();
    let phone_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let eve_dir = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();

    // Alice：常开 NAS（开启中转站）+ 手机（登记到 NAS 中转站）。
    let alice_nas =
        Engine::start(EngineOptions::new(nas_dir.path()).with_device_name("Alice-NAS")).unwrap();
    let relay_info = alice_nas
        .run(&CallerContext::ui(true), "relay.enable", json!({}))
        .unwrap();
    let relay_ctrl = relay_info["control_addr"].as_str().unwrap().to_string();
    let alice_person_hex = alice_nas.local_identity().unwrap().person.to_hex();
    let alice_nas_dev_hex = alice_nas.local_identity().unwrap().device.to_hex();

    let (alice_phone, _) = join_standard_device(&alice_nas, phone_dir.path(), "Alice-Phone");
    alice_phone
        .run(
            &CallerContext::cli(),
            "relay.use",
            json!({
                "device": alice_nas_dev_hex,
                "control_addr": relay_ctrl,
            }),
        )
        .unwrap();

    // 独立用户 Bob 与未授权陌生人 Eve。
    let bob = Engine::start(EngineOptions::new(bob_dir.path()).with_device_name("Bob-PC")).unwrap();
    let eve = Engine::start(EngineOptions::new(eve_dir.path()).with_device_name("Eve-PC")).unwrap();
    let bob_dev_hex = bob.local_identity().unwrap().device.to_hex();

    // 1. Alice 手机创建远程邀请链接（不含直连地址，纯靠 Alice-NAS 一次性链接担保）。
    let inv = alice_phone
        .run(
            &CallerContext::ui(true),
            "contacts.invite.create",
            json!({ "include_direct_addr": false }),
        )
        .unwrap();
    let invite_link = inv["link"].as_str().unwrap().to_string();
    assert!(invite_link.starts_with("https://aa4c.com/i/#"));
    assert_eq!(inv["has_relay_voucher"], json!(true));

    // Bob 先只读预览邀请链接（不发网络请求、不消耗链接）。
    let preview = bob
        .run(
            &CallerContext::cli(),
            "contacts.invite.preview",
            json!({ "link": invite_link }),
        )
        .unwrap();
    assert_eq!(preview["inviter_name"], json!("Alice-Phone"));
    assert_eq!(preview["expired"], json!(false));

    // Bob 接受邀请链接的同时，Alice 手机收到 `contact.request` 事件并人工调用 `contacts.invite.approve` 批准（P0-4 双向人工确认）。
    let alice_events = alice_phone.subscribe();
    let link_for_bob = invite_link.clone();
    let bob_handle = std::thread::spawn(move || {
        let res = bob
            .run(
                &CallerContext::ui(true),
                "contacts.invite.accept",
                json!({ "link": link_for_bob, "remark": "Alice" }),
            )
            .unwrap();
        (bob, res)
    });

    let req_deadline = Instant::now() + Duration::from_secs(10);
    let mut approval_id = None;
    while Instant::now() < req_deadline {
        if let Ok(ev) = alice_events.recv_timeout(Duration::from_millis(50))
            && ev.kind == "contact.request"
        {
            approval_id = ev.data["approval_id"].as_str().map(str::to_owned);
            break;
        }
    }
    let approval_id =
        approval_id.expect("Alice should receive contact.request event before adding Bob");
    let approved = alice_phone
        .run(
            &CallerContext::ui(true),
            "contacts.invite.approve",
            json!({ "approval_id": approval_id, "approve": true, "remark": "Bob" }),
        )
        .unwrap();
    assert_eq!(approved["approved"], json!(true));

    let (bob, accepted) = bob_handle.join().unwrap();
    assert_eq!(accepted["added"], json!(true));
    assert_eq!(accepted["connection_tier"], json!("relayed"));
    assert!(accepted["safety_code"]["digits"].as_str().unwrap().len() == 7);
    assert!(
        accepted["verification_tip"]
            .as_str()
            .unwrap()
            .contains("核对码")
    );

    // 重放同一邀请链接必须被拒（一次性消耗）。
    let replay_err = eve
        .run(
            &CallerContext::ui(true),
            "contacts.invite.accept",
            json!({ "link": invite_link }),
        )
        .unwrap_err();
    assert!(matches!(
        replay_err.code,
        ErrorCode::PermissionDenied | ErrorCode::Unreachable
    ));

    // 2. 社交中转：Alice-NAS 同步加 Bob 为联系人并开启社交中转；未授权 Eve 登记被拒。
    let bob_person = bob.local_identity().unwrap().person;
    alice_nas
        .add_contact(
            &aa4c_state::ContactRecord {
                person: bob_person,
                remark: "Bob".to_string(),
                auto_accept: false,
                allow_social_relay: false,
                added_at: 100,
            },
            &aa4c_state::DiscoverySecret::from_bytes([0x33; 32]),
        )
        .unwrap();
    let social_res = alice_nas
        .run(
            &CallerContext::ui(true),
            "relay.social.set",
            json!({
                "contact": "Bob",
                "allow": true,
                "social_max_circuits": 4,
                "social_max_bandwidth_mbps": 10,
            }),
        )
        .unwrap();
    assert_eq!(social_res["allow_social_relay"], json!(true));
    assert!(
        social_res["disclosure"]
            .as_str()
            .unwrap()
            .contains("看不到文件内容")
    );

    // Eve 未获社交中转授权，向 Alice-NAS 登记必须被拒。
    let eve_reg_err = eve
        .run(
            &CallerContext::cli(),
            "relay.use",
            json!({
                "device": alice_nas_dev_hex,
                "person": alice_person_hex,
                "control_addr": relay_ctrl,
                "is_social": true,
            }),
        )
        .unwrap_err();
    assert_eq!(eve_reg_err.code, ErrorCode::PermissionDenied);

    // Bob 已获社交中转授权：登记到 Alice-NAS，Alice-Phone 无 Bob 直连地址也能经社交中转给 Bob 发文字！
    bob.run(
        &CallerContext::cli(),
        "relay.use",
        json!({
            "device": alice_nas_dev_hex,
            "person": alice_person_hex,
            "control_addr": relay_ctrl,
            "is_social": true,
        }),
    )
    .unwrap();
    // 让 Bob 自动接收来自 Alice 的消息以便测试流顺畅收尾。
    bob.run(
        &CallerContext::ui(true),
        "contacts.settings.set",
        json!({ "contact": "Alice", "auto_accept": true }),
    )
    .unwrap();

    let send_res = alice_phone
        .run(
            &CallerContext::cli(),
            "send.text",
            json!({
                "to": bob_dev_hex,
                "text": "hi bob via social relay!",
            }),
        )
        .unwrap();
    let text_tx_id = send_res["transfer"].as_str().unwrap().to_string();
    wait_until(Duration::from_secs(10), || {
        let r = alice_phone
            .run(
                &CallerContext::cli(),
                "transfers.show",
                json!({ "transfer": text_tx_id }),
            )
            .unwrap();
        r["status"] == json!("done")
    });
    wait_until(Duration::from_secs(5), || {
        let bob_inbox = bob
            .run(&CallerContext::cli(), "inbox.list", json!({}))
            .unwrap();
        bob_inbox["received"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["text"] == json!("hi bob via social relay!"))
    });

    // 3. 一次性发送链接：Alice-Phone 创建分享链接（纯靠中转站链接担保），陌生人 Eve 取走文件且不建立联系人！
    let shared_file = src_dir.path().join("photo.bin");
    let shared_bytes = vec![0x5Au8; 64 * 1024];
    fs::write(&shared_file, &shared_bytes).unwrap();

    let share = alice_phone
        .run(
            &CallerContext::cli(),
            "share.create",
            json!({
                "paths": [shared_file.to_string_lossy()],
                "include_direct_addr": false,
            }),
        )
        .unwrap();
    let share_link = share["link"].as_str().unwrap().to_string();
    assert!(share_link.starts_with("https://aa4c.com/s/#"));
    assert_eq!(share["has_relay_voucher"], json!(true));

    // share.list 不泄露明文口令。
    let list_json = alice_phone
        .run(&CallerContext::cli(), "share.list", json!({}))
        .unwrap();
    assert!(!list_json.to_string().contains(&share_link));

    // 陌生人 Eve 兑现链接：经 Alice-NAS 一次性担保 circuit 收下完整文件。
    let redeemed = eve
        .run(
            &CallerContext::ui(true),
            "share.accept",
            json!({ "link": share_link }),
        )
        .unwrap();
    assert_eq!(redeemed["accepted"], json!(true));
    assert_eq!(redeemed["connection_tier"], json!("relayed"));
    assert_eq!(
        fs::read(eve.save_dir().unwrap().join("photo.bin")).unwrap(),
        shared_bytes
    );

    // 验证 Eve 依然没有任何联系人关系（share-links.md 硬边界）。
    let eve_contacts = eve
        .run(&CallerContext::cli(), "contacts.list", json!({}))
        .unwrap();
    assert!(eve_contacts["contacts"].as_array().unwrap().is_empty());

    // 重放同一分享链接必须被拒。
    assert!(
        eve.run(
            &CallerContext::ui(true),
            "share.accept",
            json!({ "link": share_link }),
        )
        .is_err()
    );

    // 撤销后的分享链接被拒。
    let share2 = alice_phone
        .run(
            &CallerContext::cli(),
            "share.create",
            json!({
                "text": "revoked note",
                "include_direct_addr": true,
            }),
        )
        .unwrap();
    let share2_id = share2["id"].as_str().unwrap().to_string();
    let share2_link = share2["link"].as_str().unwrap().to_string();
    alice_phone
        .run(
            &CallerContext::cli(),
            "share.revoke",
            json!({ "id": share2_id }),
        )
        .unwrap();
    assert_eq!(
        eve.run(
            &CallerContext::ui(true),
            "share.accept",
            json!({ "link": share2_link }),
        )
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );

    // 发送设备离线后，一次性链接明确报告「发送这份内容的设备不在线或暂时找不到」。
    let share3 = alice_phone
        .run(
            &CallerContext::cli(),
            "share.create",
            json!({
                "text": "offline note",
                "include_direct_addr": true,
            }),
        )
        .unwrap();
    let share3_link = share3["link"].as_str().unwrap().to_string();
    alice_phone.shutdown();
    let offline_err = eve
        .run(
            &CallerContext::ui(true),
            "share.accept",
            json!({ "link": share3_link }),
        )
        .unwrap_err();
    assert_eq!(offline_err.code, ErrorCode::Unreachable);
    assert!(offline_err.message.contains("不在线"));

    eve.shutdown();
    bob.shutdown();
    alice_nas.shutdown();
}
