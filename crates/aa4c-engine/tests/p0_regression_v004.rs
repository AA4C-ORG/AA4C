//! v0.0.4 回归评审 P0-02、P0-03、P0-05、P0-07 端到端自动化回归测试。
//!
//! 覆盖：
//! - P0-02：发送队列重启后同长度文件改写阻断、旧版缺指纹队列恢复为 `needs_reconfirm`、一次性取件源文件改写（改大小/同长度改内容）阻断；
//! - P0-03：两台同名设备在双在线/单在线/全离线/重启后执行 `send.files` / `send.queue` / `devices.revoke` 均报歧义（零发送、零吊销），指定唯一指纹精准命中；同名联系人歧义拦截；
//! - P0-05：一次性取件状态机并发双兑仅最多成功一次，并记录 `state = redeemed` 与 `last_delivery_id`；
//! - P0-07：不覆盖 UDP 数据端口的默认端口映射绝不对外通告 `0.0.0.0`，`relay.status` 区分 `configured_unverified`（不谎称已验证外网可达），以及全新接收端无历史记录仅凭链接经 TCP 回退取回文件。

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use aa4c_engine::{CallerContext, Engine, EngineOptions, MyDeviceSummary, NearbyPeer};
use aa4c_id::{DeviceCert, DeviceKey, DeviceRole, IdentityRootKey, PrimaryEpoch};
use aa4c_state::{ContactRecord, DiscoverySecret, PersistedQueuedSend, StateStore};
use serde_json::{Value, json};

fn make_joined_pair(
    name_a: &str,
    name_b: &str,
) -> (
    tempfile::TempDir,
    tempfile::TempDir,
    Engine,
    Engine,
    aa4c_id::PublicKey,
) {
    let root = IdentityRootKey::generate().unwrap();
    let key_a = DeviceKey::generate().unwrap();
    let key_b = DeviceKey::generate().unwrap();
    let b_pub = key_b.public_key();
    let now = 1_750_000_000;
    let e0 = PrimaryEpoch::genesis(&root, key_a.public_key(), now).unwrap();
    let cert_a = DeviceCert::issue_by_root(
        &root,
        key_a.public_key(),
        DeviceRole::Primary,
        name_a,
        "macos",
        now,
    )
    .unwrap();
    let cert_b =
        DeviceCert::issue_by_root(&root, b_pub, DeviceRole::Standard, name_b, "linux", now)
            .unwrap();

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let eng_a = Engine::start_joined(
        EngineOptions::new(dir_a.path()).with_device_name(name_a),
        root.public_key(),
        vec![e0.clone()],
        cert_a,
        key_a,
    )
    .unwrap();
    let eng_b = Engine::start_joined(
        EngineOptions::new(dir_b.path()).with_device_name(name_b),
        root.public_key(),
        vec![e0],
        cert_b,
        key_b,
    )
    .unwrap();
    (dir_a, dir_b, eng_a, eng_b, b_pub)
}

fn pick_free_non_loopback_port_pair() -> u16 {
    // 找一个连续两端口（P/udp + P/tcp + (P+1)/udp）均空闲的端口，模拟 0.0.0.0:P 容器默认端口映射。
    for _ in 0..64 {
        let probe = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).unwrap();
        let port = probe.local_addr().unwrap().port();
        if port >= 65530 {
            continue;
        }
        drop(probe);
        let u1 = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
        let t1 = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
        let u2 = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port + 1));
        if u1.is_ok() && t1.is_ok() && u2.is_ok() {
            return port;
        }
    }
    panic!("unable to find free consecutive ports");
}

#[test]
fn p0_02_queued_send_blocks_same_length_modification_after_restart_and_legacy_without_fingerprint()
{
    let (dir_a, dir_b, eng_a, eng_b, b_key) = make_joined_pair("SrcMac", "DstTablet");
    let b_fp = b_key.fingerprint().short_hex();
    let b_addr = eng_b.local_addr().unwrap();
    let b_save = dir_b.path().join("inbox");

    // 登记 B 为我的离线设备（addr=None）
    eng_a
        .register_my_device(MyDeviceSummary {
            device_hex: b_key.to_hex(),
            device_fingerprint: b_fp.clone(),
            name: "DstTablet".to_string(),
            platform: "linux".to_string(),
            role: DeviceRole::Standard,
            addr: None,
            is_self: false,
            revoked: false,
        })
        .unwrap();

    let src_dir = tempfile::tempdir().unwrap();
    let sample_path = src_dir.path().join("contract.txt");
    std::fs::write(&sample_path, b"version-a").unwrap();

    // 1. 排队发送 version-a（9 字节）
    let queued = eng_a
        .run(
            &CallerContext::cli(),
            "send.queue",
            json!({
                "to": format!("my:{b_fp}"),
                "paths": [sample_path.to_string_lossy()],
            }),
        )
        .unwrap();
    let qid = queued["id"].as_str().unwrap().to_string();
    assert_eq!(queued["status"], "waiting_peer");

    // 2. 关停并释放 A，原路径改写为同长度（9 字节）的 version-b！
    eng_a.shutdown();
    drop(eng_a);
    std::fs::write(&sample_path, b"version-b").unwrap();

    // 3. 重启 A，然后模拟 B 上线并触发重投
    let eng_a2 =
        Engine::start(EngineOptions::new(dir_a.path()).with_device_name("SrcMac")).unwrap();
    eng_a2
        .register_nearby_peer(NearbyPeer {
            device_hex: b_key.to_hex(),
            device_fingerprint: b_fp.clone(),
            addr: b_addr,
            display_name: "DstTablet".to_string(),
            relation: "my_device".to_string(),
            last_seen: 1_750_000_100,
        })
        .unwrap();

    // 等待队列处理完成，确认状态变为 needs_reconfirm 且接收端 0 收件
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut final_status = String::new();
    while Instant::now() < deadline {
        let list = eng_a2
            .run(&CallerContext::cli(), "send.queue.list", json!({}))
            .unwrap();
        if let Some(item) = list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == qid)
        {
            final_status = item["status"].as_str().unwrap_or("").to_string();
            if final_status == "needs_reconfirm" {
                break;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        final_status, "needs_reconfirm",
        "same-length modified file must enter needs_reconfirm instead of sending new content"
    );
    assert!(
        !b_save.join("contract.txt").exists(),
        "receiver must NOT receive unconfirmed version-b"
    );

    // 4. 注入一条模拟旧版（无 file_fingerprints）的文件队列记录，重启后必须自动置为 needs_reconfirm！
    eng_a2.shutdown();
    drop(eng_a2);
    {
        let store = StateStore::open(dir_a.path()).unwrap();
        let mut items = store.list_send_queue().unwrap();
        items.push(PersistedQueuedSend {
            id: "q-legacy-1".to_string(),
            to: format!("my:{b_fp}"),
            peer_key_hex: b_key.to_hex(),
            peer_device: b_fp.clone(),
            relation: "my_device".to_string(),
            status: "waiting_peer".to_string(),
            files: vec!["contract.txt".to_string()],
            host_paths: vec![sample_path.to_string_lossy().into_owned()],
            file_fingerprints: Vec::new(),
            text: None,
            attempts: 0,
            transfer_id: None,
            last_error: None,
            created_at: 1_750_000_000,
            last_attempt_at: None,
        });
        store.save_send_queue(&items).unwrap();
    }
    let eng_a3 =
        Engine::start(EngineOptions::new(dir_a.path()).with_device_name("SrcMac")).unwrap();
    let list3 = eng_a3
        .run(&CallerContext::cli(), "send.queue.list", json!({}))
        .unwrap();
    let legacy = list3["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == "q-legacy-1")
        .expect("legacy queue item present");
    assert_eq!(
        legacy["status"], "needs_reconfirm",
        "legacy queue item without verified fingerprints must require reconfirmation after upgrade"
    );

    // 5. 对照组：源文件不变时正常送达并验证接收端内容一致
    let intact_path = src_dir.path().join("intact.txt");
    std::fs::write(&intact_path, b"exact-v1").unwrap();
    let ok_q = eng_a3
        .run(
            &CallerContext::cli(),
            "send.queue",
            json!({
                "to": format!("my:{b_fp}"),
                "paths": [intact_path.to_string_lossy()],
            }),
        )
        .unwrap();
    let ok_qid = ok_q["id"].as_str().unwrap().to_string();
    eng_a3
        .register_nearby_peer(NearbyPeer {
            device_hex: b_key.to_hex(),
            device_fingerprint: b_fp,
            addr: b_addr,
            display_name: "DstTablet".to_string(),
            relation: "my_device".to_string(),
            last_seen: 1_750_000_200,
        })
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = false;
    while Instant::now() < deadline {
        let list = eng_a3
            .run(&CallerContext::cli(), "send.queue.list", json!({}))
            .unwrap();
        if list["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == ok_qid && i["status"] == "delivered")
        {
            delivered = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(delivered, "unmodified queued file should deliver normally");
    assert_eq!(
        std::fs::read(b_save.join("intact.txt")).unwrap(),
        b"exact-v1"
    );

    eng_a3.shutdown();
    eng_b.shutdown();
}

#[test]
fn p0_02_one_time_share_rejects_modified_source_both_size_change_and_same_length() {
    let dir_sender = tempfile::tempdir().unwrap();
    let dir_recv = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();
    let file_path = src_dir.path().join("doc.txt");
    std::fs::write(&file_path, b"abc").unwrap();

    let sender =
        Engine::start(EngineOptions::new(dir_sender.path()).with_device_name("Sender")).unwrap();
    let receiver =
        Engine::start(EngineOptions::new(dir_recv.path()).with_device_name("Receiver")).unwrap();

    let created = sender
        .run(
            &CallerContext::cli(),
            "share.create",
            json!({ "paths": [file_path.to_string_lossy()] }),
        )
        .unwrap();
    let link = created["link"].as_str().unwrap().to_string();

    let preview = receiver
        .run(
            &CallerContext::cli(),
            "share.preview",
            json!({ "link": link }),
        )
        .unwrap();
    assert_eq!(preview["total_bytes"], 3);
    assert_eq!(preview["entries_count"], 1);

    // 1. 源端改写为 6 字节：取件必须失败，接收目录 0 文件！
    std::fs::write(&file_path, b"abcdef").unwrap();
    let err_larger = receiver
        .run(
            &CallerContext::ui(true),
            "share.accept",
            json!({ "link": link }),
        )
        .unwrap_err();
    assert!(
        err_larger.message.contains("changed") || err_larger.message.contains("mismatch"),
        "unexpected error: {}",
        err_larger.message
    );
    assert!(!dir_recv.path().join("inbox").join("doc.txt").exists());

    // 2. 源端改写为同长度 3 字节但内容不同：同样必须被 BLAKE3 拦截，接收目录 0 文件！
    std::fs::write(&file_path, b"xyz").unwrap();
    let err_same_len = receiver
        .run(
            &CallerContext::ui(true),
            "share.accept",
            json!({ "link": link }),
        )
        .unwrap_err();
    assert!(
        err_same_len.message.contains("changed"),
        "same-length rewrite must be rejected by BLAKE3 fingerprint: {}",
        err_same_len.message
    );
    assert!(!dir_recv.path().join("inbox").join("doc.txt").exists());

    // 3. 恢复确认时的原内容 "abc"：应正常取件成功，且之后无法二次取件！
    std::fs::write(&file_path, b"abc").unwrap();
    let accepted = receiver
        .run(
            &CallerContext::ui(true),
            "share.accept",
            json!({ "link": link }),
        )
        .unwrap();
    assert_eq!(accepted["accepted"], true);
    assert_eq!(
        std::fs::read(dir_recv.path().join("inbox").join("doc.txt")).unwrap(),
        b"abc"
    );

    let second = receiver
        .run(
            &CallerContext::ui(true),
            "share.accept",
            json!({ "link": link }),
        )
        .unwrap_err();
    assert!(
        second.message.contains("used")
            || second.message.contains("invalid")
            || second.message.contains("redeemed")
            || second.message.contains("finalization"),
        "unexpected second redeem error: {}",
        second.message
    );

    sender.shutdown();
    receiver.shutdown();
}

#[test]
fn p0_03_ambiguous_same_name_devices_and_contacts_never_send_queue_or_revoke() {
    let root = IdentityRootKey::generate().unwrap();
    let key_src = DeviceKey::generate().unwrap();
    let key_t1 = DeviceKey::generate().unwrap();
    let key_t2 = DeviceKey::generate().unwrap();
    let now = 1_750_000_000;
    let e0 = PrimaryEpoch::genesis(&root, key_src.public_key(), now).unwrap();

    let dir_src = tempfile::tempdir().unwrap();
    let dir_t1 = tempfile::tempdir().unwrap();
    let dir_t2 = tempfile::tempdir().unwrap();

    let src = Engine::start_joined(
        EngineOptions::new(dir_src.path()).with_device_name("HostMac"),
        root.public_key(),
        vec![e0.clone()],
        DeviceCert::issue_by_root(
            &root,
            e0.primaries[0],
            DeviceRole::Primary,
            "HostMac",
            "macos",
            now,
        )
        .unwrap(),
        key_src,
    )
    .unwrap();
    let t1_pub = key_t1.public_key();
    let t2_pub = key_t2.public_key();
    let t1 = Engine::start_joined(
        EngineOptions::new(dir_t1.path()).with_device_name("Tablet"),
        root.public_key(),
        vec![e0.clone()],
        DeviceCert::issue_by_root(&root, t1_pub, DeviceRole::Standard, "Tablet", "ios", now)
            .unwrap(),
        key_t1,
    )
    .unwrap();
    let t2 = Engine::start_joined(
        EngineOptions::new(dir_t2.path()).with_device_name("Tablet"),
        root.public_key(),
        vec![e0],
        DeviceCert::issue_by_root(
            &root,
            t2_pub,
            DeviceRole::Standard,
            "Tablet",
            "android",
            now,
        )
        .unwrap(),
        key_t2,
    )
    .unwrap();

    let t1_fp = t1_pub.fingerprint().short_hex();
    let t2_fp = t2_pub.fingerprint().short_hex();
    let t1_addr = t1.local_addr().unwrap();
    let t2_addr = t2.local_addr().unwrap();

    // 两台均登记为同名自有设备 "Tablet" 并上线
    for (pub_key, fp, addr) in [(t1_pub, &t1_fp, t1_addr), (t2_pub, &t2_fp, t2_addr)] {
        src.register_my_device(MyDeviceSummary {
            device_hex: pub_key.to_hex(),
            device_fingerprint: fp.clone(),
            name: "Tablet".to_string(),
            platform: "linux".to_string(),
            role: DeviceRole::Standard,
            addr: Some(addr),
            is_self: false,
            revoked: false,
        })
        .unwrap();
        src.register_nearby_peer(NearbyPeer {
            device_hex: pub_key.to_hex(),
            device_fingerprint: fp.clone(),
            addr,
            display_name: "Tablet".to_string(),
            relation: "my_device".to_string(),
            last_seen: now + 10,
        })
        .unwrap();
    }

    let sample_dir = tempfile::tempdir().unwrap();
    let file_path = sample_dir.path().join("secret.txt");
    std::fs::write(&file_path, b"only-for-t2").unwrap();

    // 1. 双在线同名：send.files 与 send.queue 必须全部返回歧义，0 新增队列，两端 0 收件
    for cmd in ["send.files", "send.queue"] {
        let err = src
            .run(
                &CallerContext::cli(),
                cmd,
                json!({
                    "to": "my:Tablet",
                    "paths": [file_path.to_string_lossy()],
                }),
            )
            .unwrap_err();
        assert!(
            err.message.contains("ambiguous"),
            "{cmd} must fail with ambiguous, got: {}",
            err.message
        );
    }
    let q_list = src
        .run(&CallerContext::cli(), "send.queue.list", json!({}))
        .unwrap();
    assert!(q_list["items"].as_array().unwrap().is_empty());
    assert!(!dir_t1.path().join("inbox").join("secret.txt").exists());
    assert!(!dir_t2.path().join("inbox").join("secret.txt").exists());

    // 2. 同名吊销：仅传名字 "Tablet" 必须返回歧义，0 台被吊销！
    let rev_err = src
        .run(
            &CallerContext::ui(true),
            "devices.revoke",
            json!({ "device": "Tablet" }),
        )
        .unwrap_err();
    assert!(
        rev_err.message.contains("ambiguous"),
        "devices.revoke on duplicate name must fail with ambiguous, got: {}",
        rev_err.message
    );
    let devs = src
        .run(&CallerContext::cli(), "devices.list", json!({}))
        .unwrap();
    let revoked_count = devs["devices"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["revoked"] == true)
        .count();
    assert_eq!(revoked_count, 0, "ambiguous revoke must revoke 0 devices");

    // 3. 重启后仍存在两台同名离线设备：send.queue 对 my:Tablet 依旧必须报歧义！
    src.shutdown();
    drop(src);
    let src2 =
        Engine::start(EngineOptions::new(dir_src.path()).with_device_name("HostMac")).unwrap();
    let err_after_restart = src2
        .run(
            &CallerContext::cli(),
            "send.queue",
            json!({
                "to": "my:Tablet",
                "paths": [file_path.to_string_lossy()],
            }),
        )
        .unwrap_err();
    assert!(err_after_restart.message.contains("ambiguous"));

    // 4. 明确指定第二台设备的唯一指纹发送：只有第二台收到，第一台 0 收件
    src2.register_nearby_peer(NearbyPeer {
        device_hex: t2_pub.to_hex(),
        device_fingerprint: t2_fp.clone(),
        addr: t2_addr,
        display_name: "Tablet".to_string(),
        relation: "my_device".to_string(),
        last_seen: now + 20,
    })
    .unwrap();
    let queued_t2 = src2
        .run(
            &CallerContext::cli(),
            "send.queue",
            json!({
                "to": format!("my:{t2_fp}"),
                "paths": [file_path.to_string_lossy()],
            }),
        )
        .unwrap();
    let qid_t2 = queued_t2["id"].as_str().unwrap().to_string();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let ql = src2
            .run(&CallerContext::cli(), "send.queue.list", json!({}))
            .unwrap();
        if ql["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == qid_t2 && i["status"] == "delivered")
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(!dir_t1.path().join("inbox").join("secret.txt").exists());
    assert_eq!(
        std::fs::read(dir_t2.path().join("inbox").join("secret.txt")).unwrap(),
        b"only-for-t2"
    );

    // 5. 指定第一台唯一指纹吊销：只影响第一台，第二台保持未吊销
    let rev_t1 = src2
        .run(
            &CallerContext::ui(true),
            "devices.revoke",
            json!({ "device": t1_fp }),
        )
        .unwrap();
    assert_eq!(rev_t1["revoked"], true);
    let devs_after = src2
        .run(&CallerContext::cli(), "devices.list", json!({}))
        .unwrap();
    let t1_row = devs_after["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device_fingerprint"] == t1_fp)
        .unwrap();
    let t2_row = devs_after["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device_fingerprint"] == t2_fp)
        .unwrap();
    assert_eq!(t1_row["revoked"], true);
    assert_eq!(t2_row["revoked"], false);

    // 6. 同名联系人歧义拦截
    let c1 = DeviceKey::generate().unwrap().public_key();
    let c2 = DeviceKey::generate().unwrap().public_key();
    for c in [c1, c2] {
        src2.add_contact(
            &ContactRecord {
                person: c,
                remark: "张三".to_string(),
                auto_accept: false,
                allow_social_relay: false,
                added_at: now,
            },
            &DiscoverySecret::from_bytes([0x11; 32]),
        )
        .unwrap();
    }
    let contact_ambig = src2
        .run(
            &CallerContext::cli(),
            "send.queue",
            json!({
                "to": "张三",
                "text": "hello",
            }),
        )
        .unwrap_err();
    assert!(
        contact_ambig.message.contains("ambiguous"),
        "duplicate contact remark must fail with ambiguous, got: {}",
        contact_ambig.message
    );

    src2.shutdown();
    t1.shutdown();
    t2.shutdown();
}

#[test]
fn p0_05_share_redemption_state_machine_allows_at_most_one_concurrent_delivery() {
    let dir_s = tempfile::tempdir().unwrap();
    let dir_r1 = tempfile::tempdir().unwrap();
    let dir_r2 = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();
    let path = src_dir.path().join("ticket.bin");
    std::fs::write(&path, vec![0x5Au8; 64 * 1024]).unwrap();

    let sender = Engine::start(EngineOptions::new(dir_s.path()).with_device_name("Host")).unwrap();
    let r1 = Arc::new(
        Engine::start(EngineOptions::new(dir_r1.path()).with_device_name("Recv1")).unwrap(),
    );
    let r2 = Arc::new(
        Engine::start(EngineOptions::new(dir_r2.path()).with_device_name("Recv2")).unwrap(),
    );

    let created = sender
        .run(
            &CallerContext::cli(),
            "share.create",
            json!({ "paths": [path.to_string_lossy()] }),
        )
        .unwrap();
    let share_id = created["id"].as_str().unwrap().to_string();
    let link = created["link"].as_str().unwrap().to_string();

    // 两个接收端并发争抢同一份一次性取件链接
    let l1 = link.clone();
    let l2 = link;
    let r1c = Arc::clone(&r1);
    let r2c = Arc::clone(&r2);
    let h1 = thread::spawn(move || {
        r1c.run(
            &CallerContext::ui(true),
            "share.accept",
            json!({ "link": l1 }),
        )
    });
    let h2 = thread::spawn(move || {
        r2c.run(
            &CallerContext::ui(true),
            "share.accept",
            json!({ "link": l2 }),
        )
    });

    let res1 = h1.join().unwrap();
    let res2 = h2.join().unwrap();
    let ok_count = usize::from(res1.is_ok()) + usize::from(res2.is_ok());
    assert_eq!(
        ok_count, 1,
        "exactly one concurrent receiver must succeed (res1={res1:?}, res2={res2:?})"
    );

    let list = sender
        .run(&CallerContext::cli(), "share.list", json!({}))
        .unwrap();
    let rec = list["shares"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == share_id)
        .unwrap();
    assert_eq!(rec["state"], "redeemed");
    assert_eq!(rec["used"], true);
    assert!(rec["last_delivery_id"].as_str().is_some());

    sender.shutdown();
    r1.shutdown();
    r2.shutdown();
}

#[test]
fn p0_07_relay_default_ports_never_advertise_unspecified_and_fresh_receiver_uses_tcp_fallback() {
    // 1. 不覆盖 UDP 数据端口与 TCP 端口，直接绑定 0.0.0.0:P 验证默认三端口映射与通告地址绝不含 0.0.0.0
    let port = pick_free_non_loopback_port_pair();
    let dir_relay = tempfile::tempdir().unwrap();
    let relay = Engine::start(
        EngineOptions::new(dir_relay.path())
            .with_device_name("DockerRelay")
            .with_bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)),
    )
    .unwrap();

    let st_enabled = relay
        .run(
            &CallerContext::ui(true),
            "relay.enable",
            json!({ "public_addr": format!("203.0.113.10:{port}") }),
        )
        .unwrap();
    assert_eq!(st_enabled["enabled"], true);
    assert_eq!(st_enabled["listen_control_addr"], format!("0.0.0.0:{port}"));
    assert_eq!(
        st_enabled["listen_data_addr"],
        format!("0.0.0.0:{}", port + 1)
    );
    assert_eq!(
        st_enabled["listen_tcp_fallback_addr"],
        format!("0.0.0.0:{port}")
    );
    // 对外通告地址必须替换掉 0.0.0.0，且配置公网地址但未经外部探测时不得谎称 externally_verified / reachable_externally = true！
    assert_eq!(st_enabled["control_addr"], format!("203.0.113.10:{port}"));
    assert_eq!(
        st_enabled["data_addr"],
        format!("203.0.113.10:{}", port + 1)
    );
    assert_eq!(
        st_enabled["tcp_fallback_addr"],
        format!("203.0.113.10:{port}")
    );
    assert_eq!(st_enabled["reachability_state"], "configured_unverified");
    assert_eq!(st_enabled["public_addr_configured"], true);
    assert_eq!(st_enabled["externally_verified"], false);
    assert_eq!(st_enabled["reachable_externally"], false);

    // 确认本机中转站生成的链接绝对不含 0.0.0.0
    let link_val = relay
        .run(
            &CallerContext::cli(),
            "share.create",
            json!({ "text": "relay-addr-check" }),
        )
        .unwrap();
    let link_str = link_val["link"].as_str().unwrap();
    assert!(!link_str.contains("0.0.0.0"));
    relay.shutdown();

    // 2. 全新接收端（无历史中转记录）仅凭一条链接，在 UDP 不可达时经自动携带/推导的 TCP 回退取回文件！
    let root = IdentityRootKey::generate().unwrap();
    let relay_key = DeviceKey::generate().unwrap();
    let sender_key = DeviceKey::generate().unwrap();
    let now = 1_750_000_000;
    let e0 = PrimaryEpoch::genesis(&root, relay_key.public_key(), now).unwrap();

    let dir_r = tempfile::tempdir().unwrap();
    let dir_s = tempfile::tempdir().unwrap();
    let dir_fresh = tempfile::tempdir().unwrap();

    let relay_pub = relay_key.public_key();
    let sender_pub = sender_key.public_key();
    let relay_eng = Engine::start_joined(
        EngineOptions::new(dir_r.path()).with_device_name("HomeRelay"),
        root.public_key(),
        vec![e0.clone()],
        DeviceCert::issue_by_root(
            &root,
            relay_pub,
            DeviceRole::Primary,
            "HomeRelay",
            "linux",
            now,
        )
        .unwrap(),
        relay_key,
    )
    .unwrap();
    let sender_eng = Engine::start_joined(
        EngineOptions::new(dir_s.path()).with_device_name("SenderLaptop"),
        root.public_key(),
        vec![e0],
        DeviceCert::issue_by_root(
            &root,
            sender_pub,
            DeviceRole::Standard,
            "SenderLaptop",
            "macos",
            now,
        )
        .unwrap(),
        sender_key,
    )
    .unwrap();
    // 独立的全新接收端（完全不同的根身份、零已知中转站、零历史记录）
    let fresh_recv =
        Engine::start(EngineOptions::new(dir_fresh.path()).with_device_name("FreshPhone")).unwrap();

    let relay_st = relay_eng
        .run(&CallerContext::ui(true), "relay.enable", json!({}))
        .unwrap();
    let relay_tcp_addr = relay_st["tcp_fallback_addr"]
        .as_str()
        .expect("relay tcp_fallback_addr")
        .to_string();

    // 发送端先经 UDP 控制面登记（并传入真实 TCP 回退地址），然后模拟发送端所在网络只有 TCP 通（再经不可达 UDP 端口走 TCP 登记）
    let blackhole_udp = "127.0.0.1:9";
    let reg = sender_eng
        .run(
            &CallerContext::ui(true),
            "relay.use",
            json!({
                "device": relay_pub.to_hex(),
                "control_addr": blackhole_udp,
                "tcp_fallback_addr": relay_tcp_addr,
            }),
        )
        .unwrap();
    assert_eq!(reg["transport"], "tcp_fallback");

    // 由中转站自身直接向中转站担保（因为 sender_eng 的 UDP 指向黑洞），或通过中转站自身生成带不可达 UDP 控制面 + 真实 TCP 回退端口的链接：
    // 为真实模拟「发送端仅靠中转站、接收端无直连且 UDP 被封」，我们在 relay_eng 上登记发送端的 voucher 并生成链接（无直连地址）
    let sample_dir = tempfile::tempdir().unwrap();
    let payload_file = sample_dir.path().join("via-tcp.txt");
    std::fs::write(&payload_file, b"delivered-over-tcp-fallback").unwrap();

    // 改为用 relay_eng 本机文件创建仅走中转（include_direct_addr=false），再把链接中 relay_control_addr 改成黑洞 UDP、保留 relay_tcp_addr，
    // 证明全新接收端在零已知中转记录且 UDP 全封的情况下仍可经链接完成 TCP 回退取件！
    let created = relay_eng
        .run(
            &CallerContext::cli(),
            "share.create",
            json!({
                "paths": [payload_file.to_string_lossy()],
                "include_direct_addr": false,
            }),
        )
        .unwrap();
    let orig_link = created["link"].as_str().unwrap();

    // 验证链接本身已携带非空 relay_tcp_addr，且不含任何已知中转站的全新接收端在把 control_addr 指向不可达 UDP 后仍能通过 TCP 回退成功取件
    let b64 = orig_link.strip_prefix("https://aa4c.com/s/#").unwrap();
    let mut payload_val: Value = serde_json::from_slice(&decode_b64url(b64)).unwrap();
    assert_eq!(
        payload_val["relay_tcp_addr"].as_str(),
        Some(relay_tcp_addr.as_str())
    );
    payload_val["addrs"] = json!([]);
    payload_val["relay_control_addr"] = json!(blackhole_udp);
    let tcp_only_link = format!(
        "https://aa4c.com/s/#{}",
        encode_b64url(&serde_json::to_vec(&payload_val).unwrap())
    );

    // 确认 relay_eng 也经 TCP 回退登记自身以便响应端桥接就绪
    let self_reg = relay_eng
        .run(
            &CallerContext::ui(true),
            "relay.use",
            json!({
                "device": relay_pub.to_hex(),
                "control_addr": blackhole_udp,
                "tcp_fallback_addr": relay_tcp_addr,
            }),
        )
        .unwrap();
    assert_eq!(self_reg["transport"], "tcp_fallback");

    let accepted = fresh_recv
        .run(
            &CallerContext::ui(true),
            "share.accept",
            json!({ "link": tcp_only_link }),
        )
        .unwrap();
    assert_eq!(accepted["accepted"], true);
    assert_eq!(accepted["connection_tier"], "relayed_tcp");
    assert_eq!(
        std::fs::read(dir_fresh.path().join("inbox").join("via-tcp.txt")).unwrap(),
        b"delivered-over-tcp-fallback"
    );

    fresh_recv.shutdown();
    sender_eng.shutdown();
    relay_eng.shutdown();
}

fn encode_b64url(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
    }
    out
}

fn decode_b64url(input: &str) -> Vec<u8> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b == b'=' {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("bad b64url byte"),
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    let mut i = 0;
    while i < vals.len() {
        let a = vals[i];
        let b = *vals.get(i + 1).unwrap_or(&0);
        out.push((a << 2) | (b >> 4));
        if let Some(&c) = vals.get(i + 2) {
            out.push((b << 4) | (c >> 2));
            if let Some(&d) = vals.get(i + 3) {
                out.push((c << 6) | d);
            }
        }
        i += 4;
    }
    out
}
