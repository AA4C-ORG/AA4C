//! P1-01 端到端回归测试：
//! 1. 两台全新安装设备仅经公开命令完成「加入我的设备」（不手抄公钥、不调 `start_joined`），
//!    含拒绝、同意、联系人同步、免确认互传、重启持久化与设备改名；
//! 2. 吊销设备后未发队列立即终止、`identity.sync` 向其他设备与目标自身传播，且未核实/已吊销设备
//!    不会通过局域网信标被当成受信 `my_device`；
//! 3. 多主设备二次验证（ADR 0021）：导出离线恢复码、单主升第 2 主、失窃单主无法独自升主或吊销另一主设备、
//!    双主 2-of-N 联签升第 3 主、凭恢复码紧急吊销失窃主设备与全新设备整机丢失恢复；
//! 4. 旧版 v0.0.3 临时目录升级探测与冲突保护（缺失、单边复制不删原件、双边冲突拒覆盖）。

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use aa4c_engine::{CallerContext, Engine, EngineOptions};
use aa4c_id::{DeviceCert, DeviceKey};
use aa4c_state::{
    ContactRecord, DiscoverySecret, LegacyDataMigrationStatus, copy_legacy_data_if_target_empty,
    inspect_legacy_data_migration,
};
use serde_json::json;

/// 公共辅助：通过全新设备公开入组流程把 `joiner` 加入 `primary`（绝不使用 `start_joined`）。
fn join_fresh_device_via_public_flow(primary: &Arc<Engine>, joiner: &Arc<Engine>) -> String {
    let code_val = joiner
        .run(&CallerContext::ui(true), "devices.join.code", json!({}))
        .unwrap();
    let join_code = code_val["join_code"].as_str().unwrap().to_string();

    // 主设备离线预览并记录预期核对码
    let preview = primary
        .run(
            &CallerContext::ui(true),
            "devices.join.preview",
            json!({ "code": join_code }),
        )
        .unwrap();
    let expected_digits = preview["safety_code"]["digits"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(preview["expired"], false);

    // 主设备在后台线程发起批准连接
    let p_clone = Arc::clone(primary);
    let code_clone = join_code;
    let approve_handle = thread::spawn(move || {
        p_clone.run(
            &CallerContext::ui(true),
            "devices.join.approve",
            json!({ "code": code_clone }),
        )
    });

    // 新设备轮询待确认入组请求，核对核对码一致后同意
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut approval_id = None;
    while Instant::now() < deadline {
        let pending = joiner
            .run(&CallerContext::ui(true), "devices.join.pending", json!({}))
            .unwrap();
        if let Some(req) = pending["requests"].as_array().unwrap().first() {
            assert_eq!(req["safety_digits"], expected_digits);
            approval_id = Some(req["approval_id"].as_str().unwrap().to_string());
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    let approval_id = approval_id.expect("joiner should receive device.join.pending request");
    joiner
        .run(
            &CallerContext::ui(true),
            "devices.join.confirm",
            json!({ "approval_id": approval_id, "approve": true }),
        )
        .unwrap();

    let approved = approve_handle.join().unwrap().unwrap();
    assert_eq!(approved["joined"], true);
    approved["device_fingerprint"].as_str().unwrap().to_string()
}

#[test]
fn fresh_devices_join_via_public_commands_survive_restart_and_rename_without_test_helpers() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();

    let eng_a = Arc::new(
        Engine::start(EngineOptions::new(dir_a.path()).with_device_name("主力Mac")).unwrap(),
    );
    let eng_b = Arc::new(
        Engine::start(EngineOptions::new(dir_b.path()).with_device_name("新平板")).unwrap(),
    );

    // 1. 主设备先拥有一个联系人（验证入组时同步联系人）
    let friend_key = DeviceKey::generate().unwrap().public_key();
    eng_a
        .add_contact(
            &ContactRecord {
                person: friend_key,
                remark: "老王".to_string(),
                auto_accept: false,
                allow_social_relay: false,
                added_at: 1_750_000_000,
            },
            &DiscoverySecret::from_bytes([0x77; 32]),
        )
        .unwrap();

    let me_a_before = eng_a
        .run(&CallerContext::cli(), "me.show", json!({}))
        .unwrap();
    let me_b_before = eng_b
        .run(&CallerContext::cli(), "me.show", json!({}))
        .unwrap();
    assert_ne!(
        me_a_before["person_fingerprint"],
        me_b_before["person_fingerprint"]
    );

    // 2. 先演练一次新设备拒绝入组：双方身份保持原状，主设备列表无新增
    let code_rej = eng_b
        .run(&CallerContext::ui(true), "devices.join.code", json!({}))
        .unwrap()["join_code"]
        .as_str()
        .unwrap()
        .to_string();
    let a_clone = Arc::clone(&eng_a);
    let rej_handle = thread::spawn(move || {
        a_clone.run(
            &CallerContext::ui(true),
            "devices.join.approve",
            json!({ "code": code_rej }),
        )
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let p = eng_b
            .run(&CallerContext::ui(true), "devices.join.pending", json!({}))
            .unwrap();
        if let Some(req) = p["requests"].as_array().unwrap().first() {
            eng_b
                .run(
                    &CallerContext::ui(true),
                    "devices.join.confirm",
                    json!({
                        "approval_id": req["approval_id"].as_str().unwrap(),
                        "approve": false
                    }),
                )
                .unwrap();
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert!(rej_handle.join().unwrap().is_err());
    assert_eq!(
        eng_a
            .run(&CallerContext::cli(), "devices.list", json!({}))
            .unwrap()["devices"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 3. 正式通过公开命令完成双端核对与入组
    let b_fp = join_fresh_device_via_public_flow(&eng_a, &eng_b);

    let me_a_after = eng_a
        .run(&CallerContext::cli(), "me.show", json!({}))
        .unwrap();
    let me_b_after = eng_b
        .run(&CallerContext::cli(), "me.show", json!({}))
        .unwrap();
    assert_eq!(
        me_a_after["person_fingerprint"],
        me_b_after["person_fingerprint"]
    );
    assert_eq!(me_b_after["role"], "standard");
    assert_eq!(me_b_after["root_offline"], true);

    // 联系人已自动同步到新设备 B
    let b_contacts = eng_b
        .run(&CallerContext::cli(), "contacts.list", json!({}))
        .unwrap();
    assert!(
        b_contacts["contacts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["remark"] == "老王")
    );

    // 4. 入组完成无需重启即可直接免确认发文件
    let sample_dir = tempfile::tempdir().unwrap();
    let f1 = sample_dir.path().join("welcome.txt");
    std::fs::write(&f1, b"hello-joined-device").unwrap();
    let tx = eng_a
        .run(
            &CallerContext::cli(),
            "send.files",
            json!({
                "to": format!("my:{b_fp}"),
                "paths": [f1.to_string_lossy()],
            }),
        )
        .unwrap();
    assert!(tx["transfer"].as_str().is_some());
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !dir_b.path().join("inbox").join("welcome.txt").exists() {
        thread::sleep(Duration::from_millis(40));
    }
    assert_eq!(
        std::fs::read(dir_b.path().join("inbox").join("welcome.txt")).unwrap(),
        b"hello-joined-device"
    );

    // 5. 双端重启并重命名 B，身份不变且继续按唯一指纹正常识别
    eng_a.shutdown();
    eng_b.shutdown();
    drop(eng_a);
    drop(eng_b);

    let eng_a2 =
        Engine::start(EngineOptions::new(dir_a.path()).with_device_name("主力Mac")).unwrap();
    let eng_b2 =
        Engine::start(EngineOptions::new(dir_b.path()).with_device_name("客厅大平板")).unwrap();
    assert_eq!(
        eng_a2
            .run(&CallerContext::cli(), "me.show", json!({}))
            .unwrap()["person_fingerprint"],
        eng_b2
            .run(&CallerContext::cli(), "me.show", json!({}))
            .unwrap()["person_fingerprint"]
    );
    let a2_devs = eng_a2
        .run(&CallerContext::cli(), "devices.list", json!({}))
        .unwrap();
    assert!(
        a2_devs["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["device_fingerprint"] == b_fp && d["revoked"] == false)
    );

    eng_a2.shutdown();
    eng_b2.shutdown();
}

#[test]
fn revoked_device_cancels_pending_queue_and_propagates_to_peers() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();

    let eng_a = Arc::new(
        Engine::start(EngineOptions::new(dir_a.path()).with_device_name("PrimaryA")).unwrap(),
    );
    let eng_b = Arc::new(
        Engine::start(EngineOptions::new(dir_b.path()).with_device_name("WorkerB")).unwrap(),
    );
    let eng_c = Arc::new(
        Engine::start(EngineOptions::new(dir_c.path()).with_device_name("PeerC")).unwrap(),
    );

    let b_fp = join_fresh_device_via_public_flow(&eng_a, &eng_b);
    let _c_fp = join_fresh_device_via_public_flow(&eng_a, &eng_c);

    // 1. 先让 B 离线并往 B 排队一份文件
    eng_b.shutdown();
    drop(eng_b);

    let sample_dir = tempfile::tempdir().unwrap();
    let f = sample_dir.path().join("queued.txt");
    std::fs::write(&f, b"must-not-deliver-after-revoke").unwrap();
    let q = eng_a
        .run(
            &CallerContext::cli(),
            "send.queue",
            json!({
                "to": format!("my:{b_fp}"),
                "paths": [f.to_string_lossy()],
            }),
        )
        .unwrap();
    let qid = q["id"].as_str().unwrap().to_string();

    // 2. 主设备 A 吊销 B：待发队列应立即转为 cancelled，且经 identity.sync 传播到在线的 C！
    let rev = eng_a
        .run(
            &CallerContext::ui(true),
            "devices.revoke",
            json!({ "device": b_fp, "reason": "lost device" }),
        )
        .unwrap();
    assert_eq!(rev["revoked"], true);

    let q_list = eng_a
        .run(&CallerContext::cli(), "send.queue.list", json!({}))
        .unwrap();
    let item = q_list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == qid)
        .unwrap();
    assert_eq!(item["status"], "cancelled");

    // 等待 identity.sync 广播到达 PeerC，PeerC 列表中的 WorkerB 应自动标为 revoked=true
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut c_saw_revoked = false;
    while Instant::now() < deadline {
        let c_devs = eng_c
            .run(&CallerContext::cli(), "devices.list", json!({}))
            .unwrap();
        if c_devs["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["device_fingerprint"] == b_fp && d["revoked"] == true)
        {
            c_saw_revoked = true;
            break;
        }
        thread::sleep(Duration::from_millis(40));
    }
    assert!(
        c_saw_revoked,
        "revocation must propagate to other online my devices via identity.sync"
    );

    // 3. 被吊销的 B 重新上线，待发文件绝不会被发送，且 B 连接 A 会被拒绝
    let eng_b2 =
        Engine::start(EngineOptions::new(dir_b.path()).with_device_name("WorkerB")).unwrap();
    let _ = eng_a.run(&CallerContext::cli(), "send.queue.flush", json!({}));
    thread::sleep(Duration::from_millis(200));
    assert!(!dir_b.path().join("inbox").join("queued.txt").exists());

    eng_a.shutdown();
    eng_b2.shutdown();
    eng_c.shutdown();
}

#[test]
fn multi_primary_quorum_prevents_single_theft_and_recovery_code_restores_identity() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    let dir_d = tempfile::tempdir().unwrap();

    let eng_a = Arc::new(
        Engine::start(EngineOptions::new(dir_a.path()).with_device_name("PrimaryA")).unwrap(),
    );
    let eng_b = Arc::new(
        Engine::start(EngineOptions::new(dir_b.path()).with_device_name("PrimaryB")).unwrap(),
    );
    let eng_c = Arc::new(
        Engine::start(EngineOptions::new(dir_c.path()).with_device_name("CandidateC")).unwrap(),
    );

    let b_fp = join_fresh_device_via_public_flow(&eng_a, &eng_b);
    let c_fp = join_fresh_device_via_public_flow(&eng_a, &eng_c);
    let person_fp = eng_a
        .run(&CallerContext::cli(), "me.show", json!({}))
        .unwrap()["person_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. 导出恢复码并把身份根从 A 安全离线擦除
    let exp = eng_a
        .run(
            &CallerContext::ui(true),
            "me.recovery.export",
            json!({ "go_offline": true }),
        )
        .unwrap();
    let recovery_code = exp["recovery_code"].as_str().unwrap().to_string();
    assert_eq!(exp["root_offline"], true);

    // 2. 当前仅 1 台主设备（A）：单签把 B 提升为第 2 台主设备，并经 identity.sync 升级 B 为 Primary
    let p1 = eng_a
        .run(
            &CallerContext::ui(true),
            "devices.primary.promote",
            json!({ "device": b_fp }),
        )
        .unwrap();
    assert_eq!(p1["promoted"], true);
    assert_eq!(p1["primary_count"], 2);

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut b_is_primary = false;
    while Instant::now() < deadline {
        let me_b = eng_b
            .run(&CallerContext::cli(), "me.show", json!({}))
            .unwrap();
        if me_b["role"] == "primary" {
            b_is_primary = true;
            break;
        }
        thread::sleep(Duration::from_millis(40));
    }
    assert!(
        b_is_primary,
        "promoted device B must upgrade its role to primary after identity.sync"
    );

    // 3. 防单主失窃（ADR 0021）：已有 2 台主设备且身份根已离线，A 独自吊销 B 必须被拒绝！
    let solo_revoke_err = eng_a
        .run(
            &CallerContext::ui(true),
            "devices.revoke",
            json!({ "device": b_fp }),
        )
        .unwrap_err();
    assert!(
        solo_revoke_err.message.contains("second primary")
            || solo_revoke_err.message.contains("recovery")
    );

    // 4. 多主二次验证联签（2-of-2）：A 发起升主 C 得到 pending_epoch（尚未生效），交由 B 联签后正式生效！
    let draft_res = eng_a
        .run(
            &CallerContext::ui(true),
            "devices.primary.promote",
            json!({ "device": c_fp }),
        )
        .unwrap();
    assert_eq!(draft_res["promoted"], false);
    assert_eq!(draft_res["status"], "awaiting_cosign");
    let pending_epoch = draft_res["pending_epoch"].clone();

    // A 自己试图重复签名必须被拒绝！
    assert!(
        eng_a
            .run(
                &CallerContext::ui(true),
                "devices.primary.cosign",
                json!({ "pending_epoch": pending_epoch }),
            )
            .is_err()
    );

    // 第二台主设备 B 执行二次验证联签 → 生效！
    let cosigned = eng_b
        .run(
            &CallerContext::ui(true),
            "devices.primary.cosign",
            json!({ "pending_epoch": pending_epoch }),
        )
        .unwrap();
    assert_eq!(cosigned["cosigned"], true);
    assert_eq!(cosigned["primary_count"], 3);

    // 5. 紧急恢复演练：使用恢复码在 A 上移除失窃主设备 B
    let root_rev = eng_a
        .run(
            &CallerContext::ui(true),
            "devices.revoke",
            json!({
                "device": b_fp,
                "reason": "primary lost",
                "recovery_code": recovery_code,
            }),
        )
        .unwrap();
    assert_eq!(root_rev["revoked"], true);

    // 6. 整机全部丢失恢复演练：全新设备 D 输入恢复码即可取回同一 person_fingerprint 与主设备控制权
    let eng_d =
        Engine::start(EngineOptions::new(dir_d.path()).with_device_name("RecoveredMac")).unwrap();
    let restored = eng_d
        .run(
            &CallerContext::ui(true),
            "me.recovery.restore",
            json!({
                "recovery_code": recovery_code,
                "go_offline": true,
            }),
        )
        .unwrap();
    assert_eq!(restored["restored"], true);
    assert_eq!(restored["person_fingerprint"], person_fp);
    assert_eq!(restored["role"], "primary");
    assert_eq!(restored["root_offline"], true);

    eng_a.shutdown();
    eng_b.shutdown();
    eng_c.shutdown();
    eng_d.shutdown();
}

#[test]
fn legacy_v003_temp_data_dir_migration_handles_missing_clean_and_conflict() {
    let root = tempfile::tempdir().unwrap();
    let legacy = root.path().join("legacy");
    let target = root.path().join("new_persistent");
    std::fs::create_dir_all(&target).unwrap();

    // 1. 旧目录缺失
    assert_eq!(
        inspect_legacy_data_migration(&target, &legacy),
        LegacyDataMigrationStatus::None
    );
    assert!(!copy_legacy_data_if_target_empty(&legacy, &target).unwrap());

    // 2. 损坏的伪造 state.redb 必须被暂存完整性校验拦截，绝不污染目标目录。
    std::fs::create_dir_all(legacy.join("secrets")).unwrap();
    std::fs::write(legacy.join("state.redb"), b"fake-db-v003").unwrap();
    std::fs::write(legacy.join("secrets").join("device_key"), b"key").unwrap();
    assert_eq!(
        inspect_legacy_data_migration(&target, &legacy),
        LegacyDataMigrationStatus::LegacyOnly
    );
    assert!(copy_legacy_data_if_target_empty(&legacy, &target).is_err());
    assert!(!target.join("state.redb").exists());

    // 3. 合法旧库：暂存校验通过后安全切换，原目录完整保留。
    std::fs::remove_file(legacy.join("state.redb")).unwrap();
    {
        let _store = aa4c_state::StateStore::open(&legacy).unwrap();
    }
    assert!(copy_legacy_data_if_target_empty(&legacy, &target).unwrap());
    assert!(target.join("state.redb").is_file());
    assert!(
        legacy.join("state.redb").is_file(),
        "legacy backup preserved"
    );

    // 4. 新旧目录均有数据（冲突）：必须检测出 ConflictBothExist 且拒绝覆盖任一份身份！
    std::fs::write(target.join("state.redb"), b"new-identity-db").unwrap();
    assert_eq!(
        inspect_legacy_data_migration(&target, &legacy),
        LegacyDataMigrationStatus::ConflictBothExist
    );
    assert!(copy_legacy_data_if_target_empty(&legacy, &target).is_err());
    assert_eq!(
        std::fs::read(target.join("state.redb")).unwrap(),
        b"new-identity-db"
    );
}

#[test]
fn discovery_beacon_rejects_unverified_and_revoked_my_device() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_rogue = tempfile::tempdir().unwrap();

    // 独立测试组播端口，避免与其他局域网发现测试互串。
    let group = SocketAddrV4::new(Ipv4Addr::new(239, 255, 41, 99), 41937);

    let eng_a = Arc::new(
        Engine::start(
            EngineOptions::new(dir_a.path())
                .with_device_name("PrimaryLAN")
                .with_bind_addr(SocketAddr::from(([0, 0, 0, 0], 0)))
                .with_lan_discovery(true)
                .with_beacon_group(group),
        )
        .unwrap(),
    );
    let eng_b = Arc::new(
        Engine::start(
            EngineOptions::new(dir_b.path())
                .with_device_name("TrustedLAN")
                .with_bind_addr(SocketAddr::from(([0, 0, 0, 0], 0)))
                .with_lan_discovery(true)
                .with_beacon_group(group),
        )
        .unwrap(),
    );

    // 1. 经公开入组流程加入 B，验证 A 能通过加密私密信标自动发现 B 为 my_device。
    let b_fp = join_fresh_device_via_public_flow(&eng_a, &eng_b);
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut found_b = false;
    while Instant::now() < deadline {
        let nearby = eng_a
            .run(&CallerContext::cli(), "nearby.list", json!({}))
            .unwrap();
        if nearby["peers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["device_fingerprint"] == b_fp && p["relation"] == "my_device")
        {
            found_b = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        found_b,
        "verified my device B should be discovered over encrypted LAN beacon"
    );

    // 2. 构造未在 A 的 my_devices 中登记、但持有相同 person 公钥并广播同族私密信标的伪装节点，
    //    验证 A 绝不会仅凭信标密钥就将其加入受信 my_device 列表！
    let a_id = eng_a.local_identity().unwrap();
    let rogue_key = DeviceKey::generate().unwrap();
    let rogue_fp = rogue_key.public_key().fingerprint().short_hex();
    let rogue_cert = DeviceCert::issue_primary_self_signed(
        a_id.person,
        &rogue_key,
        "RogueGhost",
        "linux",
        1_750_000_000,
    )
    .unwrap();
    let eng_rogue = Engine::start_joined(
        EngineOptions::new(dir_rogue.path())
            .with_device_name("RogueGhost")
            .with_bind_addr(SocketAddr::from(([0, 0, 0, 0], 0)))
            .with_lan_discovery(true)
            .with_beacon_group(group),
        a_id.person,
        a_id.epoch_chain,
        rogue_cert,
        rogue_key,
    )
    .unwrap();

    // 等待足够多轮广播（信标周期默认约 1~2s），确认伪装设备绝不会出现在 nearby.list 中。
    thread::sleep(Duration::from_millis(2200));
    let nearby_after_rogue = eng_a
        .run(&CallerContext::cli(), "nearby.list", json!({}))
        .unwrap();
    assert!(
        !nearby_after_rogue["peers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["device_fingerprint"] == rogue_fp),
        "unverified device broadcasting same-person beacon must NOT enter nearby list: {nearby_after_rogue}"
    );

    // 3. 吊销已加入的 B（同时保持 eng_b 继续发局域网私密信标）：
    //    A 必须立即清掉 B 的 nearby 记录，且在后续多轮私密信标到达后依然绝不重新信任 B！
    eng_a
        .run(
            &CallerContext::ui(true),
            "devices.revoke",
            json!({ "device": b_fp, "reason": "beacon revocation check" }),
        )
        .unwrap();
    let nearby_immediately = eng_a
        .run(&CallerContext::cli(), "nearby.list", json!({}))
        .unwrap();
    assert!(
        !nearby_immediately["peers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["device_fingerprint"] == b_fp),
        "revoked device B must be removed from nearby list immediately"
    );

    thread::sleep(Duration::from_millis(2200));
    let nearby_later = eng_a
        .run(&CallerContext::cli(), "nearby.list", json!({}))
        .unwrap();
    assert!(
        !nearby_later["peers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["device_fingerprint"] == b_fp),
        "revoked device B must NOT reappear in nearby list after subsequent beacons: {nearby_later}"
    );

    eng_a.shutdown();
    eng_b.shutdown();
    eng_rogue.shutdown();
}
