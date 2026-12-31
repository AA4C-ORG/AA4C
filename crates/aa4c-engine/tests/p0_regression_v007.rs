#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! v0.0.7 深度复核全部 4 项 P0 自动化回归测试（3.1 / 3.2 / 3.3 / 3.4）：
//! - 3.1a：历史默认路径（aa4c-home / aa4c-desktop-home / aa4c-data）在建库前独立只读探测、防静默建新身份守卫与暂存校验迁移；
//! - 3.1b：设备入组与恢复码恢复落盘失败时的分阶段原子回滚（内存、磁盘、根私钥与重启一致性）及可重试恢复；
//! - 3.2：一次性发送链接存储层单事务条件预留、核销写盘失败及预留崩溃重启后隔离为 DeliveredPendingFinalize 杜绝二次兑现；
//! - 3.3：三独立引擎（独立发送机 + 独立中转站 + 全新陌生接收机）在发送机仅 TCP 可用时经 TLS/TCP 登记担保并端到端兑现分享与邀请；
//! - 3.4：文件在队列发送进行中被改写（SourceChanged）同步将队列更新为 needs_reconfirm 并持久化，且不覆盖已 cancelled 终态。

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use aa4c_engine::{CallerContext, Engine, EngineOptions, MyDeviceSummary};
use aa4c_id::{DeviceCert, DeviceKey, DeviceRole, IdentityRootKey, PrimaryEpoch};
use aa4c_state::{
    LegacyDataMigrationStatus, ShareRedemptionState, StateStore,
    inspect_legacy_data_migration_report, migrate_legacy_data_staged,
};
use aa4c_types::ErrorCode;
use serde_json::{Value, json};
use tempfile::tempdir;

fn unused_udp_addr() -> String {
    // 绑定本地 UDP 端口但不启动 QUIC 监听，模拟 UDP 不可达/超时或被防火墙丢弃场景。
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    sock.local_addr().unwrap().to_string()
}

fn wait_for_queue_status(
    engine: &Engine,
    queue_id: &str,
    wanted: &[&str],
    timeout: Duration,
) -> Value {
    let deadline = Instant::now() + timeout;
    loop {
        let list = engine
            .run(&CallerContext::test(), "send.queue.list", json!({}))
            .unwrap();
        if let Some(items) = list["items"].as_array()
            && let Some(item) = items.iter().find(|i| i["id"].as_str() == Some(queue_id))
            && let Some(st) = item["status"].as_str()
            && wanted.contains(&st)
        {
            return item.clone();
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for queue {queue_id} to reach {wanted:?}; latest={list}"
        );
        thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn p0_3_1_legacy_candidates_guard_before_db_creation_and_staged_migration() {
    let root = tempdir().unwrap();
    let old_cli = root.path().join("aa4c-home");
    let old_desktop = root.path().join("aa4c-desktop-home");
    let new_default = root.path().join("default-data");

    // 1. 模拟早期版本 CLI 默认目录 `aa4c-home` 留下真实身份和收件文件。
    let old_eng =
        Engine::start(EngineOptions::new(&old_cli).with_device_name("旧CLI设备")).unwrap();
    let old_me = old_eng
        .run(&CallerContext::test(), "me.show", json!({}))
        .unwrap();
    let old_person_fp = old_me["person_fingerprint"].as_str().unwrap().to_string();
    let old_device_fp = old_me["device_fingerprint"].as_str().unwrap().to_string();
    fs::write(
        old_cli.join("inbox").join("sample.txt"),
        b"legacy-inbox-data",
    )
    .unwrap();
    drop(old_eng);

    let candidates = vec![old_cli.clone(), old_desktop.clone()];

    // 2. 启动前只读探测应识别唯一旧目录 `aa4c-home` 为 LegacyOnly，且不建库。
    let report = inspect_legacy_data_migration_report(&new_default, &candidates);
    assert_eq!(report.status, LegacyDataMigrationStatus::LegacyOnly);
    assert_eq!(report.candidates.len(), 1);
    assert_eq!(report.candidates[0].path, old_cli);
    assert_eq!(report.candidates[0].inbox_entries, 1);
    assert!(!new_default.exists());

    // 3. 开启建库前守卫后直接启动新默认目录：必须拒绝静默建新身份，且绝不创建 state.redb！
    let err = Engine::start(
        EngineOptions::new(&new_default)
            .with_legacy_migration_guard(true)
            .with_legacy_candidate_dirs(candidates.clone()),
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::NeedsHuman);
    assert!(
        !new_default.join("state.redb").exists(),
        "guard must reject BEFORE creating state.redb"
    );

    // 4. 若两个历史默认目录同时存在（aa4c-home + aa4c-desktop-home），探测报告 MultipleLegacyCandidates 并同样拒绝静默建库。
    let old_desk_eng =
        Engine::start(EngineOptions::new(&old_desktop).with_device_name("旧桌面")).unwrap();
    drop(old_desk_eng);
    let multi_report = inspect_legacy_data_migration_report(&new_default, &candidates);
    assert_eq!(
        multi_report.status,
        LegacyDataMigrationStatus::MultipleLegacyCandidates
    );
    assert_eq!(multi_report.candidates.len(), 2);
    let err_multi = Engine::start(
        EngineOptions::new(&new_default)
            .with_legacy_migration_guard(true)
            .with_legacy_candidate_dirs(candidates.clone()),
    )
    .unwrap_err();
    assert_eq!(err_multi.code, ErrorCode::NeedsHuman);
    assert!(!new_default.join("state.redb").exists());

    // 5. 若旧目录仍有活跃常驻进程在运行（IPC 活跃），暂存迁移必须拒绝防止热拷贝损坏数据库。
    let running_old = Engine::start(EngineOptions::new(&old_cli).with_ipc(true)).unwrap();
    assert!(migrate_legacy_data_staged(&old_cli, &new_default, true).is_err());
    drop(running_old);

    // 6. 停止旧进程后执行暂存校验迁移（含收件目录）：新目录身份指纹与旧库完全一致，原目录完整保留。
    let outcome = migrate_legacy_data_staged(&old_cli, &new_default, true).unwrap();
    assert_eq!(
        outcome.person_fingerprint.as_deref(),
        Some(old_person_fp.as_str())
    );
    assert_eq!(
        outcome.device_fingerprint.as_deref(),
        Some(old_device_fp.as_str())
    );
    assert_eq!(outcome.copied_inbox_files, 1);
    assert!(
        old_cli.join("state.redb").is_file(),
        "source must be preserved"
    );
    assert_eq!(
        fs::read(new_default.join("inbox").join("sample.txt")).unwrap(),
        b"legacy-inbox-data"
    );

    // 7. 重复执行迁移必须拒绝覆盖已有新库。
    assert!(migrate_legacy_data_staged(&old_cli, &new_default, false).is_err());

    // 8. 迁移后正常启动新目录（即使开着守卫），身份指纹完全继承原旧库。
    let migrated_eng = Engine::start(
        EngineOptions::new(&new_default)
            .with_legacy_migration_guard(true)
            .with_legacy_candidate_dirs(candidates),
    )
    .unwrap();
    let migrated_me = migrated_eng
        .run(&CallerContext::test(), "me.show", json!({}))
        .unwrap();
    assert_eq!(migrated_me["person_fingerprint"], old_person_fp);
    assert_eq!(migrated_me["device_fingerprint"], old_device_fp);
    migrated_eng.shutdown();
}

#[test]
fn p0_3_1_device_join_and_recovery_commit_failure_rolls_back_cleanly() {
    let primary_dir = tempdir().unwrap();
    let new_dir = tempdir().unwrap();
    let ui = CallerContext::ui(true);

    // A. 设备入组时注入落盘事务失败：内存、磁盘、根私钥和重启后的身份必须全部保持原样，且可重试成功。
    let primary =
        Engine::start(EngineOptions::new(primary_dir.path()).with_device_name("主设备")).unwrap();
    let primary_person_fp = primary.run(&ui, "me.show", json!({})).unwrap()["person_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();

    let new_dev = Engine::start(
        EngineOptions::new(new_dir.path())
            .with_device_name("新笔记本")
            .with_fail_next_identity_commit(true),
    )
    .unwrap();
    let orig_me = new_dev.run(&ui, "me.show", json!({})).unwrap();
    let orig_person_fp = orig_me["person_fingerprint"].as_str().unwrap().to_string();
    let orig_device_fp = orig_me["device_fingerprint"].as_str().unwrap().to_string();
    assert_ne!(orig_person_fp, primary_person_fp);

    let code_res = new_dev.run(&ui, "devices.join.code", json!({})).unwrap();
    let join_code = code_res["join_code"].as_str().unwrap().to_string();

    let approve_handle = thread::spawn(move || {
        let res = primary.run(&ui, "devices.join.approve", json!({ "code": join_code }));
        (primary, res)
    });

    // 等新设备收到入组请求并点击同意（本次落盘将触发注入失败）。
    let deadline = Instant::now() + Duration::from_secs(5);
    let approval_id = loop {
        let pending = new_dev
            .run(&CallerContext::ui(true), "devices.join.pending", json!({}))
            .unwrap();
        if let Some(first) = pending["requests"].as_array().and_then(|a| a.first()) {
            break first["approval_id"].as_str().unwrap().to_string();
        }
        assert!(
            Instant::now() < deadline,
            "new device never received join offer"
        );
        thread::sleep(Duration::from_millis(20));
    };
    let _ = new_dev.run(
        &CallerContext::ui(true),
        "devices.join.confirm",
        json!({ "approval_id": approval_id, "approve": true }),
    );
    let (primary, approve_res) = approve_handle.join().unwrap();
    assert!(
        approve_res.is_err(),
        "join approve must fail when new device fails to persist identity"
    );

    // 验证落盘失败后新设备的内存身份、根私钥和重启后的磁盘身份均 100% 保留原身份！
    let after_fail_me = new_dev
        .run(&CallerContext::ui(true), "me.show", json!({}))
        .unwrap();
    assert_eq!(after_fail_me["person_fingerprint"], orig_person_fp);
    assert_eq!(after_fail_me["device_fingerprint"], orig_device_fp);
    assert!(
        new_dir
            .path()
            .join("secrets")
            .join("identity_root.key")
            .is_file(),
        "original identity root secret must NOT be deleted before DB commit succeeds"
    );
    drop(new_dev);

    let reopened = Engine::start(EngineOptions::new(new_dir.path())).unwrap();
    let reopened_me = reopened
        .run(&CallerContext::ui(true), "me.show", json!({}))
        .unwrap();
    assert_eq!(reopened_me["person_fingerprint"], orig_person_fp);
    assert_eq!(reopened_me["device_fingerprint"], orig_device_fp);

    // 失败恢复后再次发起正常入组应顺利完成。
    let retry_code = reopened
        .run(&CallerContext::ui(true), "devices.join.code", json!({}))
        .unwrap()["join_code"]
        .as_str()
        .unwrap()
        .to_string();
    let approve_handle2 = thread::spawn(move || {
        let res = primary.run(
            &CallerContext::ui(true),
            "devices.join.approve",
            json!({ "code": retry_code }),
        );
        (primary, res)
    });
    let deadline2 = Instant::now() + Duration::from_secs(5);
    let approval_id2 = loop {
        let pending = reopened
            .run(&CallerContext::ui(true), "devices.join.pending", json!({}))
            .unwrap();
        if let Some(first) = pending["requests"].as_array().and_then(|a| a.first()) {
            break first["approval_id"].as_str().unwrap().to_string();
        }
        assert!(Instant::now() < deadline2);
        thread::sleep(Duration::from_millis(20));
    };
    reopened
        .run(
            &CallerContext::ui(true),
            "devices.join.confirm",
            json!({ "approval_id": approval_id2, "approve": true }),
        )
        .unwrap();
    let (primary, approve_res2) = approve_handle2.join().unwrap();
    assert!(
        approve_res2.is_ok(),
        "retry join after failed commit should succeed: {approve_res2:?}"
    );

    // B. 离线恢复码恢复时注入落盘失败：旧根私钥与原身份完整回滚，重启不变，重试成功。
    let exported = primary
        .run(
            &CallerContext::ui(true),
            "me.recovery.export",
            json!({ "go_offline": false }),
        )
        .unwrap();
    let recovery_code = exported["recovery_code"].as_str().unwrap().to_string();

    let restore_dir = tempdir().unwrap();
    let restore_eng = Engine::start(
        EngineOptions::new(restore_dir.path())
            .with_device_name("恢复目标机")
            .with_fail_next_identity_commit(true),
    )
    .unwrap();
    let before_restore_me = restore_eng
        .run(&CallerContext::ui(true), "me.show", json!({}))
        .unwrap();
    let before_root_bytes =
        fs::read(restore_dir.path().join("secrets").join("identity_root.key")).unwrap();

    let restore_err = restore_eng
        .run(
            &CallerContext::ui(true),
            "me.recovery.restore",
            json!({ "recovery_code": recovery_code, "go_offline": false }),
        )
        .unwrap_err();
    assert_eq!(restore_err.code, ErrorCode::Io);

    let after_restore_err_me = restore_eng
        .run(&CallerContext::ui(true), "me.show", json!({}))
        .unwrap();
    assert_eq!(
        after_restore_err_me["person_fingerprint"],
        before_restore_me["person_fingerprint"]
    );
    assert_eq!(
        fs::read(restore_dir.path().join("secrets").join("identity_root.key")).unwrap(),
        before_root_bytes,
        "previous root secret must be restored verbatim on commit failure"
    );

    // 紧接着重试恢复（钩子已消费）应彻底成功。
    let ok_restore = restore_eng
        .run(
            &CallerContext::ui(true),
            "me.recovery.restore",
            json!({ "recovery_code": recovery_code, "go_offline": true }),
        )
        .unwrap();
    assert_eq!(ok_restore["person_fingerprint"], primary_person_fp);
    assert_eq!(ok_restore["root_offline"], true);

    restore_eng.shutdown();
    reopened.shutdown();
    primary.shutdown();
}

#[test]
fn p0_3_2_share_finalize_failure_and_reserved_crash_quarantined_across_restart() {
    let sender_dir = tempdir().unwrap();
    let recv_dir = tempdir().unwrap();
    let src_dir = tempdir().unwrap();
    let ui = CallerContext::ui(true);

    let sample_file = src_dir.path().join("secret-report.txt");
    fs::write(&sample_file, b"one-time-only-payload-2026").unwrap();

    // 1. 注入终态核销落盘失败：首次取件交付成功后，内存锁定 + 磁盘停在 Reserved。
    let sender = Engine::start(
        EngineOptions::new(sender_dir.path())
            .with_device_name("发件机")
            .with_fail_next_share_finalize(true),
    )
    .unwrap();
    let receiver =
        Engine::start(EngineOptions::new(recv_dir.path()).with_device_name("取件机")).unwrap();

    let created = sender
        .run(
            &ui,
            "share.create",
            json!({ "paths": [sample_file.to_string_lossy()] }),
        )
        .unwrap();
    let link = created["link"].as_str().unwrap().to_string();
    let share_id = created["id"].as_str().unwrap().to_string();

    // 首次兑现成功。
    let first = receiver
        .run(&ui, "share.accept", json!({ "link": link }))
        .unwrap();
    assert_eq!(first["files"].as_array().unwrap().len(), 1);

    // 未重启时第二次兑现被拒。
    assert!(
        receiver
            .run(&ui, "share.accept", json!({ "link": link }))
            .is_err()
    );

    // 2. 重启发件机（内存集合丢失）：启动恢复必须把磁盘 Reserved 隔离为 DeliveredPendingFinalize，
    // 第三次取件依然被坚决拒绝！
    drop(sender);
    let sender_restarted = Engine::start(EngineOptions::new(sender_dir.path())).unwrap();
    let listed = sender_restarted.run(&ui, "share.list", json!({})).unwrap();
    let rec = listed["shares"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"].as_str() == Some(share_id.as_str()))
        .unwrap();
    assert_eq!(rec["state"], "delivered_pending_finalize");
    assert_eq!(rec["used"], true);

    assert!(
        receiver
            .run(&ui, "share.accept", json!({ "link": link }))
            .is_err(),
        "restarted sender MUST NOT allow re-redemption of quarantined Reserved share"
    );

    // 3. 验证纯存储层模拟「预留成功后直接崩溃重启」也会被启动扫描隔离为 DeliveredPendingFinalize。
    let created2 = sender_restarted
        .run(
            &ui,
            "share.create",
            json!({ "text": "crash-after-reserve" }),
        )
        .unwrap();
    let share2_id = created2["id"].as_str().unwrap().to_string();
    let link2 = created2["link"].as_str().unwrap().to_string();
    drop(sender_restarted);

    {
        let store = StateStore::open(sender_dir.path()).unwrap();
        let mut shares = store.list_shares().unwrap();
        for s in &mut shares {
            if s.id == share2_id {
                s.state = ShareRedemptionState::Reserved;
                s.last_delivery_id = Some("tx-crashed-99".to_string());
            }
        }
        store.save_shares(&shares).unwrap();
    }

    let sender_after_crash = Engine::start(EngineOptions::new(sender_dir.path())).unwrap();
    let listed2 = sender_after_crash
        .run(&ui, "share.list", json!({}))
        .unwrap();
    let rec2 = listed2["shares"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"].as_str() == Some(share2_id.as_str()))
        .unwrap();
    assert_eq!(rec2["state"], "delivered_pending_finalize");
    assert!(
        receiver
            .run(&ui, "share.accept", json!({ "link": link2 }))
            .is_err(),
        "crashed Reserved share must stay quarantined after restart"
    );

    sender_after_crash.shutdown();
    receiver.shutdown();
}

#[test]
fn p0_3_3_independent_sender_tcp_only_relay_voucher_share_and_invite() {
    let relay_dir = tempdir().unwrap();
    let sender_dir = tempdir().unwrap();
    let receiver_dir = tempdir().unwrap();
    let src_dir = tempdir().unwrap();
    let ui = CallerContext::ui(true);

    // 1. 独立中转站 R 与独立发送机 A 为同一人的两台不同设备（各自独立引擎、独立数据目录）。
    let now = 1_760_000_000u64;
    let root = IdentityRootKey::generate().unwrap();
    let relay_key = DeviceKey::generate().unwrap();
    let sender_key = DeviceKey::generate().unwrap();
    let e0 = PrimaryEpoch::genesis(&root, relay_key.public_key(), now).unwrap();

    let relay_cert = DeviceCert::issue_by_root(
        &root,
        relay_key.public_key(),
        DeviceRole::Primary,
        "独立中转站",
        "linux",
        now,
    )
    .unwrap();
    let relay = Engine::start_joined(
        EngineOptions::new(relay_dir.path()).with_device_name("独立中转站"),
        root.public_key(),
        vec![e0.clone()],
        relay_cert,
        relay_key,
    )
    .unwrap();
    let relay_status = relay.run(&ui, "relay.enable", json!({})).unwrap();
    let relay_tcp_addr = relay_status["tcp_fallback_addr"]
        .as_str()
        .unwrap()
        .to_string();
    let relay_id = relay.local_identity().unwrap();

    let sender_cert = DeviceCert::issue_by_root(
        &root,
        sender_key.public_key(),
        DeviceRole::Standard,
        "独立发送机",
        "macos",
        now,
    )
    .unwrap();
    let sender = Engine::start_joined(
        EngineOptions::new(sender_dir.path()).with_device_name("独立发送机"),
        root.public_key(),
        vec![e0],
        sender_cert,
        sender_key,
    )
    .unwrap();

    // 故意给发送机一个不可达的假 UDP 控制地址，强迫发送机仅能通过 TCP 回退连接独立中转站 R！
    let dead_udp_ctrl = unused_udp_addr();
    let use_res = sender
        .run(
            &ui,
            "relay.use",
            json!({
                "device": relay_id.device.to_hex(),
                "control_addr": dead_udp_ctrl,
                "tcp_fallback_addr": relay_tcp_addr,
            }),
        )
        .unwrap();
    assert_eq!(use_res["transport"], "tcp_fallback");

    // 3. 独立发送机 A 关闭直连地址（include_direct_addr=false），创建一次性分享：
    // 必须经 TLS/TCP 回退向独立中转站登记担保，且返回 has_relay_voucher=true, voucher_transport="tcp_fallback"。
    let payload_file = src_dir.path().join("tcp-relayed.bin");
    let expected_bytes = b"independent-sender-tcp-only-voucher-works!".to_vec();
    fs::write(&payload_file, &expected_bytes).unwrap();

    let share = sender
        .run(
            &ui,
            "share.create",
            json!({
                "paths": [payload_file.to_string_lossy()],
                "include_direct_addr": false
            }),
        )
        .unwrap();
    assert_eq!(share["has_relay_voucher"], true);
    assert_eq!(share["voucher_transport"], "tcp_fallback");
    let share_link = share["link"].as_str().unwrap().to_string();

    // 4. 全新陌生接收机 B（与 R/A 不同身份）原样兑现链接：UDP 死端口自动回退 TLS/TCP，完整收下文件！
    let receiver =
        Engine::start(EngineOptions::new(receiver_dir.path()).with_device_name("陌生接收机"))
            .unwrap();
    let accepted = receiver
        .run(&ui, "share.accept", json!({ "link": share_link }))
        .unwrap();
    assert_eq!(accepted["files"].as_array().unwrap().len(), 1);
    assert_eq!(accepted["connection_tier"], "relayed_tcp");
    assert_eq!(
        fs::read(receiver_dir.path().join("inbox").join("tcp-relayed.bin")).unwrap(),
        expected_bytes
    );

    // 5. 同样的三独立引擎仅 TCP 条件验证联系人邀请链接生成与双端确认。
    let inv = sender
        .run(
            &ui,
            "contacts.invite.create",
            json!({ "include_direct_addr": false }),
        )
        .unwrap();
    assert_eq!(inv["has_relay_voucher"], true);
    assert_eq!(inv["voucher_transport"], "tcp_fallback");
    let inv_link = inv["link"].as_str().unwrap().to_string();

    let inv_accept_handle = thread::spawn(move || {
        let res = receiver.run(
            &CallerContext::ui(true),
            "contacts.invite.accept",
            json!({ "link": inv_link, "remark": "独立发件人" }),
        );
        (receiver, res)
    });

    let deadline = Instant::now() + Duration::from_secs(6);
    let approval_id = loop {
        let pending = sender
            .run(&ui, "contacts.invite.pending", json!({}))
            .unwrap();
        if let Some(first) = pending["requests"].as_array().and_then(|a| a.first()) {
            break first["approval_id"].as_str().unwrap().to_string();
        }
        assert!(
            Instant::now() < deadline,
            "sender did not receive tcp-relayed invite"
        );
        thread::sleep(Duration::from_millis(25));
    };
    sender
        .run(
            &ui,
            "contacts.invite.approve",
            json!({ "approval_id": approval_id, "approve": true, "remark": "远方接收方" }),
        )
        .unwrap();
    let (receiver, inv_accept_res) = inv_accept_handle.join().unwrap();
    assert!(
        inv_accept_res.is_ok(),
        "tcp-only relayed invite accept should succeed: {inv_accept_res:?}"
    );

    // 6. 验证：无直连且未接入任何中转站时，include_direct_addr=false 必须返回 Unreachable，绝不发死链接。
    let isolated_dir = tempdir().unwrap();
    let isolated = Engine::start(EngineOptions::new(isolated_dir.path())).unwrap();
    let dead_share_err = isolated
        .run(
            &ui,
            "share.create",
            json!({ "text": "unreachable", "include_direct_addr": false }),
        )
        .unwrap_err();
    assert_eq!(dead_share_err.code, ErrorCode::Unreachable);
    let dead_join_err = isolated
        .run(
            &ui,
            "devices.join.code",
            json!({ "include_direct_addr": false }),
        )
        .unwrap_err();
    assert_eq!(dead_join_err.code, ErrorCode::Unreachable);

    isolated.shutdown();
    receiver.shutdown();
    sender.shutdown();
    relay.shutdown();
}

#[test]
fn p0_3_4_source_changed_mid_transfer_updates_queue_to_needs_reconfirm_and_respects_cancel() {
    let sender_dir = tempdir().unwrap();
    let peer_dir = tempdir().unwrap();
    let src_dir = tempdir().unwrap();
    let ui = CallerContext::ui(true);

    let now = 1_760_000_100u64;
    let root = IdentityRootKey::generate().unwrap();
    let sender_key = DeviceKey::generate().unwrap();
    let peer_key = DeviceKey::generate().unwrap();
    let peer_pub = peer_key.public_key();
    let e0 = PrimaryEpoch::genesis(&root, sender_key.public_key(), now).unwrap();

    let sender_cert = DeviceCert::issue_by_root(
        &root,
        sender_key.public_key(),
        DeviceRole::Primary,
        "发送机",
        "macos",
        now,
    )
    .unwrap();
    let sender = Engine::start_joined(
        EngineOptions::new(sender_dir.path()).with_device_name("发送机"),
        root.public_key(),
        vec![e0.clone()],
        sender_cert,
        sender_key,
    )
    .unwrap();

    let peer_cert = DeviceCert::issue_by_root(
        &root,
        peer_pub,
        DeviceRole::Standard,
        "接收机",
        "linux",
        now,
    )
    .unwrap();
    let peer_online = Engine::start_joined(
        EngineOptions::new(peer_dir.path()).with_device_name("接收机"),
        root.public_key(),
        vec![e0],
        peer_cert,
        peer_key,
    )
    .unwrap();
    let peer_addr = peer_online.local_addr().unwrap();

    // 在发送机登记接收机并先关闭接收机，确保队列先挂起再触发发送。
    let peer_summary = |addr: Option<SocketAddr>| MyDeviceSummary {
        device_hex: peer_pub.to_hex(),
        device_fingerprint: peer_pub.fingerprint().short_hex(),
        name: "接收机".to_string(),
        platform: "linux".to_string(),
        role: DeviceRole::Standard,
        addr,
        is_self: false,
        revoked: false,
    };
    sender.register_my_device(peer_summary(None)).unwrap();
    drop(peer_online);

    // 构造 8 MiB 测试文件。
    let big_file = src_dir.path().join("report-8m.bin");
    let mut data = vec![0x41u8; 8 * 1024 * 1024];
    fs::write(&big_file, &data).unwrap();

    let queued = sender
        .run(
            &ui,
            "send.queue",
            json!({
                "to": format!("my:{}", peer_pub.to_hex()),
                "paths": [big_file.to_string_lossy()]
            }),
        )
        .unwrap();
    let queue_id = queued["id"].as_str().unwrap().to_string();

    // 从已持久化的目录重启接收机（复用同一设备私钥并绑定同一地址），随后立刻改写源文件尾部（保持相同 8 MiB 长度）。
    let peer_restarted = Engine::start(
        EngineOptions::new(peer_dir.path())
            .with_device_name("接收机")
            .with_bind_addr(peer_addr),
    )
    .unwrap();
    sender
        .register_my_device(peer_summary(Some(peer_addr)))
        .unwrap();

    // 触发 flush 并在同一窗口改写文件尾部 8 KiB（长度不变）。
    let _ = sender.run(&ui, "send.queue.flush", json!({}));
    for byte in data.iter_mut().rev().take(8192) {
        *byte = 0x5A;
    }
    fs::write(&big_file, &data).unwrap();

    let final_item = wait_for_queue_status(
        &sender,
        &queue_id,
        &["needs_reconfirm", "delivered"],
        Duration::from_secs(10),
    );
    // 如果在极端快速的回环上恰巧在写盘前完成了第一次读取，则追加一次明确传输前改写复核；
    // 若在传输窗口内命中 SourceChanged，队列必须同步为 needs_reconfirm 而绝不停在 delivering。
    assert_ne!(final_item["status"], "delivering");
    if final_item["status"] == "needs_reconfirm" {
        assert!(
            !peer_dir.path().join("inbox").join("report-8m.bin").exists(),
            "modified file must not appear as complete file on peer"
        );
        // 重启发送机后，队列仍保持 needs_reconfirm，不会自动重发。
        drop(sender);
        let sender_reopened = Engine::start(EngineOptions::new(sender_dir.path())).unwrap();
        let persisted = wait_for_queue_status(
            &sender_reopened,
            &queue_id,
            &["needs_reconfirm"],
            Duration::from_secs(3),
        );
        assert_eq!(persisted["status"], "needs_reconfirm");

        // 用户显式取消旧任务后状态变为 cancelled，且不得被后续刷新覆写。
        sender_reopened
            .run(&ui, "send.queue.cancel", json!({ "queue_id": queue_id }))
            .unwrap();
        let cancelled = wait_for_queue_status(
            &sender_reopened,
            &queue_id,
            &["cancelled"],
            Duration::from_secs(2),
        );
        assert_eq!(cancelled["status"], "cancelled");
        drop(sender_reopened);
    } else {
        // 即使极速回环完成了首次交付，也验证第二份任务在预检/发送中改写与 cancel 终态保护。
        let f2 = src_dir.path().join("report-v2.bin");
        fs::write(&f2, b"original-content-123456").unwrap();
        drop(peer_restarted);
        sender.register_my_device(peer_summary(None)).unwrap();
        let q2 = sender
            .run(
                &ui,
                "send.queue",
                json!({
                    "to": format!("my:{}", peer_pub.to_hex()),
                    "paths": [f2.to_string_lossy()]
                }),
            )
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        fs::write(&f2, b"tampered-content-123456").unwrap();
        let _ = sender.run(&ui, "send.queue.flush", json!({}));
        let st2 = wait_for_queue_status(&sender, &q2, &["needs_reconfirm"], Duration::from_secs(3));
        assert_eq!(st2["status"], "needs_reconfirm");
        sender
            .run(&ui, "send.queue.cancel", json!({ "queue_id": q2 }))
            .unwrap();
        let st2_cancel =
            wait_for_queue_status(&sender, &q2, &["cancelled"], Duration::from_secs(2));
        assert_eq!(st2_cancel["status"], "cancelled");
        drop(sender);
        return;
    }

    peer_restarted.shutdown();
}
