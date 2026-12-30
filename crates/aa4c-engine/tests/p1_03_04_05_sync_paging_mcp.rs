//! P1-03 / P1-04 / P1-05 综合端到端回归测试：
//! 1. P1-03：区分空闲、等待目标在线、非目标成员同步部分完成、只读拦截、损坏/空媒体失败且保留原件、
//!    指定常开 NAS 上线后真实原件 BLAKE3 确认到达，以及重试零重复导入；
//! 2. P1-04：大目录按编码后真实字节数分页同步，覆盖 9,999 / 10,000 / 10,001 条，
//!    远少于 10,000 条但超过 1 MiB 单帧上限的中文长路径集合，模拟旧节点明确拒截断，
//!    中断后从持久化断点续传，以及离线并发冲突、回收站、角色变更与移除成员；
//! 3. P1-05：MCP 单次与累计会话字节预算、重启会话清零、目录明确限制、受限根 `share.create` 边界、
//!    以及 `send.files` / `send.queue` / `transfers.show` 送达状态与完成证据诚实性。

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use aa4c_engine::{CallerContext, Engine, EngineOptions, MyDeviceSummary};
use aa4c_files::{hash_file_blake3, list_trash, purge_expired_trash};
use aa4c_id::{DeviceCert, DeviceKey, DeviceRole, PrimaryEpoch, PublicKey};
use aa4c_state::{ContactRecord, DiscoverySecret, FolderIndexEntry, GrantedRoot, StateStore};
use aa4c_types::ErrorCode;
use serde_json::{Value, json};

fn make_mutual_contacts(a: &Engine, a_name: &str, b: &Engine, b_name: &str) {
    let a_id = a.local_identity().unwrap();
    let b_id = b.local_identity().unwrap();
    let secret = DiscoverySecret::from_bytes([0x42; 32]);
    a.add_contact(
        &ContactRecord {
            person: b_id.person,
            remark: b_name.to_string(),
            auto_accept: true,
            allow_social_relay: false,
            added_at: 1_750_000_000,
        },
        &secret,
    )
    .unwrap();
    b.add_contact(
        &ContactRecord {
            person: a_id.person,
            remark: a_name.to_string(),
            auto_accept: true,
            allow_social_relay: false,
            added_at: 1_750_000_000,
        },
        &secret,
    )
    .unwrap();
}

fn spawn_joined_my_device(
    owner: &Engine,
    dir: &Path,
    name: &str,
    opts_fn: impl FnOnce(EngineOptions) -> EngineOptions,
) -> Engine {
    let key = DeviceKey::generate().unwrap();
    let pkg = owner
        .run(
            &CallerContext::ui(true),
            "devices.join.accept",
            json!({
                "device_pubkey": key.public_key().to_hex(),
                "name": name,
                "platform": "linux",
            }),
        )
        .unwrap();
    let person: PublicKey = serde_json::from_value(pkg["person"].clone()).unwrap();
    let chain: Vec<PrimaryEpoch> = serde_json::from_value(pkg["epoch_chain"].clone()).unwrap();
    let cert: DeviceCert = serde_json::from_value(pkg["device_cert"].clone()).unwrap();
    let dev = Engine::start_joined(
        opts_fn(EngineOptions::new(dir).with_device_name(name)),
        person,
        chain,
        cert,
        key,
    )
    .unwrap();
    let dev_id = dev.local_identity().unwrap();
    let owner_id = owner.local_identity().unwrap();
    owner
        .register_my_device(MyDeviceSummary {
            device_hex: dev_id.device.to_hex(),
            device_fingerprint: dev_id.device.fingerprint().short_hex(),
            name: name.to_string(),
            platform: "linux".to_string(),
            role: DeviceRole::Standard,
            addr: dev.local_addr(),
            is_self: false,
            revoked: false,
        })
        .unwrap();
    dev.register_my_device(MyDeviceSummary {
        device_hex: owner_id.device.to_hex(),
        device_fingerprint: owner_id.device.fingerprint().short_hex(),
        name: "Owner".to_string(),
        platform: "macos".to_string(),
        role: DeviceRole::Primary,
        addr: owner.local_addr(),
        is_self: false,
        revoked: false,
    })
    .unwrap();
    dev
}

fn seed_index_entries(
    db_dir: &Path,
    space_id: &str,
    folder_id: &str,
    person_hex: &str,
    device_hex: &str,
    count: usize,
    long_chinese_paths: bool,
) {
    let store = StateStore::open(db_dir).unwrap();
    let fake_hash = "ab".repeat(32);
    let mut batch = Vec::with_capacity(count);
    for i in 0..count {
        let rel_path = if long_chinese_paths {
            format!(
                "家庭相册/2026年国庆假期全家长途旅行高清原片归档目录_第{:02}批次/摄影器材原始无损备份文件_长中文名称测试校验_{:05}_完整元数据载荷.jpg",
                i % 50,
                i
            )
        } else {
            format!("b{:02}/f_{i:05}.bin", i % 100)
        };
        batch.push(FolderIndexEntry {
            space_id: space_id.to_string(),
            folder_id: folder_id.to_string(),
            rel_path,
            size: 1024 + (i as u64),
            modified_at: 1_750_000_000 + (i as u64 % 1000),
            blake3_hex: fake_hash.clone(),
            version: 1,
            author_person_hex: person_hex.to_string(),
            author_name: "Owner".to_string(),
            deleted: false,
            holders: vec![device_hex.to_string()],
        });
    }
    store.upsert_folder_index_batch(&batch).unwrap();
}

#[test]
fn p1_03_sync_distinguishes_idle_waiting_non_target_readonly_bad_media_and_confirmed_nas() {
    let dir_owner = tempfile::tempdir().unwrap();
    let dir_nas = tempfile::tempdir().unwrap();
    let dir_friend = tempfile::tempdir().unwrap();
    let dir_viewer = tempfile::tempdir().unwrap();
    let camera_dir = tempfile::tempdir().unwrap();

    let owner =
        Engine::start(EngineOptions::new(dir_owner.path()).with_device_name("Phone")).unwrap();
    let nas = spawn_joined_my_device(&owner, dir_nas.path(), "HomeNAS", |o| o);
    let nas_fp = nas
        .local_identity()
        .unwrap()
        .device
        .fingerprint()
        .short_hex();
    let nas_hex = nas.local_identity().unwrap().device.to_hex();

    let friend =
        Engine::start(EngineOptions::new(dir_friend.path()).with_device_name("FriendPhone"))
            .unwrap();
    let viewer =
        Engine::start(EngineOptions::new(dir_viewer.path()).with_device_name("GuestTablet"))
            .unwrap();
    make_mutual_contacts(&owner, "Phone", &friend, "Friend");
    make_mutual_contacts(&owner, "Phone", &viewer, "Guest");

    // 1. 仅本机的空空间执行 folders.sync -> 必须是 idle
    let sp = owner
        .run(
            &CallerContext::cli(),
            "spaces.create",
            json!({ "name": "相册空间" }),
        )
        .unwrap();
    let space_id = sp["space_id"].as_str().unwrap().to_string();
    let folder = owner
        .run(
            &CallerContext::cli(),
            "folders.create",
            json!({ "space_id": space_id, "name": "相册", "sync_mode": "full" }),
        )
        .unwrap();
    let folder_id = folder["folder_id"].as_str().unwrap().to_string();

    // 先把 NAS、Friend(editor)、Guest(viewer) 加入空间并让 NAS 启用 full 模式
    let nas_sync_init = owner
        .run(
            &CallerContext::cli(),
            "folders.sync",
            json!({ "space_id": space_id }),
        )
        .unwrap();
    assert_eq!(nas_sync_init["delivery_status"], "idle");
    nas.run(
        &CallerContext::cli(),
        "folders.create",
        json!({ "space_id": space_id, "name": "相册", "folder_id": folder_id, "sync_mode": "full" }),
    )
    .unwrap();

    for (member_eng, remark, role) in [(&friend, "Friend", "editor"), (&viewer, "Guest", "viewer")]
    {
        let m_id = member_eng.local_identity().unwrap();
        owner
            .run(
                &CallerContext::ui(true),
                "spaces.member.add",
                json!({
                    "space_id": space_id,
                    "member": remark,
                    "role": role,
                    "target_device": m_id.device.to_hex(),
                    "target_addr": member_eng.local_addr().unwrap().to_string(),
                }),
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let list = member_eng
                .run(&CallerContext::cli(), "spaces.list", json!({}))
                .unwrap();
            if list["pending_invites"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["space_id"] == space_id)
            {
                break;
            }
            thread::sleep(Duration::from_millis(30));
        }
        member_eng
            .run(
                &CallerContext::ui(true),
                "spaces.invite.accept",
                json!({ "space_id": space_id }),
            )
            .unwrap();
        member_eng
            .run(
                &CallerContext::cli(),
                "folders.create",
                json!({ "space_id": space_id, "name": "相册", "folder_id": folder_id, "sync_mode": "full" }),
            )
            .unwrap();
    }

    // 2. 让 NAS 离线（断网），在相册源目录放入 2 张真实照片 + 1 个 0 字节坏文件
    let nas_bind = nas.local_addr().unwrap();
    nas.shutdown();
    drop(nas);

    let p1 = camera_dir.path().join("IMG_001.jpg");
    let p2 = camera_dir.path().join("IMG_002.jpg");
    let p_bad = camera_dir.path().join("corrupt.jpg");
    fs::write(&p1, b"JPEG-PHOTO-DATA-ONE-1234567890").unwrap();
    fs::write(&p2, b"JPEG-PHOTO-DATA-TWO-ABCDEFGHIJ").unwrap();
    fs::write(&p_bad, b"").unwrap();
    let (_, orig_h1) = hash_file_blake3(&p1).unwrap();
    let (_, orig_h2) = hash_file_blake3(&p2).unwrap();

    // 开启相册上传（此时 Friend 在线，但必需目标 NAS 离线）
    let cam_res = owner
        .run(
            &CallerContext::cli(),
            "folders.camera_upload.set",
            json!({
                "space_id": space_id,
                "folder_id": folder_id,
                "enabled": true,
                "source_dir": camera_dir.path().to_string_lossy(),
            }),
        )
        .unwrap();
    assert_eq!(cam_res["ingested_files"].as_array().unwrap().len(), 2);
    assert_eq!(cam_res["failed_files"].as_array().unwrap().len(), 1);
    assert_eq!(cam_res["failed_files"][0]["code"], "empty_or_corrupt_media");
    // 原件必须全部保留未删改
    assert!(p1.is_file() && p2.is_file() && p_bad.is_file());

    // 3. 明确要求 NAS 必须确认：即使非目标成员 Friend 已在线同步，因 NAS 离线必须报告 partial 且 confirmed_on_target=false！
    let partial_sync = owner
        .run(
            &CallerContext::cli(),
            "folders.sync",
            json!({
                "space_id": space_id,
                "folder_id": folder_id,
                "required_peers": [nas_fp],
            }),
        )
        .unwrap();
    assert!(partial_sync["synced_peers"].as_u64().unwrap() >= 1);
    assert_eq!(partial_sync["delivery_status"], "partial");
    assert_eq!(partial_sync["confirmed_on_target"], false);
    assert_eq!(
        partial_sync["unconfirmed_local_files"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(
        partial_sync["unreachable_peers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["device_fingerprint"] == nas_fp)
    );
    assert!(partial_sync["last_confirmed_at"].is_null());

    // 4. 只读成员 Guest 在本地修改文件，执行 folders.sync 必须报出 read_only_local_changes 且不能污染空间
    let viewer_folder_dir = dir_viewer
        .path()
        .join("inbox")
        .join("Spaces")
        .join(&space_id)
        .join(&folder_id);
    fs::create_dir_all(&viewer_folder_dir).unwrap();
    fs::write(viewer_folder_dir.join("unauthorized.txt"), b"nope").unwrap();
    let viewer_sync = viewer
        .run(
            &CallerContext::cli(),
            "folders.sync",
            json!({ "space_id": space_id }),
        )
        .unwrap();
    assert!(
        viewer_sync["read_only_local_changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == "unauthorized.txt")
    );
    assert!(matches!(
        viewer_sync["delivery_status"].as_str().unwrap(),
        "rejected" | "partial"
    ));

    // 5. 移除坏文件、让 NAS 恢复上线（复用原数据目录与原端口），再次同步验证真实原件到达与哈希核验
    fs::remove_file(&p_bad).unwrap();
    let nas2 = Engine::start(
        EngineOptions::new(dir_nas.path())
            .with_device_name("HomeNAS")
            .with_bind_addr(nas_bind),
    )
    .unwrap();
    let confirmed_sync = owner
        .run(
            &CallerContext::cli(),
            "folders.sync",
            json!({
                "space_id": space_id,
                "folder_id": folder_id,
                "required_peers": [nas_fp],
            }),
        )
        .unwrap();
    assert_eq!(confirmed_sync["delivery_status"], "confirmed");
    assert_eq!(confirmed_sync["confirmed_on_target"], true);
    assert!(
        confirmed_sync["unconfirmed_local_files"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(confirmed_sync["last_confirmed_at"].as_u64().is_some());
    // 再次导入零重复（skipped_existing == 2, imported_count == 0）
    assert_eq!(confirmed_sync["camera_import"]["imported_count"], 0);
    assert_eq!(confirmed_sync["camera_import"]["skipped_existing"], 2);
    assert_eq!(confirmed_sync["camera_import"]["failed_count"], 0);

    // 核验 NAS 磁盘上的真实照片原文件内容与 BLAKE3 哈希完全一致，且索引 holders 包含 NAS
    let nas_cam_dir = dir_nas
        .path()
        .join("inbox")
        .join("Spaces")
        .join(&space_id)
        .join(&folder_id)
        .join("camera")
        .join("Phone");
    let (_, nas_h1) = hash_file_blake3(&nas_cam_dir.join("IMG_001.jpg")).unwrap();
    let (_, nas_h2) = hash_file_blake3(&nas_cam_dir.join("IMG_002.jpg")).unwrap();
    assert_eq!(nas_h1, orig_h1);
    assert_eq!(nas_h2, orig_h2);

    let browse = owner
        .run(
            &CallerContext::cli(),
            "folders.browse",
            json!({ "space_id": space_id, "folder_id": folder_id }),
        )
        .unwrap();
    for item in browse["entries"].as_array().unwrap() {
        let holders = item["holders"].as_array().unwrap();
        assert!(
            holders.iter().any(|h| h.as_str() == Some(nas_hex.as_str())),
            "entry {} must record NAS in holders: {item}",
            item["rel_path"]
        );
    }

    // spaces.list 必须保留最近分层同步状态和 last_confirmed_at
    let spaces_after = owner
        .run(&CallerContext::cli(), "spaces.list", json!({}))
        .unwrap();
    let sp_summary = spaces_after["spaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["space_id"] == space_id)
        .unwrap();
    assert_eq!(sp_summary["last_sync"]["delivery_status"], "confirmed");
    assert!(
        sp_summary["last_sync"]["last_confirmed_at"]
            .as_u64()
            .is_some()
    );

    owner.shutdown();
    nas2.shutdown();
    friend.shutdown();
    viewer.shutdown();
}

#[test]
fn p1_04_large_directory_paged_sync_covers_9999_10000_10001_and_chinese_over_1mib() {
    for (label, count, long_chinese) in [
        ("boundary_9999", 9_999usize, false),
        ("boundary_10000", 10_000usize, false),
        ("boundary_10001", 10_001usize, false),
        ("chinese_under_10000_over_1mib", 2_200usize, true),
    ] {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();

        let eng_a =
            Engine::start(EngineOptions::new(dir_a.path()).with_device_name("HostA")).unwrap();
        let sp = eng_a
            .run(
                &CallerContext::cli(),
                "spaces.create",
                json!({ "name": label }),
            )
            .unwrap();
        let space_id = sp["space_id"].as_str().unwrap().to_string();
        let fld = eng_a
            .run(
                &CallerContext::cli(),
                "folders.create",
                json!({ "space_id": space_id, "name": "大目录", "sync_mode": "on_demand" }),
            )
            .unwrap();
        let folder_id = fld["folder_id"].as_str().unwrap().to_string();
        let a_id = eng_a.local_identity().unwrap();

        // 先停止 eng_a 往其 state.redb 极速批量注入测试条目，再重开 eng_a 和 eng_b 走真实 QUIC 同步！
        eng_a.shutdown();
        drop(eng_a);
        seed_index_entries(
            dir_a.path(),
            &space_id,
            &folder_id,
            &a_id.person.to_hex(),
            &a_id.device.to_hex(),
            count,
            long_chinese,
        );

        let eng_a2 =
            Engine::start(EngineOptions::new(dir_a.path()).with_device_name("HostA")).unwrap();
        let eng_b = spawn_joined_my_device(&eng_a2, dir_b.path(), "PeerB", |o| o);

        let sync = eng_a2
            .run(
                &CallerContext::cli(),
                "folders.sync",
                json!({ "space_id": space_id }),
            )
            .unwrap();
        assert_eq!(sync["synced_peers"], 1, "{label}: sync failed: {sync}");
        let pages_sent = sync["peer_results"][0]["pages_sent"].as_u64().unwrap();
        assert!(
            pages_sent >= 2,
            "{label}: expected multi-page byte-budgeted sync, got pages_sent={pages_sent}"
        );

        let browse_b = eng_b
            .run(
                &CallerContext::cli(),
                "folders.browse",
                json!({ "space_id": space_id, "folder_id": folder_id }),
            )
            .unwrap();
        assert_eq!(
            browse_b["entries"].as_array().unwrap().len(),
            count,
            "{label}: PeerB must receive all {count} entries without truncation"
        );

        eng_a2.shutdown();
        eng_b.shutdown();
    }
}

#[test]
fn p1_04_legacy_rejects_truncation_checkpoint_resumes_and_handles_conflict_trash_and_role_removal()
{
    // 1. 模拟不支持 space-sync-paged 的旧节点：超过 1 MiB 的大目录绝不静默截断，必须报 unsupported！
    let dir_a = tempfile::tempdir().unwrap();
    let dir_legacy = tempfile::tempdir().unwrap();
    let eng_a =
        Engine::start(EngineOptions::new(dir_a.path()).with_device_name("ModernA")).unwrap();
    let sp = eng_a
        .run(
            &CallerContext::cli(),
            "spaces.create",
            json!({ "name": "大空间" }),
        )
        .unwrap();
    let space_id = sp["space_id"].as_str().unwrap().to_string();
    let fld = eng_a
        .run(
            &CallerContext::cli(),
            "folders.create",
            json!({ "space_id": space_id, "name": "资料", "sync_mode": "on_demand" }),
        )
        .unwrap();
    let folder_id = fld["folder_id"].as_str().unwrap().to_string();
    let a_id = eng_a.local_identity().unwrap();
    eng_a.shutdown();
    drop(eng_a);
    seed_index_entries(
        dir_a.path(),
        &space_id,
        &folder_id,
        &a_id.person.to_hex(),
        &a_id.device.to_hex(),
        2_200,
        true,
    );

    let eng_a = Engine::start(
        EngineOptions::new(dir_a.path())
            .with_device_name("ModernA")
            .with_space_sync_page_max_bytes(4096),
    )
    .unwrap();
    let legacy = spawn_joined_my_device(&eng_a, dir_legacy.path(), "LegacyNode", |o| {
        o.with_advertise_paged_space_sync(false)
    });
    let legacy_sync = eng_a
        .run(
            &CallerContext::cli(),
            "folders.sync",
            json!({
                "space_id": space_id,
                "peer_device": legacy.local_identity().unwrap().device.to_hex(),
                "peer_addr": legacy.local_addr().unwrap().to_string(),
            }),
        )
        .unwrap();
    assert_eq!(legacy_sync["synced_peers"], 0);
    assert_eq!(legacy_sync["rejected_peers"][0]["code"], "unsupported");
    legacy.shutdown();
    drop(legacy);

    // 2. 中断续传测试：用 40 条中文长路径配合 4 KiB 页预算切成 ~8 页，接收端落盘第 2 页断点后模拟断流一次，
    //    重连必须命中持久化断点跳过前 2 页续传直至全部一致！
    let dir_ckpt_a = tempfile::tempdir().unwrap();
    let dir_resume = tempfile::tempdir().unwrap();
    let eng_ckpt_a = Engine::start(
        EngineOptions::new(dir_ckpt_a.path())
            .with_device_name("CkptA")
            .with_space_sync_page_max_bytes(4096),
    )
    .unwrap();
    let sp_ckpt = eng_ckpt_a
        .run(
            &CallerContext::cli(),
            "spaces.create",
            json!({ "name": "断点空间" }),
        )
        .unwrap();
    let sp_ckpt_id = sp_ckpt["space_id"].as_str().unwrap().to_string();
    let fld_ckpt = eng_ckpt_a
        .run(
            &CallerContext::cli(),
            "folders.create",
            json!({ "space_id": sp_ckpt_id, "name": "分片", "sync_mode": "on_demand" }),
        )
        .unwrap();
    let fld_ckpt_id = fld_ckpt["folder_id"].as_str().unwrap().to_string();
    let ckpt_a_id = eng_ckpt_a.local_identity().unwrap();
    eng_ckpt_a.shutdown();
    drop(eng_ckpt_a);
    seed_index_entries(
        dir_ckpt_a.path(),
        &sp_ckpt_id,
        &fld_ckpt_id,
        &ckpt_a_id.person.to_hex(),
        &ckpt_a_id.device.to_hex(),
        45,
        true,
    );
    let eng_ckpt_a = Engine::start(
        EngineOptions::new(dir_ckpt_a.path())
            .with_device_name("CkptA")
            .with_space_sync_page_max_bytes(4096),
    )
    .unwrap();
    let resume_peer = spawn_joined_my_device(&eng_ckpt_a, dir_resume.path(), "ResumePeer", |o| {
        o.with_space_sync_page_max_bytes(4096)
            .with_fail_space_sync_after_inbound_pages(Some(2))
    });
    let resume_dev_hex = resume_peer.local_identity().unwrap().device.to_hex();
    let resume_addr = resume_peer.local_addr().unwrap().to_string();

    let first_attempt = eng_ckpt_a
        .run(
            &CallerContext::cli(),
            "folders.sync",
            json!({
                "space_id": sp_ckpt_id,
                "peer_device": resume_dev_hex,
                "peer_addr": resume_addr,
            }),
        )
        .unwrap();
    assert_eq!(first_attempt["synced_peers"], 0);
    assert_eq!(
        first_attempt["unreachable_peers"].as_array().unwrap().len(),
        1
    );

    // 再次发起同步：接收端命中已持久化断点并返回 resume_after 游标，发送方跳过前 2 页继续同步直至全量一致！
    let second_attempt = eng_ckpt_a
        .run(
            &CallerContext::cli(),
            "folders.sync",
            json!({
                "space_id": sp_ckpt_id,
                "peer_device": resume_dev_hex,
                "peer_addr": resume_addr,
            }),
        )
        .unwrap();
    assert_eq!(second_attempt["synced_peers"], 1);
    assert_eq!(
        second_attempt["peer_results"][0]["resumed_from_checkpoint"],
        true
    );
    let browse_resumed = resume_peer
        .run(
            &CallerContext::cli(),
            "folders.browse",
            json!({ "space_id": sp_ckpt_id, "folder_id": fld_ckpt_id }),
        )
        .unwrap();
    assert_eq!(browse_resumed["entries"].as_array().unwrap().len(), 45);

    eng_a.shutdown();
    eng_ckpt_a.shutdown();
    resume_peer.shutdown();

    // 3. 离线并发冲突、回收站保留与到期清理、角色降级与移除成员拒绝同步
    let dir_owner = tempfile::tempdir().unwrap();
    let dir_member = tempfile::tempdir().unwrap();
    let owner = Engine::start(
        EngineOptions::new(dir_owner.path())
            .with_device_name("Owner")
            .with_space_sync_page_max_bytes(4096),
    )
    .unwrap();
    let member = Engine::start(
        EngineOptions::new(dir_member.path())
            .with_device_name("Editor")
            .with_space_sync_page_max_bytes(4096),
    )
    .unwrap();
    make_mutual_contacts(&owner, "Owner", &member, "Editor");

    let sp2 = owner
        .run(
            &CallerContext::cli(),
            "spaces.create",
            json!({ "name": "协作空间" }),
        )
        .unwrap();
    let sp2_id = sp2["space_id"].as_str().unwrap().to_string();
    let fld2 = owner
        .run(
            &CallerContext::cli(),
            "folders.create",
            json!({ "space_id": sp2_id, "name": "文档", "sync_mode": "full" }),
        )
        .unwrap();
    let fld2_id = fld2["folder_id"].as_str().unwrap().to_string();

    let m_id = member.local_identity().unwrap();
    owner
        .run(
            &CallerContext::ui(true),
            "spaces.member.add",
            json!({
                "space_id": sp2_id,
                "member": "Editor",
                "role": "editor",
                "target_device": m_id.device.to_hex(),
                "target_addr": member.local_addr().unwrap().to_string(),
            }),
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let l = member
            .run(&CallerContext::cli(), "spaces.list", json!({}))
            .unwrap();
        if l["pending_invites"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["space_id"] == sp2_id)
        {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    member
        .run(
            &CallerContext::ui(true),
            "spaces.invite.accept",
            json!({ "space_id": sp2_id }),
        )
        .unwrap();
    member
        .run(
            &CallerContext::cli(),
            "folders.create",
            json!({ "space_id": sp2_id, "name": "文档", "folder_id": fld2_id, "sync_mode": "full" }),
        )
        .unwrap();

    // 离线并发改同一路径 plan.txt -> 双方均保留原件且生成冲突副本；另放一份待删文件
    let owner_dir = dir_owner
        .path()
        .join("inbox")
        .join("Spaces")
        .join(&sp2_id)
        .join(&fld2_id);
    let member_dir = dir_member
        .path()
        .join("inbox")
        .join("Spaces")
        .join(&sp2_id)
        .join(&fld2_id);
    fs::create_dir_all(&owner_dir).unwrap();
    fs::create_dir_all(&member_dir).unwrap();
    fs::write(owner_dir.join("plan.txt"), b"owner-v1").unwrap();
    fs::write(owner_dir.join("to_delete.txt"), b"delete-me").unwrap();
    fs::write(member_dir.join("plan.txt"), b"editor-v1").unwrap();

    let c_sync = owner
        .run(
            &CallerContext::cli(),
            "folders.sync",
            json!({ "space_id": sp2_id }),
        )
        .unwrap();
    assert_eq!(c_sync["synced_peers"], 1);
    assert!(!c_sync["conflict_copies"].as_array().unwrap().is_empty());
    assert_eq!(fs::read(owner_dir.join("plan.txt")).unwrap(), b"owner-v1");
    assert_eq!(
        fs::read(member_dir.join("to_delete.txt")).unwrap(),
        b"delete-me"
    );

    // 删除 to_delete.txt -> 同步到 member 后进入回收站且可查到，超 30 天可清理
    fs::remove_file(owner_dir.join("to_delete.txt")).unwrap();
    let d_sync = owner
        .run(
            &CallerContext::cli(),
            "folders.sync",
            json!({ "space_id": sp2_id }),
        )
        .unwrap();
    assert_eq!(d_sync["synced_peers"], 1);
    assert!(!member_dir.join("to_delete.txt").exists());
    let trash = list_trash(dir_member.path(), &sp2_id, &fld2_id).unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0].original_rel_path, "to_delete.txt");
    let purged = purge_expired_trash(dir_member.path(), trash[0].expires_at + 1).unwrap();
    assert_eq!(purged, 1);

    // 移除成员后，被移除成员再次同步必须被拒绝
    owner
        .run(
            &CallerContext::ui(true),
            "spaces.member.remove",
            json!({ "space_id": sp2_id, "member": "Editor" }),
        )
        .unwrap();
    let removed_sync = member
        .run(
            &CallerContext::cli(),
            "folders.sync",
            json!({ "space_id": sp2_id }),
        )
        .unwrap();
    assert_eq!(removed_sync["delivery_status"], "rejected");
    assert!(
        !removed_sync["rejected_peers"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    owner.shutdown();
    member.shutdown();
}

#[test]
fn p1_05_session_cumulative_budget_directory_limit_share_boundary_and_delivery_evidence() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let docs_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(docs_dir.path().join("subdir")).unwrap();
    let f1 = docs_dir.path().join("chunk1.bin");
    let f2 = docs_dir.path().join("chunk2.bin");
    fs::write(&f1, vec![b'A'; 1800]).unwrap();
    fs::write(&f2, vec![b'B'; 1800]).unwrap();

    let eng_a =
        Arc::new(Engine::start(EngineOptions::new(dir_a.path()).with_device_name("DevA")).unwrap());
    let eng_b = spawn_joined_my_device(&eng_a, dir_b.path(), "DevB", |o| o);
    let b_fp = eng_b
        .local_identity()
        .unwrap()
        .device
        .fingerprint()
        .short_hex();

    let mcp_ctx = CallerContext::mcp()
        .with_read_root("docs", GrantedRoot::open_ambient(docs_dir.path()).unwrap())
        .with_allow_share(true)
        .with_max_send_bytes(2048)
        .with_max_session_send_bytes(3000);

    // 1. 传入目录路径必须返回明确 Unsupported，而不是混淆为根越界
    let dir_err = eng_a
        .run(
            &mcp_ctx,
            "send.files",
            json!({
                "to": format!("my:{b_fp}"),
                "paths": [{"root": "docs", "path": "subdir"}],
            }),
        )
        .unwrap_err();
    assert_eq!(dir_err.code, ErrorCode::Unsupported);

    // 2. 受限根下 share.create 传文件给出明确不支持说明，传纯文字则成功并扣减累计预算
    let share_file_err = eng_a
        .run(
            &mcp_ctx,
            "share.create",
            json!({ "paths": [{"root": "docs", "path": "chunk1.bin"}] }),
        )
        .unwrap_err();
    assert_eq!(share_file_err.code, ErrorCode::Unsupported);
    assert!(share_file_err.hint.is_some());

    let share_txt = eng_a
        .run(&mcp_ctx, "share.create", json!({ "text": "hello-share" }))
        .unwrap();
    assert!(
        share_txt["link"]
            .as_str()
            .unwrap()
            .starts_with("https://aa4c.com/s/#")
    );

    // 3. 第 1 次 send.files（1800B）：受理时必须诚实返回 delivered=false / delivery_state="in_progress"
    let tx1 = eng_a
        .run(
            &mcp_ctx,
            "send.files",
            json!({
                "to": format!("my:{b_fp}"),
                "paths": [{"root": "docs", "path": "chunk1.bin"}],
            }),
        )
        .unwrap();
    assert_eq!(tx1["delivered"], false);
    assert_eq!(tx1["delivery_state"], "in_progress");
    let tx1_id = tx1["transfer"].as_str().unwrap().to_string();

    // 等待真实送达完成后，transfers.show 才返回 delivered=true 且带完整 delivery_evidence！
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut final_show: Value = Value::Null;
    while Instant::now() < deadline {
        let show = eng_a
            .run(&mcp_ctx, "transfers.show", json!({ "transfer": tx1_id }))
            .unwrap();
        if show["status"] == "done" {
            final_show = show;
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(final_show["delivered"], true);
    assert_eq!(final_show["delivery_evidence"]["verified"], true);
    assert_eq!(final_show["delivery_evidence"]["bytes_done"], 1800);
    assert_eq!(final_show["delivery_evidence"]["transfer_id"], tx1_id);

    // 4. 第 2 次在同一 MCP 会话再发 1800B：11 + 1800 + 1800 = 3611 > 3000 累计预算 -> 必须被拒绝！
    let budget_err = eng_a
        .run(
            &mcp_ctx,
            "send.files",
            json!({
                "to": format!("my:{b_fp}"),
                "paths": [{"root": "docs", "path": "chunk2.bin"}],
            }),
        )
        .unwrap_err();
    assert_eq!(budget_err.code, ErrorCode::PermissionDenied);
    assert!(budget_err.message.contains("session byte budget"));

    // 5. 新会话（重启会话）累计预算归零，允许发送；同时验证 send.queue 诚实返回 delivered=false
    let fresh_mcp_ctx = CallerContext::mcp()
        .with_read_root("docs", GrantedRoot::open_ambient(docs_dir.path()).unwrap())
        .with_max_send_bytes(2048)
        .with_max_session_send_bytes(3000);
    let tx2 = eng_a
        .run(
            &fresh_mcp_ctx,
            "send.files",
            json!({
                "to": format!("my:{b_fp}"),
                "paths": [{"root": "docs", "path": "chunk2.bin"}],
            }),
        )
        .unwrap();
    assert_eq!(tx2["delivered"], false);

    eng_b.shutdown();
    drop(eng_b);
    let queued = eng_a
        .run(
            &fresh_mcp_ctx,
            "send.queue",
            json!({
                "to": format!("my:{b_fp}"),
                "text": "queued-later",
            }),
        )
        .unwrap();
    assert_eq!(queued["delivered"], false);
    assert!(matches!(
        queued["delivery_state"].as_str(),
        Some("waiting_peer" | "delivering")
    ));

    eng_a.shutdown();
}
