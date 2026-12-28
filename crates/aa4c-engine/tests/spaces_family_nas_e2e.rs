//! S14 端到端验收测试：「一家三口 + 常开 NAS」完整场景。
//!
//! 覆盖：
//! - 单所有者空间成员签名链（普通设备 NAS 无权建空间/改成员，MCP 无权调 trust 级成员变更）；
//! - 在线推送空间邀请 + 人确认加入；
//! - `devices.run` 远程管理常开 NAS（设为完整副本 `full`，并验证越权 `local_path` 被拒）；
//! - 两部手机开启相册自动上传，照片汇入常开 NAS 完整副本；
//! - 妈妈（`on_demand` 按需模式）浏览全部索引并从常开 NAS 按需 `folders.fetch` 取回照片；
//! - `viewer` 只读成员本地修改被拦截绝不上传；
//! - 并发离线修改同一文件保留两份（「trip（爸爸的版本）.txt」）；
//! - 删除同步移入「AA4C 回收站」保留 30 天；
//! - 移除成员后立即拒绝其继续同步或拉取新文件。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use aa4c_engine::{CallerContext, Engine, EngineOptions, MyDeviceSummary};
use aa4c_id::{DeviceCert, DeviceKey, DeviceRole, PrimaryEpoch, PublicKey};
use aa4c_state::{ContactRecord, DiscoverySecret};
use aa4c_types::ErrorCode;
use serde_json::json;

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

fn add_mutual_contact(a: &Engine, remark_b: &str, b: &Engine, remark_a: &str, secret_byte: u8) {
    let id_a = a.local_identity().unwrap();
    let id_b = b.local_identity().unwrap();
    let secret = DiscoverySecret::from_bytes([secret_byte; 32]);
    a.add_contact(
        &ContactRecord {
            person: id_b.person,
            remark: remark_b.to_string(),
            auto_accept: false,
            allow_social_relay: false,
            added_at: 100,
        },
        &secret,
    )
    .unwrap();
    b.add_contact(
        &ContactRecord {
            person: id_a.person,
            remark: remark_a.to_string(),
            auto_accept: false,
            allow_social_relay: false,
            added_at: 100,
        },
        &secret,
    )
    .unwrap();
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
        thread::sleep(Duration::from_millis(25));
    }
    panic!("condition not satisfied within {timeout:?}");
}

#[test]
fn family_of_three_and_always_on_nas_space_sync_end_to_end() {
    let me_dir = tempfile::tempdir().unwrap();
    let nas_dir = tempfile::tempdir().unwrap();
    let dad_dir = tempfile::tempdir().unwrap();
    let mom_dir = tempfile::tempdir().unwrap();
    let my_dcim = tempfile::tempdir().unwrap();
    let dad_dcim = tempfile::tempdir().unwrap();

    // 1. 启动四台设备：我的手机（主设备）、家里常开 NAS（我的普通设备）、爸爸的手机、妈妈的手机。
    let me = Engine::start(EngineOptions::new(me_dir.path()).with_device_name("我的手机")).unwrap();
    let (nas, nas_key) = join_standard_device(&me, nas_dir.path(), "Home-NAS");
    let dad = Engine::start(EngineOptions::new(dad_dir.path()).with_device_name("爸爸")).unwrap();
    let mom = Engine::start(EngineOptions::new(mom_dir.path()).with_device_name("妈妈")).unwrap();

    let me_id = me.local_identity().unwrap();
    let nas_addr = nas.local_addr().unwrap();
    let me_addr = me.local_addr().unwrap();
    let dad_id = dad.local_identity().unwrap();
    let dad_addr = dad.local_addr().unwrap();
    let mom_id = mom.local_identity().unwrap();
    let mom_addr = mom.local_addr().unwrap();

    // 注册「我的设备」双向地址，使我的手机与 NAS 直接互联且支持 devices.run 远程管理。
    me.register_my_device(MyDeviceSummary {
        device_hex: nas_key.to_hex(),
        device_fingerprint: nas_key.fingerprint().short_hex(),
        name: "Home-NAS".to_string(),
        platform: "linux".to_string(),
        role: DeviceRole::Standard,
        addr: Some(nas_addr),
        is_self: false,
        revoked: false,
    })
    .unwrap();
    nas.register_my_device(MyDeviceSummary {
        device_hex: me_id.device.to_hex(),
        device_fingerprint: me_id.device.fingerprint().short_hex(),
        name: "我的手机".to_string(),
        platform: "macos".to_string(),
        role: DeviceRole::Primary,
        addr: Some(me_addr),
        is_self: false,
        revoked: false,
    })
    .unwrap();

    // 我与爸爸、妈妈互为联系人（注意：爸爸与妈妈彼此不是联系人，验证同空间成员亦可同步！）。
    add_mutual_contact(&me, "爸爸", &dad, "我", 0x31);
    add_mutual_contact(&me, "妈妈", &mom, "我", 0x32);

    // 2. ADR 0021 安全边界：普通设备（NAS）无权直接创建空间。
    let nas_create_err = nas
        .run(
            &CallerContext::ui(true),
            "spaces.create",
            json!({ "name": "非法空间" }),
        )
        .unwrap_err();
    assert_eq!(nas_create_err.code, ErrorCode::PermissionDenied);

    // 我在主设备上创建「我们家」空间。
    let created = me
        .run(
            &CallerContext::ui(true),
            "spaces.create",
            json!({ "name": "我们家" }),
        )
        .unwrap();
    let space_id = created["space_id"].as_str().unwrap().to_string();
    assert_eq!(created["my_role"], json!("owner"));

    // 3. MCP 默认上下文不能调用 `spaces.member.add`（trust 级，ADR 0011）。
    let mcp_err = me
        .run(
            &CallerContext::mcp(),
            "spaces.member.add",
            json!({ "space_id": space_id, "member": "爸爸", "role": "editor" }),
        )
        .unwrap_err();
    assert_eq!(mcp_err.code, ErrorCode::PermissionDenied);

    // 我在界面上邀请爸爸（editor）和妈妈（viewer），在线推送空间邀请。
    let add_dad = me
        .run(
            &CallerContext::ui(true),
            "spaces.member.add",
            json!({
                "space_id": space_id,
                "member": "爸爸",
                "role": "editor",
                "target_device": dad_id.device.to_hex(),
                "target_addr": dad_addr.to_string(),
            }),
        )
        .unwrap();
    assert_eq!(add_dad["delivered_online"], json!(true));

    let add_mom = me
        .run(
            &CallerContext::ui(true),
            "spaces.member.add",
            json!({
                "space_id": space_id,
                "member": "妈妈",
                "role": "viewer",
                "target_device": mom_id.device.to_hex(),
                "target_addr": mom_addr.to_string(),
            }),
        )
        .unwrap();
    assert_eq!(add_mom["delivered_online"], json!(true));

    // 爸爸和妈妈在各自设备上看到待确认邀请并人工接受（trust 级）。
    wait_until(Duration::from_secs(3), || {
        let l = dad
            .run(&CallerContext::ui(true), "spaces.list", json!({}))
            .unwrap();
        l["pending_invites"].as_array().unwrap().len() == 1
    });
    dad.run(
        &CallerContext::ui(true),
        "spaces.invite.accept",
        json!({ "space_id": space_id }),
    )
    .unwrap();
    wait_until(Duration::from_secs(3), || {
        let l = mom
            .run(&CallerContext::ui(true), "spaces.list", json!({}))
            .unwrap();
        l["pending_invites"].as_array().unwrap().len() == 1
    });
    mom.run(
        &CallerContext::ui(true),
        "spaces.invite.accept",
        json!({ "space_id": space_id }),
    )
    .unwrap();

    // 4. 我创建「全家相册」共享文件夹（本机 full），同步给常开 NAS，再用 `devices.run` 远程把 NAS 设为 full 完整副本！
    let fld = me
        .run(
            &CallerContext::ui(true),
            "folders.create",
            json!({
                "space_id": space_id,
                "name": "全家相册",
                "sync_mode": "full",
            }),
        )
        .unwrap();
    let folder_id = fld["folder_id"].as_str().unwrap().to_string();
    let my_folder_dir = PathBuf::from(fld["local_path"].as_str().unwrap());

    // 先同步把空间与文件夹定义推到家里常开 NAS。
    let sync_to_nas = me
        .run(
            &CallerContext::cli(),
            "folders.sync",
            json!({
                "space_id": space_id,
                "peer_device": nas_key.to_hex(),
                "peer_addr": nas_addr.to_string(),
            }),
        )
        .unwrap();
    assert_eq!(sync_to_nas["synced_peers"], json!(1));

    // 远程管理 NAS：验证跨设备调用试图指定越权绝对路径被沙箱拒绝！
    let evil_remote = me.run(
        &CallerContext::cli(),
        "devices.run",
        json!({
            "device": "my:Home-NAS",
            "command": "folders.create",
            "params": {
                "space_id": space_id,
                "folder_id": folder_id,
                "name": "全家相册",
                "sync_mode": "full",
                "local_path": "/tmp/aa4c-illegal-escape",
            }
        }),
    );
    assert!(evil_remote.is_err());

    // 合法远程管理 NAS：省略 local_path（落受管目录），把 NAS 上的「全家相册」切为 full 完整副本。
    let nas_remote_cfg = me
        .run(
            &CallerContext::cli(),
            "devices.run",
            json!({
                "device": "my:Home-NAS",
                "command": "folders.create",
                "params": {
                    "space_id": space_id,
                    "folder_id": folder_id,
                    "name": "全家相册",
                    "sync_mode": "full",
                }
            }),
        )
        .unwrap();
    assert_eq!(nas_remote_cfg["result"]["sync_mode"], json!("full"));
    let nas_folder_dir = PathBuf::from(nas_remote_cfg["result"]["local_path"].as_str().unwrap());

    // 让爸爸和妈妈同步拿到「全家相册」定义（爸爸也设为 full，妈妈保持 on_demand 按需模式）。
    dad.run(
        &CallerContext::cli(),
        "folders.sync",
        json!({
            "space_id": space_id,
            "peer_device": me_id.device.to_hex(),
            "peer_addr": me_addr.to_string(),
        }),
    )
    .unwrap();
    let dad_cfg = dad
        .run(
            &CallerContext::ui(true),
            "folders.create",
            json!({
                "space_id": space_id,
                "folder_id": folder_id,
                "name": "全家相册",
                "sync_mode": "full",
            }),
        )
        .unwrap();
    let dad_folder_dir = PathBuf::from(dad_cfg["local_path"].as_str().unwrap());

    mom.run(
        &CallerContext::cli(),
        "folders.sync",
        json!({
            "space_id": space_id,
            "peer_device": me_id.device.to_hex(),
            "peer_addr": me_addr.to_string(),
        }),
    )
    .unwrap();

    // 5. 两部手机开启相册自动上传：我拍一张 + 爸爸拍一张，全部汇入家里常开 NAS！
    let my_photo = b"MY_FAMILY_PHOTO_2026_001";
    let dad_photo = b"DAD_BEACH_PHOTO_2026_002";
    fs::write(my_dcim.path().join("IMG_ME_01.jpg"), my_photo).unwrap();
    fs::write(dad_dcim.path().join("IMG_DAD_02.jpg"), dad_photo).unwrap();

    me.run(
        &CallerContext::ui(true),
        "folders.camera_upload.set",
        json!({
            "space_id": space_id,
            "folder_id": folder_id,
            "enabled": true,
            "source_dir": my_dcim.path().to_string_lossy(),
        }),
    )
    .unwrap();
    dad.run(
        &CallerContext::ui(true),
        "folders.camera_upload.set",
        json!({
            "space_id": space_id,
            "folder_id": folder_id,
            "enabled": true,
            "source_dir": dad_dcim.path().to_string_lossy(),
        }),
    )
    .unwrap();

    // 爸爸和我的手机分别与常开 NAS 同步（注意 NAS 完整存下全部照片）。
    me.run(
        &CallerContext::cli(),
        "folders.sync",
        json!({
            "space_id": space_id,
            "peer_device": nas_key.to_hex(),
            "peer_addr": nas_addr.to_string(),
        }),
    )
    .unwrap();
    dad.run(
        &CallerContext::cli(),
        "folders.sync",
        json!({
            "space_id": space_id,
            "peer_device": nas_key.to_hex(),
            "peer_addr": nas_addr.to_string(),
        }),
    )
    .unwrap();

    assert_eq!(
        fs::read(nas_folder_dir.join("camera/我的手机/IMG_ME_01.jpg")).unwrap(),
        my_photo
    );
    assert_eq!(
        fs::read(nas_folder_dir.join("camera/爸爸/IMG_DAD_02.jpg")).unwrap(),
        dad_photo
    );

    // 6. 妈妈（on_demand 按需模式）只连家里常开 NAS 同步元数据，就能浏览两张照片并按需取回爸爸拍的照片！
    mom.run(
        &CallerContext::cli(),
        "folders.sync",
        json!({
            "space_id": space_id,
            "peer_device": nas_key.to_hex(),
            "peer_addr": nas_addr.to_string(),
        }),
    )
    .unwrap();
    let mom_browse = mom
        .run(
            &CallerContext::ui(true),
            "folders.browse",
            json!({ "space_id": space_id, "folder_id": folder_id }),
        )
        .unwrap();
    let entries = mom_browse["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    // on_demand 模式下尚未下载，local_present 为 false。
    assert!(entries.iter().all(|e| e["local_present"] == json!(false)));

    let fetched = mom
        .run(
            &CallerContext::ui(true),
            "folders.fetch",
            json!({
                "space_id": space_id,
                "folder_id": folder_id,
                "rel_path": "camera/爸爸/IMG_DAD_02.jpg",
                "preferred_device": nas_key.to_hex(),
            }),
        )
        .unwrap();
    let mom_fetched_path = PathBuf::from(fetched["local_path"].as_str().unwrap());
    assert_eq!(fs::read(&mom_fetched_path).unwrap(), dad_photo);

    // 7. 只读保护：妈妈目前是 viewer，本地写入非法文件并同步绝不上传，且收到明确只读提示。
    let mom_folder_dir = PathBuf::from(mom_browse["local_path"].as_str().unwrap());
    fs::write(
        mom_folder_dir.join("mom_readonly_note.txt"),
        b"should-not-upload",
    )
    .unwrap();
    let mom_sync = mom
        .run(
            &CallerContext::ui(true),
            "folders.sync",
            json!({
                "space_id": space_id,
                "peer_device": nas_key.to_hex(),
                "peer_addr": nas_addr.to_string(),
            }),
        )
        .unwrap();
    assert_eq!(
        mom_sync["read_only_local_changes"],
        json!(["mom_readonly_note.txt"])
    );
    assert!(mom_sync["read_only_notice"].as_str().is_some());
    assert!(!nas_folder_dir.join("mom_readonly_note.txt").exists());

    // 8. 并发冲突保留两份：我和爸爸离线各自新建/修改 `trip.txt`（同 version=1 不同内容）。
    fs::write(my_folder_dir.join("trip.txt"), b"my-itinerary-v1").unwrap();
    fs::write(dad_folder_dir.join("trip.txt"), b"dad-itinerary-v1").unwrap();
    // 各自本地先扫描落索引，再互相直连同步。
    dad.run(
        &CallerContext::cli(),
        "folders.sync",
        json!({ "space_id": space_id }),
    )
    .unwrap();
    let conflict_sync = me
        .run(
            &CallerContext::cli(),
            "folders.sync",
            json!({
                "space_id": space_id,
                "peer_device": dad_id.device.to_hex(),
                "peer_addr": dad_addr.to_string(),
            }),
        )
        .unwrap();
    assert_eq!(
        conflict_sync["conflict_copies"],
        json!(["trip（爸爸的版本）.txt"])
    );
    // 本机原文件完好，同时多出爸爸的冲突副本！
    assert_eq!(
        fs::read(my_folder_dir.join("trip.txt")).unwrap(),
        b"my-itinerary-v1"
    );
    assert_eq!(
        fs::read(my_folder_dir.join("trip（爸爸的版本）.txt")).unwrap(),
        b"dad-itinerary-v1"
    );

    // 9. 删除同步进「AA4C 回收站」保留 30 天：爸爸先同步拿到我的照片，再删除它，我的设备把原文件移入回收站！
    me.run(
        &CallerContext::cli(),
        "folders.sync",
        json!({
            "space_id": space_id,
            "peer_device": dad_id.device.to_hex(),
            "peer_addr": dad_addr.to_string(),
        }),
    )
    .unwrap();
    assert!(
        dad_folder_dir
            .join("camera/我的手机/IMG_ME_01.jpg")
            .is_file()
    );
    fs::remove_file(dad_folder_dir.join("camera/我的手机/IMG_ME_01.jpg")).unwrap();
    // 爸爸扫描生成删除墓碑（version=2, deleted=true）并同步给我。
    dad.run(
        &CallerContext::cli(),
        "folders.sync",
        json!({
            "space_id": space_id,
            "peer_device": me_id.device.to_hex(),
            "peer_addr": me_addr.to_string(),
        }),
    )
    .unwrap();
    assert!(!my_folder_dir.join("camera/我的手机/IMG_ME_01.jpg").exists());
    let my_browse_after_del = me
        .run(
            &CallerContext::ui(true),
            "folders.browse",
            json!({ "space_id": space_id, "folder_id": folder_id }),
        )
        .unwrap();
    let trash = my_browse_after_del["trash"].as_array().unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0]["rel_path"], json!("camera/我的手机/IMG_ME_01.jpg"));
    let trash_file = PathBuf::from(trash[0]["trash_path"].as_str().unwrap());
    assert_eq!(fs::read(&trash_file).unwrap(), my_photo);

    // 10. 移除成员后不再同步给他：我移除爸爸并推新版成员链给常开 NAS，爸爸再同步 NAS 必须被拒绝！
    me.run(
        &CallerContext::ui(true),
        "spaces.member.remove",
        json!({ "space_id": space_id, "member": "爸爸" }),
    )
    .unwrap();
    me.run(
        &CallerContext::cli(),
        "folders.sync",
        json!({
            "space_id": space_id,
            "peer_device": nas_key.to_hex(),
            "peer_addr": nas_addr.to_string(),
        }),
    )
    .unwrap();

    let dad_after_removed = dad
        .run(
            &CallerContext::cli(),
            "folders.sync",
            json!({
                "space_id": space_id,
                "peer_device": nas_key.to_hex(),
                "peer_addr": nas_addr.to_string(),
            }),
        )
        .unwrap();
    assert_eq!(dad_after_removed["synced_peers"], json!(0));
    let rejected = dad_after_removed["rejected_peers"].as_array().unwrap();
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0]["code"], json!("permission_denied"));

    me.shutdown();
    nas.shutdown();
    dad.shutdown();
    mom.shutdown();
}
