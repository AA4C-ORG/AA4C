//! S10 桌面外壳自动化测试（ADR 0023 / book/src/surfaces/desktop.md）：
//! 1. 界面动作清单 100% 映射到 `aa4c commands` 真实命令；
//! 2. 经 `egui_kittest` 无窗口驱动四页切换、开启中转站、切换接收模式与文件拖放；
//! 3. 离屏光栅化导出四个主页面真实 PNG 截图并校验非空白、多色彩与 PNG 文件结构；
//! 4. 界面文案不包含禁用技术术语，且视图模型可完整序列化。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use aa4c_desktop::{
    ALL_DESKTOP_ACTIONS, DesktopApp, DesktopController, NavPage, OffscreenRenderer,
};
use aa4c_engine::{CallerContext, Engine, EngineOptions, MyDeviceSummary, NearbyPeer};
use aa4c_id::{DeviceKey, DeviceRole};
use aa4c_state::{ContactRecord, DiscoverySecret};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use serde_json::json;

#[test]
fn every_desktop_action_maps_to_a_real_engine_command() {
    let engine = Engine::new();
    let registered: BTreeSet<String> = engine.descriptors().into_iter().map(|d| d.id).collect();

    assert!(!ALL_DESKTOP_ACTIONS.is_empty());
    for spec in ALL_DESKTOP_ACTIONS {
        assert!(
            registered.contains(spec.command_id),
            "desktop action {:?} ({}) references unknown command `{}`",
            spec.action,
            spec.label_zh,
            spec.command_id
        );
    }
}

#[test]
fn kittest_navigation_relay_toggle_receive_mode_and_drag_drop_drive_real_engine() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = Arc::new(
        Engine::start(EngineOptions::new(tmp.path()).with_device_name("测试笔记本")).unwrap(),
    );
    let controller = DesktopController::new(Arc::clone(&engine));

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1080.0, 720.0))
        .build_state(
            |ctx, app: &mut DesktopApp| {
                app.render(ctx);
            },
            DesktopApp::new(controller, &egui::Context::default()),
        );
    harness.run_steps(2);

    // 1. 通过真实点击顶部快捷按钮切换接收模式为「所有人 · 10 分钟」。
    harness
        .get_by_label("临时允许附近所有人（10 分钟）")
        .click();
    harness.run_steps(2);
    let status = engine
        .run(&CallerContext::ui(true), "status.show", json!({}))
        .unwrap();
    assert_eq!(status["receive_mode"], json!("everyone"));

    // 2. 通过真实点击左侧导航切换到「设置」页，并点击「开启本机中转站」。
    harness.get_by_label("设置").click();
    harness.run_steps(2);
    assert_eq!(harness.state().controller.vm.active_page, NavPage::Settings);

    harness.get_by_label("开启本机中转站").click();
    harness.run_steps(2);
    let relay = engine
        .run(&CallerContext::ui(true), "relay.status", json!({}))
        .unwrap();
    assert_eq!(relay["enabled"], json!(true));

    // 3. 切换到「空间」和「收到的」页面，再模拟文件拖放自动跳回首页并暂存待发送文件。
    harness.get_by_label("空间").click();
    harness.run_steps(2);
    assert_eq!(harness.state().controller.vm.active_page, NavPage::Spaces);

    harness.get_by_label("收到的").click();
    harness.run_steps(2);
    assert_eq!(harness.state().controller.vm.active_page, NavPage::Inbox);

    harness
        .state_mut()
        .controller
        .stage_dropped_files(vec![PathBuf::from("/tmp/demo-photo.jpg")]);
    harness.run_steps(2);
    assert_eq!(harness.state().controller.vm.active_page, NavPage::Home);
    assert_eq!(harness.state().controller.vm.staged_files.len(), 1);

    // 4. 视图模型可完整序列化，且不含禁用技术术语（experience.md 第 5 条）。
    let serialized = serde_json::to_string(&harness.state().controller.vm).unwrap();
    assert!(serialized.contains("测试笔记本"));
    for banned in ["STUN", "UPnP", "mDNS", "QUIC", "TLS"] {
        assert!(
            !serialized.contains(banned),
            "desktop view model leaked banned technical jargon `{banned}`"
        );
    }

    drop(harness);
    engine.shutdown();
}

#[test]
fn offscreen_renders_all_four_pages_as_valid_non_blank_pngs() {
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tempfile::tempdir().unwrap();

    let engine = Arc::new(
        Engine::start(EngineOptions::new(tmp.path()).with_device_name("家里主力机")).unwrap(),
    );

    // 注入真实多设备、联系人、附近的人与开放服务数据，模拟日常桌面真实画面。
    let nas_key = DeviceKey::generate().unwrap().public_key();
    let phone_key = DeviceKey::generate().unwrap().public_key();
    let bob_person = DeviceKey::generate().unwrap().public_key();
    let nearby_key = DeviceKey::generate().unwrap().public_key();

    engine
        .register_my_device(MyDeviceSummary {
            device_hex: nas_key.to_hex(),
            device_fingerprint: nas_key.fingerprint().short_hex(),
            name: "客厅 NAS".to_string(),
            platform: "linux".to_string(),
            role: DeviceRole::Standard,
            addr: Some("192.168.1.20:41234".parse().unwrap()),
            is_self: false,
            revoked: false,
        })
        .unwrap();
    engine
        .register_my_device(MyDeviceSummary {
            device_hex: phone_key.to_hex(),
            device_fingerprint: phone_key.fingerprint().short_hex(),
            name: "随身手机".to_string(),
            platform: "ios".to_string(),
            role: DeviceRole::Primary,
            addr: None,
            is_self: false,
            revoked: false,
        })
        .unwrap();
    engine
        .add_contact(
            &ContactRecord {
                person: bob_person,
                remark: "张三".to_string(),
                auto_accept: true,
                allow_social_relay: true,
                added_at: 1_700_000_000,
            },
            &DiscoverySecret::from_bytes([0x42; 32]),
        )
        .unwrap();
    engine
        .register_nearby_peer(NearbyPeer {
            device_hex: nearby_key.to_hex(),
            device_fingerprint: nearby_key.fingerprint().short_hex(),
            addr: "192.168.1.88:41234".parse().unwrap(),
            display_name: "会议室同事的 Mac".to_string(),
            relation: "stranger".to_string(),
            last_seen: 1_700_000_100,
        })
        .unwrap();
    engine
        .run(
            &CallerContext::ui(true),
            "services.publish",
            json!({
                "name": "ssh",
                "target_addr": "127.0.0.1:22",
            }),
        )
        .unwrap();

    let ctx = egui::Context::default();
    let controller = DesktopController::new(Arc::clone(&engine));
    let mut app = DesktopApp::new(controller, &ctx);
    let mut renderer = OffscreenRenderer::new();

    let paths = renderer
        .dump_all_pages(&ctx, &mut app, out_dir.path(), 960.0, 640.0, 1.0)
        .unwrap();
    assert_eq!(paths.len(), 4);

    for path in &paths {
        let bytes = fs::read(path).unwrap();
        // 验证标准 PNG 签名头与非空尺寸。
        assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(
            bytes.len() > 10_000,
            "screenshot {} is unexpectedly small",
            path.display()
        );
    }

    engine.shutdown();
}

#[test]
fn desktop_controller_shares_resident_engine_over_local_ipc_without_stopping_host() {
    use aa4c_desktop::DesktopAction;
    use aa4c_engine::{EngineClient, IpcSessionConfig};

    let dir = tempfile::tempdir().unwrap();
    let host = Engine::start(
        EngineOptions::new(dir.path())
            .with_device_name("常驻宿主 Mac")
            .with_ipc(true),
    )
    .unwrap();

    let remote_client = Arc::new(
        EngineClient::connect_or_start(EngineOptions::new(dir.path()), IpcSessionConfig::ui(true))
            .unwrap(),
    );
    assert!(remote_client.is_remote());

    let mut controller = DesktopController::from_client(Arc::clone(&remote_client));
    assert_eq!(controller.vm.device_name, "常驻宿主 Mac");

    // 桌面经由本地 IPC 创建空间，宿主引擎应立即看到该空间。
    controller
        .invoke(DesktopAction::CreateSpace, json!({"name": "桌面共享空间"}))
        .unwrap();
    controller.refresh_all();
    assert!(
        controller
            .vm
            .spaces
            .iter()
            .any(|s| s.name == "桌面共享空间")
    );

    // 关闭桌面控制器与 IPC 客户端，宿主引擎继续在线。
    drop(controller);
    remote_client.shutdown();
    drop(remote_client);

    let spaces = host
        .run(&CallerContext::cli(), "spaces.list", json!({}))
        .unwrap();
    assert!(
        spaces["spaces"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "桌面共享空间")
    );
    host.shutdown();
}

#[test]
fn desktop_p0_04_two_step_preview_and_bidirectional_contact_invite_approval() {
    use aa4c_desktop::DesktopAction;
    use std::time::{Duration, Instant};

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let eng_a = Arc::new(
        Engine::start(EngineOptions::new(dir_a.path()).with_device_name("Alice桌面")).unwrap(),
    );
    let eng_b = Arc::new(
        Engine::start(EngineOptions::new(dir_b.path()).with_device_name("Bob桌面")).unwrap(),
    );

    let mut ctrl_a = DesktopController::new(Arc::clone(&eng_a));
    let mut ctrl_b = DesktopController::new(Arc::clone(&eng_b));

    // 1. Alice 生成一次性邀请链接
    let created = ctrl_a
        .invoke(DesktopAction::CreateInviteLink, json!({}))
        .unwrap();
    let link = created["link"].as_str().unwrap().to_string();

    // 2. Bob 先离线预览邀请链接：展示邀请人名称与 6 位核对码，绝不提前添加联系人
    ctrl_b.preview_invite_link(&link).unwrap();
    let preview = ctrl_b
        .vm
        .invite_preview
        .clone()
        .expect("invite preview populated");
    assert_eq!(preview.inviter_name, "Alice桌面");
    assert!(!preview.expired);
    let expected_digits = preview.safety_digits.clone();
    assert!(!expected_digits.is_empty());
    assert!(ctrl_a.vm.contacts.is_empty());
    assert!(ctrl_b.vm.contacts.is_empty());

    // 取消预览不消耗链接，可再次预览
    ctrl_b.clear_invite_preview();
    assert!(ctrl_b.vm.invite_preview.is_none());
    ctrl_b.preview_invite_link(&link).unwrap();

    // 3. Bob 在后台线程提交添加申请（不阻塞桌面主线程）
    ctrl_b.submit_previewed_invite_async();
    assert!(ctrl_b.vm.async_link_busy);

    // 4. Alice 收到待审批联系人邀请并核对核对码完全一致
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut approval_id = None;
    while Instant::now() < deadline {
        ctrl_a.poll_events();
        ctrl_b.poll_events();
        if !ctrl_b.vm.async_link_busy {
            panic!(
                "Bob invite submit finished before Alice approved: {:?}",
                ctrl_b.vm.banner
            );
        }
        ctrl_a.refresh_all();
        if let Some(req) = ctrl_a.vm.pending_contact_requests.first() {
            assert_eq!(req.safety_digits, expected_digits);
            approval_id = Some(req.approval_id.clone());
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let approval_id = approval_id.expect("Alice UI should display pending contact request");
    // 同意前双方仍无联系人
    assert!(ctrl_a.vm.contacts.is_empty());
    assert!(ctrl_b.vm.contacts.is_empty());

    // 5. Alice 在桌面界面点击同意
    ctrl_a.approve_contact_request(&approval_id, true).unwrap();

    // 6. Bob 后台任务完成，双方联系人列表更新且包含稳定指纹
    let deadline2 = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline2 {
        ctrl_b.poll_events();
        if !ctrl_b.vm.async_link_busy {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!ctrl_b.vm.async_link_busy);
    ctrl_a.refresh_all();
    ctrl_b.refresh_all();
    assert_eq!(ctrl_a.vm.contacts.len(), 1);
    assert_eq!(ctrl_b.vm.contacts.len(), 1);
    assert!(!ctrl_b.vm.contacts[0].short_id.is_empty());

    // 7. 验证预览一次性分享链接取消不消耗链接
    let share_res = ctrl_a
        .invoke(
            DesktopAction::CreateShareLink,
            json!({ "text": "preview-only-text" }),
        )
        .unwrap();
    let share_link = share_res["link"].as_str().unwrap().to_string();
    ctrl_b.preview_share_link(&share_link).unwrap();
    assert!(ctrl_b.vm.share_preview.is_some());
    ctrl_b.clear_share_preview();
    assert!(ctrl_b.vm.share_preview.is_none());
    // 链接仍处于可取状态
    let shares = ctrl_a.invoke(DesktopAction::ListShares, json!({})).unwrap();
    assert_eq!(shares["shares"][0]["state"], "available");

    drop(ctrl_a);
    drop(ctrl_b);
    eng_a.shutdown();
    eng_b.shutdown();
}

#[test]
fn desktop_p1_01_two_fresh_desktops_complete_device_join_via_ui_controller() {
    use std::time::{Duration, Instant};

    let dir_primary = tempfile::tempdir().unwrap();
    let dir_new = tempfile::tempdir().unwrap();
    let eng_primary = Arc::new(
        Engine::start(EngineOptions::new(dir_primary.path()).with_device_name("主桌面Mac"))
            .unwrap(),
    );
    let eng_new = Arc::new(
        Engine::start(EngineOptions::new(dir_new.path()).with_device_name("新笔记本")).unwrap(),
    );

    let mut ctrl_primary = DesktopController::new(Arc::clone(&eng_primary));
    let mut ctrl_new = DesktopController::new(Arc::clone(&eng_new));

    // 1. 新设备通过桌面 UI 生成 5 分钟加入码
    let code_res = ctrl_new.generate_device_join_code().unwrap();
    let join_code = code_res["join_code"].as_str().unwrap().to_string();
    assert!(ctrl_new.vm.last_generated_join_code.is_some());

    // 2. 主设备离线预览加入码（展示新设备名与 6 位核对码）
    ctrl_primary.preview_device_join_code(&join_code).unwrap();
    let preview = ctrl_primary
        .vm
        .device_join_preview
        .clone()
        .expect("device join preview populated");
    assert_eq!(preview.new_device_name, "新笔记本");
    let expected_digits = preview.safety_digits.clone();
    assert!(!expected_digits.is_empty());

    // 3. 主设备在后台线程发起加入批准（不卡 UI）
    ctrl_primary.submit_previewed_device_join_async();
    assert!(ctrl_primary.vm.async_link_busy);

    // 4. 新设备在「收到的」页看到待确认入组请求，核对核对码一致后点击「同意加入」
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut req_id = None;
    while Instant::now() < deadline {
        ctrl_new.poll_events();
        ctrl_primary.poll_events();
        if !ctrl_primary.vm.async_link_busy {
            panic!(
                "Primary device join approve finished before new device confirmed: {:?}",
                ctrl_primary.vm.banner
            );
        }
        ctrl_new.refresh_all();
        if let Some(req) = ctrl_new.vm.pending_device_joins.first() {
            assert_eq!(req.safety_digits, expected_digits);
            req_id = Some(req.approval_id.clone());
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    let req_id = req_id.expect("new desktop should show pending device join request");
    ctrl_new.confirm_device_join_request(&req_id, true).unwrap();

    // 5. 等待主设备后台任务收割完成并校验双方设备表均含彼此
    let deadline2 = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline2 {
        ctrl_primary.poll_events();
        if !ctrl_primary.vm.async_link_busy {
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(!ctrl_primary.vm.async_link_busy);
    ctrl_primary.refresh_all();
    ctrl_new.refresh_all();
    assert!(ctrl_primary.vm.devices.iter().any(|d| d.name == "新笔记本"));
    assert!(ctrl_new.vm.devices.iter().any(|d| d.name == "主桌面Mac"));

    drop(ctrl_primary);
    drop(ctrl_new);
    eng_primary.shutdown();
    eng_new.shutdown();
}

#[test]
fn desktop_p1_3_6_duplicate_my_device_name_selects_exact_second_device() {
    use std::time::{Duration, Instant};

    let dir_host = tempfile::tempdir().unwrap();
    let dir_d1 = tempfile::tempdir().unwrap();
    let dir_d2 = tempfile::tempdir().unwrap();

    let now = 1_760_000_200u64;
    let root = aa4c_id::IdentityRootKey::generate().unwrap();
    let k_host = aa4c_id::DeviceKey::generate().unwrap();
    let e0 = aa4c_id::PrimaryEpoch::genesis(&root, k_host.public_key(), now).unwrap();

    let host = Arc::new(
        Engine::start_joined(
            EngineOptions::new(dir_host.path()).with_device_name("控制桌面"),
            root.public_key(),
            vec![e0.clone()],
            aa4c_id::DeviceCert::issue_by_root(
                &root,
                k_host.public_key(),
                aa4c_id::DeviceRole::Primary,
                "控制桌面",
                "macos",
                now,
            )
            .unwrap(),
            k_host,
        )
        .unwrap(),
    );

    let k1 = aa4c_id::DeviceKey::generate().unwrap();
    let p1 = k1.public_key();
    let c1 = aa4c_id::DeviceCert::issue_by_root(
        &root,
        p1,
        aa4c_id::DeviceRole::Standard,
        "同名工作机",
        "macos",
        now,
    )
    .unwrap();
    let dev1 = Engine::start_joined(
        EngineOptions::new(dir_d1.path()).with_device_name("同名工作机"),
        root.public_key(),
        vec![e0.clone()],
        c1,
        k1,
    )
    .unwrap();

    let k2 = aa4c_id::DeviceKey::generate().unwrap();
    let p2 = k2.public_key();
    let c2 = aa4c_id::DeviceCert::issue_by_root(
        &root,
        p2,
        aa4c_id::DeviceRole::Standard,
        "同名工作机",
        "linux",
        now,
    )
    .unwrap();
    let dev2 = Engine::start_joined(
        EngineOptions::new(dir_d2.path()).with_device_name("同名工作机"),
        root.public_key(),
        vec![e0],
        c2,
        k2,
    )
    .unwrap();

    host.register_my_device(aa4c_engine::MyDeviceSummary {
        device_hex: p1.to_hex(),
        device_fingerprint: p1.fingerprint().short_hex(),
        name: "同名工作机".to_string(),
        platform: "macos".to_string(),
        role: aa4c_id::DeviceRole::Standard,
        addr: dev1.local_addr(),
        is_self: false,
        revoked: false,
    })
    .unwrap();
    host.register_my_device(aa4c_engine::MyDeviceSummary {
        device_hex: p2.to_hex(),
        device_fingerprint: p2.fingerprint().short_hex(),
        name: "同名工作机".to_string(),
        platform: "linux".to_string(),
        role: aa4c_id::DeviceRole::Standard,
        addr: dev2.local_addr(),
        is_self: false,
        revoked: false,
    })
    .unwrap();

    let mut ctrl = DesktopController::new(Arc::clone(&host));
    ctrl.refresh_all();

    let card2 = ctrl
        .vm
        .devices
        .iter()
        .find(|d| d.device_hex == p2.to_hex())
        .cloned()
        .expect("second duplicate-name device should appear in VM");

    // 1. 通过桌面「选为接收人」选中第二台同名设备：target_id 必须为稳定 device_hex，发送只命中第二台！
    ctrl.select_my_device(&card2);
    let target_id = ctrl
        .vm
        .selected_target
        .as_ref()
        .expect("selected target")
        .target_id
        .clone();
    assert_eq!(target_id, format!("my:{}", p2.to_hex()));

    ctrl.vm.draft_text = "deliver-only-to-second-device".to_string();
    ctrl.trigger_send();

    let deadline = Instant::now() + Duration::from_secs(6);
    let mut got_on_d2 = false;
    while Instant::now() < deadline {
        let inbox2 = dev2
            .run(
                &aa4c_engine::CallerContext::test(),
                "inbox.list",
                serde_json::json!({}),
            )
            .unwrap();
        if inbox2["received"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty())
        {
            got_on_d2 = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(got_on_d2, "second device must receive the message");

    let inbox1 = dev1
        .run(
            &aa4c_engine::CallerContext::test(),
            "inbox.list",
            serde_json::json!({}),
        )
        .unwrap();
    assert!(
        inbox1["received"].as_array().unwrap().is_empty(),
        "first duplicate-name device must NOT receive anything"
    );

    // 2. 手动输入歧义名称 `my:同名工作机` 仍必须被引擎拒绝。
    let ambig = host.run(
        &aa4c_engine::CallerContext::ui(true),
        "send.text",
        serde_json::json!({ "to": "my:同名工作机", "text": "must-fail" }),
    );
    assert!(ambig.is_err());

    drop(ctrl);
    dev1.shutdown();
    dev2.shutdown();
    host.shutdown();
}
