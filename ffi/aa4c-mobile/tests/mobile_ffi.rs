//! S13 UniFFI 移动端接口集成测试：模拟 Kotlin/Swift 薄壳调用命令、接收事件与近场平台回调。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use aa4c_mobile::{
    MobileEngine, MobileEvent, MobileEventListener, MobileHandoffOutcome, MobileLocalLinkKind,
    MobilePlatformBridge, MobilePreparedLocalLink, MobileProximityCapabilities,
};
use serde_json::{Value, json};

struct RecordingListener {
    events: Arc<Mutex<Vec<MobileEvent>>>,
}

impl MobileEventListener for RecordingListener {
    fn on_event(&self, event: MobileEvent) {
        self.events.lock().unwrap().push(event);
    }
}

struct MockAndroidBridge {
    handed_off: Arc<Mutex<Vec<String>>>,
}

impl MobilePlatformBridge for MockAndroidBridge {
    fn prepare_local_ip_link(&self, kind: MobileLocalLinkKind) -> MobilePreparedLocalLink {
        assert_eq!(kind, MobileLocalLinkKind::WifiDirect);
        MobilePreparedLocalLink {
            ok: true,
            bind_addr: Some("127.0.0.1:0".to_string()),
            network_name: Some("DIRECT-AA4C-PIXEL".to_string()),
            passphrase: Some("11223344".to_string()),
            instructions_zh: "连接 DIRECT-AA4C-PIXEL 后扫码".to_string(),
            error_reason: None,
        }
    }

    fn handoff_files(&self, paths: Vec<String>) -> MobileHandoffOutcome {
        self.handed_off.lock().unwrap().extend(paths);
        MobileHandoffOutcome::Submitted {
            detail: "Android ShareSheet (Quick Share) launched".to_string(),
        }
    }

    fn cancel_proximity(&self) {}
}

#[test]
fn mobile_ffi_runs_commands_streams_events_and_bridges_android_proximity() {
    let data_dir = tempfile::tempdir().unwrap();
    let save_dir = tempfile::tempdir().unwrap();
    let photo_dir = tempfile::tempdir().unwrap();
    let photo = photo_dir.path().join("IMG_2026.jpg");
    fs::write(&photo, b"android-photo-bytes").unwrap();

    let handed_off = Arc::new(Mutex::new(Vec::new()));
    let bridge = Box::new(MockAndroidBridge {
        handed_off: Arc::clone(&handed_off),
    });

    let engine = MobileEngine::start(
        data_dir.path().to_string_lossy().into_owned(),
        "Pixel 9".to_string(),
        Some(save_dir.path().to_string_lossy().into_owned()),
        Some(bridge),
    )
    .unwrap();
    assert!(engine.local_addr().is_some());

    // 订阅事件流（模拟 Kotlin 回调接收）。
    let received_events = Arc::new(Mutex::new(Vec::new()));
    engine.subscribe_events(Box::new(RecordingListener {
        events: Arc::clone(&received_events),
    }));

    // 重复上报 3 次完全相同的近场能力，只应产生 1 次 proximity.routes_changed 事件（防止自刷新循环）。
    let same_caps = MobileProximityCapabilities {
        lan_available: true,
        wifi_direct_available: true,
        wifi_direct_reason: None,
        local_hotspot_available: false,
        local_hotspot_reason: Some("hotspot off".to_string()),
        system_handoff_available: true,
        system_handoff_label: Some("系统分享（Quick Share / 蓝牙）".to_string()),
        system_handoff_reason: None,
    };
    engine.report_proximity_capabilities(same_caps.clone());
    engine.report_proximity_capabilities(same_caps.clone());
    engine.report_proximity_capabilities(same_caps);

    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        if received_events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.kind == "proximity.routes_changed")
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_millis(120));
    let route_event_count = received_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == "proximity.routes_changed")
        .count();
    assert_eq!(
        route_event_count, 1,
        "identical proximity capabilities must not repeatedly emit proximity.routes_changed"
    );

    // 命令列表与引擎真源一致。
    let cmds: Vec<Value> = serde_json::from_str(&engine.commands_json().unwrap()).unwrap();
    assert!(cmds.iter().any(|c| c["id"] == json!("proximity.send")));
    assert!(cmds.iter().any(|c| c["id"] == json!("proximity.handoff")));

    // 通过 FFI 执行 Wi-Fi Direct 扫码收发。
    let p2p_json = engine
        .run_command(
            "proximity.send".to_string(),
            json!({
                "route_id": "web_drop_wifi_direct",
                "paths": [photo.to_string_lossy()],
            })
            .to_string(),
            true,
        )
        .unwrap();
    let p2p_val: Value = serde_json::from_str(&p2p_json).unwrap();
    assert_eq!(
        p2p_val["local_link"]["network_name"],
        json!("DIRECT-AA4C-PIXEL")
    );
    let sid = p2p_val["session_id"].as_str().unwrap().to_string();
    let _ = engine
        .run_command(
            "webdrop.stop".to_string(),
            json!({ "session_id": sid }).to_string(),
            true,
        )
        .unwrap();

    // 通过 FFI 执行系统直传（Quick Share / 蓝牙分享面板）。
    let handoff_json = engine
        .run_command(
            "proximity.handoff".to_string(),
            json!({ "paths": [photo.to_string_lossy()] }).to_string(),
            true,
        )
        .unwrap();
    let handoff_val: Value = serde_json::from_str(&handoff_json).unwrap();
    assert_eq!(handoff_val["status"], json!("submitted"));
    assert_eq!(handoff_val["delivered_verified"], json!(false));
    assert_eq!(handed_off.lock().unwrap().len(), 1);

    engine.shutdown();
}

struct MockIosBridge {
    handed_off: Arc<Mutex<Vec<String>>>,
}

impl MobilePlatformBridge for MockIosBridge {
    fn prepare_local_ip_link(&self, _kind: MobileLocalLinkKind) -> MobilePreparedLocalLink {
        MobilePreparedLocalLink {
            ok: false,
            bind_addr: None,
            network_name: None,
            passphrase: None,
            instructions_zh: String::new(),
            error_reason: Some(
                "iOS 不公开通用 Wi-Fi 建热点接口，请使用同一 Wi-Fi 或系统 AirDrop".to_string(),
            ),
        }
    }

    fn handoff_files(&self, paths: Vec<String>) -> MobileHandoffOutcome {
        self.handed_off.lock().unwrap().extend(paths);
        MobileHandoffOutcome::Submitted {
            detail: "UIActivityViewController (AirDrop) presented".to_string(),
        }
    }

    fn cancel_proximity(&self) {}
}

#[test]
fn mobile_ffi_ios_shell_disables_remote_target_and_handles_lifecycle_and_airdrop() {
    let data_dir = tempfile::tempdir().unwrap();
    let save_dir = tempfile::tempdir().unwrap();
    let photo_dir = tempfile::tempdir().unwrap();
    let photo = photo_dir.path().join("IMG_IOS.heic");
    fs::write(&photo, b"ios-photo-bytes").unwrap();

    let handed_off = Arc::new(Mutex::new(Vec::new()));
    let bridge = Box::new(MockIosBridge {
        handed_off: Arc::clone(&handed_off),
    });

    let engine = MobileEngine::start_ios(
        data_dir.path().to_string_lossy().into_owned(),
        "iPhone 16 Pro".to_string(),
        Some(save_dir.path().to_string_lossy().into_owned()),
        Some(bridge),
    )
    .unwrap();

    let events = Arc::new(Mutex::new(Vec::new()));
    engine.subscribe_events(Box::new(RecordingListener {
        events: Arc::clone(&events),
    }));

    engine.report_proximity_capabilities(MobileProximityCapabilities {
        lan_available: true,
        wifi_direct_available: false,
        wifi_direct_reason: Some("iOS 仅支持同一局域网或系统 AirDrop".to_string()),
        local_hotspot_available: false,
        local_hotspot_reason: Some("iOS 不公开创建临时热点 API".to_string()),
        system_handoff_available: true,
        system_handoff_label: Some("用系统直接发送（AirDrop / 系统分享）".to_string()),
        system_handoff_reason: None,
    });

    // 1. status.show 如实报告 remote_target_enabled == false。
    let status: Value = serde_json::from_str(
        &engine
            .run_command("status.show".into(), "{}".into(), true)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(status["remote_target_enabled"], json!(false));

    // 2. iOS 尝试 services.publish 返回 unsupported 错误码。
    let err = engine
        .run_command(
            "services.publish".into(),
            json!({"name": "ssh", "target_addr": "127.0.0.1:22"}).to_string(),
            true,
        )
        .unwrap_err();
    match err {
        aa4c_mobile::MobileError::CommandFailed { code, .. } => assert_eq!(code, "unsupported"),
        other => panic!("expected unsupported CommandFailed, got {other:?}"),
    }

    // 3. 通过 iOS 系统分享面板（AirDrop）交付文件，只报告 submitted + delivered_verified=false。
    let handoff: Value = serde_json::from_str(
        &engine
            .run_command(
                "proximity.handoff".into(),
                json!({"paths": [photo.to_string_lossy()]}).to_string(),
                true,
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(handoff["status"], json!("submitted"));
    assert_eq!(handoff["delivered_verified"], json!(false));
    assert_eq!(handed_off.lock().unwrap().len(), 1);

    // 4. 模拟退后台与回前台生命周期。
    assert_eq!(engine.enter_background(), 0);
    assert_eq!(engine.enter_foreground(), 0);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        let evs = events.lock().unwrap();
        if evs.iter().any(|e| e.kind == "lifecycle.background")
            && evs.iter().any(|e| e.kind == "lifecycle.foreground")
        {
            break;
        }
        drop(evs);
        thread::sleep(Duration::from_millis(20));
    }
    let evs = events.lock().unwrap();
    assert!(evs.iter().any(|e| e.kind == "lifecycle.background"));
    assert!(evs.iter().any(|e| e.kind == "lifecycle.foreground"));
    drop(evs);

    engine.shutdown();
}
