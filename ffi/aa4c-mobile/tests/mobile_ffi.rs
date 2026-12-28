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

    // 薄壳上报运行时近场能力（触发 proximity.routes_changed 事件）。
    engine.report_proximity_capabilities(MobileProximityCapabilities {
        lan_available: true,
        wifi_direct_available: true,
        wifi_direct_reason: None,
        local_hotspot_available: false,
        local_hotspot_reason: Some("hotspot off".to_string()),
        system_handoff_available: true,
        system_handoff_label: Some("系统分享（Quick Share / 蓝牙）".to_string()),
        system_handoff_reason: None,
    });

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
    assert!(
        received_events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.kind == "proximity.routes_changed")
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
