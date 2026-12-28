//! S13 近场交付假平台适配器全场景测试（book/src/network/proximity.md）：
//! 1. 能力在运行中动态消失时返回 `unsupported`，绝不静默降级到安全语义更弱的路径；
//! 2. `proximity.send` 拒绝 `"auto"`；无路由器 Wi-Fi Direct 建链后复用 Web drop 扫码收发页；
//! 3. `proximity.handoff` 静态 `human_step = true`（MCP 被拒），如实报告「已提交 / 取消 / 权限拒绝 / 失败」，绝不误报送达。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use aa4c_engine::{
    CallerContext, Engine, EngineOptions, HandoffOutcome, LocalLinkKind,
    PlatformProximityCapabilities, PreparedLocalLink, ProximityPlatformAdapter,
};
use aa4c_types::ErrorCode;
use serde_json::json;

struct FakeProximityAdapter {
    caps: Mutex<PlatformProximityCapabilities>,
    prepare_result: Mutex<Result<PreparedLocalLink, String>>,
    handoff_result: Mutex<HandoffOutcome>,
}

impl FakeProximityAdapter {
    fn new(caps: PlatformProximityCapabilities) -> Self {
        Self {
            caps: Mutex::new(caps),
            prepare_result: Mutex::new(Ok(PreparedLocalLink {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                network_name: Some("DIRECT-AA4C-1234".to_string()),
                passphrase: Some("87654321".to_string()),
                instructions_zh: "请让对方连接 Wi-Fi DIRECT-AA4C-1234（密码 87654321）后再扫码"
                    .to_string(),
            })),
            handoff_result: Mutex::new(HandoffOutcome::Submitted {
                detail: "Android Chooser (Quick Share / Bluetooth) opened".to_string(),
            }),
        }
    }
}

impl ProximityPlatformAdapter for FakeProximityAdapter {
    fn capabilities(&self) -> PlatformProximityCapabilities {
        self.caps.lock().unwrap().clone()
    }

    fn prepare_local_ip_link(&self, _kind: LocalLinkKind) -> Result<PreparedLocalLink, String> {
        self.prepare_result.lock().unwrap().clone()
    }

    fn handoff_files(&self, _paths: &[PathBuf]) -> HandoffOutcome {
        self.handoff_result.lock().unwrap().clone()
    }

    fn cancel(&self) {}
}

#[test]
fn proximity_fake_adapter_covers_disappearing_routes_no_downgrade_p2p_webdrop_and_handoff() {
    let dir = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();
    let sample = src_dir.path().join("photo.jpg");
    fs::write(&sample, b"fake-jpeg-data").unwrap();

    let engine =
        Engine::start(EngineOptions::new(dir.path()).with_device_name("Android-Pixel")).unwrap();
    let events_rx = engine.subscribe();

    let adapter = Arc::new(FakeProximityAdapter::new(PlatformProximityCapabilities {
        lan_available: false,
        wifi_direct_available: true,
        wifi_direct_reason: None,
        local_hotspot_available: false,
        local_hotspot_reason: Some("hotspot disabled".to_string()),
        system_handoff_available: true,
        system_handoff_label: Some("系统分享（Quick Share / 蓝牙）".to_string()),
        system_handoff_reason: None,
    }));
    engine.set_proximity_adapter(adapter.clone()).unwrap();

    // 确认发布 proximity.routes_changed 事件，且无路由器时推荐 web_drop_wifi_direct。
    let mut saw_routes_changed = false;
    while let Ok(ev) = events_rx.try_recv() {
        if ev.kind == "proximity.routes_changed" {
            saw_routes_changed = true;
        }
    }
    assert!(saw_routes_changed);

    let routes = engine
        .run(&CallerContext::ui(true), "proximity.routes", json!({}))
        .unwrap();
    let arr = routes["routes"].as_array().unwrap();
    let p2p_route = arr
        .iter()
        .find(|r| r["id"] == json!("web_drop_wifi_direct"))
        .unwrap();
    assert_eq!(p2p_route["available"], json!(true));
    assert_eq!(p2p_route["recommended"], json!(true));

    // 1. 绝不接受 `auto`。
    let auto_err = engine
        .run(
            &CallerContext::ui(true),
            "proximity.send",
            json!({ "route_id": "auto", "paths": [sample.to_string_lossy()] }),
        )
        .unwrap_err();
    assert_eq!(auto_err.code, ErrorCode::InvalidParams);

    // 2. 局域网不可用时选 `aa4c_direct` 必须返回 unsupported，绝不静默降级到明文网页或系统分享！
    let no_downgrade = engine
        .run(
            &CallerContext::ui(true),
            "proximity.send",
            json!({
                "route_id": "aa4c_direct",
                "to": "my:NAS",
                "paths": [sample.to_string_lossy()],
            }),
        )
        .unwrap_err();
    assert_eq!(no_downgrade.code, ErrorCode::Unsupported);

    // 3. 无路由器 Wi-Fi Direct 建链 + 复用 Web drop 扫码收发页！
    let p2p_res = engine
        .run(
            &CallerContext::ui(true),
            "proximity.send",
            json!({
                "route_id": "web_drop_wifi_direct",
                "paths": [sample.to_string_lossy()],
            }),
        )
        .unwrap();
    assert_eq!(p2p_res["route_id"], json!("web_drop_wifi_direct"));
    assert!(p2p_res["url"].as_str().unwrap().contains("/w/"));
    assert_eq!(
        p2p_res["local_link"]["network_name"],
        json!("DIRECT-AA4C-1234")
    );
    let sid = p2p_res["session_id"].as_str().unwrap().to_string();
    engine
        .run(
            &CallerContext::ui(true),
            "webdrop.stop",
            json!({ "session_id": sid }),
        )
        .unwrap();

    // 4. 建链超时 / 权限拒绝如实返回错误。
    *adapter.prepare_result.lock().unwrap() = Err("NEARBY_WIFI_DEVICES permission denied".into());
    let perm_err = engine
        .run(
            &CallerContext::ui(true),
            "proximity.send",
            json!({
                "route_id": "web_drop_wifi_direct",
                "paths": [sample.to_string_lossy()],
            }),
        )
        .unwrap_err();
    assert_eq!(perm_err.code, ErrorCode::PermissionDenied);

    // 5. 能力在运行中消失时返回 `unsupported`。
    adapter.caps.lock().unwrap().wifi_direct_available = false;
    let gone_err = engine
        .run(
            &CallerContext::ui(true),
            "proximity.send",
            json!({
                "route_id": "web_drop_wifi_direct",
                "paths": [sample.to_string_lossy()],
            }),
        )
        .unwrap_err();
    assert_eq!(gone_err.code, ErrorCode::Unsupported);

    // 6. `proximity.handoff` 静态 `human_step = true`：MCP 被拒（NeedsHuman）。
    let mcp_handoff = engine
        .run(
            &CallerContext::mcp(),
            "proximity.handoff",
            json!({ "paths": [sample.to_string_lossy()] }),
        )
        .unwrap_err();
    assert_eq!(mcp_handoff.code, ErrorCode::NeedsHuman);

    // 人在场执行系统直传：只报告 `submitted` 且 `delivered_verified: false`，绝不误报送达！
    let submitted = engine
        .run(
            &CallerContext::ui(true),
            "proximity.handoff",
            json!({ "paths": [sample.to_string_lossy()] }),
        )
        .unwrap();
    assert_eq!(submitted["status"], json!("submitted"));
    assert_eq!(submitted["delivered_verified"], json!(false));

    // 用户取消系统选择器。
    *adapter.handoff_result.lock().unwrap() = HandoffOutcome::Cancelled;
    let cancelled = engine
        .run(
            &CallerContext::ui(true),
            "proximity.handoff",
            json!({ "paths": [sample.to_string_lossy()] }),
        )
        .unwrap();
    assert_eq!(cancelled["status"], json!("cancelled"));

    // 系统权限拒绝。
    *adapter.handoff_result.lock().unwrap() = HandoffOutcome::PermissionDenied {
        reason: "BLUETOOTH_CONNECT denied".to_string(),
    };
    let denied = engine
        .run(
            &CallerContext::ui(true),
            "proximity.handoff",
            json!({ "paths": [sample.to_string_lossy()] }),
        )
        .unwrap_err();
    assert_eq!(denied.code, ErrorCode::PermissionDenied);

    engine.shutdown();
}
