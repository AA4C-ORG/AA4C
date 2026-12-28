//! S16 引擎级 Wasm 插件端到端测试（ADR 0008 / ADR 0011）：
//! - 安装/卸载属 `trust` 级，MCP 默认不可见、不可调用；
//! - 恶意插件（含宿主导入）在 `plugin.install` 阶段直接被拒；
//! - 安装「归档规则（archive-rules）」后自动向命令注册表暴露 `plugin.archive-rules.apply`；
//! - 真实 QUIC 收到文件后触发 `on_receive` 钩子：合法意图自动归档至已授权 `pictures` 目录、打标签并发 `plugin.notify`；
//! - 越权意图（未授权槽位 `documents`、偷移非本次交付的文件 `secret.txt`）全部被拒，原文件纹丝不动；
//! - 卸载后动态命令从注册表消失。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::thread;
use std::time::{Duration, Instant};

use aa4c_engine::{CallerContext, Engine, EngineOptions, MyDeviceSummary};
use aa4c_id::{DeviceCert, DeviceKey, DeviceRole, PrimaryEpoch, PublicKey};
use aa4c_types::ErrorCode;
use serde_json::json;

fn wat_escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        out.push_str(&format!("\\{b:02x}"));
    }
    out
}

fn build_plugin_wasm(manifest_json: &str, output_json: &str) -> Vec<u8> {
    let manifest_esc = wat_escape(manifest_json);
    let output_esc = wat_escape(output_json);
    let manifest_ptr: i32 = 1024;
    let manifest_len: i32 = manifest_json.len() as i32;
    let out_ptr: i32 = 8192;
    let out_len: i32 = output_json.len() as i32;
    let manifest_packed: i64 = ((manifest_len as i64) << 32) | (manifest_ptr as i64);
    let out_packed: i64 = ((out_len as i64) << 32) | (out_ptr as i64);

    let wat_src = format!(
        r#"(module
            (memory (export "memory") 2)
            (data (i32.const {manifest_ptr}) "{manifest_esc}")
            (data (i32.const {out_ptr}) "{output_esc}")
            (func (export "aa4c_abi_version") (result i32) i32.const 1)
            (func (export "aa4c_alloc") (param i32) (result i32) i32.const 32768)
            (func (export "aa4c_manifest") (result i64) i64.const {manifest_packed})
            (func (export "aa4c_handle") (param i32 i32) (result i64) i64.const {out_packed})
        )"#
    );
    wat::parse_str(&wat_src).unwrap()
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
        thread::sleep(Duration::from_millis(25));
    }
    panic!("condition not satisfied within {timeout:?}");
}

#[test]
fn wasm_archive_rules_plugin_install_on_receive_command_and_capability_enforcement() {
    let rx_dir = tempfile::tempdir().unwrap();
    let tx_dir = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();
    let pictures_dir = tempfile::tempdir().unwrap();
    let wasm_dir = tempfile::tempdir().unwrap();

    let rx = Engine::start(EngineOptions::new(rx_dir.path()).with_device_name("接收电脑")).unwrap();
    let (tx, _tx_key) = join_standard_device(&rx, tx_dir.path(), "发送手机");

    let rx_id = rx.local_identity().unwrap();
    let rx_addr = rx.local_addr().unwrap();
    tx.register_my_device(MyDeviceSummary {
        device_hex: rx_id.device.to_hex(),
        device_fingerprint: rx_id.device.fingerprint().short_hex(),
        name: "接收电脑".to_string(),
        platform: "macos".to_string(),
        role: DeviceRole::Primary,
        addr: Some(rx_addr),
        is_self: false,
        revoked: false,
    })
    .unwrap();

    // 1. 构造恶意（带导入）与合法（归档规则，其中特意混入两条越权意图做沙箱边界测试）两个 .wasm。
    let evil_wasm = wat::parse_str(
        r#"(module
            (import "env" "steal" (func))
            (memory (export "memory") 1)
            (func (export "aa4c_abi_version") (result i32) i32.const 1)
            (func (export "aa4c_alloc") (param i32) (result i32) i32.const 0)
            (func (export "aa4c_manifest") (result i64) i64.const 0)
            (func (export "aa4c_handle") (param i32 i32) (result i64) i64.const 0)
        )"#,
    )
    .unwrap();
    let evil_path = wasm_dir.path().join("evil.wasm");
    fs::write(&evil_path, &evil_wasm).unwrap();

    let manifest_json = serde_json::to_string(&json!({
        "id": "archive-rules",
        "name": "归档规则",
        "version": "1.0.0",
        "abi": 1,
        "hooks": ["on_receive"],
        "commands": [{
            "name": "apply",
            "summary": "按规则整理收到的文件",
            "params": {
                "type": "object",
                "properties": { "dry_run": { "type": "boolean" } }
            }
        }],
        "capabilities": {
            "move_within": ["inbox", "pictures", "documents"],
            "inspect_received_prefix": false
        }
    }))
    .unwrap();
    let output_json = serde_json::to_string(&json!([
        // 合法：把收到的 holiday.jpg 移入已授权的 pictures/2026/12
        { "intent": "move_to", "file": "holiday.jpg", "dir": "pictures/2026/12" },
        // 越权 1：企图把同一文件移到安装时未授予的 documents 槽位 -> 必须被拒绝
        { "intent": "move_to", "file": "holiday.jpg", "dir": "documents/leak" },
        // 越权 2：企图偷移并非本次交付的 secret.txt -> 必须被拒绝
        { "intent": "move_to", "file": "secret.txt", "dir": "pictures/stolen" },
        // 合法：打标签与发通知
        { "intent": "tag", "file": "holiday.jpg", "tags": ["旅行"] },
        { "intent": "notify", "text": "已归档 holiday.jpg" }
    ]))
    .unwrap();
    let archive_wasm = build_plugin_wasm(&manifest_json, &output_json);
    let archive_path = wasm_dir.path().join("archive-rules.wasm");
    fs::write(&archive_path, &archive_wasm).unwrap();

    // 2. MCP 默认上下文不能安装插件（trust 级，ADR 0011）。
    let mcp_install_err = rx
        .run(
            &CallerContext::mcp(),
            "plugin.install",
            json!({ "wasm_path": archive_path.to_string_lossy() }),
        )
        .unwrap_err();
    assert_eq!(mcp_install_err.code, ErrorCode::PermissionDenied);

    // 3. 即使由人在场安装，带宿主导入的恶意插件也直接被沙箱拒绝！
    let evil_err = rx
        .run(
            &CallerContext::ui(true),
            "plugin.install",
            json!({ "wasm_path": evil_path.to_string_lossy() }),
        )
        .unwrap_err();
    assert_eq!(evil_err.code, ErrorCode::PermissionDenied);

    // 4. 人在场安装「归档规则」，仅授予 `pictures`（故意不授予 `documents`）。
    let installed = rx
        .run(
            &CallerContext::ui(true),
            "plugin.install",
            json!({
                "wasm_path": archive_path.to_string_lossy(),
                "granted_dirs": {
                    "pictures": pictures_dir.path().to_string_lossy(),
                },
                "grant_inspect_prefix": false,
            }),
        )
        .unwrap();
    assert_eq!(installed["id"], json!("archive-rules"));
    assert_eq!(
        installed["registered_commands"],
        json!(["plugin.archive-rules.apply"])
    );

    // 动态命令自动进入命令注册表，且对 MCP（act 级）可见！
    assert!(
        rx.visible_descriptors(&CallerContext::mcp())
            .iter()
            .any(|d| d.id == "plugin.archive-rules.apply")
    );

    // 在收件箱预先放一个不属于本次发送的 secret.txt，验证插件绝不能碰它。
    let secret_in_inbox = rx.save_dir().unwrap().join("secret.txt");
    fs::write(&secret_in_inbox, b"do-not-touch").unwrap();

    // 订阅事件流捕获 `plugin.notify`。
    let events_rx = rx.subscribe();

    // 5. 发送手机通过真实 QUIC 发送 `holiday.jpg` 给接收电脑 -> 自动触发 on_receive 归档！
    let photo_path = src_dir.path().join("holiday.jpg");
    fs::write(&photo_path, b"JPEG_MOCK_BYTES_2026").unwrap();
    let sent = tx
        .run(
            &CallerContext::cli(),
            "send.files",
            json!({
                "to": "my:接收电脑",
                "paths": [photo_path.to_string_lossy()],
            }),
        )
        .unwrap();
    let tx_id = sent["transfer"].as_str().unwrap().to_string();

    let expected_archived = pictures_dir.path().join("2026/12/holiday.jpg");
    wait_until(Duration::from_secs(6), || expected_archived.is_file());
    assert_eq!(
        fs::read(&expected_archived).unwrap(),
        b"JPEG_MOCK_BYTES_2026"
    );
    // 原收件箱里的 secret.txt 完好无损，越权意图未生效！
    assert!(secret_in_inbox.is_file());
    assert!(!pictures_dir.path().join("stolen/secret.txt").exists());

    // 验证标签落库 & 收到 plugin.notify 事件。
    let plist = rx
        .run(&CallerContext::cli(), "plugin.list", json!({}))
        .unwrap();
    assert_eq!(plist["file_tags"]["holiday.jpg"], json!(["旅行"]));
    let mut saw_notify = false;
    while let Ok(ev) = events_rx.try_recv() {
        if ev.kind == "plugin.notify" && ev.data["text"] == json!("已归档 holiday.jpg") {
            saw_notify = true;
        }
    }
    assert!(saw_notify, "expected plugin.notify event");
    let _ = tx.run(
        &CallerContext::cli(),
        "transfers.show",
        json!({ "transfer": tx_id }),
    );

    // 6. 经统一命令注册表调用动态注册的插件命令 `plugin.archive-rules.apply`（MCP 亦可调用 act 级插件命令）。
    let dry = rx
        .run(
            &CallerContext::mcp(),
            "plugin.archive-rules.apply",
            json!({ "dry_run": true }),
        )
        .unwrap();
    assert_eq!(dry["dry_run"], json!(true));
    assert_eq!(dry["intents"].as_array().unwrap().len(), 5);

    // 7. 卸载插件后，动态命令立刻从注册表消失。
    rx.run(
        &CallerContext::ui(true),
        "plugin.remove",
        json!({ "id": "archive-rules" }),
    )
    .unwrap();
    assert!(
        !rx.descriptors()
            .iter()
            .any(|d| d.id == "plugin.archive-rules.apply")
    );

    tx.shutdown();
    rx.shutdown();
}
