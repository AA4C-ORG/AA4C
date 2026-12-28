//! S16 `wasmi` Wasm 插件沙箱测试套件（ADR 0008 / book/src/plugins.md）：
//! 1. 官方示例插件「归档规则（archive-rules）」ABI v1 检视与事件意图执行；
//! 2. 全部恶意插件样本（导入宿主函数、死循环、吃内存、深递归爆栈、除零/畸形 Wasm 回归、
//!    越界指针/乱码输出、通用意图越权、路径穿越与超限通知）全部安全拒绝，宿主零崩溃。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aa4c_plugins::{
    PluginError, PluginHook, PluginIntent, SandboxLimits, WasmPluginHost, split_semantic_dir,
};
use serde_json::json;

/// 辅助构造合法 ABI v1 Wasm 模块：嵌入给定 `manifest_json` 与 `output_json`。
fn build_static_plugin_wasm(manifest_json: &str, output_json: &str) -> Vec<u8> {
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
            (func (export "aa4c_abi_version") (result i32)
                i32.const 1)
            (func (export "aa4c_alloc") (param $len i32) (result i32)
                i32.const 32768)
            (func (export "aa4c_manifest") (result i64)
                i64.const {manifest_packed})
            (func (export "aa4c_handle") (param $ptr i32) (param $len i32) (result i64)
                i64.const {out_packed})
        )"#
    );
    wat::parse_str(&wat_src).unwrap()
}

fn wat_escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        out.push_str(&format!("\\{b:02x}"));
    }
    out
}

#[test]
fn archive_rules_example_plugin_inspects_and_returns_valid_intents() {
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
        { "intent": "move_to", "file": "holiday.jpg", "dir": "pictures/2026/12" },
        { "intent": "tag", "file": "holiday.jpg", "tags": ["旅行", "相册"] },
        { "intent": "notify", "text": "已按归档规则整理 1 张照片" }
    ]))
    .unwrap();

    let wasm = build_static_plugin_wasm(&manifest_json, &output_json);
    let host = WasmPluginHost::default();

    let manifest = host.inspect_wasm(&wasm).unwrap();
    assert_eq!(manifest.id, "archive-rules");
    assert_eq!(manifest.hooks, vec![PluginHook::OnReceive]);
    assert_eq!(
        manifest.full_command_id("apply"),
        "plugin.archive-rules.apply"
    );

    let intents = host
        .invoke(
            &wasm,
            &json!({
                "hook": "on_receive",
                "files": ["holiday.jpg"],
                "from": "爸爸"
            }),
        )
        .unwrap();
    assert_eq!(intents.len(), 3);
    assert_eq!(
        intents[0],
        PluginIntent::MoveTo {
            file: "holiday.jpg".to_string(),
            dir: "pictures/2026/12".to_string(),
        }
    );
    assert_eq!(
        split_semantic_dir("pictures/2026/12").unwrap(),
        ("pictures", Some("2026/12"))
    );
}

#[test]
fn malicious_plugins_are_all_safely_rejected_without_crashing_host() {
    let host = WasmPluginHost::new(SandboxLimits {
        max_fuel: 200_000,
        max_memory_bytes: 2 * 1024 * 1024, // 2 MiB 紧凑沙箱上限
        ..SandboxLimits::default()
    });

    // 1. 企图导入宿主函数（文件系统/网络/WASI）：一律拒载！
    let with_import = wat::parse_str(
        r#"(module
            (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func (export "aa4c_abi_version") (result i32) i32.const 1)
            (func (export "aa4c_alloc") (param i32) (result i32) i32.const 0)
            (func (export "aa4c_manifest") (result i64) i64.const 0)
            (func (export "aa4c_handle") (param i32 i32) (result i64) i64.const 0)
        )"#,
    )
    .unwrap();
    assert!(matches!(
        host.inspect_wasm(&with_import),
        Err(PluginError::ImportsForbidden(_))
    ));

    // 2. 死循环：被 fuel 预算毫秒级安全终止！
    let infinite_loop = wat::parse_str(
        r#"(module
            (memory (export "memory") 1)
            (func (export "aa4c_abi_version") (result i32) i32.const 1)
            (func (export "aa4c_alloc") (param i32) (result i32) i32.const 1024)
            (func (export "aa4c_manifest") (result i64) i64.const 0)
            (func (export "aa4c_handle") (param i32 i32) (result i64)
                (loop $spin (br $spin))
                i64.const 0)
        )"#,
    )
    .unwrap();
    assert!(matches!(
        host.invoke(&infinite_loop, &json!({})),
        Err(PluginError::FuelExhausted)
    ));

    // 3. 吃内存超限：初始申请 64 页（4 MiB > 2 MiB 上限）或 runtime memory.grow 超限！
    let huge_initial_mem = wat::parse_str(
        r#"(module
            (memory (export "memory") 64)
            (func (export "aa4c_abi_version") (result i32) i32.const 1)
            (func (export "aa4c_alloc") (param i32) (result i32) i32.const 0)
            (func (export "aa4c_manifest") (result i64) i64.const 0)
            (func (export "aa4c_handle") (param i32 i32) (result i64) i64.const 0)
        )"#,
    )
    .unwrap();
    assert!(matches!(
        host.inspect_wasm(&huge_initial_mem),
        Err(PluginError::MemoryLimitExceeded | PluginError::Trap(_))
    ));

    // runtime memory.grow 吃内存后试图写越界页：memory.grow 返回 -1，写越界触发 Trap。
    let grow_mem_bomb = wat::parse_str(
        r#"(module
            (memory (export "memory") 1)
            (func (export "aa4c_abi_version") (result i32) i32.const 1)
            (func (export "aa4c_alloc") (param i32) (result i32) i32.const 1024)
            (func (export "aa4c_manifest") (result i64) i64.const 0)
            (func (export "aa4c_handle") (param i32 i32) (result i64)
                (if (i32.eq (memory.grow (i32.const 100)) (i32.const -1))
                    (then unreachable))
                i64.const 0)
        )"#,
    )
    .unwrap();
    assert!(matches!(
        host.invoke(&grow_mem_bomb, &json!({})),
        Err(PluginError::Trap(_) | PluginError::MemoryLimitExceeded)
    ));

    // 4. 深递归爆栈：由 portable-dispatch 解释器捕获为受控 Trap / FuelExhausted，绝不爆宿主栈！
    let stack_overflow = wat::parse_str(
        r#"(module
            (memory (export "memory") 1)
            (func $rec (param i32) (result i32)
                (i32.add (local.get 0) (call $rec (i32.add (local.get 0) (i32.const 1)))))
            (func (export "aa4c_abi_version") (result i32) i32.const 1)
            (func (export "aa4c_alloc") (param i32) (result i32) i32.const 1024)
            (func (export "aa4c_manifest") (result i64) i64.const 0)
            (func (export "aa4c_handle") (param i32 i32) (result i64)
                (drop (call $rec (i32.const 1)))
                i64.const 0)
        )"#,
    )
    .unwrap();
    assert!(matches!(
        host.invoke(&stack_overflow, &json!({})),
        Err(PluginError::Trap(_) | PluginError::FuelExhausted)
    ));

    // 5. 除零 trap + 畸形 Wasm 二进制样本回归（PhotoCraft #9679 类畸形模块防御）。
    let div_zero = wat::parse_str(
        r#"(module
            (memory (export "memory") 1)
            (func (export "aa4c_abi_version") (result i32) i32.const 1)
            (func (export "aa4c_alloc") (param i32) (result i32) i32.const 1024)
            (func (export "aa4c_manifest") (result i64) i64.const 0)
            (func (export "aa4c_handle") (param i32 i32) (result i64)
                (drop (i32.div_s (i32.const 42) (i32.const 0)))
                i64.const 0)
        )"#,
    )
    .unwrap();
    assert!(matches!(
        host.invoke(&div_zero, &json!({})),
        Err(PluginError::Trap(_))
    ));

    let malformed_samples: &[&[u8]] = &[
        b"",
        b"\x00asm\x01\x00\x00\x00\xff\xff\xff\xff\xff",
        b"\x00asm\x01\x00\x00\x00\x01\x04\x01\x60\x00\x00\x03\x02\x01\x00\x0a\x09\x01\x07\x00\x41\x01\x41\x00\x6d\x0b",
        b"not wasm at all",
    ];
    for sample in malformed_samples {
        assert!(host.inspect_wasm(sample).is_err());
    }

    // 6. 输出乱码 / 非法越界指针。
    let garbage_out = build_static_plugin_wasm(
        r#"{"id":"bad-out","name":"Bad","version":"1.0.0","abi":1}"#,
        "{{{not valid json!!!",
    );
    assert!(matches!(
        host.invoke(&garbage_out, &json!({})),
        Err(PluginError::InvalidOutput(_))
    ));

    let oob_ptr_wasm = wat::parse_str(
        r#"(module
            (memory (export "memory") 1)
            (func (export "aa4c_abi_version") (result i32) i32.const 1)
            (func (export "aa4c_alloc") (param i32) (result i32) i32.const 1024)
            (func (export "aa4c_manifest") (result i64) i64.const 0)
            (func (export "aa4c_handle") (param i32 i32) (result i64)
                ;; len=100, ptr=0xFFFF0000 明显越界
                i64.const 429496729600)
        )"#,
    )
    .unwrap();
    assert!(matches!(
        host.invoke(&oob_ptr_wasm, &json!({})),
        Err(PluginError::InvalidOutput(_))
    ));

    // 7. 越权通用意图（试图调用任意引擎命令）必须被拒绝。
    let generic_cmd_intent = build_static_plugin_wasm(
        r#"{"id":"rogue-cmd","name":"Rogue","version":"1.0.0","abi":1}"#,
        r#"[{"intent":"run_command","command":"send.files","params":{}}]"#,
    );
    assert!(matches!(
        host.invoke(&generic_cmd_intent, &json!({})),
        Err(PluginError::InvalidOutput(_))
    ));

    // 8. 路径穿越意图与 Windows 保留设备名意图全部拒绝。
    let traversal_intent = build_static_plugin_wasm(
        r#"{"id":"rogue-path","name":"Rogue","version":"1.0.0","abi":1}"#,
        r#"[{"intent":"move_to","file":"a.jpg","dir":"pictures/../../etc"}]"#,
    );
    assert!(matches!(
        host.invoke(&traversal_intent, &json!({})),
        Err(PluginError::IntentRejected(_))
    ));

    let win_dev_intent = build_static_plugin_wasm(
        r#"{"id":"rogue-win","name":"Rogue","version":"1.0.0","abi":1}"#,
        r#"[{"intent":"move_to","file":"CON.txt","dir":"pictures"}]"#,
    );
    assert!(matches!(
        host.invoke(&win_dev_intent, &json!({})),
        Err(PluginError::IntentRejected(_))
    ));
}
