//! MCP 的句柄级文件根、目标（含 ADR 0018 我的设备默认直通与联系人显式授权）与字节预算越权测试。
//! 授权通过的标志是命令走到「尚未实现」的桩（`unsupported`）；被拒的是 `permission_denied` 等。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::PathBuf;

use aa4c_engine::{CallerContext, Engine};
use aa4c_state::GrantedRoot;
use aa4c_types::ErrorCode;
use serde_json::{Value, json};

fn send_raw(
    engine: &Engine,
    ctx: &CallerContext,
    paths: Value,
    to: &str,
) -> Result<Value, aa4c_types::CommandError> {
    engine.run(ctx, "send.files", json!({"paths": paths, "to": to}))
}

fn rooted(root: &str, path: &str) -> Value {
    json!({"root": root, "path": path})
}

fn code(result: Result<Value, aa4c_types::CommandError>) -> ErrorCode {
    result.expect_err("expected an error").code
}

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
    outside: PathBuf,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("docs");
    let secret_dir = dir.path().join("secret");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&secret_dir).unwrap();
    fs::write(root.join("report.txt"), vec![0u8; 100]).unwrap();
    fs::write(secret_dir.join("key.txt"), b"secret").unwrap();
    Fixture {
        root,
        outside: secret_dir.join("key.txt"),
        _dir: dir,
    }
}

fn mcp(f: &Fixture) -> CallerContext {
    let handle = GrantedRoot::open_ambient(&f.root).unwrap();
    CallerContext::mcp()
        .with_read_root("docs", handle)
        .with_allowed_target("contact-alice")
        .with_max_send_bytes(1000)
}

#[test]
fn rooted_file_under_granted_handle_to_my_device_passes_without_extra_target_grant() {
    let f = fixture();
    // ADR 0018：MCP 默认可直接发给我的设备，无需 --allow-to。
    let handle = GrantedRoot::open_ambient(&f.root).unwrap();
    let ctx = CallerContext::mcp()
        .with_read_root("docs", handle)
        .with_max_send_bytes(1000);
    let result = send_raw(
        &Engine::new(),
        &ctx,
        json!([rooted("docs", "report.txt")]),
        "my:phone",
    );
    assert_eq!(code(result), ErrorCode::Unsupported);

    // 关闭 --no-my-devices 后，连我的设备也被拒。
    let restricted = ctx.with_no_my_devices();
    assert_eq!(
        code(send_raw(
            &Engine::new(),
            &restricted,
            json!([rooted("docs", "report.txt")]),
            "my:phone"
        )),
        ErrorCode::PermissionDenied
    );
}

#[test]
fn raw_host_paths_are_always_denied_for_mcp() {
    let f = fixture();
    // MCP 必须传 {root, path}，即使字符串指向授权目录内也会被拒。
    assert_eq!(
        code(send_raw(
            &Engine::new(),
            &mcp(&f),
            json!([f.root.join("report.txt").to_string_lossy()]),
            "my:phone"
        )),
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        code(send_raw(
            &Engine::new(),
            &mcp(&f),
            json!([f.outside.to_string_lossy()]),
            "my:phone"
        )),
        ErrorCode::PermissionDenied
    );
}

#[test]
fn unknown_root_id_and_one_bad_path_deny_the_whole_request() {
    let f = fixture();
    assert_eq!(
        code(send_raw(
            &Engine::new(),
            &mcp(&f),
            json!([rooted("other", "report.txt")]),
            "my:phone"
        )),
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        code(send_raw(
            &Engine::new(),
            &mcp(&f),
            json!([
                rooted("docs", "report.txt"),
                rooted("docs", "../secret/key.txt")
            ]),
            "my:phone"
        )),
        ErrorCode::PermissionDenied
    );
}

#[test]
fn traversal_absolute_windows_device_and_unc_paths_are_denied() {
    let f = fixture();
    for bad in [
        "../secret/key.txt",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "\\\\server\\share\\file",
        "CON",
        "NUL.txt",
        "sub/COM1",
    ] {
        assert_eq!(
            code(send_raw(
                &Engine::new(),
                &mcp(&f),
                json!([rooted("docs", bad)]),
                "my:phone"
            )),
            ErrorCode::PermissionDenied,
            "must deny {bad}"
        );
    }
}

#[cfg(unix)]
#[test]
fn symlinks_pointing_outside_or_inside_root_are_both_denied() {
    use std::os::unix::fs::symlink;

    let f = fixture();
    symlink(&f.outside, f.root.join("out_link.txt")).unwrap();
    symlink(f.root.join("report.txt"), f.root.join("in_link.txt")).unwrap();

    for name in ["out_link.txt", "in_link.txt"] {
        assert_eq!(
            code(send_raw(
                &Engine::new(),
                &mcp(&f),
                json!([rooted("docs", name)]),
                "my:phone"
            )),
            ErrorCode::PermissionDenied,
            "must deny symlink {name}"
        );
    }
}

#[test]
fn no_granted_root_means_no_access() {
    let ctx = CallerContext::mcp().with_max_send_bytes(1000);
    assert_eq!(
        code(send_raw(
            &Engine::new(),
            &ctx,
            json!([rooted("docs", "report.txt")]),
            "my:phone"
        )),
        ErrorCode::PermissionDenied
    );
}

#[test]
fn ungranted_contact_is_denied_while_granted_contact_passes() {
    let f = fixture();
    assert_eq!(
        code(send_raw(
            &Engine::new(),
            &mcp(&f),
            json!([rooted("docs", "report.txt")]),
            "stranger"
        )),
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        code(send_raw(
            &Engine::new(),
            &mcp(&f),
            json!([rooted("docs", "report.txt")]),
            "contact-alice"
        )),
        ErrorCode::Unsupported
    );
}

#[test]
fn request_over_byte_or_session_budget_is_denied() {
    let f = fixture();
    let ctx = mcp(&f).with_max_send_bytes(99);
    assert_eq!(
        code(send_raw(
            &Engine::new(),
            &ctx,
            json!([rooted("docs", "report.txt")]),
            "my:phone"
        )),
        ErrorCode::PermissionDenied
    );

    let session_limited = mcp(&f).with_max_session_send_bytes(50);
    assert_eq!(
        code(send_raw(
            &Engine::new(),
            &session_limited,
            json!([rooted("docs", "report.txt")]),
            "my:phone"
        )),
        ErrorCode::PermissionDenied
    );
}

#[test]
fn renamed_root_directory_still_reads_original_handle_not_impostor() {
    let f = fixture();
    let ctx = mcp(&f);
    let moved = f._dir.path().join("docs_moved");
    // Unix 上允许改名，预打开句柄仍指向原 100B 文件而非 5000B 冒名文件；
    // Windows 上内核锁定目录句柄直接阻止改名替换，同样确保句柄安全。
    match fs::rename(&f.root, &moved) {
        Ok(()) => {
            fs::create_dir_all(&f.root).unwrap();
            fs::write(f.root.join("report.txt"), vec![0u8; 5000]).unwrap();
        }
        Err(err) => {
            #[cfg(not(windows))]
            panic!("renaming a held directory failed on non-Windows: {err}");
            #[cfg(windows)]
            let _ = err;
        }
    }

    assert_eq!(
        code(send_raw(
            &Engine::new(),
            &ctx,
            json!([rooted("docs", "report.txt")]),
            "my:phone"
        )),
        ErrorCode::Unsupported
    );
}

#[test]
fn a_missing_file_is_not_found() {
    let f = fixture();
    assert_eq!(
        code(send_raw(
            &Engine::new(),
            &mcp(&f),
            json!([rooted("docs", "nope.txt")]),
            "my:phone"
        )),
        ErrorCode::NotFound
    );
}

#[test]
fn text_to_an_ungranted_target_is_denied() {
    let f = fixture();
    let result = Engine::new().run(
        &mcp(&f),
        "send.text",
        json!({"text": "hi", "to": "stranger"}),
    );
    assert_eq!(code(result), ErrorCode::PermissionDenied);
}

#[test]
fn the_cli_inherits_user_permissions() {
    let f = fixture();
    let result = send_raw(
        &Engine::new(),
        &CallerContext::cli(),
        json!([f.outside.to_string_lossy()]),
        "anyone",
    );
    assert_eq!(code(result), ErrorCode::Unsupported);
}
