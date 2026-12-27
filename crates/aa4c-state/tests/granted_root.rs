//! S3 授予文件根沙箱测试（ADR 0020 全部跨平台验证条件）。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::io::Read;

use aa4c_state::{GrantedRoot, StateError};

#[test]
fn granted_root_read_write_dir_and_debug_redaction() {
    let tmp = tempfile::tempdir().unwrap();
    let root_dir = tmp.path().join("docs");
    fs::create_dir_all(&root_dir).unwrap();

    let root = GrantedRoot::open_ambient(&root_dir).unwrap();
    // Debug 绝不泄露宿主机真实目录路径。
    let debug = format!("{root:?}");
    assert!(!debug.contains(&root_dir.to_string_lossy().into_owned()));

    root.create_dir("2026/reports").unwrap();
    root.atomic_write("2026/reports/summary.txt", b"hello aa4c")
        .unwrap();
    assert_eq!(root.file_len("2026/reports/summary.txt").unwrap(), 10);

    let mut content = String::new();
    root.open_read("2026/reports/summary.txt")
        .unwrap()
        .read_to_string(&mut content)
        .unwrap();
    assert_eq!(content, "hello aa4c");

    // 覆盖写入仍为原子替换。
    root.atomic_write("2026/reports/summary.txt", b"updated")
        .unwrap();
    let mut updated = String::new();
    root.open_read("2026/reports/summary.txt")
        .unwrap()
        .read_to_string(&mut updated)
        .unwrap();
    assert_eq!(updated, "updated");

    // create_new 拒绝覆盖已存在文件。
    assert!(matches!(
        root.create_new("2026/reports/summary.txt"),
        Err(StateError::AlreadyExists(_))
    ));

    let list = root.read_dir(Some("2026/reports")).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "summary.txt");
    assert!(!list[0].is_dir);
    assert_eq!(list[0].size, 7);
}

#[test]
fn lexical_escape_windows_devices_and_unc_paths_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let root = GrantedRoot::open_ambient(tmp.path()).unwrap();

    for bad in [
        "",
        ".",
        "..",
        "../secret.txt",
        "a/../../secret.txt",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "C:file.txt",
        "\\\\server\\share\\file.txt",
        "\\\\?\\C:\\Windows\\system32",
        "CON",
        "con.txt",
        "NUL",
        "sub/COM1",
        "sub/lpt9.log",
        "a\\b.txt",
        "bad\0name.txt",
    ] {
        assert!(
            matches!(root.open_read(bad), Err(StateError::SandboxDenied(_))),
            "open_read must deny {bad:?}"
        );
        assert!(
            matches!(
                root.atomic_write(bad, b"x"),
                Err(StateError::SandboxDenied(_))
            ),
            "atomic_write must deny {bad:?}"
        );
        assert!(
            matches!(root.create_dir(bad), Err(StateError::SandboxDenied(_))),
            "create_dir must deny {bad:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn symlinks_inside_or_outside_root_and_intermediate_links_are_denied() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let root_dir = tmp.path().join("granted");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(root_dir.join("real_sub")).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let inside_file = root_dir.join("real_sub/inside.txt");
    let outside_file = outside_dir.join("secret.txt");
    fs::write(&inside_file, b"inside").unwrap();
    fs::write(&outside_file, b"secret").unwrap();

    // 末尾符号链接（指向根外与指向根内）
    symlink(&outside_file, root_dir.join("link_out.txt")).unwrap();
    symlink(&inside_file, root_dir.join("link_in.txt")).unwrap();

    // 中间目录符号链接（指向根外与指向根内）
    symlink(&outside_dir, root_dir.join("dir_out")).unwrap();
    symlink(root_dir.join("real_sub"), root_dir.join("dir_in")).unwrap();

    let root = GrantedRoot::open_ambient(&root_dir).unwrap();

    for path in [
        "link_out.txt",
        "link_in.txt",
        "dir_out/secret.txt",
        "dir_in/inside.txt",
    ] {
        assert!(
            matches!(root.open_read(path), Err(StateError::SandboxDenied(_))),
            "open_read must deny symlink path {path}"
        );
        assert!(
            matches!(
                root.atomic_write(path, b"overwrite"),
                Err(StateError::SandboxDenied(_))
            ),
            "atomic_write must deny symlink path {path}"
        );
        assert!(
            matches!(root.create_new(path), Err(StateError::SandboxDenied(_))),
            "create_new must deny symlink path {path}"
        );
    }

    // 中间目录是符号链接时，create_dir 同样拒绝。
    assert!(matches!(
        root.create_dir("dir_out/nested"),
        Err(StateError::SandboxDenied(_))
    ));
    assert!(matches!(
        root.create_dir("dir_in/nested"),
        Err(StateError::SandboxDenied(_))
    ));

    // read_dir 不暴露任何符号链接，只看到 real_sub。
    let top = root.read_dir(None).unwrap();
    assert_eq!(top.len(), 1);
    assert_eq!(top[0].name, "real_sub");
    assert!(top[0].is_dir);

    // 确认根外与根内目标文件未被任何恶意写操作修改。
    assert_eq!(fs::read(&outside_file).unwrap(), b"secret");
    assert_eq!(fs::read(&inside_file).unwrap(), b"inside");
}

#[test]
fn renamed_granted_root_stays_bound_to_its_preopened_directory_handle() {
    let tmp = tempfile::tempdir().unwrap();
    let original = tmp.path().join("docs_v1");
    let renamed = tmp.path().join("docs_v2");
    fs::create_dir_all(&original).unwrap();
    fs::write(original.join("note.txt"), b"bound-by-handle").unwrap();

    let root = GrantedRoot::open_ambient(&original).unwrap();

    // 启动后宿主机尝试把授权目录重命名并在旧路径放置冒名目录：
    // - Unix 允许改名，预打开句柄仍应继续指向原目录而非冒名目录；
    // - Windows 内核直接拒绝改名正被句柄持有的目录（ERROR_SHARING_VIOLATION），防替换同样成立。
    match fs::rename(&original, &renamed) {
        Ok(()) => {
            fs::create_dir_all(&original).unwrap();
            fs::write(original.join("note.txt"), b"impostor").unwrap();

            let mut content = String::new();
            root.open_read("note.txt")
                .unwrap()
                .read_to_string(&mut content)
                .unwrap();
            assert_eq!(content, "bound-by-handle");

            root.atomic_write("added.txt", b"ok").unwrap();
            assert_eq!(fs::read(renamed.join("added.txt")).unwrap(), b"ok");
            assert!(!original.join("added.txt").exists());
        }
        Err(err) => {
            #[cfg(not(windows))]
            panic!("renaming a held directory failed on non-Windows: {err}");
            #[cfg(windows)]
            {
                let _ = err;
                let mut content = String::new();
                root.open_read("note.txt")
                    .unwrap()
                    .read_to_string(&mut content)
                    .unwrap();
                assert_eq!(content, "bound-by-handle");
            }
        }
    }
}
