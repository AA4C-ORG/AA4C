//! S14 共享文件夹扫描、冲突保留两份、30 天回收站、只读保护与相册上传单元测试。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;

use aa4c_files::{
    TRASH_RETENTION_SECS, conflict_copy_rel_path, ingest_camera_uploads, list_trash,
    purge_expired_trash, reconcile_remote_entries, scan_local_folder,
};
use aa4c_id::SpaceRole;
use aa4c_state::{FolderIndexEntry, FolderSyncMode};

#[test]
fn conflict_copy_trash_retention_readonly_guard_and_camera_upload() {
    assert_eq!(
        conflict_copy_rel_path("notes/plan.txt", "爸爸"),
        "notes/plan（爸爸的版本）.txt"
    );
    assert_eq!(
        conflict_copy_rel_path("README", "妈妈"),
        "README（妈妈的版本）"
    );

    let tmp = tempfile::tempdir().unwrap();
    let folder_dir = tmp.path().join("shared");
    let trash_root = tmp.path().join("data");
    let camera_dir = tmp.path().join("dcim");
    fs::create_dir_all(&folder_dir).unwrap();
    fs::create_dir_all(&camera_dir).unwrap();

    // 1. 相册自动上传：增量拷贝且重复扫描幂等跳过。
    fs::write(camera_dir.join("IMG_001.jpg"), b"photo-bytes-1").unwrap();
    let first = ingest_camera_uploads(&camera_dir, &folder_dir, "爸爸的手机").unwrap();
    assert_eq!(
        first.copied_rel_paths,
        vec!["camera/爸爸的手机/IMG_001.jpg"]
    );
    let second = ingest_camera_uploads(&camera_dir, &folder_dir, "爸爸的手机").unwrap();
    assert!(second.copied_rel_paths.is_empty());
    assert_eq!(second.skipped_existing, 1);

    // 2. Editor 扫描产出索引；Viewer 修改本地文件绝不生成上传变更。
    fs::write(folder_dir.join("trip.txt"), b"v1-mine").unwrap();
    let editor_scan = scan_local_folder(
        "sp_home",
        "fld_photos",
        &folder_dir,
        FolderSyncMode::Full,
        &[],
        SpaceRole::Editor,
        "aaaa",
        "我",
        "dev_me",
        1000,
    )
    .unwrap();
    assert_eq!(editor_scan.updated_entries.len(), 2);

    fs::write(folder_dir.join("viewer_illegal.txt"), b"local-only").unwrap();
    let viewer_scan = scan_local_folder(
        "sp_home",
        "fld_photos",
        &folder_dir,
        FolderSyncMode::Full,
        &editor_scan.updated_entries,
        SpaceRole::Viewer,
        "bbbb",
        "妈妈",
        "dev_mom",
        1010,
    )
    .unwrap();
    assert!(
        !viewer_scan
            .updated_entries
            .iter()
            .any(|e| e.rel_path == "viewer_illegal.txt")
    );
    assert_eq!(
        viewer_scan.read_only_local_changes,
        vec!["viewer_illegal.txt"]
    );
    // 即便恶意只读对端强行广播新文件，接收端 reconcile 也必须拦截（remote_can_write = false）。
    let rogue_viewer_entry = FolderIndexEntry {
        space_id: "sp_home".to_string(),
        folder_id: "fld_photos".to_string(),
        rel_path: "viewer_illegal.txt".to_string(),
        size: 10,
        modified_at: 1011,
        blake3_hex: blake3::hash(b"local-only").to_hex().to_string(),
        version: 1,
        author_person_hex: "bbbb".to_string(),
        author_name: "妈妈".to_string(),
        deleted: false,
        holders: vec!["dev_mom".to_string()],
    };
    let rejected = reconcile_remote_entries(
        &editor_scan.updated_entries,
        &[rogue_viewer_entry],
        false,
        Some(&folder_dir),
        FolderSyncMode::Full,
        "dev_me",
        &trash_root,
        1012,
    )
    .unwrap();
    assert!(rejected.updated_entries.is_empty());
    assert!(rejected.to_fetch.is_empty());

    // 3. 同版本并发冲突（爸爸和我在离线状态下各自修改 trip.txt）→ 保留两份。
    let local_trip = editor_scan
        .updated_entries
        .iter()
        .find(|e| e.rel_path == "trip.txt")
        .unwrap()
        .clone();
    let remote_conflict = FolderIndexEntry {
        blake3_hex: blake3::hash(b"v1-dad-version").to_hex().to_string(),
        author_person_hex: "cccc".to_string(),
        author_name: "爸爸".to_string(),
        holders: vec!["dev_dad".to_string()],
        ..local_trip.clone()
    };
    let conflict_plan = reconcile_remote_entries(
        &editor_scan.updated_entries,
        &[remote_conflict],
        true,
        Some(&folder_dir),
        FolderSyncMode::Full,
        "dev_me",
        &trash_root,
        1020,
    )
    .unwrap();
    assert_eq!(conflict_plan.conflict_fetches.len(), 1);
    assert_eq!(
        conflict_plan.conflict_fetches[0].conflict_rel_path,
        "trip（爸爸的版本）.txt"
    );

    // 4. 远端删除同步 → 原文件进「AA4C 回收站」保留 30 天，到期后可清理。
    let remote_delete = FolderIndexEntry {
        version: local_trip.version + 1,
        deleted: true,
        blake3_hex: String::new(),
        size: 0,
        holders: Vec::new(),
        ..local_trip
    };
    let del_plan = reconcile_remote_entries(
        &editor_scan.updated_entries,
        &[remote_delete],
        true,
        Some(&folder_dir),
        FolderSyncMode::Full,
        "dev_me",
        &trash_root,
        2000,
    )
    .unwrap();
    assert_eq!(del_plan.trashed_paths, vec!["trip.txt"]);
    assert!(!folder_dir.join("trip.txt").exists());
    let trashed = list_trash(&trash_root, "sp_home", "fld_photos").unwrap();
    assert_eq!(trashed.len(), 1);
    assert_eq!(trashed[0].original_rel_path, "trip.txt");
    assert_eq!(trashed[0].expires_at, 2000 + TRASH_RETENTION_SECS);
    assert_eq!(fs::read(&trashed[0].trash_path).unwrap(), b"v1-mine");

    // 29 天内不清理，满 30 天自动清理。
    assert_eq!(
        purge_expired_trash(&trash_root, 2000 + TRASH_RETENTION_SECS - 1).unwrap(),
        0
    );
    assert_eq!(
        purge_expired_trash(&trash_root, 2000 + TRASH_RETENTION_SECS).unwrap(),
        1
    );
    assert!(
        list_trash(&trash_root, "sp_home", "fld_photos")
            .unwrap()
            .is_empty()
    );
}
