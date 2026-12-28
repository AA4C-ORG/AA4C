//! S14 `spaces` + `folder_index` 持久化与 ADR 0006 百万级压测/`compact()` 验证。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::Instant;

use aa4c_id::{IdentityRootKey, SpaceMemberEpoch};
use aa4c_state::{FolderIndexEntry, FolderSyncMode, SharedFolderRecord, SpaceRecord, StateStore};

fn make_entry(space: &str, folder: &str, i: usize, ver: u64) -> FolderIndexEntry {
    let dir = i / 1000;
    FolderIndexEntry {
        space_id: space.to_string(),
        folder_id: folder.to_string(),
        rel_path: format!("2026/d{dir:04}/IMG_{i:07}.jpg"),
        size: 2_450_000 + (i as u64 % 500_000),
        modified_at: 1_760_000_000 + (i as u64),
        blake3_hex: format!("{i:064x}"),
        version: ver,
        author_person_hex: "11".repeat(32),
        author_name: "爸爸".to_string(),
        deleted: false,
        holders: vec!["22".repeat(32)],
    }
}

#[test]
fn spaces_and_folder_index_crud_prefix_query_and_compact() {
    let tmp = tempfile::tempdir().unwrap();
    let owner = IdentityRootKey::from_seed([41; 32]);
    let genesis = SpaceMemberEpoch::genesis_by_root(&owner, "sp_home", "我们家", 1000).unwrap();
    let space = SpaceRecord {
        space_id: "sp_home".to_string(),
        chain: vec![genesis],
        folders: vec![SharedFolderRecord {
            folder_id: "fld_photos".to_string(),
            space_id: "sp_home".to_string(),
            name: "全家相册".to_string(),
            local_path: Some("/mnt/nas/family_photos".to_string()),
            sync_mode: FolderSyncMode::Full,
            camera_upload_dir: None,
            created_at: 1000,
        }],
        left: false,
        updated_at: 1000,
    };

    let mut store = StateStore::open(tmp.path()).unwrap();
    store.save_space(&space).unwrap();
    assert_eq!(store.get_space("sp_home").unwrap(), Some(space.clone()));
    assert_eq!(store.list_spaces().unwrap(), vec![space]);

    // 批量写入 10,000 条记录验证前缀查询、更新、大量删除与 compact() 回收体积。
    let total = 10_000usize;
    let batch: Vec<FolderIndexEntry> = (0..total)
        .map(|i| make_entry("sp_home", "fld_photos", i, 1))
        .collect();
    store.upsert_folder_index_batch(&batch).unwrap();
    assert_eq!(store.count_folder_index().unwrap(), total as u64);

    let sub = store
        .list_folder_index("sp_home", "fld_photos", Some("2026/d0003/"), None)
        .unwrap();
    assert_eq!(sub.len(), 1000);
    assert_eq!(sub[0].rel_path, "2026/d0003/IMG_0003000.jpg");

    let one = store
        .get_folder_index_entry("sp_home", "fld_photos", "2026/d0003/IMG_0003042.jpg")
        .unwrap()
        .unwrap();
    assert_eq!(one.version, 1);

    let size_before_delete = store.db_file_size().unwrap();
    // 删除 80%（8,000 条）后调用 compact()，确认文件体积明显缩小。
    let owned_paths: Vec<String> = (0..8_000)
        .map(|i| format!("2026/d{:04}/IMG_{i:07}.jpg", i / 1000))
        .collect();
    let refs: Vec<(&str, &str, &str)> = owned_paths
        .iter()
        .map(|p| ("sp_home", "fld_photos", p.as_str()))
        .collect();
    let deleted = store.delete_folder_index_batch(&refs).unwrap();
    assert_eq!(deleted, 8_000);
    assert_eq!(store.count_folder_index().unwrap(), 2_000);

    let compacted = store.compact().unwrap();
    let size_after_compact = store.db_file_size().unwrap();
    assert!(
        compacted || size_after_compact < size_before_delete,
        "expected compact to reclaim disk space: before={size_before_delete}, after={size_after_compact}"
    );
    assert!(
        size_after_compact < size_before_delete,
        "expected smaller file after deleting 80% + compact: before={size_before_delete}, after={size_after_compact}"
    );
}

#[test]
#[ignore = "ADR 0006 1M folder_index benchmark; run with cargo test -p aa4c-state --release --test folder_index_bench -- --ignored --nocapture"]
fn adr_0006_one_million_folder_index_benchmark_and_compact() {
    let tmp = tempfile::tempdir().unwrap();
    let mut store = StateStore::open(tmp.path()).unwrap();

    const TOTAL: usize = 1_000_000;
    const CHUNK: usize = 25_000;

    // 1. 灌入 100 万条 folder_index 记录。
    let t_insert = Instant::now();
    for base in (0..TOTAL).step_by(CHUNK) {
        let mut batch = Vec::with_capacity(CHUNK);
        for i in base..(base + CHUNK).min(TOTAL) {
            batch.push(make_entry("sp_home", "fld_photos", i, 1));
        }
        store.upsert_folder_index_batch(&batch).unwrap();
    }
    let insert_elapsed = t_insert.elapsed();
    assert_eq!(store.count_folder_index().unwrap(), TOTAL as u64);
    let size_after_1m = store.db_file_size().unwrap();

    // 2. 10,000 次精确点查 + 100 次子目录范围查询（每次 1,000 条）。
    let t_point = Instant::now();
    for k in 0..10_000usize {
        let idx = (k * 97) % TOTAL;
        let path = format!("2026/d{:04}/IMG_{idx:07}.jpg", idx / 1000);
        let got = store
            .get_folder_index_entry("sp_home", "fld_photos", &path)
            .unwrap()
            .unwrap();
        assert_eq!(got.version, 1);
    }
    let point_elapsed = t_point.elapsed();

    let t_range = Instant::now();
    for dir in 0..100usize {
        let prefix = format!("2026/d{dir:04}/");
        let list = store
            .list_folder_index("sp_home", "fld_photos", Some(&prefix), None)
            .unwrap();
        assert_eq!(list.len(), 1000);
    }
    let range_elapsed = t_range.elapsed();

    // 3. 更新 50,000 条记录。
    let t_update = Instant::now();
    let mut upd_batch = Vec::with_capacity(50_000);
    for i in 0..50_000usize {
        upd_batch.push(make_entry("sp_home", "fld_photos", i * 19, 2));
    }
    store.upsert_folder_index_batch(&upd_batch).unwrap();
    let update_elapsed = t_update.elapsed();

    // 4. 删除 800,000 条记录（80%）。
    let t_delete = Instant::now();
    for base in (0..800_000usize).step_by(50_000) {
        let paths: Vec<String> = (base..base + 50_000)
            .map(|i| format!("2026/d{:04}/IMG_{i:07}.jpg", i / 1000))
            .collect();
        let refs: Vec<(&str, &str, &str)> = paths
            .iter()
            .map(|p| ("sp_home", "fld_photos", p.as_str()))
            .collect();
        let removed = store.delete_folder_index_batch(&refs).unwrap();
        assert_eq!(removed, 50_000);
    }
    let delete_elapsed = t_delete.elapsed();
    assert_eq!(store.count_folder_index().unwrap(), 200_000);
    let size_before_compact = store.db_file_size().unwrap();

    // 5. 执行 compact() 并记录耗时与空间回收。
    let t_compact = Instant::now();
    let compacted = store.compact().unwrap();
    let compact_elapsed = t_compact.elapsed();
    let size_after_compact = store.db_file_size().unwrap();

    eprintln!(
        "ADR-0006 1M redb benchmark:\n  \
         insert 1,000,000 rows: {:?} ({:.0} rows/s), db_size={:.1} MiB\n  \
         point get 10,000 rows: {:?} ({:.2} us/get)\n  \
         range scan 100x1000 rows: {:?}\n  \
         update 50,000 rows: {:?}\n  \
         delete 800,000 rows: {:?}, db_size_before_compact={:.1} MiB\n  \
         compact(): {:?} (compacted={compacted}), db_size_after_compact={:.1} MiB (reclaimed {:.1}%)",
        insert_elapsed,
        TOTAL as f64 / insert_elapsed.as_secs_f64(),
        size_after_1m as f64 / (1024.0 * 1024.0),
        point_elapsed,
        point_elapsed.as_secs_f64() * 1e6 / 10_000.0,
        range_elapsed,
        update_elapsed,
        delete_elapsed,
        size_before_compact as f64 / (1024.0 * 1024.0),
        compact_elapsed,
        size_after_compact as f64 / (1024.0 * 1024.0),
        (1.0 - size_after_compact as f64 / size_before_compact as f64) * 100.0,
    );

    assert!(size_after_compact < size_before_compact);
}
