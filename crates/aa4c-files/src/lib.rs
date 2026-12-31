//! 文件、文件夹与内联文字传输层（L3）：
//! BLAKE3 流式校验、`.aa4c-part` 4 MiB 续传、`send.done` 半关闭收尾、显式取消与拒绝冷却。

mod error;
mod gate;
mod space_sync;
mod transfer;
mod webdrop;

pub use error::FilesError;
pub use gate::{
    GateDecision, InboxGate, MAX_PENDING_GLOBAL, MAX_PENDING_PER_PEER, REJECT_COOLDOWN_SECS,
};
pub use space_sync::{
    CameraUploadFailure, CameraUploadResult, ConflictFetch, ReconcilePlan, ScanOutcome,
    TRASH_DIR_NAME, TRASH_RETENTION_SECS, TrashEntry, conflict_copy_rel_path,
    fetch_space_file_over_connection, hash_file_blake3, ingest_camera_uploads, list_trash,
    move_to_trash, purge_expired_trash, reconcile_remote_entries, scan_local_folder,
    serve_space_fetch_on_stream,
};
pub use transfer::{
    CancelHandle, CancelToken, FileSource, MAX_FILE_RETRIES, OfferDecision, PART_SUFFIX,
    PlannedEntry, ReceiveOutcome, SendOutcome, SendPlan, TransferProgress, cancel_channel,
    receive_transfer, receive_transfer_async, receive_transfer_on_stream, send_transfer,
};
pub use webdrop::{
    DEFAULT_MAX_UPLOAD_BYTES, DEFAULT_WEBDROP_TTL_SECS, MAX_WEBDROP_TTL_SECS, StagedWebUpload,
    WEBDROP_SECURITY_WARNING_ZH, WebDropConfig, WebDropHandle, WebDropMode, WebDropSharedFile,
    WebDropSnapshot, commit_staged_upload, discard_staged_upload, sanitize_upload_filename,
};
