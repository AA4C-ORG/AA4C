//! S11 扫码收发页（Web drop）HTTP/1.1 纯 HTML 服务安全与功能测试。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aa4c_files::{
    WEBDROP_SECURITY_WARNING_ZH, WebDropConfig, WebDropHandle, WebDropMode, WebDropSharedFile,
    commit_staged_upload, discard_staged_upload, sanitize_upload_filename,
};
use aa4c_state::GrantedRoot;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

fn loopback() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

async fn send_raw_http(addr: SocketAddr, req: &[u8]) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let headers = String::from_utf8_lossy(&resp[..split]).to_string();
    let body = resp[split + 4..].to_vec();
    (headers, body)
}

#[tokio::test]
async fn webdrop_send_serves_pure_html_zero_js_streams_download_and_rejects_wrong_token() {
    let src_dir = tempfile::tempdir().unwrap();
    let payload = vec![0xA5u8; 192 * 1024 + 17];
    let file_path = src_dir.path().join("合影照片.jpg");
    fs::write(&file_path, &payload).unwrap();

    let handle = WebDropHandle::start(
        WebDropConfig {
            session_id: "wd-send-1".to_string(),
            device_name: "张三的电脑".to_string(),
            mode: WebDropMode::Send,
            bind_addr: loopback(),
            advertise_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ttl_secs: 600,
            files: vec![WebDropSharedFile {
                display_name: "合影照片.jpg".to_string(),
                host_path: file_path,
                size: payload.len() as u64,
            }],
            max_upload_bytes: 1024 * 1024,
            auto_close_after_done: false,
        },
        None,
        None,
    )
    .await
    .unwrap();

    let addr = handle.listen_addr();
    let url = handle.url().to_string();
    let path_only = url.split(addr.to_string().as_str()).nth(1).unwrap();

    // 1. 错口令与根路径一律返回 404，绝不泄露信息。
    let (h404, _) = send_raw_http(addr, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(h404.starts_with("HTTP/1.1 404 "));
    let (h404_bad, _) = send_raw_http(
        addr,
        b"GET /w/0000000000000000 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(h404_bad.starts_with("HTTP/1.1 404 "));

    // 2. 正确口令页为纯 HTML 零 JavaScript，强制 CSP 禁脚本，并包含明文安全提示。
    let get_page = format!("GET {path_only} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let (headers, body) = send_raw_http(addr, get_page.as_bytes()).await;
    assert!(headers.starts_with("HTTP/1.1 200 OK"));
    assert!(headers.contains("Content-Security-Policy: default-src 'none'"));
    assert!(headers.contains("X-Content-Type-Options: nosniff"));
    let html = String::from_utf8(body).unwrap();
    assert!(!html.to_ascii_lowercase().contains("<script"));
    assert!(html.contains("合影照片.jpg"));
    assert!(html.contains(WEBDROP_SECURITY_WARNING_ZH));
    assert!(html.contains("aa4c.com"));

    // 3. 流式下载文件，字节 100% 一致，含 UTF-8 Content-Disposition。
    let get_file = format!("GET {path_only}/d/0 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let (dl_headers, dl_body) = send_raw_http(addr, get_file.as_bytes()).await;
    assert!(dl_headers.starts_with("HTTP/1.1 200 OK"));
    assert!(dl_headers.contains("Content-Disposition: attachment;"));
    assert!(dl_headers.contains("filename*=UTF-8''"));
    assert_eq!(dl_body, payload);

    let snap = handle.snapshot();
    assert_eq!(snap.downloads_completed, 1);
    assert_eq!(snap.bytes_transferred, payload.len() as u64);

    // 4. 停止会话后端口立即释放。
    handle.stop();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!handle.snapshot().active);
}

#[tokio::test]
async fn webdrop_receive_stages_uploads_sanitizes_hostile_names_and_enforces_size_limit() {
    let inbox_dir = tempfile::tempdir().unwrap();
    let save_root = Arc::new(GrantedRoot::open_ambient(inbox_dir.path()).unwrap());
    let (tx, mut rx) = mpsc::unbounded_channel();

    let handle = WebDropHandle::start(
        WebDropConfig {
            session_id: "wd-recv-1".to_string(),
            device_name: "李四的电脑".to_string(),
            mode: WebDropMode::Receive,
            bind_addr: loopback(),
            advertise_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ttl_secs: 600,
            files: Vec::new(),
            max_upload_bytes: 16 * 1024, // 16 KiB 限额测试
            auto_close_after_done: false,
        },
        Some(Arc::clone(&save_root)),
        Some(tx),
    )
    .await
    .unwrap();

    let addr = handle.listen_addr();
    let path_only = handle
        .url()
        .split(addr.to_string().as_str())
        .nth(1)
        .unwrap()
        .to_string();

    // 1. 接收页面为纯 HTML multipart 表单，零 JS。
    let (h, b) = send_raw_http(
        addr,
        format!("GET {path_only} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
    )
    .await;
    assert!(h.starts_with("HTTP/1.1 200 OK"));
    let html = String::from_utf8(b).unwrap();
    assert!(!html.to_ascii_lowercase().contains("<script"));
    assert!(html.contains("enctype=\"multipart/form-data\""));

    // 2. 上传带路径穿越的恶意文件名 `../../evil/CON.txt` -> 被安全净化并先落暂存区，未直接落为正式文件。
    assert_eq!(
        sanitize_upload_filename("../../evil/CON.txt", 7),
        "upload-7.bin"
    );
    assert_eq!(
        sanitize_upload_filename("C:\\Users\\a\\报告.pdf", 2),
        "报告.pdf"
    );

    let boundary = "----AA4CTestBoundary";
    let file_content = b"hello from phone browser via pure html!";
    let mp_body = format!(
        "--{boundary}\r\n\
         Content-Disposition: form-data; name=\"file\"; filename=\"../../tmp/说明文档.txt\"\r\n\
         Content-Type: text/plain\r\n\r\n{}\r\n\
         --{boundary}--\r\n",
        String::from_utf8_lossy(file_content)
    );
    let post_req = format!(
        "POST {path_only}/upload HTTP/1.1\r\n\
         Host: localhost\r\n\
         Content-Type: multipart/form-data; boundary={boundary}\r\n\
         Content-Length: {}\r\n\r\n{mp_body}",
        mp_body.len()
    );
    let (up_h, up_b) = send_raw_http(addr, post_req.as_bytes()).await;
    assert!(up_h.starts_with("HTTP/1.1 200 OK"));
    assert!(String::from_utf8(up_b).unwrap().contains("等待对方确认"));

    // 确认前：收件目录里还没有正式的 `说明文档.txt`。
    assert!(!inbox_dir.path().join("说明文档.txt").exists());

    // 引擎收到暂存上传事件后，用户确认才落为正式文件！
    let staged = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(staged.suggested_filename, "说明文档.txt");
    let final_name = commit_staged_upload(
        &save_root,
        &staged.staged_rel_path,
        &staged.suggested_filename,
    )
    .unwrap();
    assert_eq!(final_name, "说明文档.txt");
    assert_eq!(
        fs::read(inbox_dir.path().join("说明文档.txt")).unwrap(),
        file_content
    );

    // 3. 第二次上传被用户拒绝 -> 暂存文件被彻底删除。
    let (up_h2, _) = send_raw_http(addr, post_req.as_bytes()).await;
    assert!(up_h2.starts_with("HTTP/1.1 200 OK"));
    let staged2 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    discard_staged_upload(&save_root, &staged2.staged_rel_path);
    assert!(!inbox_dir.path().join(&staged2.staged_rel_path).exists());

    // 4. 超出限额（16 KiB）的上传直接被拒 413 Payload Too Large。
    let big_content = vec![b'X'; 96 * 1024];
    let mut big_mp = Vec::new();
    big_mp.extend_from_slice(
        format!(
            "--{boundary}\r\n\
             Content-Disposition: form-data; name=\"file\"; filename=\"huge.bin\"\r\n\r\n"
        )
        .as_bytes(),
    );
    big_mp.extend_from_slice(&big_content);
    big_mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let mut big_req = format!(
        "POST {path_only}/upload HTTP/1.1\r\n\
         Host: localhost\r\n\
         Content-Type: multipart/form-data; boundary={boundary}\r\n\
         Content-Length: {}\r\n\r\n",
        big_mp.len()
    )
    .into_bytes();
    big_req.extend_from_slice(&big_mp);

    let (h413, _) = send_raw_http(addr, &big_req).await;
    assert!(h413.starts_with("HTTP/1.1 413 "));

    handle.stop();
}
