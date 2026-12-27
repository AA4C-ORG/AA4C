//! S11 扫码收发页（Web drop）引擎命令级端到端测试。
//! 覆盖 `proximity.routes`、`webdrop.start/list/stop`、收件箱人工确认流与 MCP 信任边界。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use aa4c_engine::{CallerContext, Engine, EngineOptions};
use aa4c_types::ErrorCode;
use serde_json::json;

fn http_exchange(addr: SocketAddr, req: &[u8]) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(req).unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let headers = String::from_utf8_lossy(&resp[..split]).to_string();
    let body = resp[split + 4..].to_vec();
    (headers, body)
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
    panic!("condition not met within {timeout:?}");
}

#[test]
fn webdrop_send_receive_inbox_confirmation_and_trust_boundaries() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();
    let engine =
        Engine::start(EngineOptions::new(tmp.path()).with_device_name("会议室笔记本")).unwrap();

    // 1. proximity.routes 清晰汇报加密直连与扫码明文网页路径及各自安全语义。
    let routes = engine
        .run(&CallerContext::cli(), "proximity.routes", json!({}))
        .unwrap();
    let arr = routes["routes"].as_array().unwrap();
    assert!(
        arr.iter()
            .any(|r| r["id"] == json!("aa4c_direct") && r["available"] == json!(true))
    );
    assert!(
        arr.iter()
            .any(|r| r["id"] == json!("web_drop") && r["available"] == json!(true))
    );

    // 2. MCP 默认会话无权启动明文网页收发（Tier::Trust 人类专属边界）。
    let mcp_err = engine
        .run(
            &CallerContext::mcp(),
            "webdrop.start",
            json!({ "mode": "receive" }),
        )
        .unwrap_err();
    assert_eq!(mcp_err.code, ErrorCode::PermissionDenied);

    // 3. 发送模式：通过命令启动扫码下载页，HTTP 客户端下载校验字节一致，list 不泄露口令 URL。
    let sample = src_dir.path().join("slides.pdf");
    let sample_bytes = b"%PDF-1.7 demo slides content from aa4c webdrop";
    fs::write(&sample, sample_bytes).unwrap();

    let send_session = engine
        .run(
            &CallerContext::ui(true),
            "webdrop.start",
            json!({
                "mode": "send",
                "paths": [sample.to_string_lossy()],
                "ttl_secs": 300,
            }),
        )
        .unwrap();
    let send_id = send_session["session_id"].as_str().unwrap().to_string();
    let send_url = send_session["url"].as_str().unwrap().to_string();
    let send_addr: SocketAddr = send_session["listen_addr"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        send_session["security_warning"]
            .as_str()
            .unwrap()
            .contains("明文")
    );

    let list_res = engine
        .run(&CallerContext::cli(), "webdrop.list", json!({}))
        .unwrap();
    assert!(!list_res.to_string().contains(&send_url));

    let path_only = send_url.split(&send_addr.to_string()).nth(1).unwrap();
    let (h, b) = http_exchange(
        send_addr,
        format!("GET {path_only}/d/0 HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
    );
    assert!(h.starts_with("HTTP/1.1 200 OK"));
    assert_eq!(b, sample_bytes);

    let stop_res = engine
        .run(
            &CallerContext::cli(),
            "webdrop.stop",
            json!({ "session_id": send_id }),
        )
        .unwrap();
    assert_eq!(stop_res["stopped"], json!(true));

    // 4. 接收模式：浏览器上传文件进入收件箱待确认，须经 inbox.accept_stranger 人工确认才落盘！
    let recv_session = engine
        .run(
            &CallerContext::ui(true),
            "webdrop.start",
            json!({
                "mode": "receive",
                "max_upload_bytes": 1024 * 1024,
            }),
        )
        .unwrap();
    let recv_id = recv_session["session_id"].as_str().unwrap().to_string();
    let recv_url = recv_session["url"].as_str().unwrap().to_string();
    let recv_addr: SocketAddr = recv_session["listen_addr"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let recv_path = recv_url.split(&recv_addr.to_string()).nth(1).unwrap();

    let boundary = "----WebDropE2EBoundary";
    let build_upload = |filename: &str, content: &str| {
        let body = format!(
            "--{boundary}\r\n\
             Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n\
             Content-Type: text/plain\r\n\r\n{content}\r\n\
             --{boundary}--\r\n"
        );
        format!(
            "POST {recv_path}/upload HTTP/1.1\r\n\
             Host: localhost\r\n\
             Content-Type: multipart/form-data; boundary={boundary}\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };

    let (up_h1, _) = http_exchange(
        recv_addr,
        build_upload("meeting-notes.txt", "notes from phone").as_bytes(),
    );
    assert!(up_h1.starts_with("HTTP/1.1 200 OK"));

    // 确认前未落为正式文件。
    assert!(
        !engine
            .save_dir()
            .unwrap()
            .join("meeting-notes.txt")
            .exists()
    );

    // 等待出现在 inbox.list 待确认队列。
    let mut first_tx_id = String::new();
    wait_until(Duration::from_secs(3), || {
        let inbox = engine
            .run(&CallerContext::cli(), "inbox.list", json!({}))
            .unwrap();
        if let Some(first) = inbox["pending"].as_array().and_then(|a| a.first()) {
            first_tx_id = first["transfer_id"].as_str().unwrap().to_string();
            assert_eq!(first["relation"], json!("web_drop"));
            true
        } else {
            false
        }
    });

    // 普通 inbox.accept 必须拒绝未认证的 web_drop 请求。
    let deny = engine
        .run(
            &CallerContext::cli(),
            "inbox.accept",
            json!({ "transfer": first_tx_id }),
        )
        .unwrap_err();
    assert_eq!(deny.code, ErrorCode::PermissionDenied);

    // 经 inbox.accept_stranger 人工确认后正式落盘。
    engine
        .run(
            &CallerContext::ui(true),
            "inbox.accept_stranger",
            json!({ "transfer": first_tx_id }),
        )
        .unwrap();
    assert_eq!(
        fs::read(engine.save_dir().unwrap().join("meeting-notes.txt")).unwrap(),
        b"notes from phone"
    );

    // 5. 第二次上传经 inbox.reject 拒绝后，暂存文件被彻底清理。
    let (up_h2, _) = http_exchange(recv_addr, build_upload("spam.txt", "unwanted").as_bytes());
    assert!(up_h2.starts_with("HTTP/1.1 200 OK"));

    let mut second_tx_id = String::new();
    wait_until(Duration::from_secs(3), || {
        let inbox = engine
            .run(&CallerContext::cli(), "inbox.list", json!({}))
            .unwrap();
        if let Some(first) = inbox["pending"].as_array().and_then(|a| a.first()) {
            second_tx_id = first["transfer_id"].as_str().unwrap().to_string();
            true
        } else {
            false
        }
    });
    engine
        .run(
            &CallerContext::ui(true),
            "inbox.reject",
            json!({ "transfer": second_tx_id, "reason": "not expected" }),
        )
        .unwrap();
    assert!(!engine.save_dir().unwrap().join("spam.txt").exists());
    // 确认暂存目录下没有遗留 `.aa4c-webdrop-` 临时文件。
    let leftover_parts: Vec<_> = fs::read_dir(engine.save_dir().unwrap())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".aa4c-webdrop-")
        })
        .collect();
    assert!(leftover_parts.is_empty());

    engine
        .run(
            &CallerContext::cli(),
            "webdrop.stop",
            json!({ "session_id": recv_id }),
        )
        .unwrap();
    engine.shutdown();
}
