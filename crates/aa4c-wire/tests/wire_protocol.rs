//! S2 线路协议编解码与敌意输入防御测试（ADR 0007 / book/src/network/wire.md）。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aa4c_types::ErrorCode;
use aa4c_wire::{
    AddrKind, AddrUpdate, Cancel, CmdCall, CmdResult, ContactInvite, EntryKind, FRAME_HEADER_LEN,
    FileAck, FileBegin, FileEnd, Hello, MAX_FRAME_BYTES, MAX_INLINE_TEXT_BYTES, MAX_JSON_DEPTH,
    MAX_SEND_ENTRIES, ObservedAddr, PROTO_VERSION, PeersSync, RESUME_BLOCK_BYTES, ResumeOffset,
    SendAnswer, SendDone, SendEntry, SendOffer, ShareRedeem, SpaceIndex, SpaceIndexPageAck,
    TunnelOk, TunnelOpen, WireError, WireErrorMessage, WireMessage, align_resume_offset,
    decode_frame, decode_frame_body, decode_frame_header, encode_frame, negotiate_hello,
    try_decode_frame, validate_relative_path,
};
use serde_json::json;

fn digest_hex() -> String {
    "a".repeat(64)
}

#[test]
fn all_v1_messages_roundtrip_and_preserve_trailing_raw_bytes() {
    let samples = vec![
        WireMessage::Hello(Hello {
            proto: PROTO_VERSION,
            features: vec!["resume".into(), "remote-access".into()],
            epoch_chain: vec![json!({"epoch": 0})],
            device_cert: json!({"version": 1, "role": "primary"}),
            revocations_digest: Some(digest_hex()),
        }),
        WireMessage::Error(WireErrorMessage {
            code: ErrorCode::Unreachable,
            message: "peer offline".into(),
            hint: Some("wait for peer".into()),
            retryable: true,
        }),
        WireMessage::SendOffer(SendOffer {
            transfer_id: "tx-001".into(),
            entries: vec![
                SendEntry {
                    path: "2026旅行/全家福 (1).jpg".into(),
                    kind: EntryKind::File,
                    size: 12_345,
                },
                SendEntry {
                    path: "2026旅行".into(),
                    kind: EntryKind::Directory,
                    size: 0,
                },
            ],
            text: Some("给你的照片".into()),
        }),
        WireMessage::SendAnswer(SendAnswer {
            transfer_id: "tx-001".into(),
            accepted: true,
            reason: None,
            resume_offsets: vec![ResumeOffset {
                entry_index: 0,
                offset: RESUME_BLOCK_BYTES,
            }],
        }),
        WireMessage::FileBegin(FileBegin {
            transfer_id: "tx-001".into(),
            entry_index: 0,
            path: "2026旅行/全家福 (1).jpg".into(),
            size: RESUME_BLOCK_BYTES * 2,
            offset: RESUME_BLOCK_BYTES,
        }),
        WireMessage::FileEnd(FileEnd {
            transfer_id: "tx-001".into(),
            entry_index: 0,
            blake3: digest_hex(),
        }),
        WireMessage::FileAck(FileAck {
            transfer_id: "tx-001".into(),
            entry_index: 0,
            ok: true,
            retry: false,
            reason: None,
        }),
        WireMessage::SendDone(SendDone {
            transfer_id: "tx-001".into(),
        }),
        WireMessage::Cancel(Cancel {
            transfer_id: "tx-001".into(),
            reason: Some("user cancelled".into()),
        }),
        WireMessage::AddrUpdate(AddrUpdate {
            addrs: vec![ObservedAddr {
                addr: "[2408::1]:41234".into(),
                kind: AddrKind::PublicV6,
                observed_at: 1_700_000_000,
            }],
        }),
        WireMessage::PeersSync(PeersSync {
            epoch_chain: vec![json!({"epoch": 1})],
            revocations: vec![],
            payload: json!({"services": ["ssh"]}),
        }),
        WireMessage::TunnelOpen(TunnelOpen {
            service: "ssh".into(),
        }),
        WireMessage::TunnelOk(TunnelOk {
            service: "ssh".into(),
        }),
        WireMessage::CmdCall(CmdCall {
            request_id: "req-1".into(),
            command_id: "status.show".into(),
            params: json!({}),
        }),
        WireMessage::CmdResult(CmdResult {
            request_id: "req-1".into(),
            ok: true,
            result: Some(json!({"version": "0.0.0"})),
            error: None,
        }),
        WireMessage::ContactInvite(ContactInvite {
            token: "tok_abc123".into(),
            display_name: Some("张三".into()),
        }),
        WireMessage::ShareRedeem(ShareRedeem {
            token: "share_xyz987".into(),
        }),
    ];

    for msg in samples {
        let mut frame = encode_frame(&msg).unwrap();
        let raw_tail = b"\x00\xffRAW_FILE_BYTES_AFTER_CONTROL_FRAME";
        frame.extend_from_slice(raw_tail);

        let (decoded, rest) = decode_frame(&frame).unwrap();
        assert_eq!(decoded, msg);
        assert_eq!(rest, raw_tail);
    }
}

#[test]
fn streaming_try_decode_frame_handles_partial_and_back_to_back_frames() {
    let m1 = WireMessage::TunnelOpen(TunnelOpen {
        service: "ssh".into(),
    });
    let m2 = WireMessage::TunnelOk(TunnelOk {
        service: "ssh".into(),
    });
    let f1 = encode_frame(&m1).unwrap();
    let f2 = encode_frame(&m2).unwrap();

    let mut stream = Vec::new();
    stream.extend_from_slice(&f1);
    stream.extend_from_slice(&f2);

    // 逐字节增长，凑齐第一帧之前一律返回 Ok(None)。
    for cut in 0..f1.len() {
        assert_eq!(try_decode_frame(&stream[..cut]).unwrap(), None);
    }

    let (dec1, consumed1) = try_decode_frame(&stream).unwrap().unwrap();
    assert_eq!(dec1, m1);
    assert_eq!(consumed1, f1.len());

    let (dec2, consumed2) = try_decode_frame(&stream[consumed1..]).unwrap().unwrap();
    assert_eq!(dec2, m2);
    assert_eq!(consumed2, f2.len());
}

#[test]
fn forward_compatibility_ignores_unknown_fields_and_returns_unknown_message_type() {
    // 已知消息携带未来版本新增字段：必须忽略未知字段并正常解码。
    let future_done =
        br#"{"type":"send.done","transfer_id":"tx-9","future_metric":42,"nested":{"x":true}}"#;
    let decoded = decode_frame_body(future_done).unwrap();
    assert_eq!(
        decoded,
        WireMessage::SendDone(SendDone {
            transfer_id: "tx-9".into()
        })
    );

    // 未知消息类型：解析为 Unknown，并能构造标准 unsupported 错误回复。
    let future_msg = br#"{"type":"space.v2.checkpoint","seq":7}"#;
    let unknown = decode_frame_body(future_msg).unwrap();
    match &unknown {
        WireMessage::Unknown { msg_type, raw } => {
            assert_eq!(msg_type, "space.v2.checkpoint");
            assert_eq!(raw["seq"], 7);
            let reply = WireMessage::unsupported_for(msg_type);
            let reply_bytes = encode_frame(&reply).unwrap();
            let (reply_decoded, _) = decode_frame(&reply_bytes).unwrap();
            match reply_decoded {
                WireMessage::Error(e) => assert_eq!(e.code, ErrorCode::Unsupported),
                other => panic!("expected Error(Unsupported), got {other:?}"),
            }
        }
        other => panic!("expected Unknown, got {other:?}"),
    }
}

#[test]
fn hello_version_and_feature_negotiation() {
    let peer = Hello {
        proto: PROTO_VERSION,
        features: vec![
            "space-sync".into(),
            "resume".into(),
            "resume".into(),
            "future-ext".into(),
        ],
        epoch_chain: vec![],
        device_cert: json!({"version": 1}),
        revocations_digest: None,
    };
    let negotiated = negotiate_hello(PROTO_VERSION, &["remote-access", "resume"], &peer).unwrap();
    assert_eq!(negotiated.proto, PROTO_VERSION);
    assert_eq!(negotiated.shared_features, vec!["resume".to_string()]);

    let incompatible = Hello { proto: 2, ..peer };
    assert_eq!(
        negotiate_hello(PROTO_VERSION, &["resume"], &incompatible),
        Err(WireError::UnsupportedProtocol { local: 1, peer: 2 })
    );
}

#[test]
fn hostile_frame_headers_truncation_utf8_and_json_depth_are_rejected() {
    assert_eq!(
        decode_frame_header([0, 0, 0, 0]),
        Err(WireError::EmptyFrame)
    );
    let over = ((MAX_FRAME_BYTES + 1) as u32).to_be_bytes();
    assert_eq!(
        decode_frame_header(over),
        Err(WireError::FrameTooLarge {
            len: MAX_FRAME_BYTES + 1,
            max: MAX_FRAME_BYTES
        })
    );

    // 截断头与截断载荷
    assert!(matches!(
        decode_frame(&[0, 0]),
        Err(WireError::TruncatedFrame {
            expected: FRAME_HEADER_LEN,
            actual: 2
        })
    ));
    assert!(matches!(
        decode_frame(&[0, 0, 0, 10, b'{', b'}']),
        Err(WireError::TruncatedFrame {
            expected: 14,
            actual: 6
        })
    ));

    // 非法 UTF-8
    assert_eq!(
        decode_frame_body(&[0xff, 0xfe]),
        Err(WireError::InvalidUtf8)
    );

    // 深层嵌套 JSON（超过 MAX_JSON_DEPTH）
    let mut deep = String::new();
    for _ in 0..=MAX_JSON_DEPTH {
        deep.push_str("{\"a\":");
    }
    deep.push('1');
    for _ in 0..=MAX_JSON_DEPTH {
        deep.push('}');
    }
    assert_eq!(
        decode_frame_body(deep.as_bytes()),
        Err(WireError::JsonTooDeep {
            max: MAX_JSON_DEPTH
        })
    );

    // 字符串内部出现大量 `{` 不应误判为嵌套
    let braces_in_string = format!(
        r#"{{"type":"send.offer","transfer_id":"tx-1","text":"{}"}}"#,
        "{".repeat(100)
    );
    assert!(decode_frame_body(braces_in_string.as_bytes()).is_ok());

    // 缺少 type 或非对象
    assert_eq!(
        decode_frame_body(br#"{"hello":1}"#),
        Err(WireError::MissingMessageType)
    );
    assert_eq!(
        decode_frame_body(b"[1,2,3]"),
        Err(WireError::MissingMessageType)
    );
}

#[test]
fn semantic_limits_and_resume_alignment_are_enforced() {
    assert_eq!(align_resume_offset(0), 0);
    assert_eq!(align_resume_offset(RESUME_BLOCK_BYTES - 1), 0);
    assert_eq!(
        align_resume_offset(RESUME_BLOCK_BYTES * 3 + 123),
        RESUME_BLOCK_BYTES * 3
    );

    // 空 send.offer（既无条目也无文字）被拒
    let empty_offer = WireMessage::SendOffer(SendOffer {
        transfer_id: "tx-1".into(),
        entries: vec![],
        text: None,
    });
    assert!(matches!(
        encode_frame(&empty_offer),
        Err(WireError::InvalidField(_))
    ));

    // 内联文字超过 64 KiB 被拒
    let huge_text = WireMessage::SendOffer(SendOffer {
        transfer_id: "tx-1".into(),
        entries: vec![],
        text: Some("x".repeat(MAX_INLINE_TEXT_BYTES + 1)),
    });
    assert!(matches!(
        encode_frame(&huge_text),
        Err(WireError::InvalidField(_))
    ));

    // 条目数超过 10,000 被拒
    let entries: Vec<SendEntry> = (0..=MAX_SEND_ENTRIES)
        .map(|i| SendEntry {
            path: format!("f{i}.txt"),
            kind: EntryKind::File,
            size: 1,
        })
        .collect();
    let too_many = WireMessage::SendOffer(SendOffer {
        transfer_id: "tx-1".into(),
        entries,
        text: None,
    });
    assert!(matches!(
        encode_frame(&too_many),
        Err(WireError::InvalidField(_))
    ));

    // 续传偏移未按 4 MiB 对齐或超过文件大小被拒
    let bad_offset = WireMessage::FileBegin(FileBegin {
        transfer_id: "tx-1".into(),
        entry_index: 0,
        path: "a.bin".into(),
        size: RESUME_BLOCK_BYTES * 2,
        offset: 1024,
    });
    assert!(matches!(
        encode_frame(&bad_offset),
        Err(WireError::InvalidField(_))
    ));

    let offset_past_size = WireMessage::FileBegin(FileBegin {
        transfer_id: "tx-1".into(),
        entry_index: 0,
        path: "a.bin".into(),
        size: 100,
        offset: RESUME_BLOCK_BYTES,
    });
    assert!(matches!(
        encode_frame(&offset_past_size),
        Err(WireError::InvalidField(_))
    ));

    // 非法 BLAKE3 摘要被拒
    let bad_hash = WireMessage::FileEnd(FileEnd {
        transfer_id: "tx-1".into(),
        entry_index: 0,
        blake3: "not-hex".into(),
    });
    assert!(matches!(
        encode_frame(&bad_hash),
        Err(WireError::InvalidField(_))
    ));
}

#[test]
fn relative_path_sanitization_rejects_traversal_windows_devices_and_bidi() {
    for good in [
        "report.pdf",
        "dir/sub/file.txt",
        "照片/2026-10/IMG_0001.JPG",
        ".hidden/config",
        "console.txt",
        "com10.log",
    ] {
        assert!(
            validate_relative_path(good).is_ok(),
            "expected valid path: {good}"
        );
    }

    let deep_path = vec!["a"; 65].join("/");
    for bad in [
        "",
        "/",
        "/etc/passwd",
        "dir/",
        "a//b",
        ".",
        "..",
        "../secret",
        "a/../../b",
        "a\\b",
        "C:file.txt",
        "C:/Windows/win.ini",
        "CON",
        "con.txt",
        "dir/NUL.tar.gz",
        "aux",
        "COM1",
        "lpt9.bin",
        "trailing_space ",
        "trailing_dot.",
        "null\0byte.txt",
        "bidi\u{202e}gpj.exe",
        deep_path.as_str(),
    ] {
        assert!(
            validate_relative_path(bad).is_err(),
            "expected rejected path: {bad:?}"
        );
    }
}

#[test]
fn paged_space_index_and_page_ack_roundtrip_and_validate_cursors() {
    let page = WireMessage::SpaceIndex(SpaceIndex {
        space_id: "sp-123".into(),
        chain: vec![],
        folders: vec![],
        entries: vec![json!({"rel_path": "照片/01.jpg"})],
        is_reply: false,
        snapshot_id: Some("snap-abcdef0123456789".into()),
        page_index: 1,
        has_more: true,
        paged: true,
        cursor_folder_id: Some("fld-1".into()),
        cursor_rel_path: Some("照片/01.jpg".into()),
        total_entries: Some(10_001),
    });
    let encoded = encode_frame(&page).unwrap();
    let (decoded, rest) = decode_frame(&encoded).unwrap();
    assert!(rest.is_empty());
    assert_eq!(decoded, page);

    let ack = WireMessage::SpaceIndexPageAck(SpaceIndexPageAck {
        space_id: "sp-123".into(),
        snapshot_id: Some("snap-abcdef0123456789".into()),
        page_index: 1,
        accepted: true,
        entries_applied: 500,
        resume_after_folder_id: Some("fld-1".into()),
        resume_after_rel_path: Some("照片/01.jpg".into()),
        reason: None,
    });
    let encoded_ack = encode_frame(&ack).unwrap();
    let (decoded_ack, rest_ack) = decode_frame(&encoded_ack).unwrap();
    assert!(rest_ack.is_empty());
    assert_eq!(decoded_ack, ack);

    // 敌意路径游标必须被拒绝
    let hostile_ack = WireMessage::SpaceIndexPageAck(SpaceIndexPageAck {
        space_id: "sp-123".into(),
        snapshot_id: Some("snap-abcdef0123456789".into()),
        page_index: 0,
        accepted: true,
        entries_applied: 0,
        resume_after_folder_id: Some("fld-1".into()),
        resume_after_rel_path: Some("../etc/passwd".into()),
        reason: None,
    });
    assert!(encode_frame(&hostile_ack).is_err());
}
