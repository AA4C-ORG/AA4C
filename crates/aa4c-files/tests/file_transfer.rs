//! S5 真实 QUIC 端到端文件/文件夹/文字传输、4 MiB 续传、损坏重传、显式取消与冷却门控测试。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aa4c_files::{
    FilesError, GateDecision, InboxGate, OfferDecision, PART_SUFFIX, REJECT_COOLDOWN_SECS,
    SendPlan, cancel_channel, receive_transfer, send_transfer,
};
use aa4c_id::{DeviceCert, DeviceKey, DeviceRole, IdentityRootKey, PrimaryEpoch};
use aa4c_net::{
    ExpectPeer, LocalHandshakeContext, PeerConnection, PeerRelation, QuicEndpoint,
    handshake_inbound, handshake_outbound,
};
use aa4c_state::{GrantedRoot, ReceiveMode};
use aa4c_wire::RESUME_BLOCK_BYTES;

const WAIT: Duration = Duration::from_secs(15);

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// 在进程内拉起两台已通过原始公钥 QUIC + Hello 证书链认证的「我的设备」连接对。
async fn connected_pair() -> (QuicEndpoint, QuicEndpoint, PeerConnection, PeerConnection) {
    let me = IdentityRootKey::from_seed([7; 32]);
    let dev_a = DeviceKey::from_seed([11; 32]);
    let dev_b = DeviceKey::from_seed([12; 32]);
    let e0 = PrimaryEpoch::genesis(&me, dev_a.public_key(), 100).unwrap();
    let cert_a = DeviceCert::issue_by_root(
        &me,
        dev_a.public_key(),
        DeviceRole::Primary,
        "A",
        "macos",
        100,
    )
    .unwrap();
    let cert_b = DeviceCert::issue_standard_by_primary(
        me.public_key(),
        &dev_a,
        dev_b.public_key(),
        "B",
        "linux",
        101,
    )
    .unwrap();

    let ctx_a = LocalHandshakeContext {
        person: me.public_key(),
        epoch_chain: vec![e0.clone()],
        device_cert: cert_a,
        revocations: BTreeMap::new(),
        contacts: BTreeMap::new(),
        space_members: BTreeMap::new(),
        receive_mode: ReceiveMode::ContactsOnly,
        allow_stranger_with_token: false,
        features: vec!["resume".into()],
    };
    let ctx_b = LocalHandshakeContext {
        person: me.public_key(),
        epoch_chain: vec![e0],
        device_cert: cert_b,
        revocations: BTreeMap::new(),
        contacts: BTreeMap::new(),
        space_members: BTreeMap::new(),
        receive_mode: ReceiveMode::ContactsOnly,
        allow_stranger_with_token: false,
        features: vec!["resume".into()],
    };

    let ep_a = QuicEndpoint::bind(loopback(), &dev_a, ExpectPeer::Any).unwrap();
    let ep_b = QuicEndpoint::bind(loopback(), &dev_b, ExpectPeer::Any).unwrap();
    let addr_b = ep_b.local_addr().unwrap();

    let accept_task = tokio::spawn({
        let ep_b = ep_b.clone();
        async move {
            let conn = ep_b.accept().await.unwrap().unwrap();
            handshake_inbound(conn, &ctx_b).await.unwrap()
        }
    });
    let raw_a = ep_a.dial(addr_b, dev_b.public_key()).await.unwrap();
    let peer_a = handshake_outbound(raw_a, &ctx_a).await.unwrap();
    let peer_b = accept_task.await.unwrap();
    (ep_a, ep_b, peer_a, peer_b)
}

#[tokio::test]
async fn folder_files_granted_root_and_inline_text_transfer_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src_album");
    let recv_dir = tmp.path().join("inbox");
    fs::create_dir_all(src_dir.join("子目录")).unwrap();
    fs::create_dir_all(&recv_dir).unwrap();

    fs::write(src_dir.join("说明.txt"), "你好 AA4C".as_bytes()).unwrap();
    fs::write(src_dir.join("子目录/empty.bin"), b"").unwrap();
    fs::write(src_dir.join("子目录/data.bin"), vec![0x5Au8; 150_000]).unwrap();

    // 在源目录中放入符号链接，发送文件夹时必须跳过，不泄露根外文件。
    #[cfg(unix)]
    {
        let secret = tmp.path().join("secret.txt");
        fs::write(&secret, b"do-not-send").unwrap();
        std::os::unix::fs::symlink(&secret, src_dir.join("sneaky_link.txt")).unwrap();
    }

    let (ep_a, ep_b, peer_a, peer_b) = connected_pair().await;
    let save_root = GrantedRoot::open_ambient(&recv_dir).unwrap();

    // 1. 文件夹传输（含中文名、空文件与 150 KB 文件）
    let plan = SendPlan::from_host_paths("tx-folder", std::slice::from_ref(&src_dir)).unwrap();
    let (_cancel_tx, cancel_rx) = cancel_channel();

    let recv_task = tokio::spawn({
        let save_root_dir = recv_dir.clone();
        async move {
            let root = GrantedRoot::open_ambient(&save_root_dir).unwrap();
            receive_transfer(&peer_b, &root, |_| OfferDecision::Accept, |_| {}).await
        }
    });

    let send_res = tokio::time::timeout(WAIT, send_transfer(&peer_a, &plan, &cancel_rx, |_| {}))
        .await
        .unwrap()
        .unwrap();
    let recv_res = tokio::time::timeout(WAIT, recv_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    assert_eq!(send_res.files_sent, 3);
    assert_eq!(recv_res.files_received.len(), 3);
    assert_eq!(
        fs::read(recv_dir.join("src_album/说明.txt")).unwrap(),
        "你好 AA4C".as_bytes()
    );
    assert_eq!(
        fs::read(recv_dir.join("src_album/子目录/empty.bin")).unwrap(),
        b""
    );
    assert_eq!(
        fs::read(recv_dir.join("src_album/子目录/data.bin")).unwrap(),
        vec![0x5Au8; 150_000]
    );
    assert!(!recv_dir.join("src_album/sneaky_link.txt").exists());

    // 2. 纯内联文字传输 + 3. GrantedRoot 沙箱发送（复用同一对端点建新连接）
    let (ep_a2, ep_b2, peer_a2, peer_b2) = connected_pair().await;
    let text_plan = SendPlan::text("tx-text", "https://aa4c.com 会议记录").unwrap();
    let recv_text = tokio::spawn({
        let root_path = recv_dir.clone();
        async move {
            let root = GrantedRoot::open_ambient(&root_path).unwrap();
            receive_transfer(&peer_b2, &root, |_| OfferDecision::Accept, |_| {}).await
        }
    });
    let text_sent = send_transfer(&peer_a2, &text_plan, &cancel_rx, |_| {})
        .await
        .unwrap();
    let text_got = recv_text.await.unwrap().unwrap();
    assert_eq!(text_sent.files_sent, 0);
    assert_eq!(text_got.text.as_deref(), Some("https://aa4c.com 会议记录"));

    // GrantedRoot 发送源测试
    let granted_src = Arc::new(GrantedRoot::open_ambient(&src_dir).unwrap());
    let granted_plan =
        SendPlan::from_granted_files("tx-granted", vec![(granted_src, "说明.txt".into())]).unwrap();
    let (ep_a3, ep_b3, peer_a3, peer_b3) = connected_pair().await;
    let recv_g = tokio::spawn(async move {
        receive_transfer(&peer_b3, &save_root, |_| OfferDecision::Accept, |_| {}).await
    });
    let g_sent = send_transfer(&peer_a3, &granted_plan, &cancel_rx, |_| {})
        .await
        .unwrap();
    let g_got = recv_g.await.unwrap().unwrap();
    assert_eq!(g_sent.files_sent, 1);
    assert_eq!(g_got.files_received, vec!["说明.txt".to_string()]);
    assert_eq!(
        fs::read(recv_dir.join("说明.txt")).unwrap(),
        "你好 AA4C".as_bytes()
    );

    ep_a.shutdown().await;
    ep_b.shutdown().await;
    ep_a2.shutdown().await;
    ep_b2.shutdown().await;
    ep_a3.shutdown().await;
    ep_b3.shutdown().await;
}

#[tokio::test]
async fn resume_at_4mib_boundary_and_retry_on_corrupted_part_file() {
    let tmp = tempfile::tempdir().unwrap();
    let src_file = tmp.path().join("big.bin");
    let recv_dir = tmp.path().join("inbox");
    fs::create_dir_all(&recv_dir).unwrap();

    // 构造 5.5 MiB 确定性数据。
    let total_len = (RESUME_BLOCK_BYTES as usize) + 1_500_000;
    let payload: Vec<u8> = (0..total_len)
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect();
    fs::write(&src_file, &payload).unwrap();

    // 场景 A：已有前 4 MiB 正确数据 + 200 KiB 脏尾部 -> 按 4 MiB 边界续传，仅传最后 1.5 MiB。
    let part_path = recv_dir.join(format!("big.bin{PART_SUFFIX}"));
    let mut partial = payload[..(RESUME_BLOCK_BYTES as usize)].to_vec();
    partial.extend_from_slice(&vec![0xEE; 200_000]);
    fs::write(&part_path, &partial).unwrap();

    let (ep_a, ep_b, peer_a, peer_b) = connected_pair().await;
    let plan = SendPlan::from_host_paths("tx-resume", std::slice::from_ref(&src_file)).unwrap();
    let (_cancel_tx, cancel_rx) = cancel_channel();

    let recv_task = tokio::spawn({
        let dir = recv_dir.clone();
        async move {
            let root = GrantedRoot::open_ambient(&dir).unwrap();
            receive_transfer(&peer_b, &root, |_| OfferDecision::Accept, |_| {}).await
        }
    });
    let send_out = tokio::time::timeout(WAIT, send_transfer(&peer_a, &plan, &cancel_rx, |_| {}))
        .await
        .unwrap()
        .unwrap();
    let recv_out = tokio::time::timeout(WAIT, recv_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    assert_eq!(send_out.resumed_bytes, RESUME_BLOCK_BYTES);
    assert_eq!(send_out.bytes_transferred, 1_500_000);
    assert_eq!(recv_out.resumed_bytes, RESUME_BLOCK_BYTES);
    assert_eq!(recv_out.bytes_transferred, 1_500_000);
    assert!(!part_path.exists());
    assert_eq!(fs::read(recv_dir.join("big.bin")).unwrap(), payload);

    // 场景 B：已有的 `.aa4c-part` 前 4 MiB 有 1 字节损坏 -> BLAKE3 校验失败 -> 自动从 0 重传并成功！
    fs::remove_file(recv_dir.join("big.bin")).unwrap();
    let mut corrupted = payload[..(RESUME_BLOCK_BYTES as usize)].to_vec();
    corrupted[1024] ^= 0xFF;
    fs::write(&part_path, &corrupted).unwrap();

    let (ep_a2, ep_b2, peer_a2, peer_b2) = connected_pair().await;
    let recv_retry = tokio::spawn({
        let dir = recv_dir.clone();
        async move {
            let root = GrantedRoot::open_ambient(&dir).unwrap();
            receive_transfer(&peer_b2, &root, |_| OfferDecision::Accept, |_| {}).await
        }
    });
    let retry_send = tokio::time::timeout(WAIT, send_transfer(&peer_a2, &plan, &cancel_rx, |_| {}))
        .await
        .unwrap()
        .unwrap();
    let retry_recv = tokio::time::timeout(WAIT, recv_retry)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    assert_eq!(retry_send.files_sent, 1);
    assert_eq!(retry_send.resumed_bytes, 0); // 重传从 0 开始
    assert_eq!(retry_send.bytes_transferred, total_len as u64);
    assert_eq!(retry_recv.files_received, vec!["big.bin".to_string()]);
    assert_eq!(fs::read(recv_dir.join("big.bin")).unwrap(), payload);

    ep_a.shutdown().await;
    ep_b.shutdown().await;
    ep_a2.shutdown().await;
    ep_b2.shutdown().await;
}

#[tokio::test]
async fn rejection_and_explicit_cancel_clean_up_part_files() {
    let tmp = tempfile::tempdir().unwrap();
    let src_file = tmp.path().join("doc.bin");
    let recv_dir = tmp.path().join("inbox");
    fs::create_dir_all(&recv_dir).unwrap();
    fs::write(&src_file, vec![1u8; 4096]).unwrap();

    // 1. 接收方明确拒绝
    let (ep_a, ep_b, peer_a, peer_b) = connected_pair().await;
    let plan = SendPlan::from_host_paths("tx-rej", std::slice::from_ref(&src_file)).unwrap();
    let (_cancel_tx, cancel_rx) = cancel_channel();

    let recv_rej = tokio::spawn({
        let dir = recv_dir.clone();
        async move {
            let root = GrantedRoot::open_ambient(&dir).unwrap();
            receive_transfer(
                &peer_b,
                &root,
                |_| OfferDecision::Reject(Some("no thanks".to_string())),
                |_| {},
            )
            .await
        }
    });
    let s_err = send_transfer(&peer_a, &plan, &cancel_rx, |_| {})
        .await
        .unwrap_err();
    let r_err = recv_rej.await.unwrap().unwrap_err();
    assert!(matches!(s_err, FilesError::Rejected(Some(ref r)) if r == "no thanks"));
    assert!(matches!(r_err, FilesError::Rejected(_)));
    assert!(!recv_dir.join("doc.bin").exists());

    // 2. 发送方明确取消：接收方自动清理残留 `.aa4c-part`。
    let stale_part = recv_dir.join(format!("doc.bin{PART_SUFFIX}"));
    fs::write(&stale_part, b"partial").unwrap();

    let (ep_a2, ep_b2, peer_a2, peer_b2) = connected_pair().await;
    let (cancel_tx, cancel_rx2) = cancel_channel();
    cancel_tx.cancel();

    let recv_cancel = tokio::spawn({
        let dir = recv_dir.clone();
        async move {
            let root = GrantedRoot::open_ambient(&dir).unwrap();
            receive_transfer(&peer_b2, &root, |_| OfferDecision::Accept, |_| {}).await
        }
    });
    let sc = send_transfer(&peer_a2, &plan, &cancel_rx2, |_| {})
        .await
        .unwrap_err();
    let rc = recv_cancel.await.unwrap().unwrap_err();
    assert!(matches!(sc, FilesError::Cancelled(_)));
    assert!(matches!(rc, FilesError::Cancelled(_)));
    assert!(
        !stale_part.exists(),
        "explicit cancel must remove .aa4c-part"
    );

    ep_a.shutdown().await;
    ep_b.shutdown().await;
    ep_a2.shutdown().await;
    ep_b2.shutdown().await;
}

#[test]
fn inbox_gate_enforces_auto_accept_limits_and_10min_rejection_cooldown() {
    let mut gate = InboxGate::new();
    let my_dev = DeviceKey::from_seed([1; 32]).public_key();
    let contact_dev = DeviceKey::from_seed([2; 32]).public_key();
    let stranger_a = DeviceKey::from_seed([3; 32]).public_key();

    let my_rel = PeerRelation::MyDevice(aa4c_id::VerifiedDevice {
        person: my_dev,
        person_fingerprint: my_dev.fingerprint(),
        device: my_dev,
        device_fingerprint: my_dev.fingerprint(),
        role: DeviceRole::Primary,
        active_epoch: 0,
        name: "me".into(),
        platform: "macos".into(),
    });
    let contact_rel = PeerRelation::Contact {
        verified: aa4c_id::VerifiedDevice {
            person: contact_dev,
            person_fingerprint: contact_dev.fingerprint(),
            device: contact_dev,
            device_fingerprint: contact_dev.fingerprint(),
            role: DeviceRole::Primary,
            active_epoch: 0,
            name: "alice".into(),
            platform: "linux".into(),
        },
        remark: "张三".into(),
    };
    let stranger_rel = PeerRelation::Stranger {
        device: stranger_a,
        verified: None,
    };

    // 我的设备免确认；联系人按设置；陌生人永不免确认。
    assert_eq!(
        gate.evaluate_offer(my_dev, &my_rel, false, "t0", 100),
        GateDecision::AutoAccept
    );
    assert_eq!(
        gate.evaluate_offer(contact_dev, &contact_rel, true, "t1", 100),
        GateDecision::AutoAccept
    );
    assert_eq!(
        gate.evaluate_offer(stranger_a, &stranger_rel, true, "t2", 100),
        GateDecision::NeedsConfirmation
    );

    // 同一来源并发第 2 个请求被限流（Busy）。
    assert_eq!(
        gate.evaluate_offer(stranger_a, &stranger_rel, false, "t3", 101),
        GateDecision::Busy
    );

    // 拒绝后进入 600 秒冷却期。
    gate.mark_rejected(stranger_a, "t2", 105);
    assert_eq!(
        gate.evaluate_offer(stranger_a, &stranger_rel, false, "t4", 205),
        GateDecision::InCooldown {
            retry_after_secs: REJECT_COOLDOWN_SECS - 100
        }
    );
    // 冷却期结束后恢复正常待确认。
    assert_eq!(
        gate.evaluate_offer(
            stranger_a,
            &stranger_rel,
            false,
            "t5",
            105 + REJECT_COOLDOWN_SECS
        ),
        GateDecision::NeedsConfirmation
    );
    gate.mark_accepted(&stranger_a, "t5");
    assert_eq!(gate.pending_count(), 0);

    // 全局待确认上限 5：第 6 个不同来源被拒。
    for i in 0u8..5 {
        let dev = DeviceKey::from_seed([50 + i; 32]).public_key();
        let rel = PeerRelation::Stranger {
            device: dev,
            verified: None,
        };
        assert_eq!(
            gate.evaluate_offer(dev, &rel, false, &format!("g{i}"), 2000),
            GateDecision::NeedsConfirmation
        );
    }
    let sixth = DeviceKey::from_seed([60; 32]).public_key();
    assert_eq!(
        gate.evaluate_offer(
            sixth,
            &PeerRelation::Stranger {
                device: sixth,
                verified: None
            },
            false,
            "g6",
            2000
        ),
        GateDecision::Busy
    );
}
