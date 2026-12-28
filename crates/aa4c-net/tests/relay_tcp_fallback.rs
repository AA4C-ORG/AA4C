//! S12 中转站极窄 TLS 1.3 over TCP 回退通道验证（ADR 0022）：
//! 1. `netsim` 屏蔽全部 UDP（`UdpBlocked`）时经 TLS/TCP 回退完成端到端 QUIC 传输；
//! 2. 中转站抓包证明依然只看到内层 QUIC 密文，绝无明文控制消息或内容；
//! 3. 有界队列（64 帧）满载时非阻塞丢包，绝不无限缓存或死锁。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aa4c_id::{DeviceCert, DeviceKey, DeviceRole, IdentityRootKey, PrimaryEpoch};
use aa4c_net::{
    ConnectionTier, DirectCandidate, ExpectPeer, LocalHandshakeContext, MAX_TCP_FALLBACK_QUEUE_LEN,
    NatBehavior, NetError, NetSim, PeerRelation, QuicEndpoint, RelayPolicyLimits, RelayServer,
    RelayTcpFallbackServer, SimZone, connect_direct_candidates, connect_via_relay_tcp_fallback,
    handshake_inbound, hex_decode_exact, read_frame, register_with_relay_via_tcp, write_frame,
};
use aa4c_state::ReceiveMode;
use aa4c_wire::{
    AddrKind, ObservedAddr, RelayOpenCircuit, RelayRegister, SendDone, SendOffer, WireMessage,
};
use tokio::sync::mpsc;

fn loopback() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn make_device(
    person: &IdentityRootKey,
    e0: &PrimaryEpoch,
    dev_seed: u8,
    role: DeviceRole,
    name: &str,
) -> (DeviceKey, LocalHandshakeContext, QuicEndpoint) {
    let dev = DeviceKey::from_seed([dev_seed; 32]);
    let cert =
        DeviceCert::issue_by_root(person, dev.public_key(), role, name, "linux", 100).unwrap();
    let ctx = LocalHandshakeContext {
        person: person.public_key(),
        epoch_chain: vec![e0.clone()],
        device_cert: cert,
        revocations: BTreeMap::new(),
        contacts: BTreeMap::new(),
        space_members: BTreeMap::new(),
        receive_mode: ReceiveMode::ContactsOnly,
        allow_stranger_with_token: false,
        features: vec!["resume".into(), "relay".into()],
    };
    let ep = QuicEndpoint::bind(loopback(), &dev, ExpectPeer::Any).unwrap();
    (dev, ctx, ep)
}

#[tokio::test]
async fn netsim_udp_blocked_falls_back_to_tls_tcp_relay_with_e2e_quic_and_zero_plaintext() {
    let person = IdentityRootKey::from_seed([71; 32]);
    let relay_dev = DeviceKey::from_seed([72; 32]);
    let e0 = PrimaryEpoch::genesis(&person, relay_dev.public_key(), 100).unwrap();
    let relay_cert = DeviceCert::issue_by_root(
        &person,
        relay_dev.public_key(),
        DeviceRole::Primary,
        "Home-Relay",
        "linux",
        100,
    )
    .unwrap();
    let relay_ctx = LocalHandshakeContext {
        person: person.public_key(),
        epoch_chain: vec![e0.clone()],
        device_cert: relay_cert,
        revocations: BTreeMap::new(),
        contacts: BTreeMap::new(),
        space_members: BTreeMap::new(),
        receive_mode: ReceiveMode::ContactsOnly,
        allow_stranger_with_token: true,
        features: vec!["relay".into()],
    };

    let (dev_a, ctx_a, ep_a) = make_device(&person, &e0, 73, DeviceRole::Standard, "Office-PC");
    let (dev_b, ctx_b, ep_b) = make_device(&person, &e0, 74, DeviceRole::Standard, "Home-NAS");

    // 1. netsim 模拟企业防火墙彻底屏蔽 UDP（UdpBlocked）：直连 UDP 100% 失败。
    let sim = NetSim::new();
    sim.register_node(
        "office",
        SimZone::OfficeLan,
        NatBehavior::UdpBlocked,
        ep_a.local_addr().unwrap(),
    );
    sim.register_node(
        "home",
        SimZone::HomeLan,
        NatBehavior::Open,
        ep_b.local_addr().unwrap(),
    );
    let blocked_link = sim.create_udp_link("office", "home").await.unwrap();
    assert!(
        connect_direct_candidates(
            &ep_a,
            dev_b.public_key(),
            &[DirectCandidate {
                addr: blocked_link,
                tier: ConnectionTier::PublicV4,
            }],
            &ctx_a,
            Duration::from_millis(250),
        )
        .await
        .is_err()
    );

    // 2. 启动共用策略的 UDP RelayServer + 极窄 TLS 1.3 over TCP 回退服务端。
    let limits = RelayPolicyLimits {
        enabled: true,
        ..RelayPolicyLimits::default()
    };
    let relay = RelayServer::bind(person.public_key(), loopback(), limits)
        .await
        .unwrap();
    relay.enable_payload_capture(true);
    let tcp_srv = RelayTcpFallbackServer::bind(
        loopback(),
        &relay_dev,
        relay.clone(),
        Arc::new({
            let c = relay_ctx.clone();
            move || Ok(c.clone())
        }),
    )
    .await
    .unwrap();

    // 3. 被连端 B 经 TLS/TCP 登记到中转站。
    let (_ack, _reg_guard_b) = register_with_relay_via_tcp(
        tcp_srv.listen_addr(),
        relay_dev.public_key(),
        &dev_b,
        &ctx_b,
        ep_b.local_addr().unwrap(),
        vec![ObservedAddr {
            addr: blocked_link.to_string(),
            kind: AddrKind::PublicV4,
            observed_at: now_secs(),
        }],
    )
    .await
    .unwrap();

    // 陌生人试图经 TLS/TCP 登记到本中转站必须被拒。
    let stranger_person = IdentityRootKey::from_seed([99; 32]);
    let stranger_dev = DeviceKey::from_seed([98; 32]);
    let se0 = PrimaryEpoch::genesis(&stranger_person, stranger_dev.public_key(), 100).unwrap();
    let scert = DeviceCert::issue_by_root(
        &stranger_person,
        stranger_dev.public_key(),
        DeviceRole::Primary,
        "Stranger",
        "linux",
        100,
    )
    .unwrap();
    let sctx = LocalHandshakeContext {
        person: stranger_person.public_key(),
        epoch_chain: vec![se0],
        device_cert: scert,
        revocations: BTreeMap::new(),
        contacts: BTreeMap::new(),
        space_members: BTreeMap::new(),
        receive_mode: ReceiveMode::ContactsOnly,
        allow_stranger_with_token: false,
        features: vec![],
    };
    assert!(matches!(
        register_with_relay_via_tcp(
            tcp_srv.listen_addr(),
            relay_dev.public_key(),
            &stranger_dev,
            &sctx,
            loopback(),
            vec![],
        )
        .await,
        Err(NetError::RelayRejected(_))
    ));

    // 4. B 正常接收端到端 QUIC 连接，A 经 TLS/TCP 回退连向 B 并发送敏感文字。
    let secret_marker = "AA4C_TCP_FALLBACK_E2E_SECRET_424242";
    let accept_b = tokio::spawn({
        let ep_b = ep_b.clone();
        let ctx_b = ctx_b.clone();
        async move {
            let raw = ep_b.accept().await.unwrap().unwrap();
            let peer = handshake_inbound(raw, &ctx_b).await.unwrap();
            assert!(matches!(peer.relation(), PeerRelation::MyDevice(_)));
            let (mut send, mut recv) = peer.accept_bi().await.unwrap();
            let msg = read_frame(&mut recv).await.unwrap();
            write_frame(
                &mut send,
                &WireMessage::SendDone(SendDone {
                    transfer_id: "tcp-t1".to_string(),
                }),
            )
            .await
            .unwrap();
            let _ = send.finish();
            let _ = send.stopped().await;
            msg
        }
    });

    let conn = connect_via_relay_tcp_fallback(
        &ep_a,
        dev_b.public_key(),
        tcp_srv.listen_addr(),
        relay_dev.public_key(),
        &dev_a,
        &ctx_a,
        None,
        Duration::from_secs(4),
    )
    .await
    .unwrap();
    assert_eq!(conn.tier, ConnectionTier::RelayedTcp);
    assert_eq!(conn.tier.label_zh(), "经中转站（TCP 回退，较慢）");

    let (mut send, mut recv) = conn.peer.open_bi().await.unwrap();
    write_frame(
        &mut send,
        &WireMessage::SendOffer(SendOffer {
            transfer_id: "tcp-t1".to_string(),
            entries: Vec::new(),
            text: Some(secret_marker.to_string()),
        }),
    )
    .await
    .unwrap();
    let done = read_frame(&mut recv).await.unwrap();
    assert!(matches!(done, WireMessage::SendDone(_)));

    let got = accept_b.await.unwrap();
    assert!(matches!(
        got,
        WireMessage::SendOffer(SendOffer { text: Some(ref t), .. }) if t == secret_marker
    ));

    // 5. 关键边界证明：中转站看到的全部载荷均是内层 QUIC 密文，绝不含明文控制消息或内容！
    let captured = relay.captured_payloads();
    assert!(!captured.is_empty());
    for pkt in &captured {
        let lossy = String::from_utf8_lossy(pkt);
        assert!(!lossy.contains(secret_marker));
        assert!(!lossy.contains("send.offer"));
        assert!(!lossy.contains("tcp-t1"));
    }

    conn.peer.close(b"done");
    drop(conn.tcp_guard);
    tcp_srv.shutdown();
    relay.shutdown();
    sim.shutdown();
    ep_a.shutdown().await;
    ep_b.shutdown().await;
}

#[tokio::test]
async fn tcp_fallback_bounded_queue_drops_packets_instead_of_unbounded_buffering() {
    let person = IdentityRootKey::from_seed([81; 32]);
    let dev_a = DeviceKey::from_seed([82; 32]);
    let dev_b = DeviceKey::from_seed([83; 32]);

    let limits = RelayPolicyLimits {
        enabled: true,
        max_bandwidth_bytes_per_sec: 0, // 关闭带宽限制，专门测试有界队列丢包上限
        ..RelayPolicyLimits::default()
    };
    let relay = RelayServer::bind(person.public_key(), loopback(), limits)
        .await
        .unwrap();

    relay
        .handle_register(
            person.public_key(),
            dev_b.public_key(),
            loopback(),
            &RelayRegister {
                addrs: vec![],
                data_udp_addr: None,
                ttl_secs: 300,
            },
            None,
        )
        .unwrap();
    let ready = relay
        .handle_open_circuit(
            person.public_key(),
            dev_a.public_key(),
            &RelayOpenCircuit {
                target_device: dev_b.public_key().to_hex(),
                client_data_addr: loopback().to_string(),
                voucher_digest: None,
            },
        )
        .unwrap();
    let cid = hex_decode_exact::<16>(&ready.circuit_id).unwrap();

    // 为 side=1（慢消费对端）绑定容量为 MAX_TCP_FALLBACK_QUEUE_LEN 的队列且故意不消费。
    let (slow_tx, _hold_rx) = mpsc::channel::<Vec<u8>>(MAX_TCP_FALLBACK_QUEUE_LEN);
    let (sender_tx, _hold_sender_rx) = mpsc::channel::<Vec<u8>>(MAX_TCP_FALLBACK_QUEUE_LEN);
    assert!(relay.bind_tcp_circuit_side(cid, 1, slow_tx));

    let total_sent = MAX_TCP_FALLBACK_QUEUE_LEN + 120;
    let payload = [0xEEu8; 256];
    for _ in 0..total_sent {
        relay
            .forward_datagram_from_tcp(cid, 0, &payload, &sender_tx)
            .await;
    }

    let stats = relay.stats();
    assert!(
        stats.total_packets_dropped >= 120,
        "expected bounded queue to drop overflow packets, got {:?}",
        stats
    );

    relay.shutdown();
}
