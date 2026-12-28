//! S8 网络层验证：连接阶梯、假后端 UPnP、自建 UDP 中转站数据面边界与 `netsim` NAT 拓扑模拟。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aa4c_id::{DeviceCert, DeviceKey, DeviceRole, IdentityRootKey, PrimaryEpoch};
use aa4c_net::{
    ConnectFailureKind, ConnectionTier, DirectCandidate, ExpectPeer, FakeUpnpMapper,
    LocalHandshakeContext, NatBehavior, NetError, NetSim, PeerRelation, PortMapper, QuicEndpoint,
    RelayClientBridge, RelayPeerPush, RelayPolicyLimits, RelayServer, SimZone,
    connect_direct_candidates, connect_via_relay_circuit, derive_voucher_digest,
    diagnose_connect_failure, handshake_inbound, hex_decode_exact, hex_encode, read_frame,
    write_frame,
};
use aa4c_state::ReceiveMode;
use aa4c_wire::{
    AddrKind, ObservedAddr, RelayLookup, RelayOpenCircuit, RelayRegister, RelayVoucherRegister,
    SendOffer, WireMessage,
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

struct NodeFixture {
    device: DeviceKey,
    ctx: LocalHandshakeContext,
    endpoint: QuicEndpoint,
}

fn make_person_and_device(
    person_seed: u8,
    device_seed: u8,
    name: &str,
) -> (
    IdentityRootKey,
    PrimaryEpoch,
    DeviceKey,
    LocalHandshakeContext,
) {
    let person = IdentityRootKey::from_seed([person_seed; 32]);
    let device = DeviceKey::from_seed([device_seed; 32]);
    let e0 = PrimaryEpoch::genesis(&person, device.public_key(), 100).unwrap();
    let cert = DeviceCert::issue_by_root(
        &person,
        device.public_key(),
        DeviceRole::Primary,
        name,
        "linux",
        100,
    )
    .unwrap();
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
    (person, e0, device, ctx)
}

fn make_second_device(
    person: &IdentityRootKey,
    e0: &PrimaryEpoch,
    device_seed: u8,
    name: &str,
) -> NodeFixture {
    let device = DeviceKey::from_seed([device_seed; 32]);
    let cert = DeviceCert::issue_by_root(
        person,
        device.public_key(),
        DeviceRole::Standard,
        name,
        "linux",
        110,
    )
    .unwrap();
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
    let endpoint = QuicEndpoint::bind(loopback(), &device, ExpectPeer::Any).unwrap();
    NodeFixture {
        device,
        ctx,
        endpoint,
    }
}

#[tokio::test]
async fn netsim_home_office_cellular_ladder_and_fake_upnp_gates() {
    // 1. 假后端 UPnP 两道闸检查与退出拆除映射（book/src/network/ladder.md）。
    let upnp = FakeUpnpMapper::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), true);
    assert!(upnp.open_mapping(41234, false, true).unwrap().is_none());
    assert!(upnp.open_mapping(41234, true, false).unwrap().is_none());
    let lease = upnp.open_mapping(41234, true, true).unwrap().unwrap();
    assert_eq!(lease.external_addr.port(), 41234);
    assert_eq!(upnp.active_mappings().len(), 1);
    assert!(upnp.remove_mapping(41234).unwrap());
    assert!(upnp.active_mappings().is_empty());
    assert_eq!(upnp.removed_ports(), vec![41234]);

    // 2. netsim 构造「家（Open/公网）」「单位（FullCone）」「手机（FullCone）」三网段场景。
    let (me, e0, home_dev, home_ctx) = make_person_and_device(1, 10, "家里 NAS");
    let home_ep = QuicEndpoint::bind(loopback(), &home_dev, ExpectPeer::Any).unwrap();
    let office = make_second_device(&me, &e0, 11, "单位电脑");
    let phone = make_second_device(&me, &e0, 12, "随身手机");

    let sim = NetSim::new();
    sim.register_node(
        "home",
        SimZone::HomeLan,
        NatBehavior::Open,
        home_ep.local_addr().unwrap(),
    );
    sim.register_node(
        "office",
        SimZone::OfficeLan,
        NatBehavior::FullCone,
        office.endpoint.local_addr().unwrap(),
    );
    sim.register_node(
        "phone",
        SimZone::Cellular,
        NatBehavior::FullCone,
        phone.endpoint.local_addr().unwrap(),
    );

    // 后台接收端（home & office）。
    let home_accept = tokio::spawn({
        let ep = home_ep.clone();
        let ctx = home_ctx.clone();
        async move {
            let conn = ep.accept().await.unwrap().unwrap();
            handshake_inbound(conn, &ctx).await.unwrap()
        }
    });
    let office_accept = tokio::spawn({
        let ep = office.endpoint.clone();
        let ctx = office.ctx.clone();
        async move {
            loop {
                let Some(incoming) = ep.accept().await else {
                    panic!("office endpoint closed before handshake");
                };
                if let Ok(conn) = incoming
                    && let Ok(peer) = handshake_inbound(conn, &ctx).await
                {
                    return peer;
                }
            }
        }
    });

    // 场景 A：单位电脑并发尝试不可达旧 LAN 地址 + 公网 IPv6 可达地址，自动命中 PublicV6。
    let dead_port = tokio::net::UdpSocket::bind(loopback())
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let office_to_home = sim.create_udp_link("office", "home").await.unwrap();
    let conn = connect_direct_candidates(
        &office.endpoint,
        home_dev.public_key(),
        &[
            DirectCandidate {
                addr: dead_port,
                tier: ConnectionTier::Lan,
            },
            DirectCandidate {
                addr: office_to_home,
                tier: ConnectionTier::PublicV6,
            },
        ],
        &office.ctx,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(conn.tier, ConnectionTier::PublicV6);
    assert!(matches!(conn.peer.relation(), PeerRelation::MyDevice(_)));
    let _ = home_accept.await.unwrap();
    conn.peer.close(b"done");

    // 场景 B：手机（FullCone）连单位电脑（FullCone），打洞前直连失败；协调打洞后成功（Punched）。
    let phone_to_office = sim.create_udp_link("phone", "office").await.unwrap();
    let before_punch = connect_direct_candidates(
        &phone.endpoint,
        office.device.public_key(),
        &[DirectCandidate {
            addr: phone_to_office,
            tier: ConnectionTier::Punched,
        }],
        &phone.ctx,
        Duration::from_millis(300),
    )
    .await;
    assert!(before_punch.is_err());

    assert!(sim.coordinate_hole_punch("phone", "office"));
    let after_punch = connect_direct_candidates(
        &phone.endpoint,
        office.device.public_key(),
        &[DirectCandidate {
            addr: phone_to_office,
            tier: ConnectionTier::Punched,
        }],
        &phone.ctx,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(after_punch.tier, ConnectionTier::Punched);
    let _ = office_accept.await.unwrap();
    after_punch.peer.close(b"done");

    sim.shutdown();
    home_ep.shutdown().await;
    office.endpoint.shutdown().await;
    phone.endpoint.shutdown().await;
}

#[tokio::test]
async fn symmetric_nat_falls_back_to_relay_circuit_with_e2e_encrypted_quic_only() {
    // 双方均在对称 NAT 后：直连与打洞均必然失败，自动降级至自建 UDP 中转站 circuit 跑完整端到端 QUIC。
    let (me, e0, dev_a, ctx_a) = make_person_and_device(2, 20, "出差电脑");
    let ep_a = QuicEndpoint::bind(loopback(), &dev_a, ExpectPeer::Any).unwrap();
    let node_b = make_second_device(&me, &e0, 21, "家里台式机");

    let sim = NetSim::new();
    sim.register_node(
        "a",
        SimZone::OfficeLan,
        NatBehavior::Symmetric,
        ep_a.local_addr().unwrap(),
    );
    sim.register_node(
        "b",
        SimZone::Cellular,
        NatBehavior::Symmetric,
        node_b.endpoint.local_addr().unwrap(),
    );
    // 对称 NAT 下打洞必须失败。
    assert!(!sim.coordinate_hole_punch("a", "b"));

    let blocked_direct = sim.create_udp_link("a", "b").await.unwrap();
    let direct_res = connect_direct_candidates(
        &ep_a,
        node_b.device.public_key(),
        &[DirectCandidate {
            addr: blocked_direct,
            tier: ConnectionTier::PublicV4,
        }],
        &ctx_a,
        Duration::from_millis(300),
    )
    .await;
    assert!(direct_res.is_err());
    // 若无可用中转站，诊断为 SymmetricNatNoRelay。
    assert_eq!(
        diagnose_connect_failure(false, false, true, false),
        ConnectFailureKind::SymmetricNatNoRelay
    );

    // 启动中转站（开启抓包样本收集以证明中转站看不到明文控制消息与载荷）。
    let limits = RelayPolicyLimits {
        enabled: true,
        ..RelayPolicyLimits::default()
    };
    let relay = RelayServer::bind(me.public_key(), loopback(), limits)
        .await
        .unwrap();
    relay.enable_payload_capture(true);

    // 节点 B 向中转站登记，并监听中转站的 circuit 推送。
    let (push_tx_b, mut push_rx_b) = mpsc::channel(8);
    relay
        .handle_register(
            me.public_key(),
            node_b.device.public_key(),
            node_b.endpoint.local_addr().unwrap(),
            &RelayRegister {
                addrs: vec![ObservedAddr {
                    addr: blocked_direct.to_string(),
                    kind: AddrKind::PublicV4,
                    observed_at: now_secs(),
                }],
                data_udp_addr: None,
                ttl_secs: 300,
            },
            Some(push_tx_b),
        )
        .unwrap();

    // 节点 A 申请建立 circuit 连 B。
    let ready_a = relay
        .handle_open_circuit(
            me.public_key(),
            dev_a.public_key(),
            &RelayOpenCircuit {
                target_device: node_b.device.public_key().to_hex(),
                client_data_addr: loopback().to_string(),
                voucher_digest: None,
            },
        )
        .unwrap();

    // B 收到中转站推送后启动响应端 UDP 桥接器（不改 QuicEndpoint 任何代码）。
    let push_b = push_rx_b.recv().await.unwrap();
    let ready_b = match push_b {
        RelayPeerPush::CircuitReady(r) => r,
        other => panic!("expected CircuitReady, got {other:?}"),
    };
    let cid = hex_decode_exact::<16>(&ready_b.circuit_id).unwrap();
    let bridge_b = RelayClientBridge::spawn_responder(
        relay.data_addr(),
        cid,
        node_b.endpoint.local_addr().unwrap(),
    )
    .await
    .unwrap();

    // B 正常 accept QUIC，收到一条携带敏感明文秘密文字的 send.offer。
    let secret_marker = "AA4C_SUPER_SECRET_FILENAME_AND_PAYLOAD_998877";
    let accept_b = tokio::spawn({
        let ep_b = node_b.endpoint.clone();
        let ctx_b = node_b.ctx.clone();
        async move {
            let conn = ep_b.accept().await.unwrap().unwrap();
            let peer = handshake_inbound(conn, &ctx_b).await.unwrap();
            assert!(matches!(peer.relation(), PeerRelation::MyDevice(_)));
            let (mut send, mut recv) = peer.accept_bi().await.unwrap();
            let msg = read_frame(&mut recv).await.unwrap();
            write_frame(
                &mut send,
                &WireMessage::SendDone(aa4c_wire::SendDone {
                    transfer_id: "t1".to_string(),
                }),
            )
            .await
            .unwrap();
            let _ = send.finish();
            let _ = send.stopped().await;
            msg
        }
    });

    // A 经 Relayed circuit 跑完整端到端原始公钥 QUIC 握手并发送业务帧。
    let relayed = connect_via_relay_circuit(
        &ep_a,
        node_b.device.public_key(),
        relay.data_addr(),
        &ready_a.circuit_id,
        &ctx_a,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(relayed.tier, ConnectionTier::Relayed);
    let (mut send, mut recv) = relayed.peer.open_bi().await.unwrap();
    write_frame(
        &mut send,
        &WireMessage::SendOffer(SendOffer {
            transfer_id: "t1".to_string(),
            entries: Vec::new(),
            text: Some(secret_marker.to_string()),
        }),
    )
    .await
    .unwrap();
    let ack = read_frame(&mut recv).await.unwrap();
    assert!(matches!(ack, WireMessage::SendDone(_)));

    let received = accept_b.await.unwrap();
    assert!(matches!(
        received,
        WireMessage::SendOffer(SendOffer { text: Some(ref t), .. }) if t == secret_marker
    ));

    // 关键边界证明（relay.md）：中转站捕获到的全部转发 UDP 载荷均为 QUIC 密文，绝不含控制消息或明文内容。
    let captured = relay.captured_payloads();
    assert!(!captured.is_empty());
    for pkt in &captured {
        let lossy = String::from_utf8_lossy(pkt);
        assert!(!lossy.contains(secret_marker));
        assert!(!lossy.contains("send.offer"));
        assert!(!lossy.contains("transfer_id"));
    }
    let stats = relay.stats();
    assert!(stats.total_bytes_forwarded > 0);
    assert!(stats.total_packets_forwarded > 0);

    relayed.peer.close(b"done");
    drop(relayed.bridge);
    bridge_b.shutdown();
    relay.shutdown();
    sim.shutdown();
    ep_a.shutdown().await;
    node_b.endpoint.shutdown().await;
}

#[tokio::test]
async fn relay_enforces_authorization_revocation_social_limits_and_single_use_vouchers() {
    let (owner, e0, host_dev, _) = make_person_and_device(3, 30, "主人电脑");
    let owner_dev2 = make_second_device(&owner, &e0, 31, "主人手机");
    let (bob, _, bob_dev, _) = make_person_and_device(4, 40, "联系人 Bob");
    let (stranger, _, stranger_dev, _) = make_person_and_device(5, 50, "陌生人 Eve");

    let mut allowed = BTreeSet::new();
    allowed.insert(bob.public_key());
    let limits = RelayPolicyLimits {
        enabled: true,
        max_circuits_total: 8,
        social_max_circuits: 1,
        social_allowed_persons: allowed,
        ..RelayPolicyLimits::default()
    };
    let relay = RelayServer::bind(owner.public_key(), loopback(), limits)
        .await
        .unwrap();

    let reg = |addrs: &str| RelayRegister {
        addrs: vec![ObservedAddr {
            addr: addrs.to_string(),
            kind: AddrKind::PublicV4,
            observed_at: now_secs(),
        }],
        data_udp_addr: None,
        ttl_secs: 300,
    };

    // 主人设备与已授权社交联系人 Bob 可以登记；陌生人 Eve 登记被拒。
    relay
        .handle_register(
            owner.public_key(),
            host_dev.public_key(),
            loopback(),
            &reg("127.0.0.1:9001"),
            None,
        )
        .unwrap();
    relay
        .handle_register(
            owner.public_key(),
            owner_dev2.device.public_key(),
            loopback(),
            &reg("127.0.0.1:9002"),
            None,
        )
        .unwrap();
    relay
        .handle_register(
            bob.public_key(),
            bob_dev.public_key(),
            loopback(),
            &reg("127.0.0.1:9003"),
            None,
        )
        .unwrap();
    assert!(matches!(
        relay.handle_register(
            stranger.public_key(),
            stranger_dev.public_key(),
            loopback(),
            &reg("127.0.0.1:9004"),
            None
        ),
        Err(NetError::RelayRejected(_))
    ));

    // 陌生人无担保无法 lookup 或 open_circuit。
    assert!(matches!(
        relay.handle_lookup(
            stranger.public_key(),
            stranger_dev.public_key(),
            &RelayLookup {
                target_device: host_dev.public_key().to_hex(),
                voucher_digest: None,
            }
        ),
        Err(NetError::RelayRejected(_))
    ));

    // 主人 host_dev 为一次性链接登记担保许可（只给派生值，不给原始口令）。
    let digest_hex = hex_encode(&derive_voucher_digest("one-time-secret-token"));
    relay
        .handle_voucher_register(
            owner.public_key(),
            host_dev.public_key(),
            &RelayVoucherRegister {
                voucher_digest: digest_hex.clone(),
                expires_at: now_secs() + 600,
                max_bytes: 1024 * 1024,
            },
        )
        .unwrap();

    // 持链接担保许可的陌生人试图连主人的「另一台」设备 owner_dev2 必须被拒！
    assert!(matches!(
        relay.handle_open_circuit(
            stranger.public_key(),
            stranger_dev.public_key(),
            &RelayOpenCircuit {
                target_device: owner_dev2.device.public_key().to_hex(),
                client_data_addr: loopback().to_string(),
                voucher_digest: Some(digest_hex.clone()),
            }
        ),
        Err(NetError::RelayRejected(_))
    ));

    // 连向登记担保的 host_dev 成功一次，且立刻消耗：第二次重放被拒！
    let _c1 = relay
        .handle_open_circuit(
            stranger.public_key(),
            stranger_dev.public_key(),
            &RelayOpenCircuit {
                target_device: host_dev.public_key().to_hex(),
                client_data_addr: loopback().to_string(),
                voucher_digest: Some(digest_hex.clone()),
            },
        )
        .unwrap();
    assert!(matches!(
        relay.handle_open_circuit(
            stranger.public_key(),
            stranger_dev.public_key(),
            &RelayOpenCircuit {
                target_device: host_dev.public_key().to_hex(),
                client_data_addr: loopback().to_string(),
                voucher_digest: Some(digest_hex),
            }
        ),
        Err(NetError::RelayRejected(_))
    ));

    // 此时社交 circuit 已占满配额（social_max_circuits = 1）：
    // Bob 申请第二条社交 circuit 被拒，但主人自己的设备间（非社交配额）仍然可以建立！
    assert!(matches!(
        relay.handle_open_circuit(
            bob.public_key(),
            bob_dev.public_key(),
            &RelayOpenCircuit {
                target_device: host_dev.public_key().to_hex(),
                client_data_addr: loopback().to_string(),
                voucher_digest: None,
            }
        ),
        Err(NetError::RelayRejected(_))
    ));
    let _owner_c = relay
        .handle_open_circuit(
            owner.public_key(),
            owner_dev2.device.public_key(),
            &RelayOpenCircuit {
                target_device: host_dev.public_key().to_hex(),
                client_data_addr: loopback().to_string(),
                voucher_digest: None,
            },
        )
        .unwrap();

    // 吊销 owner_dev2：立即切断其活跃 circuit 且后续请求被拒！
    relay.revoke_device(owner_dev2.device.public_key());
    assert_eq!(relay.stats().active_circuits, 1); // 仅剩 stranger 的那条
    assert!(matches!(
        relay.handle_open_circuit(
            owner.public_key(),
            owner_dev2.device.public_key(),
            &RelayOpenCircuit {
                target_device: host_dev.public_key().to_hex(),
                client_data_addr: loopback().to_string(),
                voucher_digest: None,
            }
        ),
        Err(NetError::PeerRevoked)
    ));

    relay.shutdown();
    owner_dev2.endpoint.shutdown().await;
}
