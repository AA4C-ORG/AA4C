//! S4 原始公钥 QUIC 握手、信标发现对接、`Hello` 证书链验签与关系判定测试。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use aa4c_id::{DeviceCert, DeviceKey, DeviceRole, IdentityRootKey, PrimaryEpoch, Revocation};
use aa4c_net::{
    BeaconReceiver, ConnectionCard, ExpectPeer, LocalHandshakeContext, NetError, OsRandom,
    PeerRelation, QuicEndpoint, build_cycle, finish_gracefully, handshake_inbound,
    handshake_outbound, peer_public_key, public_key_from_spki, read_frame, write_frame,
};
use aa4c_state::{DiscoverySecret, ReceiveMode};
use aa4c_wire::{SendDone, WireMessage};

const WAIT: Duration = Duration::from_secs(10);

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

struct TestNode {
    person_root: IdentityRootKey,
    device_key: DeviceKey,
    ctx: LocalHandshakeContext,
}

fn make_primary_node(root_seed: u8, dev_seed: u8, name: &str, mode: ReceiveMode) -> TestNode {
    let person_root = IdentityRootKey::from_seed([root_seed; 32]);
    let device_key = DeviceKey::from_seed([dev_seed; 32]);
    let e0 = PrimaryEpoch::genesis(&person_root, device_key.public_key(), 100).unwrap();
    let cert = DeviceCert::issue_by_root(
        &person_root,
        device_key.public_key(),
        DeviceRole::Primary,
        name,
        "macos",
        100,
    )
    .unwrap();
    let ctx = LocalHandshakeContext {
        person: person_root.public_key(),
        epoch_chain: vec![e0],
        device_cert: cert,
        revocations: BTreeMap::new(),
        contacts: BTreeMap::new(),
        space_members: BTreeMap::new(),
        receive_mode: mode,
        allow_stranger_with_token: false,
        features: vec!["resume".into(), "remote-access".into()],
    };
    TestNode {
        person_root,
        device_key,
        ctx,
    }
}

#[tokio::test]
async fn raw_quic_mutual_auth_and_rejects_unexpected_keys() {
    let server_key = DeviceKey::from_seed([10; 32]);
    let client_key = DeviceKey::from_seed([11; 32]);
    let intruder_key = DeviceKey::from_seed([12; 32]);

    // 1. 拨号方与监听方按原始公钥双向认证成功。
    let server_ep = QuicEndpoint::bind(
        loopback(),
        &server_key,
        ExpectPeer::Exactly(client_key.public_key()),
    )
    .unwrap();
    let client_ep = QuicEndpoint::bind(loopback(), &client_key, ExpectPeer::Any).unwrap();
    let addr = server_ep.local_addr().unwrap();

    let server_task = tokio::spawn({
        let server_ep = server_ep.clone();
        async move {
            let conn = server_ep.accept().await.unwrap().unwrap();
            let peer = peer_public_key(&conn);
            let (mut s, mut r) = conn.accept_bi().await.unwrap();
            let msg = read_frame(&mut r).await.unwrap();
            write_frame(&mut s, &msg).await.unwrap();
            finish_gracefully(&mut s, &mut r).await;
            peer
        }
    });

    let conn = tokio::time::timeout(WAIT, client_ep.dial(addr, server_key.public_key()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer_public_key(&conn), Some(server_key.public_key()));
    let (mut s, mut r) = conn.open_bi().await.unwrap();
    let ping = WireMessage::SendDone(SendDone {
        transfer_id: "tx-quic".into(),
    });
    write_frame(&mut s, &ping).await.unwrap();
    let echoed = read_frame(&mut r).await.unwrap();
    finish_gracefully(&mut s, &mut r).await;
    assert_eq!(echoed, ping);
    assert_eq!(server_task.await.unwrap(), Some(client_key.public_key()));

    // 2. 拨号方给出错误的预期服务端公钥：握手即拒（需驱动服务端 accept 推进 TLS 握手）。
    let reject_task = tokio::spawn({
        let server_ep = server_ep.clone();
        async move { server_ep.accept().await }
    });
    let bad_dial = tokio::time::timeout(WAIT, client_ep.dial(addr, intruder_key.public_key()))
        .await
        .unwrap();
    assert!(bad_dial.is_err());
    let _ = tokio::time::timeout(WAIT, reject_task).await;

    // 3. 监听方拒绝未授权来电公钥：入侵者拿不到任何响应。
    let intruder_ep = QuicEndpoint::bind(loopback(), &intruder_key, ExpectPeer::Any).unwrap();
    let server_guard = tokio::spawn({
        let server_ep = server_ep.clone();
        async move {
            if let Some(Ok(conn)) = server_ep.accept().await {
                let _ = conn.accept_bi().await;
                return Some(peer_public_key(&conn));
            }
            None
        }
    });
    let intruder_res = tokio::time::timeout(WAIT, async {
        let conn = intruder_ep.dial(addr, server_key.public_key()).await?;
        let (mut s, mut r) = conn
            .open_bi()
            .await
            .map_err(|e| NetError::Quic(e.to_string()))?;
        write_frame(&mut s, &ping).await?;
        read_frame(&mut r).await
    })
    .await
    .unwrap();
    assert!(intruder_res.is_err());
    assert_eq!(server_guard.await.unwrap(), None);

    client_ep.shutdown().await;
    intruder_ep.shutdown().await;
    server_ep.shutdown().await;
}

#[tokio::test]
async fn beacon_discovery_to_contact_handshake_my_device_and_revocation_rejection() {
    // 场景：我（phone 主设备 + nas 普通设备）+ 联系人张三（alice）。
    let mut phone = make_primary_node(1, 21, "我的手机", ReceiveMode::ContactsOnly);
    let nas_key = DeviceKey::from_seed([22; 32]);
    let nas_cert = DeviceCert::issue_standard_by_primary(
        phone.person_root.public_key(),
        &phone.device_key,
        nas_key.public_key(),
        "家里 NAS",
        "linux",
        110,
    )
    .unwrap();
    let nas_ctx = LocalHandshakeContext {
        person: phone.person_root.public_key(),
        epoch_chain: phone.ctx.epoch_chain.clone(),
        device_cert: nas_cert,
        revocations: BTreeMap::new(),
        contacts: BTreeMap::new(),
        space_members: BTreeMap::new(),
        receive_mode: ReceiveMode::ContactsOnly,
        allow_stranger_with_token: false,
        features: vec!["resume".into()],
    };

    let mut alice = make_primary_node(2, 31, "张三的电脑", ReceiveMode::ContactsOnly);
    // 双方互加联系人并共享发现密钥。
    let shared_secret = DiscoverySecret::from_bytes([0x55; 32]);
    phone
        .ctx
        .contacts
        .insert(alice.person_root.public_key(), "张三".to_string());
    alice
        .ctx
        .contacts
        .insert(phone.person_root.public_key(), "霍涛".to_string());

    // 启动 phone 与 alice 端点。
    let phone_ep = QuicEndpoint::bind(loopback(), &phone.device_key, ExpectPeer::Any).unwrap();
    let nas_ep = QuicEndpoint::bind(loopback(), &nas_key, ExpectPeer::Any).unwrap();
    let alice_ep = QuicEndpoint::bind(loopback(), &alice.device_key, ExpectPeer::Any).unwrap();

    // 1. 我的设备（NAS -> Phone）自动互认，无需逐台配对。
    let phone_addr = phone_ep.local_addr().unwrap();
    let phone_accept = tokio::spawn({
        let ep = phone_ep.clone();
        let ctx = phone.ctx.clone();
        async move {
            let conn = ep.accept().await.unwrap().unwrap();
            handshake_inbound(conn, &ctx).await.unwrap()
        }
    });
    let raw_nas_conn =
        tokio::time::timeout(WAIT, nas_ep.dial(phone_addr, phone.device_key.public_key()))
            .await
            .unwrap()
            .unwrap();
    let nas_peer = handshake_outbound(raw_nas_conn, &nas_ctx).await.unwrap();
    let phone_peer = phone_accept.await.unwrap();
    assert!(
        matches!(nas_peer.relation(), PeerRelation::MyDevice(v) if v.role == DeviceRole::Primary)
    );
    assert!(
        matches!(phone_peer.relation(), PeerRelation::MyDevice(v) if v.role == DeviceRole::Standard)
    );
    assert_eq!(nas_peer.shared_features(), &["resume".to_string()]);
    nas_peer.close(b"done");

    // 2. 张三通过私密信标发现我的手机，按信标里的设备公钥与端口直接拨号并认证为 Contact。
    let card =
        ConnectionCard::from_public_key(phone.device_key.public_key(), phone_addr.port(), [3; 16]);
    let datagrams = build_cycle(
        &mut OsRandom,
        std::slice::from_ref(&shared_secret),
        &card,
        500,
        &mut 0,
    )
    .unwrap();
    let mut alice_beacon = BeaconReceiver::new(*alice.device_key.public_key().as_bytes());
    alice_beacon.add_secret(1, &shared_secret);
    let discovered = datagrams
        .iter()
        .flat_map(|d| alice_beacon.open(500, d).unwrap())
        .next()
        .unwrap()
        .1;
    let discovered_key = discovered.device_public_key().unwrap();
    let discovered_addr: SocketAddr = ([127, 0, 0, 1], discovered.port).into();

    let phone_accept_alice = tokio::spawn({
        let ep = phone_ep.clone();
        let ctx = phone.ctx.clone();
        async move {
            let conn = ep.accept().await.unwrap().unwrap();
            handshake_inbound(conn, &ctx).await.unwrap()
        }
    });
    let alice_raw = tokio::time::timeout(WAIT, alice_ep.dial(discovered_addr, discovered_key))
        .await
        .unwrap()
        .unwrap();
    let alice_peer = handshake_outbound(alice_raw, &alice.ctx).await.unwrap();
    let phone_saw_alice = phone_accept_alice.await.unwrap();
    assert!(matches!(
        phone_saw_alice.relation(),
        PeerRelation::Contact { remark, .. } if remark == "张三"
    ));
    assert!(matches!(
        alice_peer.relation(),
        PeerRelation::Contact { remark, .. } if remark == "霍涛"
    ));
    alice_peer.close(b"done");

    // 3. 吊销普通设备 NAS 并同步给联系人张三：NAS 再连张三时立刻被拒（PeerRevoked）。
    let rev_nas = Revocation::by_primary(
        phone.person_root.public_key(),
        &phone.device_key,
        nas_key.public_key(),
        200,
        "lost",
    )
    .unwrap();
    alice
        .ctx
        .revocations
        .insert(phone.person_root.public_key(), vec![rev_nas]);

    let alice_addr = alice_ep.local_addr().unwrap();
    let alice_reject = tokio::spawn({
        let ep = alice_ep.clone();
        let ctx = alice.ctx.clone();
        async move {
            let conn = ep.accept().await.unwrap().unwrap();
            handshake_inbound(conn, &ctx).await
        }
    });
    let nas_to_alice =
        tokio::time::timeout(WAIT, nas_ep.dial(alice_addr, alice.device_key.public_key()))
            .await
            .unwrap()
            .unwrap();
    let _ = handshake_outbound(nas_to_alice, &nas_ctx).await;
    assert!(matches!(
        alice_reject.await.unwrap(),
        Err(NetError::PeerRevoked)
    ));

    // 4. 陌生人连接：ContactsOnly 下被拒，切换到 Everyone 模式后显式判定为 Stranger。
    let stranger = make_primary_node(9, 91, "路人", ReceiveMode::ContactsOnly);
    let stranger_ep =
        QuicEndpoint::bind(loopback(), &stranger.device_key, ExpectPeer::Any).unwrap();

    let reject_stranger = tokio::spawn({
        let ep = phone_ep.clone();
        let ctx = phone.ctx.clone();
        async move {
            let conn = ep.accept().await.unwrap().unwrap();
            handshake_inbound(conn, &ctx).await
        }
    });
    let s_conn = stranger_ep
        .dial(phone_addr, phone.device_key.public_key())
        .await
        .unwrap();
    let _ = handshake_outbound(s_conn, &stranger.ctx).await;
    assert!(matches!(
        reject_stranger.await.unwrap(),
        Err(NetError::StrangerRejected)
    ));

    // 开启 Everyone 模式后允许陌生人接入，但关系显式标记为 Stranger。
    phone.ctx.receive_mode = ReceiveMode::Everyone;
    let accept_stranger = tokio::spawn({
        let ep = phone_ep.clone();
        let ctx = phone.ctx.clone();
        async move {
            let conn = ep.accept().await.unwrap().unwrap();
            handshake_inbound(conn, &ctx).await.unwrap()
        }
    });
    let s_conn2 = stranger_ep
        .dial(phone_addr, phone.device_key.public_key())
        .await
        .unwrap();
    let _ = handshake_outbound(s_conn2, &stranger.ctx).await;
    let saw = accept_stranger.await.unwrap();
    assert!(matches!(
        saw.relation(),
        PeerRelation::Stranger { device, .. } if *device == stranger.device_key.public_key()
    ));

    phone_ep.shutdown().await;
    nas_ep.shutdown().await;
    alice_ep.shutdown().await;
    stranger_ep.shutdown().await;
}

#[test]
fn spki_parsing_rejects_anything_but_ed25519() {
    let key = DeviceKey::from_seed([77; 32]);
    let mut spki = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    spki.extend_from_slice(key.public_key().as_bytes());
    assert_eq!(public_key_from_spki(&spki), Some(key.public_key()));

    let mut wrong_oid = spki.clone();
    wrong_oid[8] = 0x71;
    assert_eq!(public_key_from_spki(&wrong_oid), None);
    assert_eq!(public_key_from_spki(&spki[..spki.len() - 1]), None);
    spki.push(0);
    assert_eq!(public_key_from_spki(&spki), None);
    assert_eq!(public_key_from_spki(&[]), None);
}
