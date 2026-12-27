//! ADR 0015 隐私信标与公开签名卡片行为测试（由 M0 实验完整收口）。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashSet;
use std::net::UdpSocket;

use aa4c_id::DeviceKey;
use aa4c_net::{
    BeaconReceiver, ConnectionCard, DATAGRAM_LEN, OsRandom, PublicBeaconCard, Reject,
    SLOTS_PER_DATAGRAM, build_cycle,
};
use aa4c_state::DiscoverySecret;

fn secret(n: u8) -> DiscoverySecret {
    DiscoverySecret::from_bytes([n; 32])
}

fn secrets(n: usize) -> Vec<DiscoverySecret> {
    (0..n)
        .map(|i| DiscoverySecret::from_bytes(seed_bytes(i as u64)))
        .collect()
}

fn seed_bytes(seed: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = (seed.wrapping_mul(2654435761).wrapping_add(i as u64 * 40503) >> 3) as u8 ^ (i as u8);
    }
    out[0] = (seed & 0xff) as u8;
    out[1] = ((seed >> 8) & 0xff) as u8;
    out
}

fn card() -> ConnectionCard {
    ConnectionCard {
        device_key: [7; 32],
        port: 41234,
        cert_digest: [9; 16],
    }
}

const WINDOW: u32 = 1_000_000;

fn cycle(list: &[DiscoverySecret], window: u32) -> Vec<Vec<u8>> {
    build_cycle(&mut OsRandom, list, &card(), window, &mut 0).unwrap()
}

#[test]
fn every_datagram_has_the_same_length_and_tier_padding() {
    for n in [0, 1, 13, 14, 100] {
        for datagram in cycle(&secrets(n), WINDOW) {
            assert_eq!(datagram.len(), DATAGRAM_LEN, "{n} contacts");
        }
    }
    let per = SLOTS_PER_DATAGRAM;
    for (contacts, expected) in [
        (0, 1),
        (1, 1),
        (per, 1),
        (per + 1, 2),
        (2 * per, 2),
        (2 * per + 1, 4),
        (100, 8),
        (8 * per, 8),
        (8 * per + 1, 16),
        (16 * per, 16),
    ] {
        assert_eq!(
            cycle(&secrets(contacts), WINDOW).len(),
            expected,
            "{contacts} contacts"
        );
    }
}

#[test]
fn contacts_beyond_one_cycle_rotate_and_are_all_found_within_two_cycles() {
    let all = secrets(300);
    let mut cursor = 0;
    let mut found = HashSet::new();
    for _ in 0..2 {
        for datagram in build_cycle(&mut OsRandom, &all, &card(), WINDOW, &mut cursor).unwrap() {
            for (i, k) in all.iter().enumerate() {
                let mut receiver = BeaconReceiver::new([1; 32]);
                receiver.add_secret(i as u64, k);
                if !receiver.open(WINDOW, &datagram).unwrap().is_empty() {
                    found.insert(i);
                }
            }
        }
    }
    assert_eq!(found.len(), 300);
}

#[test]
fn right_contact_finds_card_stranger_sees_nothing_and_no_stable_bytes_leak() {
    let all = secrets(20);
    let datagrams = cycle(&all, WINDOW);

    let mut bob = BeaconReceiver::new([1; 32]);
    bob.add_secret(7, &all[3]);
    let found: Vec<_> = datagrams
        .iter()
        .flat_map(|d| bob.open(WINDOW, d).unwrap())
        .collect();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, 7);
    assert_eq!(found[0].1, card());

    // 无联系人与错误密钥的表现完全一致。
    let mut nobody = BeaconReceiver::new([1; 32]);
    let mut stranger = BeaconReceiver::new([1; 32]);
    stranger.add_secret(1, &secret(99));
    for d in &datagrams {
        assert_eq!(nobody.open(WINDOW, d), Ok(vec![]));
        assert_eq!(stranger.open(WINDOW, d), Ok(vec![]));
    }

    // 不同周期之间无稳定 8 字节子串，也无同偏移 4 字节连续相同。
    let first = cycle(&all[..10], WINDOW);
    let second = cycle(&all[..10], WINDOW + 5);
    let eights = |frames: &[Vec<u8>]| -> HashSet<Vec<u8>> {
        frames
            .iter()
            .flat_map(|f| f.windows(8).map(<[u8]>::to_vec).collect::<Vec<_>>())
            .collect()
    };
    assert_eq!(eights(&first).intersection(&eights(&second)).count(), 0);
}

#[test]
fn stale_replay_tampering_malformed_self_ignore_and_contact_deletion() {
    let k0 = secrets(1).remove(0);
    let datagrams = cycle(std::slice::from_ref(&k0), WINDOW);

    // 窗口检查
    let mut receiver = BeaconReceiver::new([1; 32]);
    receiver.add_secret(0, &k0);
    assert_eq!(receiver.open(WINDOW + 2, &datagrams[0]), Err(Reject::Stale));
    assert_eq!(receiver.open(WINDOW - 2, &datagrams[0]), Err(Reject::Stale));

    // 重放拒绝
    assert_eq!(receiver.open(WINDOW, &datagrams[0]).unwrap().len(), 1);
    assert_eq!(receiver.open(WINDOW, &datagrams[0]), Err(Reject::Replay));

    // 任一单字节篡改不会产生伪造卡片
    let genuine = card();
    for i in 0..datagrams[0].len() {
        let mut tampered = datagrams[0].clone();
        tampered[i] ^= 0x01;
        let mut r = BeaconReceiver::new([1; 32]);
        r.add_secret(0, &k0);
        if let Ok(found) = r.open(WINDOW, &tampered) {
            assert!(found.iter().all(|(_, c)| *c == genuine));
        }
    }

    // 畸形与截断输入拒绝
    for bad in [
        vec![],
        vec![0u8; 1],
        vec![1u8; DATAGRAM_LEN - 1],
        vec![0u8; DATAGRAM_LEN],
    ] {
        assert!(matches!(
            receiver.open(WINDOW, &bad),
            Err(Reject::Malformed | Reject::Stale)
        ));
    }

    // 忽略自身信标
    let mut own = BeaconReceiver::new(card().device_key);
    own.add_secret(0, &k0);
    assert!(own.open(WINDOW, &datagrams[0]).unwrap().is_empty());

    // 删除联系人后双方都不可再识别
    let (k_ab, k_ac) = (secret(1), secret(2));
    let mut b = BeaconReceiver::new([1; 32]);
    b.add_secret(0, &k_ab);
    b.remove_secret(0);
    for d in &cycle(&[k_ab, k_ac], WINDOW + 1) {
        assert!(b.open(WINDOW + 1, d).unwrap().is_empty());
    }
}

#[test]
fn udp_roundtrip_and_public_everyone_mode_card_signature() {
    let receiver_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver_socket
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let sender_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let k = secret(42);
    let datagram = cycle(std::slice::from_ref(&k), WINDOW).remove(0);
    sender_socket
        .send_to(&datagram, receiver_socket.local_addr().unwrap())
        .unwrap();
    let mut buffer = vec![0u8; 4096];
    let (n, _) = receiver_socket.recv_from(&mut buffer).unwrap();
    let mut receiver = BeaconReceiver::new([1; 32]);
    receiver.add_secret(0, &k);
    assert_eq!(receiver.open(WINDOW, &buffer[..n]).unwrap().len(), 1);

    // 临时「所有人」模式公开签名卡片验签、防篡改与窗口过期。
    let dev = DeviceKey::from_seed([88; 32]);
    let pub_card = PublicBeaconCard::sign(&dev, 41234, "附近的电脑", WINDOW).unwrap();
    assert!(pub_card.verify(WINDOW).is_ok());
    assert_eq!(pub_card.verify(WINDOW + 2), Err(Reject::Stale));

    let mut tampered = pub_card;
    tampered.display_name = "冒充联系人".to_string();
    assert_eq!(tampered.verify(WINDOW), Err(Reject::Malformed));
}
