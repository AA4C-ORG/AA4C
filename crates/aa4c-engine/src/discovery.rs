//! 真实局域网 UDP 组播信标发收与离线过期循环（ADR 0015 / P0-1）。
//!
//! - 默认模式（`ContactsOnly` / `Off`）：只发加密私密信标（我的设备共享密钥 + 联系人发现密钥），
//!   对外零稳定明文身份泄漏；
//! - 临时「所有人」模式（未过期）：额外广播带 Ed25519 签名的 `PublicBeaconCard`，供附近陌生人发现；
//! - 收到合法信标后自动更新 `nearby` 列表、广播 `nearby.changed` 并自动唤醒匹配目标的 `send.queue`；
//! - 超过 `NEARBY_EXPIRY_SECS`（15 秒）未续期的组播发现设备自动过期移除。

use std::collections::BTreeMap;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aa4c_id::PublicKey;
use aa4c_net::{
    BeaconReceiver, ConnectionCard, DATAGRAM_LEN, LanBeaconSocket, OsRandom, PUBLIC_BEACON_MAGIC,
    PublicBeaconCard, WINDOW_SECS, build_cycle,
};
use aa4c_state::{DiscoverySecret, ReceiveMode};
use tokio::sync::watch;

use crate::runtime::{LiveRuntime, NearbyPeer};

const BEACON_BROADCAST_INTERVAL: Duration = Duration::from_millis(1500);
const NEARBY_SWEEP_INTERVAL: Duration = Duration::from_secs(3);
/// 组播发现设备超过 15 秒未收到新信标即视为离线过期。
pub(crate) const NEARBY_EXPIRY_SECS: u64 = 15;
const MY_DEVICES_SECRET_SLOT_ID: u64 = 0;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn current_window() -> u32 {
    u32::try_from(now_secs() / WINDOW_SECS).unwrap_or(u32::MAX)
}

/// 为同一人的「我的所有设备」确定性派生局域网发现共享密钥（与身份根公钥绑定）。
pub(crate) fn derive_my_devices_discovery_secret(person: &PublicKey) -> DiscoverySecret {
    DiscoverySecret::from_bytes(blake3::derive_key(
        "aa4c my devices discovery secret v1",
        person.as_bytes(),
    ))
}

fn build_local_card(live: &LiveRuntime) -> ConnectionCard {
    let id = live.local_identity();
    let cert_bytes = serde_json::to_vec(&id.device_cert).unwrap_or_default();
    let full_digest = blake3::hash(&cert_bytes);
    let mut cert_digest = [0u8; 16];
    if let Some(prefix) = full_digest.as_bytes().get(..16) {
        cert_digest.copy_from_slice(prefix);
    }
    ConnectionCard::from_public_key(id.device, live.local_addr().port(), cert_digest)
}

fn collect_discovery_secrets(
    live: &LiveRuntime,
) -> (
    Vec<DiscoverySecret>,
    BTreeMap<u64, (PublicKey, String)>,
    DiscoverySecret,
) {
    let id = live.local_identity();
    let my_secret = derive_my_devices_discovery_secret(&id.person);
    let mut secrets = vec![my_secret.clone()];
    let mut slot_contacts = BTreeMap::new();

    let (contacts, contact_secrets) = {
        let store = live.store.lock().unwrap_or_else(PoisonError::into_inner);
        let c = store.list_contacts().unwrap_or_default();
        let s = store.list_contact_discovery_secrets().unwrap_or_default();
        (c, s)
    };

    for (idx, (person, secret)) in contact_secrets.into_iter().enumerate() {
        let slot_id = u64::try_from(idx + 1).unwrap_or(u64::MAX);
        let remark = contacts
            .iter()
            .find(|c| c.person == person)
            .map(|c| c.remark.clone())
            .unwrap_or_else(|| person.fingerprint().short_hex());
        slot_contacts.insert(slot_id, (person, remark));
        secrets.push(secret);
    }
    (secrets, slot_contacts, my_secret)
}

/// 启动后台局域网组播信标广播、监听与超时清扫任务。
pub(crate) fn spawn_lan_discovery(
    live: Arc<LiveRuntime>,
    group: SocketAddrV4,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let task_live = Arc::clone(&live);
    live.runtime.spawn(async move {
        let live = task_live;
        let Ok(socket) = LanBeaconSocket::bind(group) else {
            return;
        };
        let socket = Arc::new(socket);

        // 1. 广播任务：定时发私密信标（+ Everyone 模式下附带公开签名卡片）。
        let send_sock = Arc::clone(&socket);
        let send_live = Arc::clone(&live);
        let mut send_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut cursor: usize = 0;
            let mut rng = OsRandom;
            let mut ticker = tokio::time::interval(BEACON_BROADCAST_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = send_shutdown.changed() => {
                        if *send_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        if send_live.in_background() {
                            continue;
                        }
                        let (secrets, _, _) = collect_discovery_secrets(&send_live);
                        let card = build_local_card(&send_live);
                        let window = current_window();
                        if let Ok(datagrams) = build_cycle(&mut rng, &secrets, &card, window, &mut cursor) {
                            for dg in datagrams {
                                let _ = send_sock.send_datagram(&dg).await;
                            }
                        }

                        // 若用户当前显式处于未过期的「所有人」模式，额外广播公开签名卡片。
                        if let Ok(policy) = send_live.receive_policy()
                            && policy.mode == ReceiveMode::Everyone
                            && policy.everyone_until.is_none_or(|until| until > now_secs())
                            && let Ok(dev_key) = send_live.load_device_key()
                        {
                            let display_name = send_live.config().me.device_name;
                            if let Ok(pub_card) = PublicBeaconCard::sign(
                                &dev_key,
                                send_live.local_addr().port(),
                                display_name,
                                window,
                            ) && let Ok(json_bytes) = serde_json::to_vec(&pub_card)
                            {
                                let mut pkt = Vec::with_capacity(
                                    PUBLIC_BEACON_MAGIC.len() + json_bytes.len(),
                                );
                                pkt.extend_from_slice(PUBLIC_BEACON_MAGIC);
                                pkt.extend_from_slice(&json_bytes);
                                let _ = send_sock.send_datagram(&pkt).await;
                            }
                        }
                    }
                }
            }
        });

        // 2. 接收与离线清扫任务。
        let own_device = *live.local_identity().device.as_bytes();
        let mut seen_nonces: std::collections::HashSet<(u32, [u8; 24])> =
            std::collections::HashSet::new();
        let mut buf = vec![0u8; 2048];
        let mut sweep = tokio::time::interval(NEARBY_SWEEP_INTERVAL);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = sweep.tick() => {
                    live.expire_stale_nearby(now_secs(), NEARBY_EXPIRY_SECS);
                }
                recv = socket.recv_from(&mut buf) => {
                    let Ok((n, src)) = recv else {
                        continue;
                    };
                    let Some(pkt) = buf.get(..n) else {
                        continue;
                    };
                    let window = current_window();

                    // A. 临时「所有人」公开签名卡片
                    if pkt.starts_with(PUBLIC_BEACON_MAGIC)
                        && let Some(json_part) = pkt.get(PUBLIC_BEACON_MAGIC.len()..)
                        && let Ok(pub_card) = serde_json::from_slice::<PublicBeaconCard>(json_part)
                        && pub_card.verify(window).is_ok()
                        && pub_card.device.as_bytes() != &own_device
                    {
                        let peer_addr = SocketAddr::new(src.ip(), pub_card.port);
                        let relation = live.classify_nearby_device_relation(&pub_card.device);
                        live.observe_discovered_nearby(NearbyPeer {
                            device_hex: pub_card.device.to_hex(),
                            device_fingerprint: pub_card.device.fingerprint().short_hex(),
                            addr: peer_addr,
                            display_name: pub_card.display_name,
                            relation,
                            last_seen: now_secs(),
                        });
                        continue;
                    }

                    // B. 默认加密私密信标（固定 1121 B，带跨包窗口防重放）
                    if pkt.len() == DATAGRAM_LEN {
                        let pkt_window = pkt
                            .get(1..5)
                            .and_then(|b| b.try_into().ok())
                            .map(u32::from_be_bytes);
                        let pkt_nonce: Option<[u8; 24]> =
                            pkt.get(5..29).and_then(|b| b.try_into().ok());
                        if let (Some(pw), Some(pn)) = (pkt_window, pkt_nonce) {
                            seen_nonces.retain(|(w, _)| w.abs_diff(window) <= 1);
                            if seen_nonces.contains(&(pw, pn)) {
                                continue;
                            }
                            let (_, slot_contacts, my_secret) = collect_discovery_secrets(&live);
                            let mut receiver = BeaconReceiver::new(own_device);
                            receiver.add_secret(MY_DEVICES_SECRET_SLOT_ID, &my_secret);
                            let contact_secrets = {
                                let store = live.store.lock().unwrap_or_else(PoisonError::into_inner);
                                store.list_contact_discovery_secrets().unwrap_or_default()
                            };
                            for (idx, (_, secret)) in contact_secrets.into_iter().enumerate() {
                                let slot_id = u64::try_from(idx + 1).unwrap_or(u64::MAX);
                                receiver.add_secret(slot_id, &secret);
                            }

                            if let Ok(cards) = receiver.open(window, pkt) {
                                if !cards.is_empty() {
                                    seen_nonces.insert((pw, pn));
                                }
                                for (slot_id, card) in cards {
                                    let Ok(dev_pub) = card.device_public_key() else {
                                        continue;
                                    };
                                    let peer_addr = SocketAddr::new(src.ip(), card.port);
                                    let (relation, display_name) = if slot_id == MY_DEVICES_SECRET_SLOT_ID {
                                        // P1-01 安全防御：仅允许本地已核实且未吊销的「我的设备」进入 my_device 列表；
                                        // 未加入、记录缺失或已吊销的设备绝不按信标自动信任或构造自有设备显示名。
                                        let Some(verified_dev) = live
                                            .list_my_devices()
                                            .into_iter()
                                            .find(|d| {
                                                !d.is_self
                                                    && !d.revoked
                                                    && d.device_hex == dev_pub.to_hex()
                                            })
                                        else {
                                            continue;
                                        };
                                        ("my_device".to_string(), verified_dev.name)
                                    } else {
                                        let Some((_, remark)) = slot_contacts.get(&slot_id) else {
                                            continue;
                                        };
                                        ("contact".to_string(), remark.clone())
                                    };
                                    live.observe_discovered_nearby(NearbyPeer {
                                        device_hex: dev_pub.to_hex(),
                                        device_fingerprint: dev_pub.fingerprint().short_hex(),
                                        addr: peer_addr,
                                        display_name,
                                        relation,
                                        last_seen: now_secs(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    });
}
