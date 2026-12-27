//! 本地发现信标（ADR 0015）：
//!
//! 1. **默认私密信标**（`ContactsOnly` / `Off`）：固定 1121 B（低于 IPv6 最小 MTU 1232 B），
//!    头（版本 1B + 时间窗口 4B + 随机数 24B）+ 13 个等长 84 B 槽（4B 标签 + 64B XChaCha20-Poly1305 密文 + 16B 认证标签），
//!    按 1 / 2 / 4 / 8 / 16 档位填充并打乱，不暴露稳定身份与真实联系人数；
//! 2. **临时「所有人」公开签名卡片**：仅在用户显式开启「所有人」模式（最长 10 分钟）时在本地 IP 链路广播，
//!    携带设备公钥、端口、名字、时间窗口与 Ed25519 签名。

use std::collections::HashSet;
use std::fmt;

use aa4c_id::{DeviceKey, PublicKey, SignatureBytes};
use aa4c_state::DiscoverySecret;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// 私密信标版本号。
pub const BEACON_VERSION: u8 = 1;
/// 时间窗口长度（秒）；接收方允许当前窗口 ±1。
pub const WINDOW_SECS: u64 = 30;

const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = 1 + 4 + NONCE_LEN;
const LABEL_LEN: usize = 4;
const CARD_LEN: usize = 64;
const TAG_LEN: usize = 16;
const SLOT_LEN: usize = LABEL_LEN + CARD_LEN + TAG_LEN;

pub const SLOTS_PER_DATAGRAM: usize = 13;
pub const DATAGRAM_LEN: usize = HEADER_LEN + SLOTS_PER_DATAGRAM * SLOT_LEN;
const _: () = assert!(DATAGRAM_LEN <= 1232);

/// 每周期数据报数量档位。
pub const TIERS: [usize; 5] = [1, 2, 4, 8, 16];
const MAX_TIER: usize = 16;
/// 单周期最多容纳的条目；超出按游标在后续周期轮转。
pub const MAX_ENTRIES: usize = MAX_TIER * SLOTS_PER_DATAGRAM;

const PUBLIC_CARD_DOMAIN: &[u8] = b"aa4c.beacon.v1.public_card";
const MAX_PUBLIC_NAME_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RandomError;

pub trait Random {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), RandomError>;
}

#[derive(Debug, Default)]
pub struct OsRandom;

impl Random for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), RandomError> {
        getrandom::fill(buf).map_err(|_| RandomError)
    }
}

/// 最小连接卡片：设备公钥、QUIC 端口、设备证书摘要前 16 字节。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionCard {
    pub device_key: [u8; 32],
    pub port: u16,
    pub cert_digest: [u8; 16],
}

impl ConnectionCard {
    pub fn from_public_key(device: PublicKey, port: u16, cert_digest: [u8; 16]) -> Self {
        Self {
            device_key: *device.as_bytes(),
            port,
            cert_digest,
        }
    }

    pub fn device_public_key(&self) -> Result<PublicKey, aa4c_id::IdError> {
        PublicKey::from_bytes(self.device_key)
    }

    fn encode(&self) -> [u8; CARD_LEN] {
        let mut out = [0u8; CARD_LEN];
        let (k, rest) = out.split_at_mut(32);
        k.copy_from_slice(&self.device_key);
        let (p, rest) = rest.split_at_mut(2);
        p.copy_from_slice(&self.port.to_be_bytes());
        let (d, _) = rest.split_at_mut(16);
        d.copy_from_slice(&self.cert_digest);
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            device_key: bytes.get(..32)?.try_into().ok()?,
            port: u16::from_be_bytes(bytes.get(32..34)?.try_into().ok()?),
            cert_digest: bytes.get(34..50)?.try_into().ok()?,
        })
    }
}

fn derive_label_key(secret: &DiscoverySecret) -> [u8; 32] {
    blake3::derive_key("aa4c beacon v1 label", secret.expose_bytes())
}

fn derive_cipher(secret: &DiscoverySecret) -> XChaCha20Poly1305 {
    let mut key = blake3::derive_key("aa4c beacon v1 aead", secret.expose_bytes());
    let cipher = XChaCha20Poly1305::new(&key.into());
    key.zeroize();
    cipher
}

fn compute_label(label_key: &[u8; 32], window: u32, nonce: &[u8; NONCE_LEN]) -> [u8; LABEL_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(label_key);
    hasher.update(&window.to_be_bytes());
    hasher.update(nonce);
    let digest = hasher.finalize();
    let mut out = [0u8; LABEL_LEN];
    if let Some(prefix) = digest.as_bytes().get(..LABEL_LEN) {
        out.copy_from_slice(prefix);
    }
    out
}

fn encode_header(window: u32, nonce: &[u8; NONCE_LEN]) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    let (ver, rest) = out.split_at_mut(1);
    ver.copy_from_slice(&[BEACON_VERSION]);
    let (win, tail) = rest.split_at_mut(4);
    win.copy_from_slice(&window.to_be_bytes());
    tail.copy_from_slice(nonce);
    out
}

fn shuffle<T>(random: &mut impl Random, items: &mut [T]) -> Result<(), RandomError> {
    for i in (1..items.len()).rev() {
        let mut bytes = [0u8; 4];
        random.fill(&mut bytes)?;
        let j = (u32::from_be_bytes(bytes) as usize) % (i + 1);
        items.swap(i, j);
    }
    Ok(())
}

fn tier_for(entries: usize) -> usize {
    let needed = entries.div_ceil(SLOTS_PER_DATAGRAM).max(1);
    TIERS
        .iter()
        .copied()
        .find(|t| *t >= needed)
        .unwrap_or(MAX_TIER)
}

/// 生成一个周期要发出的全部私密信标数据报（每包固定 1121 B）。
///
/// `cursor` 在条目超过 [`MAX_ENTRIES`] 时轮转选择联系人。
pub fn build_cycle(
    random: &mut impl Random,
    secrets: &[DiscoverySecret],
    card: &ConnectionCard,
    window: u32,
    cursor: &mut usize,
) -> Result<Vec<Vec<u8>>, RandomError> {
    let take = secrets.len().min(MAX_ENTRIES);
    let start = if secrets.is_empty() {
        0
    } else {
        *cursor % secrets.len()
    };
    let selected: Vec<&DiscoverySecret> = secrets.iter().cycle().skip(start).take(take).collect();
    *cursor = if secrets.is_empty() {
        0
    } else {
        (start + take) % secrets.len()
    };

    let total_slots = tier_for(selected.len()) * SLOTS_PER_DATAGRAM;
    let mut plan: Vec<Option<&DiscoverySecret>> = selected.into_iter().map(Some).collect();
    plan.resize(total_slots, None);
    shuffle(random, &mut plan)?;

    let plaintext = card.encode();
    let mut datagrams = Vec::new();
    for group in plan.chunks(SLOTS_PER_DATAGRAM) {
        let mut nonce = [0u8; NONCE_LEN];
        random.fill(&mut nonce)?;
        let head = encode_header(window, &nonce);
        let mut datagram = Vec::with_capacity(DATAGRAM_LEN);
        datagram.extend_from_slice(&head);
        for slot in group {
            let mut bytes = [0u8; SLOT_LEN];
            match slot {
                Some(secret) => {
                    let mut lk = derive_label_key(secret);
                    let lbl = compute_label(&lk, window, &nonce);
                    lk.zeroize();
                    let sealed = derive_cipher(secret)
                        .encrypt(
                            XNonce::from_slice(&nonce),
                            Payload {
                                msg: &plaintext,
                                aad: &head,
                            },
                        )
                        .map_err(|_| RandomError)?;
                    let (lbl_dst, sealed_dst) = bytes.split_at_mut(LABEL_LEN);
                    lbl_dst.copy_from_slice(&lbl);
                    sealed_dst.copy_from_slice(&sealed);
                }
                None => random.fill(&mut bytes)?,
            }
            datagram.extend_from_slice(&bytes);
        }
        datagrams.push(datagram);
    }
    Ok(datagrams)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    Malformed,
    Stale,
    Replay,
}

struct SecretEntry {
    id: u64,
    label_key: [u8; 32],
    cipher: XChaCha20Poly1305,
}

impl Drop for SecretEntry {
    fn drop(&mut self) {
        self.label_key.zeroize();
    }
}

/// 私密信标接收器：持有所有有效联系人和「我的设备」的发现密钥，维护防重放窗口。
pub struct BeaconReceiver {
    own_device: [u8; 32],
    keys: Vec<SecretEntry>,
    seen: HashSet<(u32, [u8; NONCE_LEN])>,
}

impl fmt::Debug for BeaconReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BeaconReceiver")
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl BeaconReceiver {
    pub fn new(own_device: [u8; 32]) -> Self {
        Self {
            own_device,
            keys: Vec::new(),
            seen: HashSet::new(),
        }
    }

    pub fn add_secret(&mut self, id: u64, secret: &DiscoverySecret) {
        self.keys.push(SecretEntry {
            id,
            label_key: derive_label_key(secret),
            cipher: derive_cipher(secret),
        });
    }

    /// 移除联系人发现密钥（触发 `Drop` 自动 `zeroize` 擦除派生标签密钥）。
    pub fn remove_secret(&mut self, id: u64) {
        self.keys.retain(|e| e.id != id);
    }

    /// 解开一个私密信标数据报；没有匹配密钥时一律返回 `Ok(vec![])`。
    pub fn open(
        &mut self,
        now_window: u32,
        datagram: &[u8],
    ) -> Result<Vec<(u64, ConnectionCard)>, Reject> {
        if datagram.len() != DATAGRAM_LEN || datagram.first() != Some(&BEACON_VERSION) {
            return Err(Reject::Malformed);
        }
        let window = u32::from_be_bytes(
            datagram
                .get(1..5)
                .and_then(|b| b.try_into().ok())
                .ok_or(Reject::Malformed)?,
        );
        if window.abs_diff(now_window) > 1 {
            return Err(Reject::Stale);
        }
        let head = datagram.get(..HEADER_LEN).ok_or(Reject::Malformed)?;
        let nonce: [u8; NONCE_LEN] = head
            .get(5..)
            .and_then(|b| b.try_into().ok())
            .ok_or(Reject::Malformed)?;
        let body = datagram.get(HEADER_LEN..).ok_or(Reject::Malformed)?;

        let mut found = Vec::new();
        for entry in &self.keys {
            let expected = compute_label(&entry.label_key, window, &nonce);
            for slot in body.as_chunks::<SLOT_LEN>().0 {
                let (slot_label, sealed) = slot.split_at(LABEL_LEN);
                if slot_label != expected {
                    continue;
                }
                let Ok(plain) = entry.cipher.decrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: sealed,
                        aad: head,
                    },
                ) else {
                    continue;
                };
                if let Some(card) = ConnectionCard::decode(&plain)
                    && card.device_key != self.own_device
                {
                    found.push((entry.id, card));
                }
            }
        }
        if found.is_empty() {
            return Ok(found);
        }
        self.seen.retain(|(w, _)| w.abs_diff(now_window) <= 1);
        if !self.seen.insert((window, nonce)) {
            return Err(Reject::Replay);
        }
        Ok(found)
    }
}

/// 临时「所有人」模式（最长 10 分钟，本地 IP 链路专用）发出的公开签名连接卡片。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicBeaconCard {
    pub version: u8,
    pub device: PublicKey,
    pub port: u16,
    pub display_name: String,
    pub window: u32,
    pub signature: SignatureBytes,
}

impl PublicBeaconCard {
    pub fn sign(
        device_key: &DeviceKey,
        port: u16,
        display_name: impl Into<String>,
        window: u32,
    ) -> Result<Self, Reject> {
        let display_name = display_name.into();
        if display_name.is_empty()
            || display_name.len() > MAX_PUBLIC_NAME_BYTES
            || display_name.chars().any(char::is_control)
        {
            return Err(Reject::Malformed);
        }
        let device = device_key.public_key();
        let payload = Self::signing_bytes(BEACON_VERSION, &device, port, &display_name, window);
        let signature = device_key.sign_message(&payload);
        Ok(Self {
            version: BEACON_VERSION,
            device,
            port,
            display_name,
            window,
            signature,
        })
    }

    pub fn verify(&self, now_window: u32) -> Result<(), Reject> {
        if self.version != BEACON_VERSION
            || self.display_name.is_empty()
            || self.display_name.len() > MAX_PUBLIC_NAME_BYTES
            || self.display_name.chars().any(char::is_control)
        {
            return Err(Reject::Malformed);
        }
        if self.window.abs_diff(now_window) > 1 {
            return Err(Reject::Stale);
        }
        let payload = Self::signing_bytes(
            self.version,
            &self.device,
            self.port,
            &self.display_name,
            self.window,
        );
        self.device
            .verify(&payload, &self.signature)
            .map_err(|_| Reject::Malformed)
    }

    fn signing_bytes(
        version: u8,
        device: &PublicKey,
        port: u16,
        display_name: &str,
        window: u32,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(96 + display_name.len());
        buf.extend_from_slice(PUBLIC_CARD_DOMAIN);
        buf.push(version);
        buf.extend_from_slice(device.as_bytes());
        buf.extend_from_slice(&port.to_be_bytes());
        buf.extend_from_slice(&window.to_be_bytes());
        buf.extend_from_slice(display_name.as_bytes());
        buf
    }
}
