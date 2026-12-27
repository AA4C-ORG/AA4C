use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::IdError;

const FINGERPRINT_DOMAIN: &str = "aa4c.id.v1.fingerprint";

/// 32 字节 BLAKE3 摘要指纹，是 Person 与 Device 唯一可靠的标识。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// 返回前 8 字节的 16 进制缩写（16 个字符），用于界面与日志显示，不暴露完整密钥。
    pub fn short_hex(&self) -> String {
        let mut out = String::with_capacity(16);
        for byte in self.0.iter().take(8) {
            push_hex_byte(&mut out, *byte);
        }
        out
    }

    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({}…)", self.short_hex())
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.short_hex())
    }
}

impl Serialize for Fingerprint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Fingerprint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = decode_hex_fixed::<32>(&text)
            .map_err(|_| serde::de::Error::custom("invalid 64-char hex fingerprint"))?;
        Ok(Self(bytes))
    }
}

/// Ed25519 公钥（32 字节）。`Debug` 仅打印缩写指纹，不在日志里泄露完整公钥。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, IdError> {
        // 校验曲线点编码有效，拒绝非法公钥字节。
        VerifyingKey::from_bytes(&bytes)
            .map_err(|_| IdError::InvalidEncoding("invalid Ed25519 public key"))?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn fingerprint(&self) -> Fingerprint {
        let hash = blake3::derive_key(FINGERPRINT_DOMAIN, &self.0);
        Fingerprint(hash)
    }

    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    pub fn from_hex(text: &str) -> Result<Self, IdError> {
        let bytes = decode_hex_fixed::<32>(text)?;
        Self::from_bytes(bytes)
    }

    /// 严格 Ed25519 验签（拒绝延展性与小阶点）。
    pub fn verify(&self, message: &[u8], signature: &SignatureBytes) -> Result<(), IdError> {
        let key = VerifyingKey::from_bytes(&self.0)
            .map_err(|_| IdError::InvalidEncoding("invalid Ed25519 public key"))?;
        let sig = Signature::from_bytes(&signature.0);
        key.verify_strict(message, &sig)
            .map_err(|_| IdError::InvalidSignature)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({}…)", self.fingerprint().short_hex())
    }
}

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_hex(&text).map_err(|_| serde::de::Error::custom("invalid Ed25519 public key"))
    }
}

/// 64 字节 Ed25519 签名。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SignatureBytes([u8; 64]);

impl SignatureBytes {
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    pub fn from_hex(text: &str) -> Result<Self, IdError> {
        let bytes = decode_hex_fixed::<64>(text)?;
        Ok(Self(bytes))
    }
}

impl fmt::Debug for SignatureBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignatureBytes(<64 bytes>)")
    }
}

impl Serialize for SignatureBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for SignatureBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_hex(&text).map_err(|_| serde::de::Error::custom("invalid 64-byte signature hex"))
    }
}

/// 附带签名者公钥的签名记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerSignature {
    pub signer: PublicKey,
    pub signature: SignatureBytes,
}

/// 身份根私钥（`Identity root` / 个人密钥），与设备私钥在类型上严格隔离。
///
/// 内部使用 `ed25519_dalek::SigningKey`（启用 `zeroize` 特性，销毁时自动擦除内存）。
pub struct IdentityRootKey(SigningKey);

impl IdentityRootKey {
    pub fn generate() -> Result<Self, IdError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| IdError::RngFailed)?;
        Ok(Self::from_seed(seed))
    }

    /// 由 32 字节种子构造（用于确定性测试及将来的离线恢复码推导）。
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(SigningKey::from_bytes(&seed))
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.verifying_key().to_bytes())
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.public_key().fingerprint()
    }

    /// 导出 32 字节身份根种子，仅用于安全存储持久化或离线恢复码导出。
    /// 调用方使用完毕后必须立即清零缓冲区。
    pub fn to_seed_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub(crate) fn sign_detached(&self, message: &[u8]) -> IssuerSignature {
        let sig = self.0.sign(message);
        IssuerSignature {
            signer: self.public_key(),
            signature: SignatureBytes(sig.to_bytes()),
        }
    }
}

impl fmt::Debug for IdentityRootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityRootKey({}…, <redacted>)", self.fingerprint())
    }
}

/// 单台设备的独立私钥，永不离开本机（ADR 0021）。
pub struct DeviceKey(SigningKey);

impl DeviceKey {
    pub fn generate() -> Result<Self, IdError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| IdError::RngFailed)?;
        Ok(Self::from_seed(seed))
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(SigningKey::from_bytes(&seed))
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.verifying_key().to_bytes())
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.public_key().fingerprint()
    }

    /// 导出 32 字节私钥种子，仅用于安全存储持久化或 L2 构造 QUIC TLS 原始公钥凭证。
    /// 调用方使用完毕后必须立即清零缓冲区。
    pub fn to_seed_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// 用设备私钥对带域分隔的协议消息做 Ed25519 签名（例如临时「所有人」模式公开信标卡片）。
    pub fn sign_message(&self, message: &[u8]) -> SignatureBytes {
        SignatureBytes(self.0.sign(message).to_bytes())
    }

    pub(crate) fn sign_detached(&self, message: &[u8]) -> IssuerSignature {
        let sig = self.0.sign(message);
        IssuerSignature {
            signer: self.public_key(),
            signature: SignatureBytes(sig.to_bytes()),
        }
    }
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceKey({}…, <redacted>)", self.fingerprint())
    }
}

/// 32 字节摘要（如主设备清单节点摘要）。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest([u8; 32]);

impl Digest {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    pub fn from_hex(text: &str) -> Result<Self, IdError> {
        let bytes = decode_hex_fixed::<32>(text)?;
        Ok(Self(bytes))
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut short = String::with_capacity(16);
        for byte in self.0.iter().take(8) {
            push_hex_byte(&mut short, *byte);
        }
        write!(f, "Digest({short}…)")
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_hex(&text).map_err(|_| serde::de::Error::custom("invalid 32-byte digest hex"))
    }
}

fn push_hex_byte(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let hi = usize::from(byte >> 4);
    let lo = usize::from(byte & 0x0f);
    if let (Some(&h), Some(&l)) = (HEX.get(hi), HEX.get(lo)) {
        out.push(char::from(h));
        out.push(char::from(l));
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        push_hex_byte(&mut out, b);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_fixed<const N: usize>(text: &str) -> Result<[u8; N], IdError> {
    let raw = text.as_bytes();
    let expected = N
        .checked_mul(2)
        .ok_or(IdError::InvalidEncoding("hex length overflow"))?;
    if raw.len() != expected {
        return Err(IdError::InvalidEncoding("unexpected hex length"));
    }
    let mut out = [0u8; N];
    let (chunks, remainder) = raw.as_chunks::<2>();
    if !remainder.is_empty() || chunks.len() != N {
        return Err(IdError::InvalidEncoding("unexpected hex chunks"));
    }
    for (slot, pair) in out.iter_mut().zip(chunks.iter()) {
        let hi = hex_nibble(pair[0]).ok_or(IdError::InvalidEncoding("non-hex character"))?;
        let lo = hex_nibble(pair[1]).ok_or(IdError::InvalidEncoding("non-hex character"))?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}
