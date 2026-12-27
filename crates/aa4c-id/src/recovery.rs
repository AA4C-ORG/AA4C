//! 离线恢复码（Recovery code）：256 位身份根种子 + 16 位 BLAKE3 校验和的分组 Crockford Base32 编码。
//!
//! 特点：零外部词表依赖、去除易混淆字符（`I`/`L`/`O`/`U`）、忽略横杠空格与大小写、内置校验和防抄错。

use crate::error::IdError;
use crate::keys::IdentityRootKey;

const RECOVERY_CHECKSUM_DOMAIN: &str = "aa4c.id.v1.recovery_checksum";
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 34 字节（32B seed + 2B checksum）= 272 bit -> 55 个 5-bit Base32 字符（11 组 × 5 字符）。
const ENCODED_CHARS: usize = 55;

/// 将身份根私钥编码为易抄写的分组恢复码（形如 `XXXXX-XXXXX-...`，共 11 组 55 字符）。
pub fn encode_recovery_code(root: &IdentityRootKey) -> String {
    let seed = root.to_seed_bytes();
    let checksum = blake3::derive_key(RECOVERY_CHECKSUM_DOMAIN, &seed);
    let mut payload = [0u8; 34];
    let (head, tail) = payload.split_at_mut(32);
    head.copy_from_slice(&seed);
    if let Some(cs) = checksum.get(..2) {
        tail.copy_from_slice(cs);
    }

    let mut raw_chars = String::with_capacity(ENCODED_CHARS);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for byte in payload {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = usize::try_from((acc >> bits) & 0x1f).unwrap_or(0);
            if let Some(&ch) = ALPHABET.get(idx) {
                raw_chars.push(char::from(ch));
            }
        }
    }
    if bits > 0 {
        let idx = usize::try_from((acc << (5 - bits)) & 0x1f).unwrap_or(0);
        if let Some(&ch) = ALPHABET.get(idx) {
            raw_chars.push(char::from(ch));
        }
    }

    let mut grouped = String::with_capacity(ENCODED_CHARS + 10);
    for (i, ch) in raw_chars.chars().enumerate() {
        if i > 0 && i % 5 == 0 {
            grouped.push('-');
        }
        grouped.push(ch);
    }
    grouped
}

/// 从恢复码还原身份根私钥，严格校验长度、字符集与 16 位 BLAKE3 校验和。
pub fn decode_recovery_code(code: &str) -> Result<IdentityRootKey, IdError> {
    let mut values = Vec::with_capacity(ENCODED_CHARS);
    for b in code.bytes() {
        if matches!(b, b'-' | b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        let val = decode_crockford_char(b).ok_or(IdError::InvalidEncoding(
            "invalid character in recovery code",
        ))?;
        values.push(val);
    }
    if values.len() != ENCODED_CHARS {
        return Err(IdError::InvalidEncoding("recovery code length mismatch"));
    }

    let mut bytes = Vec::with_capacity(35);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for val in values {
        acc = (acc << 5) | u32::from(val);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            bytes.push(((acc >> bits) & 0xff) as u8);
        }
    }
    // 最后 3 位填充位必须为 0。
    if bits > 0 && (acc & ((1 << bits) - 1)) != 0 {
        return Err(IdError::InvalidEncoding("invalid recovery code padding"));
    }

    if bytes.len() != 34 {
        return Err(IdError::InvalidEncoding(
            "recovery code decoded length mismatch",
        ));
    }
    let seed: [u8; 32] = bytes
        .get(..32)
        .and_then(|s| s.try_into().ok())
        .ok_or(IdError::InvalidEncoding("recovery seed slice"))?;
    let expected_cs = blake3::derive_key(RECOVERY_CHECKSUM_DOMAIN, &seed);
    if bytes.get(32..34) != expected_cs.get(..2) {
        return Err(IdError::InvalidEncoding("recovery code checksum mismatch"));
    }
    Ok(IdentityRootKey::from_seed(seed))
}

fn decode_crockford_char(b: u8) -> Option<u8> {
    let upper = b.to_ascii_uppercase();
    match upper {
        b'0' | b'O' => Some(0),
        b'1' | b'I' | b'L' => Some(1),
        b'2'..=b'9' => Some(upper - b'0'),
        b'A'..=b'H' => Some(upper - b'A' + 10),
        b'J' | b'K' => Some(upper - b'J' + 18),
        b'M' | b'N' => Some(upper - b'M' + 20),
        b'P'..=b'T' => Some(upper - b'P' + 22),
        b'V'..=b'Z' => Some(upper - b'V' + 27),
        _ => None,
    }
}
