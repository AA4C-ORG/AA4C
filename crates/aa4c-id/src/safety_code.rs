//! 核对码（Safety code）：由双方公钥与可选会话上下文对称派生，供人眼比对。

use crate::keys::PublicKey;

const SAFETY_CODE_DOMAIN: &str = "aa4c.id.v1.safety_code";

/// 64 个无歧义、易口述的符号/词索引（界面可映射为表情或图标）。
const EMOJI_TABLE: [&str; 64] = [
    "🍎", "🍊", "🍋", "🍉", "🍇", "🍓", "🍒", "🍑", "🍍", "🥝", "🌽", "🥕", "🍄", "🌻", "🌲", "🍀",
    "🌵", "🌙", "⭐", "☀️", "☁️", "🌈", "❄️", "🔥", "💧", "🌊", "🐶", "🐱", "🐼", "🦊", "🦁", "🐸",
    "🐢", "🐳", "🦉", "🐝", "🦋", "🚀", "✈️", "🚲", "⛵", "🚂", "🚗", "🏠", "⛺", "🎸", "🎹", "🔔",
    "🔑", "🔒", "🧭", "⏰", "💡", "📚", "✏️", "✂️", "🎁", "🎈", "⚽", "🏀", "🎯", "🧩", "💎", "⚓",
];

/// 供人眼比对的核对码：同时提供 6 位分组数字与 6 个图标。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyCode {
    /// 例如 `"482 917"`。
    pub digits: String,
    /// 6 个图标（总熵 36 bit）。
    pub symbols: [&'static str; 6],
}

/// 对称派生核对码：`derive(a, b, ctx) == derive(b, a, ctx)`。
pub fn derive_safety_code(a: &PublicKey, b: &PublicKey, context: &[u8]) -> SafetyCode {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    let mut input = Vec::with_capacity(64 + context.len());
    input.extend_from_slice(first.as_bytes());
    input.extend_from_slice(second.as_bytes());
    input.extend_from_slice(context);
    let hash = blake3::derive_key(SAFETY_CODE_DOMAIN, &input);

    let num_bytes = [hash[0], hash[1], hash[2], hash[3]];
    let num = u32::from_be_bytes(num_bytes) % 1_000_000;
    let digits = format!("{:03} {:03}", num / 1000, num % 1000);

    let mut symbols = ["🍎"; 6];
    for (slot, byte) in symbols.iter_mut().zip(hash.iter().skip(4).take(6)) {
        let idx = usize::from(*byte & 0x3f);
        if let Some(&sym) = EMOJI_TABLE.get(idx) {
            *slot = sym;
        }
    }

    SafetyCode { digits, symbols }
}
