//! 确定性二进制编码器（ADR 0021）：为待签名对象提供固定域分隔与无歧义字节布局。

use crate::error::IdError;

/// 写入固定域分隔前缀与大端定长字段，避免跨结构签名重放与不同实现间的序列化歧义。
#[derive(Debug, Default)]
pub(crate) struct CanonicalEncoder {
    buf: Vec<u8>,
}

impl CanonicalEncoder {
    pub(crate) fn with_domain(domain: &'static [u8]) -> Result<Self, IdError> {
        let mut enc = Self {
            buf: Vec::with_capacity(128),
        };
        enc.push_bytes(domain)?;
        Ok(enc)
    }

    pub(crate) fn push_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    pub(crate) fn push_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn push_fixed<const N: usize>(&mut self, bytes: &[u8; N]) {
        self.buf.extend_from_slice(bytes);
    }

    pub(crate) fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), IdError> {
        let len =
            u16::try_from(bytes.len()).map_err(|_| IdError::InvalidField("field too long"))?;
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub(crate) fn push_str(&mut self, value: &str) -> Result<(), IdError> {
        self.push_bytes(value.as_bytes())
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.buf
    }
}
