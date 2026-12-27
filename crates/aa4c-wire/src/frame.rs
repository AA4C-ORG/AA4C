//! 4 字节大端长度前缀 + UTF-8 JSON 帧编解码（ADR 0007）。

use crate::error::WireError;
use crate::message::WireMessage;

/// 帧长度头字节数（4 字节大端无符号整数）。
pub const FRAME_HEADER_LEN: usize = 4;
/// 单条控制消息最大字节数：1 MiB（security.md / ADR 0007）。
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
/// 敌意深层嵌套 JSON 防护上限。
pub const MAX_JSON_DEPTH: usize = 32;

/// 校验 4 字节大端帧头，返回预期载荷字节数（`1..=MAX_FRAME_BYTES`）。
///
/// 网络层应先调用此函数，确认长度在上限内后再按需分配缓冲区。
pub fn decode_frame_header(header: [u8; FRAME_HEADER_LEN]) -> Result<usize, WireError> {
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(WireError::EmptyFrame);
    }
    if len > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge {
            len,
            max: MAX_FRAME_BYTES,
        });
    }
    Ok(len)
}

/// 编码一条控制消息为 `4B length || UTF-8 JSON`。编码前执行语义校验并检查 1 MiB 上限。
pub fn encode_frame(msg: &WireMessage) -> Result<Vec<u8>, WireError> {
    msg.validate()?;
    let json = serde_json::to_vec(msg).map_err(|e| WireError::InvalidJson(e.to_string()))?;
    if json.is_empty() {
        return Err(WireError::EmptyFrame);
    }
    if json.len() > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge {
            len: json.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let len_u32 = u32::try_from(json.len()).map_err(|_| WireError::FrameTooLarge {
        len: json.len(),
        max: MAX_FRAME_BYTES,
    })?;
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN.saturating_add(json.len()));
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

/// 解码已知完整长度的 JSON 载荷字节（不含 4 字节头），带深度、UTF-8 与语义上限校验。
pub fn decode_frame_body(body: &[u8]) -> Result<WireMessage, WireError> {
    if body.is_empty() {
        return Err(WireError::EmptyFrame);
    }
    if body.len() > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge {
            len: body.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let text = std::str::from_utf8(body).map_err(|_| WireError::InvalidUtf8)?;
    check_json_depth(text.as_bytes(), MAX_JSON_DEPTH)?;
    let msg = WireMessage::from_json_str(text)?;
    msg.validate()?;
    Ok(msg)
}

/// 从字节切片开头解码一条完整帧，返回 `(消息, 剩余切片)`。
///
/// 剩余切片可以直接是下一条控制帧，或 `file.begin` 之后紧跟的文件裸字节流。
pub fn decode_frame(bytes: &[u8]) -> Result<(WireMessage, &[u8]), WireError> {
    let header_slice = bytes
        .get(..FRAME_HEADER_LEN)
        .ok_or(WireError::TruncatedFrame {
            expected: FRAME_HEADER_LEN,
            actual: bytes.len(),
        })?;
    let header: [u8; FRAME_HEADER_LEN] =
        header_slice
            .try_into()
            .map_err(|_| WireError::TruncatedFrame {
                expected: FRAME_HEADER_LEN,
                actual: bytes.len(),
            })?;
    let body_len = decode_frame_header(header)?;
    let total_len = FRAME_HEADER_LEN
        .checked_add(body_len)
        .ok_or(WireError::FrameTooLarge {
            len: body_len,
            max: MAX_FRAME_BYTES,
        })?;
    let body = bytes
        .get(FRAME_HEADER_LEN..total_len)
        .ok_or(WireError::TruncatedFrame {
            expected: total_len,
            actual: bytes.len(),
        })?;
    let rest = bytes.get(total_len..).unwrap_or_default();
    let msg = decode_frame_body(body)?;
    Ok((msg, rest))
}

/// 面向流式读缓冲的非阻塞帧拆包：
/// - 字节不足时返回 `Ok(None)`（等待网络继续读入）；
/// - 帧头超限或载荷非法时立刻返回 `Err`；
/// - 成功时返回 `Ok(Some((消息, 已消费总字节数)))`。
pub fn try_decode_frame(buf: &[u8]) -> Result<Option<(WireMessage, usize)>, WireError> {
    let Some(header_slice) = buf.get(..FRAME_HEADER_LEN) else {
        return Ok(None);
    };
    let header: [u8; FRAME_HEADER_LEN] =
        header_slice
            .try_into()
            .map_err(|_| WireError::TruncatedFrame {
                expected: FRAME_HEADER_LEN,
                actual: buf.len(),
            })?;
    let body_len = decode_frame_header(header)?;
    let total_len = FRAME_HEADER_LEN
        .checked_add(body_len)
        .ok_or(WireError::FrameTooLarge {
            len: body_len,
            max: MAX_FRAME_BYTES,
        })?;
    let Some(body) = buf.get(FRAME_HEADER_LEN..total_len) else {
        return Ok(None);
    };
    let msg = decode_frame_body(body)?;
    Ok(Some((msg, total_len)))
}

/// 扫描 JSON 字节流并限制 `{`/`[` 最大嵌套深度，避免敌意超深嵌套打爆解析栈。
fn check_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), WireError> {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth
                    .checked_add(1)
                    .ok_or(WireError::JsonTooDeep { max: max_depth })?;
                if depth > max_depth {
                    return Err(WireError::JsonTooDeep { max: max_depth });
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}
