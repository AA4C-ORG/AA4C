//! 线路协议编解码（L0 纯计算，无 I/O、无时钟，ADR 0007 / book/src/network/wire.md）。
//!
//! 帧格式：4 字节大端长度 + UTF-8 JSON（单条上限 1 MiB），控制消息之后可紧跟裸字节流。

mod error;
mod frame;
mod message;
mod path;

pub use error::WireError;
pub use frame::{
    FRAME_HEADER_LEN, MAX_FRAME_BYTES, MAX_JSON_DEPTH, decode_frame, decode_frame_body,
    decode_frame_header, encode_frame, try_decode_frame,
};
pub use message::{
    ALPN, AddrKind, AddrUpdate, Cancel, CmdCall, CmdResult, ContactInvite, ContactInviteAck,
    DeviceJoinAck, DeviceJoinOffer, EntryKind, FileAck, FileBegin, FileEnd, Hello, IdentitySync,
    MAX_INLINE_TEXT_BYTES, MAX_SEND_ENTRIES, NegotiatedSession, ObservedAddr, PROTO_VERSION,
    PeersSync, RESUME_BLOCK_BYTES, RelayCircuitReady, RelayLookup, RelayLookupResult,
    RelayOpenCircuit, RelayPunch, RelayPunchAck, RelayRegister, RelayRegisterAck, RelayVoucherAck,
    RelayVoucherRegister, ResumeOffset, SendAnswer, SendDone, SendEntry, SendOffer, ShareRedeem,
    ShareRedeemAck, SpaceFetch, SpaceFetchAck, SpaceIndex, SpaceIndexPageAck, SpaceInvite,
    SpaceInviteAck, TunnelOk, TunnelOpen, WireErrorMessage, WireMessage, align_resume_offset,
    negotiate_hello,
};
pub use path::{
    MAX_PATH_COMPONENT_BYTES, MAX_PATH_DEPTH, MAX_REL_PATH_BYTES, validate_relative_path,
};
