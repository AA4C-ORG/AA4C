//! 身份与信任核心（L1 纯计算，无 I/O、无时钟，ADR 0002 / ADR 0021）。
//!
//! 覆盖：身份根、主设备清单链（Primary epoch）、主设备/普通设备分层证书、
//! 多主设备二次验证（2-of-N 联签）、吊销声明、核对码与确定性二进制签名布局。

mod canonical;
mod error;
mod keys;
mod model;
mod recovery;
mod safety_code;
mod space;

pub use error::IdError;
pub use keys::{
    DeviceKey, Digest, Fingerprint, IdentityRootKey, IssuerSignature, PublicKey, SignatureBytes,
};
pub use model::{
    DeviceCert, DeviceRole, FORMAT_VERSION, IssuerType, MAX_DEVICE_NAME_BYTES, MAX_EPOCH_CHAIN_LEN,
    MAX_PLATFORM_BYTES, MAX_PRIMARY_DEVICES, MAX_REASON_BYTES, MAX_SIGNATURES, PrimaryEpoch,
    PrimaryEpochDraft, Revocation, RevocationDraft, VerifiedDevice, verify_device,
};
pub use recovery::{decode_recovery_code, encode_recovery_code};
pub use safety_code::{SafetyCode, derive_safety_code};
pub use space::{
    MAX_SPACE_CHAIN_LEN, MAX_SPACE_ID_BYTES, MAX_SPACE_MEMBERS, MAX_SPACE_NAME_BYTES, SpaceMember,
    SpaceMemberEpoch, SpaceRole, VerifiedSpace, verify_space_chain,
};
