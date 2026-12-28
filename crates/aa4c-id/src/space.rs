//! 共享空间（Space）成员签名链（L1 纯计算，S14 结项 #11 单所有者防分叉规则）。
//!
//! 规则（见 GLOSSARY.md / book/src/identity/model.md）：
//! - 每个空间在任意版本有且仅有 1 位 `Owner`（单所有者，避免离线多所有者成员链分叉）；
//! - 成员角色：`Owner`（所有者，管成员与角色）、`Editor`（可编辑）、`Viewer`（只读）；
//! - 每个新版本 `epoch = prev.epoch + 1`，绑定 `prev_digest`，由上一版的 `Owner`（身份根或
//!   当前有效主设备，不可用普通设备）按确定性二进制布局签名；
//! - 支持由当前 `Owner` 显式移交所有权给另一位成员（该版本仍由旧 `Owner` 签名，此后版本由新 `Owner` 签名）。

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::canonical::CanonicalEncoder;
use crate::error::IdError;
use crate::keys::{DeviceKey, Digest, IdentityRootKey, IssuerSignature, PublicKey};
use crate::model::{
    DeviceCert, DeviceRole, FORMAT_VERSION, IssuerType, PrimaryEpoch, Revocation, verify_device,
};

/// 单个空间允许的最大成员数。
pub const MAX_SPACE_MEMBERS: usize = 64;
/// 空间成员签名链最大长度，防敌意长链耗尽资源。
pub const MAX_SPACE_CHAIN_LEN: usize = 256;
/// 空间 ID 最大字节数（ASCII 安全字符）。
pub const MAX_SPACE_ID_BYTES: usize = 64;
/// 空间显示名最大字节数（UTF-8）。
pub const MAX_SPACE_NAME_BYTES: usize = 128;

const DOMAIN_SPACE_EPOCH: &[u8] = b"aa4c.id.v1.space_epoch";
const DOMAIN_SPACE_EPOCH_DIGEST: &str = "aa4c.id.v1.space_epoch_digest";

/// 成员在空间里的权限角色（GLOSSARY.md）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpaceRole {
    /// 所有者：管理成员与角色，可读写共享文件夹。
    Owner,
    /// 可编辑：可向共享文件夹增加、修改、删除文件。
    Editor,
    /// 只读：只接收与浏览共享文件夹，本地修改绝不上传。
    Viewer,
}

impl SpaceRole {
    fn tag(self) -> u8 {
        match self {
            Self::Owner => 1,
            Self::Editor => 2,
            Self::Viewer => 3,
        }
    }

    pub fn can_write(self) -> bool {
        matches!(self, Self::Owner | Self::Editor)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Editor => "editor",
            Self::Viewer => "viewer",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "owner" => Some(Self::Owner),
            "editor" => Some(Self::Editor),
            "viewer" => Some(Self::Viewer),
            _ => None,
        }
    }
}

/// 空间成员条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceMember {
    pub person: PublicKey,
    pub role: SpaceRole,
    pub added_at: u64,
}

/// 空间成员链的一个签名版本。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceMemberEpoch {
    pub version: u8,
    pub space_id: String,
    pub space_name: String,
    pub epoch: u64,
    pub prev_digest: Digest,
    pub owner: PublicKey,
    pub members: Vec<SpaceMember>,
    pub issued_at: u64,
    pub issuer_type: IssuerType,
    pub signature: IssuerSignature,
    /// 当由 Owner 的主设备签发时附带其主设备链与设备证书，供所有成员独立验签。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signer_epoch_chain: Vec<PrimaryEpoch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_device_cert: Option<DeviceCert>,
}

/// 验签通过后的空间当前状态视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSpace {
    pub space_id: String,
    pub space_name: String,
    pub latest_epoch: u64,
    pub owner: PublicKey,
    pub members: Vec<SpaceMember>,
    pub head_digest: Digest,
}

impl VerifiedSpace {
    pub fn role_of(&self, person: &PublicKey) -> Option<SpaceRole> {
        self.members
            .iter()
            .find(|m| &m.person == person)
            .map(|m| m.role)
    }

    pub fn is_member(&self, person: &PublicKey) -> bool {
        self.role_of(person).is_some()
    }

    pub fn can_write(&self, person: &PublicKey) -> bool {
        self.role_of(person).is_some_and(SpaceRole::can_write)
    }
}

impl SpaceMemberEpoch {
    /// 用 Owner 的身份根创建空间创世版本（epoch 0，仅含 Owner 自己）。
    pub fn genesis_by_root(
        owner_root: &IdentityRootKey,
        space_id: impl Into<String>,
        space_name: impl Into<String>,
        issued_at: u64,
    ) -> Result<Self, IdError> {
        let owner = owner_root.public_key();
        let members = vec![SpaceMember {
            person: owner,
            role: SpaceRole::Owner,
            added_at: issued_at,
        }];
        Self::build_by_root(
            owner_root,
            space_id.into(),
            space_name.into(),
            0,
            Digest::ZERO,
            owner,
            members,
            issued_at,
        )
    }

    /// 用 Owner 的当前有效主设备创建空间创世版本（epoch 0，适用于身份根已离线场景）。
    pub fn genesis_by_primary(
        owner: PublicKey,
        primary_key: &DeviceKey,
        primary_epoch_chain: Vec<PrimaryEpoch>,
        primary_device_cert: DeviceCert,
        space_id: impl Into<String>,
        space_name: impl Into<String>,
        issued_at: u64,
    ) -> Result<Self, IdError> {
        let members = vec![SpaceMember {
            person: owner,
            role: SpaceRole::Owner,
            added_at: issued_at,
        }];
        Self::build_by_primary(
            owner,
            primary_key,
            primary_epoch_chain,
            primary_device_cert,
            space_id.into(),
            space_name.into(),
            0,
            Digest::ZERO,
            owner,
            members,
            issued_at,
        )
    }

    /// 由当前 Owner 的身份根推进空间成员链到下一版本。
    pub fn next_by_root(
        prev: &Self,
        owner_root: &IdentityRootKey,
        space_name: impl Into<String>,
        new_owner: PublicKey,
        members: Vec<SpaceMember>,
        issued_at: u64,
    ) -> Result<Self, IdError> {
        if owner_root.public_key() != prev.owner {
            return Err(IdError::UnauthorizedIssuer(
                "only current space owner may advance membership chain",
            ));
        }
        let next_epoch = prev
            .epoch
            .checked_add(1)
            .ok_or(IdError::InvalidEpochChain("space epoch overflow"))?;
        Self::build_by_root(
            owner_root,
            prev.space_id.clone(),
            space_name.into(),
            next_epoch,
            prev.digest()?,
            new_owner,
            members,
            issued_at,
        )
    }

    /// 由当前 Owner 的有效主设备推进空间成员链到下一版本。
    #[allow(clippy::too_many_arguments)]
    pub fn next_by_primary(
        prev: &Self,
        primary_key: &DeviceKey,
        primary_epoch_chain: Vec<PrimaryEpoch>,
        primary_device_cert: DeviceCert,
        space_name: impl Into<String>,
        new_owner: PublicKey,
        members: Vec<SpaceMember>,
        issued_at: u64,
    ) -> Result<Self, IdError> {
        let next_epoch = prev
            .epoch
            .checked_add(1)
            .ok_or(IdError::InvalidEpochChain("space epoch overflow"))?;
        Self::build_by_primary(
            prev.owner,
            primary_key,
            primary_epoch_chain,
            primary_device_cert,
            prev.space_id.clone(),
            space_name.into(),
            next_epoch,
            prev.digest()?,
            new_owner,
            members,
            issued_at,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_by_root(
        signer_root: &IdentityRootKey,
        space_id: String,
        space_name: String,
        epoch: u64,
        prev_digest: Digest,
        owner: PublicKey,
        mut members: Vec<SpaceMember>,
        issued_at: u64,
    ) -> Result<Self, IdError> {
        normalize_and_validate_members(&mut members, owner)?;
        validate_space_id(&space_id)?;
        validate_space_name(&space_name)?;
        let mut rec = Self {
            version: FORMAT_VERSION,
            space_id,
            space_name,
            epoch,
            prev_digest,
            owner,
            members,
            issued_at,
            issuer_type: IssuerType::IdentityRoot,
            signature: IssuerSignature {
                signer: signer_root.public_key(),
                signature: crate::keys::SignatureBytes::from_bytes([0u8; 64]),
            },
            signer_epoch_chain: Vec::new(),
            signer_device_cert: None,
        };
        let msg = rec.canonical_bytes()?;
        rec.signature = signer_root.sign_detached(&msg);
        Ok(rec)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_by_primary(
        signing_owner: PublicKey,
        primary_key: &DeviceKey,
        primary_epoch_chain: Vec<PrimaryEpoch>,
        primary_device_cert: DeviceCert,
        space_id: String,
        space_name: String,
        epoch: u64,
        prev_digest: Digest,
        owner: PublicKey,
        mut members: Vec<SpaceMember>,
        issued_at: u64,
    ) -> Result<Self, IdError> {
        if primary_device_cert.person != signing_owner {
            return Err(IdError::UnauthorizedIssuer(
                "primary cert does not belong to current space owner",
            ));
        }
        if primary_device_cert.device != primary_key.public_key() {
            return Err(IdError::UnauthorizedIssuer(
                "primary cert does not match signing key",
            ));
        }
        if primary_device_cert.role != DeviceRole::Primary {
            return Err(IdError::UnauthorizedIssuer(
                "standard device cannot sign space membership epoch",
            ));
        }
        // 本地先行校验主设备证书链有效。
        let verified = verify_device(
            &signing_owner,
            &primary_epoch_chain,
            &primary_device_cert,
            &[],
        )?;
        if verified.role != DeviceRole::Primary {
            return Err(IdError::UnauthorizedIssuer(
                "signer is not a verified primary device",
            ));
        }
        normalize_and_validate_members(&mut members, owner)?;
        validate_space_id(&space_id)?;
        validate_space_name(&space_name)?;
        let mut rec = Self {
            version: FORMAT_VERSION,
            space_id,
            space_name,
            epoch,
            prev_digest,
            owner,
            members,
            issued_at,
            issuer_type: IssuerType::PrimaryDevice,
            signature: IssuerSignature {
                signer: primary_key.public_key(),
                signature: crate::keys::SignatureBytes::from_bytes([0u8; 64]),
            },
            signer_epoch_chain: primary_epoch_chain,
            signer_device_cert: Some(primary_device_cert),
        };
        let msg = rec.canonical_bytes()?;
        rec.signature = primary_key.sign_detached(&msg);
        Ok(rec)
    }

    /// 确定性待签字节布局（不含签名及附带证书链本身）。
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, IdError> {
        let mut enc = CanonicalEncoder::with_domain(DOMAIN_SPACE_EPOCH)?;
        enc.push_u8(self.version);
        enc.push_str(&self.space_id)?;
        enc.push_str(&self.space_name)?;
        enc.push_u64(self.epoch);
        enc.push_fixed(self.prev_digest.as_bytes());
        enc.push_fixed(self.owner.as_bytes());
        let count = u16::try_from(self.members.len())
            .map_err(|_| IdError::InvalidField("too many space members"))?;
        enc.push_u64(u64::from(count));
        for member in &self.members {
            enc.push_fixed(member.person.as_bytes());
            enc.push_u8(member.role.tag());
            enc.push_u64(member.added_at);
        }
        enc.push_u64(self.issued_at);
        enc.push_u8(match self.issuer_type {
            IssuerType::IdentityRoot => 1,
            IssuerType::PrimaryDevice => 2,
            IssuerType::PrimaryQuorum => 3,
        });
        Ok(enc.finish())
    }

    /// 本版本的确定性 BLAKE3 摘要（含签名，用于链式 `prev_digest`）。
    pub fn digest(&self) -> Result<Digest, IdError> {
        let mut enc = CanonicalEncoder::with_domain(DOMAIN_SPACE_EPOCH)?;
        enc.push_bytes(&self.canonical_bytes()?)?;
        enc.push_fixed(self.signature.signer.as_bytes());
        enc.push_fixed(self.signature.signature.as_bytes());
        Ok(Digest::from_bytes(blake3::derive_key(
            DOMAIN_SPACE_EPOCH_DIGEST,
            &enc.finish(),
        )))
    }
}

/// 验证完整的空间成员签名链（防分叉、防伪造、防非 Owner 篡改、防被吊销主设备签发）。
pub fn verify_space_chain(
    chain: &[SpaceMemberEpoch],
    known_revocations: &BTreeMap<PublicKey, Vec<Revocation>>,
) -> Result<VerifiedSpace, IdError> {
    if chain.is_empty() {
        return Err(IdError::InvalidEpochChain("space chain is empty"));
    }
    if chain.len() > MAX_SPACE_CHAIN_LEN {
        return Err(IdError::InvalidEpochChain("space chain exceeds max length"));
    }

    let first = chain
        .first()
        .ok_or(IdError::InvalidEpochChain("space chain is empty"))?;
    let expected_space_id = first.space_id.as_str();
    validate_space_id(expected_space_id)?;

    let mut prev_digest = Digest::ZERO;
    let mut prev_owner: Option<PublicKey> = None;
    let mut last_digest = Digest::ZERO;

    for (idx, ep) in chain.iter().enumerate() {
        if ep.version != FORMAT_VERSION {
            return Err(IdError::UnsupportedVersion(ep.version));
        }
        if ep.space_id != expected_space_id {
            return Err(IdError::InvalidEpochChain("space_id mismatch across chain"));
        }
        validate_space_name(&ep.space_name)?;
        if ep.epoch != idx as u64 {
            return Err(IdError::InvalidEpochChain(
                "space epoch numbers must start at 0 and increment by 1",
            ));
        }
        if idx == 0 {
            if ep.prev_digest != Digest::ZERO {
                return Err(IdError::InvalidEpochChain(
                    "genesis space epoch must have zero prev_digest",
                ));
            }
        } else if ep.prev_digest != prev_digest {
            return Err(IdError::InvalidEpochChain("broken space chain prev_digest"));
        }

        validate_sorted_unique_members(&ep.members, ep.owner)?;

        let expected_signing_owner = prev_owner.unwrap_or(ep.owner);
        let msg = ep.canonical_bytes()?;
        match ep.issuer_type {
            IssuerType::IdentityRoot => {
                if ep.signature.signer != expected_signing_owner {
                    return Err(IdError::UnauthorizedIssuer(
                        "space epoch root signer is not the active owner",
                    ));
                }
                expected_signing_owner.verify(&msg, &ep.signature.signature)?;
            }
            IssuerType::PrimaryDevice => {
                let cert = ep
                    .signer_device_cert
                    .as_ref()
                    .ok_or(IdError::UnauthorizedIssuer(
                        "missing primary device_cert for space epoch",
                    ))?;
                if cert.role != DeviceRole::Primary {
                    return Err(IdError::UnauthorizedIssuer(
                        "standard device cannot sign space epoch",
                    ));
                }
                if cert.device != ep.signature.signer {
                    return Err(IdError::UnauthorizedIssuer(
                        "space epoch signer does not match attached device_cert",
                    ));
                }
                let revs = known_revocations
                    .get(&expected_signing_owner)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let verified =
                    verify_device(&expected_signing_owner, &ep.signer_epoch_chain, cert, revs)?;
                if verified.role != DeviceRole::Primary {
                    return Err(IdError::UnauthorizedIssuer(
                        "attached signer cert is not primary",
                    ));
                }
                cert.device.verify(&msg, &ep.signature.signature)?;
            }
            IssuerType::PrimaryQuorum => {
                return Err(IdError::UnauthorizedIssuer(
                    "space epoch does not use primary_quorum issuer_type",
                ));
            }
        }

        last_digest = ep.digest()?;
        prev_digest = last_digest;
        prev_owner = Some(ep.owner);
    }

    let head = chain
        .last()
        .ok_or(IdError::InvalidEpochChain("space chain is empty"))?;
    Ok(VerifiedSpace {
        space_id: head.space_id.clone(),
        space_name: head.space_name.clone(),
        latest_epoch: head.epoch,
        owner: head.owner,
        members: head.members.clone(),
        head_digest: last_digest,
    })
}

fn validate_space_id(id: &str) -> Result<(), IdError> {
    if id.is_empty() || id.len() > MAX_SPACE_ID_BYTES {
        return Err(IdError::InvalidField("invalid space_id length"));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(IdError::InvalidField("space_id contains illegal chars"));
    }
    Ok(())
}

fn validate_space_name(name: &str) -> Result<(), IdError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || name.len() > MAX_SPACE_NAME_BYTES {
        return Err(IdError::InvalidField("invalid space_name length"));
    }
    if name.chars().any(char::is_control) {
        return Err(IdError::InvalidField(
            "space_name contains control characters",
        ));
    }
    Ok(())
}

fn normalize_and_validate_members(
    members: &mut [SpaceMember],
    owner: PublicKey,
) -> Result<(), IdError> {
    members.sort_by(|a, b| a.person.as_bytes().cmp(b.person.as_bytes()));
    validate_sorted_unique_members(members, owner)
}

fn validate_sorted_unique_members(
    members: &[SpaceMember],
    owner: PublicKey,
) -> Result<(), IdError> {
    if members.is_empty() || members.len() > MAX_SPACE_MEMBERS {
        return Err(IdError::InvalidField("invalid space member count"));
    }
    let mut seen = BTreeSet::new();
    let mut owner_count = 0usize;
    let mut prev_bytes: Option<&[u8; 32]> = None;
    for m in members {
        if let Some(prev) = prev_bytes
            && m.person.as_bytes() <= prev
        {
            return Err(IdError::InvalidField(
                "space members must be strictly sorted and unique",
            ));
        }
        prev_bytes = Some(m.person.as_bytes());
        if !seen.insert(m.person) {
            return Err(IdError::InvalidField("duplicate space member"));
        }
        if m.role == SpaceRole::Owner {
            owner_count += 1;
            if m.person != owner {
                return Err(IdError::InvalidField(
                    "member with owner role does not match epoch owner",
                ));
            }
        }
    }
    if owner_count != 1 {
        return Err(IdError::InvalidField(
            "v1 space epoch must have exactly one owner",
        ));
    }
    Ok(())
}
