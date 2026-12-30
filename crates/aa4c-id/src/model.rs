use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::canonical::CanonicalEncoder;
use crate::error::IdError;
use crate::keys::{DeviceKey, Digest, Fingerprint, IdentityRootKey, IssuerSignature, PublicKey};

/// 身份对象格式版本（v1）。
pub const FORMAT_VERSION: u8 = 1;
/// 单个主设备清单允许的最大主设备数。
pub const MAX_PRIMARY_DEVICES: usize = 16;
/// 验证时允许的主设备清单链最大长度，防敌意长链耗尽 CPU/内存。
pub const MAX_EPOCH_CHAIN_LEN: usize = 256;
/// 单个对象最多附带的签名数。
pub const MAX_SIGNATURES: usize = MAX_PRIMARY_DEVICES;
/// 设备名称最大字节数（UTF-8）。
pub const MAX_DEVICE_NAME_BYTES: usize = 128;
/// 平台标识最大字节数（ASCII）。
pub const MAX_PLATFORM_BYTES: usize = 32;
/// 吊销原因最大字节数（UTF-8）。
pub const MAX_REASON_BYTES: usize = 128;

const DOMAIN_PRIMARY_EPOCH: &[u8] = b"aa4c.id.v1.primary_epoch";
const DOMAIN_PRIMARY_EPOCH_DIGEST: &str = "aa4c.id.v1.primary_epoch_digest";
const DOMAIN_DEVICE_CERT: &[u8] = b"aa4c.id.v1.device_cert";
const DOMAIN_REVOCATION: &[u8] = b"aa4c.id.v1.revocation";

/// 设备角色（ADR 0021）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRole {
    /// 主设备：可管理普通设备；≥2 台主设备时联签变更主设备清单。
    Primary,
    /// 普通设备：NAS、办公机、备用机等；不能签发或吊销任何设备。
    Standard,
}

impl DeviceRole {
    fn tag(self) -> u8 {
        match self {
            Self::Primary => 1,
            Self::Standard => 2,
        }
    }
}

/// 签发者类型，显式进入待签字节布局（ADR 0021）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssuerType {
    /// 身份根单签（离线恢复码推导或首次建账）。
    IdentityRoot,
    /// 单台当前有效主设备单签（用于普通设备管理，或仅 1 台主设备时变更主设备清单）。
    PrimaryDevice,
    /// 至少 2 台不同当前有效主设备联签（多主设备二次验证）。
    PrimaryQuorum,
}

impl IssuerType {
    fn tag(self) -> u8 {
        match self {
            Self::IdentityRoot => 1,
            Self::PrimaryDevice => 2,
            Self::PrimaryQuorum => 3,
        }
    }
}

/// 主设备清单（`PrimaryEpoch`）：一条单调递增的签名链，定义当前有效的主设备集合。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrimaryEpoch {
    pub version: u8,
    pub person: PublicKey,
    pub epoch: u64,
    pub prev_digest: Digest,
    pub primaries: Vec<PublicKey>,
    pub issued_at: u64,
    pub issuer_type: IssuerType,
    pub signatures: Vec<IssuerSignature>,
}

/// 待收集签名的下一版主设备清单草案，支持「主设备 A 签名 → 主设备 B 二次确认签名」的两步流程。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimaryEpochDraft {
    inner: PrimaryEpoch,
}

impl PrimaryEpochDraft {
    /// 用身份根签名（单签直接生效，可用于紧急吊销失窃主设备）。
    pub fn sign_with_root(mut self, root: &IdentityRootKey) -> Result<PrimaryEpoch, IdError> {
        if self.inner.issuer_type != IssuerType::IdentityRoot {
            return Err(IdError::UnauthorizedIssuer(
                "draft issuer_type is not identity_root",
            ));
        }
        if root.public_key() != self.inner.person {
            return Err(IdError::UnauthorizedIssuer(
                "identity root does not match person",
            ));
        }
        let msg = self.inner.canonical_bytes()?;
        self.inner.signatures.clear();
        self.inner.signatures.push(root.sign_detached(&msg));
        Ok(self.inner)
    }

    /// 由一台主设备追加签名；同一台主设备重复签名会被拒绝，防止单设备伪造二次验证。
    pub fn add_primary_signature(&mut self, primary: &DeviceKey) -> Result<(), IdError> {
        if self.inner.issuer_type == IssuerType::IdentityRoot {
            return Err(IdError::UnauthorizedIssuer(
                "identity_root draft cannot accept device signatures",
            ));
        }
        let signer = primary.public_key();
        if self.inner.signatures.iter().any(|s| s.signer == signer) {
            return Err(IdError::InvalidField("duplicate primary signature"));
        }
        if self.inner.signatures.len() >= MAX_SIGNATURES {
            return Err(IdError::InvalidField("too many signatures"));
        }
        let msg = self.inner.canonical_bytes()?;
        self.inner.signatures.push(primary.sign_detached(&msg));
        Ok(())
    }

    /// 按上一版主设备清单校验签名已达标后，产出正式 `PrimaryEpoch`。
    pub fn finalize(self, prev: &PrimaryEpoch) -> Result<PrimaryEpoch, IdError> {
        verify_epoch_transition(&self.inner.person, prev, &self.inner)?;
        Ok(self.inner)
    }

    /// 导出尚未收集满联签的草案（供多主设备二步联签跨设备传递，最终仍须通过 `verify_chain` 验签）。
    pub fn into_unverified_epoch(self) -> PrimaryEpoch {
        self.inner
    }

    /// 将跨设备传入的半签名主设备清单草案恢复为 `PrimaryEpochDraft` 以追加联签并执行严格验签。
    pub fn from_unverified_epoch(inner: PrimaryEpoch) -> Self {
        Self { inner }
    }
}

impl PrimaryEpoch {
    /// 首次打开 AA4C 时，由身份根签出 Epoch 0，将首台设备设为唯一主设备。
    pub fn genesis(
        root: &IdentityRootKey,
        initial_primary: PublicKey,
        issued_at: u64,
    ) -> Result<Self, IdError> {
        let mut epoch = Self {
            version: FORMAT_VERSION,
            person: root.public_key(),
            epoch: 0,
            prev_digest: Digest::ZERO,
            primaries: vec![initial_primary],
            issued_at,
            issuer_type: IssuerType::IdentityRoot,
            signatures: Vec::new(),
        };
        let msg = epoch.canonical_bytes()?;
        epoch.signatures.push(root.sign_detached(&msg));
        Ok(epoch)
    }

    /// 提议下一版主设备清单；自动对主设备列表排序去重并校验非空与上限。
    pub fn propose_next(
        &self,
        new_primaries: Vec<PublicKey>,
        issued_at: u64,
        issuer_type: IssuerType,
    ) -> Result<PrimaryEpochDraft, IdError> {
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(IdError::InvalidEpochChain("epoch overflow"))?;
        let sorted = normalize_primary_set(new_primaries)?;
        Ok(PrimaryEpochDraft {
            inner: Self {
                version: FORMAT_VERSION,
                person: self.person,
                epoch: next_epoch,
                prev_digest: self.digest()?,
                primaries: sorted,
                issued_at,
                issuer_type,
                signatures: Vec::new(),
            },
        })
    }

    pub fn contains_primary(&self, device: &PublicKey) -> bool {
        self.primaries.binary_search(device).is_ok()
    }

    /// 计算待签字节的确定性二进制表示（不含 `signatures`）。
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, IdError> {
        let mut enc = CanonicalEncoder::with_domain(DOMAIN_PRIMARY_EPOCH)?;
        enc.push_u8(self.version);
        enc.push_fixed(self.person.as_bytes());
        enc.push_u64(self.epoch);
        enc.push_fixed(self.prev_digest.as_bytes());
        let count = u8::try_from(self.primaries.len())
            .map_err(|_| IdError::InvalidEpochChain("too many primary devices"))?;
        enc.push_u8(count);
        for key in &self.primaries {
            enc.push_fixed(key.as_bytes());
        }
        enc.push_u64(self.issued_at);
        enc.push_u8(self.issuer_type.tag());
        Ok(enc.finish())
    }

    /// 节点摘要（基于待签字节派生，作为下一版的 `prev_digest`）。
    pub fn digest(&self) -> Result<Digest, IdError> {
        let canonical = self.canonical_bytes()?;
        let hash = blake3::derive_key(DOMAIN_PRIMARY_EPOCH_DIGEST, &canonical);
        Ok(Digest::from_bytes(hash))
    }

    /// 从 `person` 身份根公钥出发，验证整条主设备清单链并返回最新有效版本。
    pub fn verify_chain<'a>(
        person: &PublicKey,
        chain: &'a [PrimaryEpoch],
    ) -> Result<&'a PrimaryEpoch, IdError> {
        if chain.is_empty() {
            return Err(IdError::InvalidEpochChain("empty chain"));
        }
        if chain.len() > MAX_EPOCH_CHAIN_LEN {
            return Err(IdError::InvalidEpochChain("chain exceeds max length"));
        }
        let (first, rest) = chain
            .split_first()
            .ok_or(IdError::InvalidEpochChain("empty chain"))?;
        verify_genesis(person, first)?;
        let mut prev = first;
        for next in rest {
            verify_epoch_transition(person, prev, next)?;
            prev = next;
        }
        Ok(prev)
    }
}

/// 设备证书（`DeviceCert`）：声明某台设备属于某个 Person 及其角色（主设备或普通设备）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCert {
    pub version: u8,
    pub person: PublicKey,
    pub device: PublicKey,
    pub role: DeviceRole,
    pub name: String,
    pub platform: String,
    pub issued_at: u64,
    pub issuer_type: IssuerType,
    pub signature: IssuerSignature,
}

impl DeviceCert {
    /// 由身份根签发设备证书（可签发主设备或普通设备）。
    pub fn issue_by_root(
        root: &IdentityRootKey,
        device: PublicKey,
        role: DeviceRole,
        name: impl Into<String>,
        platform: impl Into<String>,
        issued_at: u64,
    ) -> Result<Self, IdError> {
        let name = validate_display_text(name.into(), MAX_DEVICE_NAME_BYTES, "device name")?;
        let platform = validate_platform(platform.into())?;
        let mut cert = Self {
            version: FORMAT_VERSION,
            person: root.public_key(),
            device,
            role,
            name,
            platform,
            issued_at,
            issuer_type: IssuerType::IdentityRoot,
            signature: IssuerSignature {
                signer: root.public_key(),
                signature: crate::keys::SignatureBytes::from_bytes([0u8; 64]),
            },
        };
        let msg = cert.canonical_bytes()?;
        cert.signature = root.sign_detached(&msg);
        Ok(cert)
    }

    /// 由一台当前有效的主设备签发**普通设备**证书。
    ///
    /// 主设备不能通过此接口私自签发另一台主设备；提升为主设备必须先推进 `PrimaryEpoch`。
    pub fn issue_standard_by_primary(
        person: PublicKey,
        issuer: &DeviceKey,
        device: PublicKey,
        name: impl Into<String>,
        platform: impl Into<String>,
        issued_at: u64,
    ) -> Result<Self, IdError> {
        let name = validate_display_text(name.into(), MAX_DEVICE_NAME_BYTES, "device name")?;
        let platform = validate_platform(platform.into())?;
        let mut cert = Self {
            version: FORMAT_VERSION,
            person,
            device,
            role: DeviceRole::Standard,
            name,
            platform,
            issued_at,
            issuer_type: IssuerType::PrimaryDevice,
            signature: IssuerSignature {
                signer: issuer.public_key(),
                signature: crate::keys::SignatureBytes::from_bytes([0u8; 64]),
            },
        };
        let msg = cert.canonical_bytes()?;
        cert.signature = issuer.sign_detached(&msg);
        Ok(cert)
    }

    /// 为已在主设备清单中的主设备签发 `Primary` 角色证书（可由该主设备自签元数据，但验签端强制校验它确实在有效主设备清单内）。
    pub fn issue_primary_self_signed(
        person: PublicKey,
        primary: &DeviceKey,
        name: impl Into<String>,
        platform: impl Into<String>,
        issued_at: u64,
    ) -> Result<Self, IdError> {
        let name = validate_display_text(name.into(), MAX_DEVICE_NAME_BYTES, "device name")?;
        let platform = validate_platform(platform.into())?;
        let mut cert = Self {
            version: FORMAT_VERSION,
            person,
            device: primary.public_key(),
            role: DeviceRole::Primary,
            name,
            platform,
            issued_at,
            issuer_type: IssuerType::PrimaryDevice,
            signature: IssuerSignature {
                signer: primary.public_key(),
                signature: crate::keys::SignatureBytes::from_bytes([0u8; 64]),
            },
        };
        let msg = cert.canonical_bytes()?;
        cert.signature = primary.sign_detached(&msg);
        Ok(cert)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, IdError> {
        let mut enc = CanonicalEncoder::with_domain(DOMAIN_DEVICE_CERT)?;
        enc.push_u8(self.version);
        enc.push_fixed(self.person.as_bytes());
        enc.push_fixed(self.device.as_bytes());
        enc.push_u8(self.role.tag());
        enc.push_str(&self.name)?;
        enc.push_str(&self.platform)?;
        enc.push_u64(self.issued_at);
        enc.push_u8(self.issuer_type.tag());
        Ok(enc.finish())
    }

    /// 对照已验签的最新主设备清单验证设备证书。
    pub fn verify(&self, active_epoch: &PrimaryEpoch) -> Result<(), IdError> {
        if self.version != FORMAT_VERSION {
            return Err(IdError::UnsupportedVersion(self.version));
        }
        if self.person != active_epoch.person {
            return Err(IdError::UnauthorizedIssuer("cert person mismatch"));
        }
        validate_display_text_ref(&self.name, MAX_DEVICE_NAME_BYTES, "device name")?;
        validate_platform_ref(&self.platform)?;

        let msg = self.canonical_bytes()?;
        match self.issuer_type {
            IssuerType::IdentityRoot => {
                if self.signature.signer != active_epoch.person {
                    return Err(IdError::UnauthorizedIssuer(
                        "signer is not the identity root",
                    ));
                }
                self.signature
                    .signer
                    .verify(&msg, &self.signature.signature)?;
            }
            IssuerType::PrimaryDevice => {
                if !active_epoch.contains_primary(&self.signature.signer) {
                    return Err(IdError::UnauthorizedIssuer(
                        "signer is not an active primary device",
                    ));
                }
                self.signature
                    .signer
                    .verify(&msg, &self.signature.signature)?;
            }
            IssuerType::PrimaryQuorum => {
                return Err(IdError::UnauthorizedIssuer(
                    "device cert uses single issuer signature",
                ));
            }
        }

        // 强制不变量：宣称是主设备的证书，其公钥必须在当前有效主设备清单里。
        if self.role == DeviceRole::Primary && !active_epoch.contains_primary(&self.device) {
            return Err(IdError::NotInPrimarySet);
        }
        Ok(())
    }
}

/// 设备吊销声明（`Revocation`），不可撤回。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revocation {
    pub version: u8,
    pub person: PublicKey,
    pub target_device: PublicKey,
    pub revoked_at: u64,
    pub reason: String,
    pub issuer_type: IssuerType,
    pub signatures: Vec<IssuerSignature>,
}

/// 待收集多主设备联签的吊销草案。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationDraft {
    inner: Revocation,
}

impl RevocationDraft {
    pub fn add_primary_signature(&mut self, primary: &DeviceKey) -> Result<(), IdError> {
        let signer = primary.public_key();
        if self.inner.signatures.iter().any(|s| s.signer == signer) {
            return Err(IdError::InvalidField("duplicate revocation signature"));
        }
        if self.inner.signatures.len() >= MAX_SIGNATURES {
            return Err(IdError::InvalidField("too many signatures"));
        }
        let msg = self.inner.canonical_bytes()?;
        self.inner.signatures.push(primary.sign_detached(&msg));
        Ok(())
    }

    pub fn finalize(self, active_epoch: &PrimaryEpoch) -> Result<Revocation, IdError> {
        self.inner.verify(active_epoch)?;
        Ok(self.inner)
    }
}

impl Revocation {
    /// 由身份根单签吊销任意设备（最高权限，用于恢复码紧急吊销失窃主设备）。
    pub fn by_root(
        root: &IdentityRootKey,
        target_device: PublicKey,
        revoked_at: u64,
        reason: impl Into<String>,
    ) -> Result<Self, IdError> {
        let reason = validate_optional_text(reason.into(), MAX_REASON_BYTES, "revocation reason")?;
        let mut rev = Self {
            version: FORMAT_VERSION,
            person: root.public_key(),
            target_device,
            revoked_at,
            reason,
            issuer_type: IssuerType::IdentityRoot,
            signatures: Vec::new(),
        };
        let msg = rev.canonical_bytes()?;
        rev.signatures.push(root.sign_detached(&msg));
        Ok(rev)
    }

    /// 由单台主设备吊销一台普通设备（或唯一主设备自吊销）。
    pub fn by_primary(
        person: PublicKey,
        issuer: &DeviceKey,
        target_device: PublicKey,
        revoked_at: u64,
        reason: impl Into<String>,
    ) -> Result<Self, IdError> {
        let reason = validate_optional_text(reason.into(), MAX_REASON_BYTES, "revocation reason")?;
        let mut rev = Self {
            version: FORMAT_VERSION,
            person,
            target_device,
            revoked_at,
            reason,
            issuer_type: IssuerType::PrimaryDevice,
            signatures: Vec::new(),
        };
        let msg = rev.canonical_bytes()?;
        rev.signatures.push(issuer.sign_detached(&msg));
        Ok(rev)
    }

    /// 发起需多主设备联签（二次验证）的吊销草案。
    pub fn propose_quorum(
        person: PublicKey,
        target_device: PublicKey,
        revoked_at: u64,
        reason: impl Into<String>,
    ) -> Result<RevocationDraft, IdError> {
        let reason = validate_optional_text(reason.into(), MAX_REASON_BYTES, "revocation reason")?;
        Ok(RevocationDraft {
            inner: Self {
                version: FORMAT_VERSION,
                person,
                target_device,
                revoked_at,
                reason,
                issuer_type: IssuerType::PrimaryQuorum,
                signatures: Vec::new(),
            },
        })
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, IdError> {
        let mut enc = CanonicalEncoder::with_domain(DOMAIN_REVOCATION)?;
        enc.push_u8(self.version);
        enc.push_fixed(self.person.as_bytes());
        enc.push_fixed(self.target_device.as_bytes());
        enc.push_u64(self.revoked_at);
        enc.push_str(&self.reason)?;
        enc.push_u8(self.issuer_type.tag());
        Ok(enc.finish())
    }

    /// 对照当前有效主设备清单校验吊销声明是否合法。
    ///
    /// - 吊销普通设备：身份根单签、任意 1 台有效主设备单签、或多主设备联签均可；
    /// - 吊销主设备（且当前有效主设备 ≥ 2 台）：必须身份根单签或至少 2 台不同有效主设备联签。
    pub fn verify(&self, active_epoch: &PrimaryEpoch) -> Result<(), IdError> {
        if self.version != FORMAT_VERSION {
            return Err(IdError::UnsupportedVersion(self.version));
        }
        if self.person != active_epoch.person {
            return Err(IdError::UnauthorizedIssuer("revocation person mismatch"));
        }
        validate_optional_text_ref(&self.reason, MAX_REASON_BYTES, "revocation reason")?;
        let msg = self.canonical_bytes()?;
        let target_is_primary = active_epoch.contains_primary(&self.target_device);

        match self.issuer_type {
            IssuerType::IdentityRoot => {
                verify_root_signatures(&active_epoch.person, &msg, &self.signatures)
            }
            IssuerType::PrimaryDevice => {
                if target_is_primary && active_epoch.primaries.len() >= 2 {
                    return Err(IdError::InsufficientQuorum {
                        required: 2,
                        actual: 1,
                    });
                }
                verify_primary_signatures(active_epoch, &msg, &self.signatures, 1)
            }
            IssuerType::PrimaryQuorum => {
                verify_primary_signatures(active_epoch, &msg, &self.signatures, 2)
            }
        }
    }
}

/// 验证通过后的设备身份摘要，供网络层与引擎做关系判定。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDevice {
    pub person: PublicKey,
    pub person_fingerprint: Fingerprint,
    pub device: PublicKey,
    pub device_fingerprint: Fingerprint,
    pub role: DeviceRole,
    pub active_epoch: u64,
    pub name: String,
    pub platform: String,
}

/// 面向对端（我的其他设备 / 联系人 / 空间成员）的一站式设备验签入口。
///
/// 校验顺序：
/// 1. 从 `expected_person` 验通 `epoch_chain`，取得当前有效主设备清单；
/// 2. 校验 `cert` 签名、角色与主设备清单一致性；
/// 3. 校验 `revocations` 中每一条合法吊销声明——若 `cert.device` 命中合法吊销，返回 `DeviceRevoked`。
///    对未达二次验证门槛或伪造签名的恶意吊销声明，直接忽略，避免攻击者用假吊销拒绝服务。
pub fn verify_device(
    expected_person: &PublicKey,
    epoch_chain: &[PrimaryEpoch],
    cert: &DeviceCert,
    revocations: &[Revocation],
) -> Result<VerifiedDevice, IdError> {
    let active_epoch = PrimaryEpoch::verify_chain(expected_person, epoch_chain)?;
    cert.verify(active_epoch)?;

    for rev in revocations {
        if rev.target_device == cert.device && rev.verify(active_epoch).is_ok() {
            return Err(IdError::DeviceRevoked);
        }
    }

    Ok(VerifiedDevice {
        person: *expected_person,
        person_fingerprint: expected_person.fingerprint(),
        device: cert.device,
        device_fingerprint: cert.device.fingerprint(),
        role: cert.role,
        active_epoch: active_epoch.epoch,
        name: cert.name.clone(),
        platform: cert.platform.clone(),
    })
}

fn normalize_primary_set(mut keys: Vec<PublicKey>) -> Result<Vec<PublicKey>, IdError> {
    keys.sort();
    keys.dedup();
    if keys.is_empty() {
        return Err(IdError::InvalidEpochChain(
            "primary device set cannot be empty",
        ));
    }
    if keys.len() > MAX_PRIMARY_DEVICES {
        return Err(IdError::InvalidEpochChain(
            "primary device set exceeds limit",
        ));
    }
    Ok(keys)
}

fn check_primary_set_strict(keys: &[PublicKey]) -> Result<(), IdError> {
    if keys.is_empty() {
        return Err(IdError::InvalidEpochChain(
            "primary device set cannot be empty",
        ));
    }
    if keys.len() > MAX_PRIMARY_DEVICES {
        return Err(IdError::InvalidEpochChain(
            "primary device set exceeds limit",
        ));
    }
    for pair in keys.windows(2) {
        if let (Some(a), Some(b)) = (pair.first(), pair.get(1))
            && a >= b
        {
            return Err(IdError::InvalidEpochChain(
                "primary device set must be strictly sorted and unique",
            ));
        }
    }
    Ok(())
}

fn verify_genesis(person: &PublicKey, genesis: &PrimaryEpoch) -> Result<(), IdError> {
    if genesis.version != FORMAT_VERSION {
        return Err(IdError::UnsupportedVersion(genesis.version));
    }
    if genesis.person != *person {
        return Err(IdError::InvalidEpochChain("genesis person mismatch"));
    }
    if genesis.epoch != 0 {
        return Err(IdError::InvalidEpochChain("genesis epoch must be 0"));
    }
    if genesis.prev_digest != Digest::ZERO {
        return Err(IdError::InvalidEpochChain(
            "genesis prev_digest must be zero",
        ));
    }
    check_primary_set_strict(&genesis.primaries)?;
    if genesis.issuer_type != IssuerType::IdentityRoot {
        return Err(IdError::UnauthorizedIssuer(
            "genesis epoch must be signed by identity root",
        ));
    }
    let msg = genesis.canonical_bytes()?;
    verify_root_signatures(person, &msg, &genesis.signatures)
}

fn verify_epoch_transition(
    person: &PublicKey,
    prev: &PrimaryEpoch,
    next: &PrimaryEpoch,
) -> Result<(), IdError> {
    if next.version != FORMAT_VERSION {
        return Err(IdError::UnsupportedVersion(next.version));
    }
    if next.person != *person || prev.person != *person {
        return Err(IdError::InvalidEpochChain("epoch person mismatch"));
    }
    let expected_epoch = prev
        .epoch
        .checked_add(1)
        .ok_or(IdError::InvalidEpochChain("epoch overflow"))?;
    if next.epoch != expected_epoch {
        return Err(IdError::InvalidEpochChain("non-contiguous epoch number"));
    }
    if next.prev_digest != prev.digest()? {
        return Err(IdError::InvalidEpochChain("prev_digest mismatch"));
    }
    check_primary_set_strict(&next.primaries)?;

    let msg = next.canonical_bytes()?;
    match next.issuer_type {
        IssuerType::IdentityRoot => verify_root_signatures(person, &msg, &next.signatures),
        IssuerType::PrimaryDevice => {
            if prev.primaries.len() >= 2 {
                return Err(IdError::InsufficientQuorum {
                    required: 2,
                    actual: 1,
                });
            }
            verify_primary_signatures(prev, &msg, &next.signatures, 1)
        }
        IssuerType::PrimaryQuorum => verify_primary_signatures(prev, &msg, &next.signatures, 2),
    }
}

fn verify_root_signatures(
    person: &PublicKey,
    msg: &[u8],
    signatures: &[IssuerSignature],
) -> Result<(), IdError> {
    let Some(sig) = signatures.first() else {
        return Err(IdError::InvalidSignature);
    };
    if signatures.len() != 1 {
        return Err(IdError::InvalidField(
            "identity_root must carry exactly one signature",
        ));
    }
    if sig.signer != *person {
        return Err(IdError::UnauthorizedIssuer(
            "signer does not match identity root",
        ));
    }
    sig.signer.verify(msg, &sig.signature)
}

fn verify_primary_signatures(
    active_epoch: &PrimaryEpoch,
    msg: &[u8],
    signatures: &[IssuerSignature],
    min_required: usize,
) -> Result<(), IdError> {
    if signatures.len() > MAX_SIGNATURES {
        return Err(IdError::InvalidField("too many signatures"));
    }
    let mut distinct = BTreeSet::new();
    for sig in signatures {
        if !active_epoch.contains_primary(&sig.signer) {
            return Err(IdError::UnauthorizedIssuer(
                "signer is not in active primary device set",
            ));
        }
        if !distinct.insert(sig.signer) {
            return Err(IdError::InvalidField("duplicate signer in signature list"));
        }
        sig.signer.verify(msg, &sig.signature)?;
    }
    if distinct.len() < min_required {
        return Err(IdError::InsufficientQuorum {
            required: min_required,
            actual: distinct.len(),
        });
    }
    Ok(())
}

fn validate_display_text(
    text: String,
    max_bytes: usize,
    field: &'static str,
) -> Result<String, IdError> {
    validate_display_text_ref(&text, max_bytes, field)?;
    Ok(text)
}

fn validate_display_text_ref(
    text: &str,
    max_bytes: usize,
    field: &'static str,
) -> Result<(), IdError> {
    if text.is_empty() || text.len() > max_bytes {
        return Err(IdError::InvalidField(field));
    }
    if text.chars().any(is_forbidden_char) {
        return Err(IdError::InvalidField(field));
    }
    Ok(())
}

fn validate_optional_text(
    text: String,
    max_bytes: usize,
    field: &'static str,
) -> Result<String, IdError> {
    validate_optional_text_ref(&text, max_bytes, field)?;
    Ok(text)
}

fn validate_optional_text_ref(
    text: &str,
    max_bytes: usize,
    field: &'static str,
) -> Result<(), IdError> {
    if text.len() > max_bytes || text.chars().any(is_forbidden_char) {
        return Err(IdError::InvalidField(field));
    }
    Ok(())
}

fn validate_platform(platform: String) -> Result<String, IdError> {
    validate_platform_ref(&platform)?;
    Ok(platform)
}

fn validate_platform_ref(platform: &str) -> Result<(), IdError> {
    if platform.is_empty() || platform.len() > MAX_PLATFORM_BYTES {
        return Err(IdError::InvalidField("platform"));
    }
    if !platform
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(IdError::InvalidField("platform"));
    }
    Ok(())
}

/// 拒绝 ASCII/Unicode 控制字符与双向文本控制符（防界面欺骗）。
fn is_forbidden_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
        )
}
