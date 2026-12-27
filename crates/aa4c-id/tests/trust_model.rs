//! S1 身份与信任核心行为测试（ADR 0002 / ADR 0021）。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aa4c_id::{
    DeviceCert, DeviceKey, DeviceRole, Digest, IdError, IdentityRootKey, IssuerType, PrimaryEpoch,
    PublicKey, Revocation, derive_safety_code, verify_device,
};

fn root(byte: u8) -> IdentityRootKey {
    IdentityRootKey::from_seed([byte; 32])
}

fn device(byte: u8) -> DeviceKey {
    DeviceKey::from_seed([byte; 32])
}

#[test]
fn single_device_onboarding_and_standard_device_issuance() {
    let me = root(1);
    let phone = device(10);
    let nas = device(20);

    let e0 = PrimaryEpoch::genesis(&me, phone.public_key(), 1_700_000_000).unwrap();
    let phone_cert = DeviceCert::issue_by_root(
        &me,
        phone.public_key(),
        DeviceRole::Primary,
        "我的手机",
        "android",
        1_700_000_000,
    )
    .unwrap();

    // 联系人仅凭 Person 公钥就能验通主设备。
    let verified_phone = verify_device(
        &me.public_key(),
        std::slice::from_ref(&e0),
        &phone_cert,
        &[],
    )
    .unwrap();
    assert_eq!(verified_phone.role, DeviceRole::Primary);
    assert_eq!(verified_phone.active_epoch, 0);
    assert_eq!(verified_phone.name, "我的手机");

    // 手机（主设备）单签把 NAS 加为普通设备，不需要身份根在场。
    let nas_cert = DeviceCert::issue_standard_by_primary(
        me.public_key(),
        &phone,
        nas.public_key(),
        "家里 NAS",
        "linux",
        1_700_000_100,
    )
    .unwrap();
    let verified_nas =
        verify_device(&me.public_key(), std::slice::from_ref(&e0), &nas_cert, &[]).unwrap();
    assert_eq!(verified_nas.role, DeviceRole::Standard);
    assert_eq!(verified_nas.name, "家里 NAS");
}

#[test]
fn stolen_standard_device_cannot_issue_or_revoke_anything() {
    let me = root(2);
    let phone = device(11);
    let nas = device(21);
    let evil = device(99);

    let e0 = PrimaryEpoch::genesis(&me, phone.public_key(), 100).unwrap();
    let chain = [e0];

    // 1. 失窃的普通设备（NAS）试图签发一个新普通设备：被拒。
    let forged_std = DeviceCert::issue_standard_by_primary(
        me.public_key(),
        &nas,
        evil.public_key(),
        "影子电脑",
        "linux",
        200,
    )
    .unwrap();
    assert!(matches!(
        verify_device(&me.public_key(), &chain, &forged_std, &[]),
        Err(IdError::UnauthorizedIssuer(_))
    ));

    // 2. 失窃的普通设备试图签发吊销声明踢掉主设备：被拒。
    let forged_rev =
        Revocation::by_primary(me.public_key(), &nas, phone.public_key(), 200, "stolen").unwrap();
    assert!(matches!(
        forged_rev.verify(&chain[0]),
        Err(IdError::UnauthorizedIssuer(_))
    ));

    // 3. 失窃的普通设备试图推进主设备清单：被拒。
    let mut draft = chain[0]
        .propose_next(vec![nas.public_key()], 200, IssuerType::PrimaryDevice)
        .unwrap();
    draft.add_primary_signature(&nas).unwrap();
    assert!(matches!(
        draft.finalize(&chain[0]),
        Err(IdError::UnauthorizedIssuer(_))
    ));
}

#[test]
fn stolen_primary_device_cannot_revoke_or_outvote_other_primaries() {
    let me = root(3);
    let phone = device(12);
    let laptop = device(13);
    let shadow = device(98);

    // Epoch 0: [phone]
    let e0 = PrimaryEpoch::genesis(&me, phone.public_key(), 100).unwrap();
    // 只有 1 台主设备时，phone 单签即可提升 laptop 为第 2 台主设备。
    let mut d1 = e0
        .propose_next(
            vec![phone.public_key(), laptop.public_key()],
            200,
            IssuerType::PrimaryDevice,
        )
        .unwrap();
    d1.add_primary_signature(&phone).unwrap();
    let e1 = d1.finalize(&e0).unwrap();
    let chain = [e0, e1];

    let laptop_cert = DeviceCert::issue_primary_self_signed(
        me.public_key(),
        &laptop,
        "我的 MacBook",
        "macos",
        210,
    )
    .unwrap();
    assert!(verify_device(&me.public_key(), &chain, &laptop_cert, &[]).is_ok());

    // 现在 phone 失窃，且身份根已离线。
    // 攻击 1：phone 企图单签推进 Epoch 2 把 laptop 踢出主设备清单。
    let mut takeover = chain[1]
        .propose_next(vec![phone.public_key()], 300, IssuerType::PrimaryDevice)
        .unwrap();
    takeover.add_primary_signature(&phone).unwrap();
    assert_eq!(
        takeover.finalize(&chain[1]),
        Err(IdError::InsufficientQuorum {
            required: 2,
            actual: 1
        })
    );

    // 攻击 2：phone 企图声明 PrimaryQuorum 但只附自己 1 份签名。
    let mut fake_quorum = chain[1]
        .propose_next(vec![phone.public_key()], 301, IssuerType::PrimaryQuorum)
        .unwrap();
    fake_quorum.add_primary_signature(&phone).unwrap();
    // 企图重复添加同一主设备签名也会被草案拦截。
    assert!(matches!(
        fake_quorum.add_primary_signature(&phone),
        Err(IdError::InvalidField(_))
    ));
    assert_eq!(
        fake_quorum.finalize(&chain[1]),
        Err(IdError::InsufficientQuorum {
            required: 2,
            actual: 1
        })
    );

    // 攻击 3：phone 企图绕过 PrimaryEpoch，直接给影子设备签一张 Primary 角色证书。
    let mut forged_primary = DeviceCert::issue_standard_by_primary(
        me.public_key(),
        &phone,
        shadow.public_key(),
        "影子主设备",
        "linux",
        302,
    )
    .unwrap();
    forged_primary.role = DeviceRole::Primary;
    // 篡改角色连签名都会失败；即使按 Primary 角色合法签出（比如用 self-signed），也过不了 NotInPrimarySet。
    assert_eq!(
        verify_device(&me.public_key(), &chain, &forged_primary, &[]),
        Err(IdError::InvalidSignature)
    );
    let shadow_self =
        DeviceCert::issue_primary_self_signed(me.public_key(), &shadow, "影子主设备", "linux", 303)
            .unwrap();
    assert!(matches!(
        verify_device(&me.public_key(), &chain, &shadow_self, &[]),
        Err(IdError::UnauthorizedIssuer(_))
    ));

    // 攻击 4：phone 企图单签吊销另一台主设备 laptop。
    let malicious_rev = Revocation::by_primary(
        me.public_key(),
        &phone,
        laptop.public_key(),
        304,
        "fake revoke",
    )
    .unwrap();
    assert_eq!(
        malicious_rev.verify(&chain[1]),
        Err(IdError::InsufficientQuorum {
            required: 2,
            actual: 1
        })
    );
    // 即使恶意吊销被传播给联系人，联系人依然正常信任 laptop。
    assert!(verify_device(&me.public_key(), &chain, &laptop_cert, &[malicious_rev]).is_ok());
}

#[test]
fn two_primary_quorum_adds_third_primary_and_revokes_stolen_one() {
    let me = root(4);
    let p1 = device(31);
    let p2 = device(32);
    let p3 = device(33);

    let e0 = PrimaryEpoch::genesis(&me, p1.public_key(), 100).unwrap();

    // Epoch 1: [p1, p2]
    let mut d1 = e0
        .propose_next(
            vec![p1.public_key(), p2.public_key()],
            200,
            IssuerType::PrimaryDevice,
        )
        .unwrap();
    d1.add_primary_signature(&p1).unwrap();
    let e1 = d1.finalize(&e0).unwrap();

    // Epoch 2: p1 + p2 二次验证联签，新增 p3 -> [p1, p2, p3]
    let mut d2 = e1
        .propose_next(
            vec![p1.public_key(), p2.public_key(), p3.public_key()],
            300,
            IssuerType::PrimaryQuorum,
        )
        .unwrap();
    d2.add_primary_signature(&p1).unwrap();
    d2.add_primary_signature(&p2).unwrap();
    let e2 = d2.finalize(&e1).unwrap();

    // 现在 p1 丢失：p2 + p3 联签推进 Epoch 3 移除 p1，并联签吊销 p1。
    let mut d3 = e2
        .propose_next(
            vec![p2.public_key(), p3.public_key()],
            400,
            IssuerType::PrimaryQuorum,
        )
        .unwrap();
    d3.add_primary_signature(&p2).unwrap();
    d3.add_primary_signature(&p3).unwrap();
    let e3 = d3.finalize(&e2).unwrap();

    let mut rev_draft =
        Revocation::propose_quorum(me.public_key(), p1.public_key(), 400, "phone lost").unwrap();
    rev_draft.add_primary_signature(&p2).unwrap();
    rev_draft.add_primary_signature(&p3).unwrap();
    let rev_p1 = rev_draft.finalize(&e2).unwrap();

    let chain = [e0, e1, e2, e3];
    let p1_cert = DeviceCert::issue_by_root(
        &me,
        p1.public_key(),
        DeviceRole::Primary,
        "旧手机",
        "android",
        100,
    )
    .unwrap();
    let p3_cert =
        DeviceCert::issue_primary_self_signed(me.public_key(), &p3, "平板", "ios", 310).unwrap();

    // p1 已被移出主设备清单，验签被拒。
    assert_eq!(
        verify_device(
            &me.public_key(),
            &chain,
            &p1_cert,
            std::slice::from_ref(&rev_p1)
        ),
        Err(IdError::NotInPrimarySet)
    );
    // p3 仍然正常有效。
    let verified_p3 = verify_device(&me.public_key(), &chain, &p3_cert, &[rev_p1]).unwrap();
    assert_eq!(verified_p3.role, DeviceRole::Primary);
    assert_eq!(verified_p3.active_epoch, 3);
}

#[test]
fn identity_root_recovers_from_two_primary_loss_and_primary_revokes_standard() {
    let me = root(5);
    let p1 = device(41);
    let p2 = device(42);
    let nas = device(43);

    let e0 = PrimaryEpoch::genesis(&me, p1.public_key(), 100).unwrap();
    let mut d1 = e0
        .propose_next(
            vec![p1.public_key(), p2.public_key()],
            200,
            IssuerType::PrimaryDevice,
        )
        .unwrap();
    d1.add_primary_signature(&p1).unwrap();
    let e1 = d1.finalize(&e0).unwrap();

    // 普通设备 NAS 失窃：单台主设备 p2 直接签发吊销即刻生效。
    let nas_cert = DeviceCert::issue_standard_by_primary(
        me.public_key(),
        &p1,
        nas.public_key(),
        "NAS",
        "linux",
        210,
    )
    .unwrap();
    let rev_nas =
        Revocation::by_primary(me.public_key(), &p2, nas.public_key(), 220, "sold").unwrap();
    assert_eq!(
        verify_device(
            &me.public_key(),
            &[e0.clone(), e1.clone()],
            &nas_cert,
            &[rev_nas]
        ),
        Err(IdError::DeviceRevoked)
    );

    // 只有 2 台主设备 [p1, p2] 时 p1 丢了：恢复码（身份根）单签紧急推进 Epoch 2 移除 p1。
    let e2 = e1
        .propose_next(vec![p2.public_key()], 300, IssuerType::IdentityRoot)
        .unwrap()
        .sign_with_root(&me)
        .unwrap();
    let rev_p1 = Revocation::by_root(&me, p1.public_key(), 300, "lost primary").unwrap();
    let p1_cert = DeviceCert::issue_by_root(
        &me,
        p1.public_key(),
        DeviceRole::Primary,
        "p1",
        "macos",
        100,
    )
    .unwrap();
    let chain = [e0, e1, e2];
    assert_eq!(
        verify_device(&me.public_key(), &chain, &p1_cert, &[rev_p1]),
        Err(IdError::NotInPrimarySet)
    );
}

#[test]
fn hostile_inputs_json_roundtrip_debug_redaction_and_safety_code() {
    let me = root(6);
    let other = root(7);
    let d1 = device(51);

    // 非法设备名（双向欺骗符、空串、超长）与非法平台均拒绝。
    assert!(matches!(
        DeviceCert::issue_by_root(&me, d1.public_key(), DeviceRole::Primary, "", "macos", 1),
        Err(IdError::InvalidField(_))
    ));
    assert!(matches!(
        DeviceCert::issue_by_root(
            &me,
            d1.public_key(),
            DeviceRole::Primary,
            "evil\u{202e}txt",
            "macos",
            1
        ),
        Err(IdError::InvalidField(_))
    ));
    assert!(matches!(
        DeviceCert::issue_by_root(
            &me,
            d1.public_key(),
            DeviceRole::Primary,
            "a".repeat(200),
            "macos",
            1
        ),
        Err(IdError::InvalidField(_))
    ));
    assert!(matches!(
        DeviceCert::issue_by_root(
            &me,
            d1.public_key(),
            DeviceRole::Primary,
            "ok",
            "Mac OS!",
            1
        ),
        Err(IdError::InvalidField(_))
    ));

    // JSON 往返后验签仍然通过，且任何单字段篡改都失败。
    let e0 = PrimaryEpoch::genesis(&me, d1.public_key(), 100).unwrap();
    let cert = DeviceCert::issue_by_root(
        &me,
        d1.public_key(),
        DeviceRole::Primary,
        "主力机",
        "macos",
        100,
    )
    .unwrap();
    let e0_rt: PrimaryEpoch = serde_json::from_str(&serde_json::to_string(&e0).unwrap()).unwrap();
    let cert_rt: DeviceCert = serde_json::from_str(&serde_json::to_string(&cert).unwrap()).unwrap();
    assert!(
        verify_device(
            &me.public_key(),
            std::slice::from_ref(&e0_rt),
            &cert_rt,
            &[]
        )
        .is_ok()
    );

    let mut tampered = cert_rt.clone();
    tampered.name = "改了名字".to_string();
    assert_eq!(
        verify_device(
            &me.public_key(),
            std::slice::from_ref(&e0_rt),
            &tampered,
            &[]
        ),
        Err(IdError::InvalidSignature)
    );

    // 断链（篡改 prev_digest）被拒。
    let mut broken_e0 = e0_rt.clone();
    broken_e0.prev_digest = Digest::from_bytes([1u8; 32]);
    assert!(matches!(
        PrimaryEpoch::verify_chain(&me.public_key(), &[broken_e0]),
        Err(IdError::InvalidEpochChain(_))
    ));

    // 空链被拒。
    assert!(matches!(
        PrimaryEpoch::verify_chain(&me.public_key(), &[]),
        Err(IdError::InvalidEpochChain(_))
    ));

    // 无效公钥十六进制被拒。
    assert!(PublicKey::from_hex("zz").is_err());

    // Debug 脱敏：绝不打印完整 64 字符公钥。
    let full_hex = me.public_key().to_hex();
    assert!(!format!("{me:?}").contains(&full_hex));
    assert!(!format!("{d1:?}").contains(&d1.public_key().to_hex()));
    assert!(!format!("{:?}", me.public_key()).contains(&full_hex));

    // 核对码对称且对上下文敏感。
    let c1 = derive_safety_code(&me.public_key(), &other.public_key(), b"session-1");
    let c2 = derive_safety_code(&other.public_key(), &me.public_key(), b"session-1");
    let c3 = derive_safety_code(&me.public_key(), &other.public_key(), b"session-2");
    assert_eq!(c1, c2);
    assert_ne!(c1, c3);
    assert_eq!(c1.digits.len(), 7); // "NNN NNN"

    // 恢复码往返、大小写与空白容错、单字符篡改校验和拦截。
    let code = aa4c_id::encode_recovery_code(&me);
    let restored = aa4c_id::decode_recovery_code(&code.to_lowercase().replace('-', " ")).unwrap();
    assert_eq!(restored.public_key(), me.public_key());
    let mut bad_chars: Vec<char> = code.chars().collect();
    bad_chars[0] = if bad_chars[0] == '0' { '2' } else { '0' };
    let bad_code: String = bad_chars.into_iter().collect();
    assert!(aa4c_id::decode_recovery_code(&bad_code).is_err());
}
