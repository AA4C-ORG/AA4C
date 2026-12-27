//! S14 空间成员签名链（单所有者防分叉 + 主设备签发 + 角色校验 + 移交）测试。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;

use aa4c_id::{
    DeviceCert, DeviceKey, DeviceRole, IdError, IdentityRootKey, PrimaryEpoch, Revocation,
    SpaceMember, SpaceMemberEpoch, SpaceRole, verify_space_chain,
};

#[test]
fn single_owner_space_chain_supports_primary_signing_role_updates_and_transfer() {
    let me = IdentityRootKey::from_seed([10; 32]);
    let dad = IdentityRootKey::from_seed([11; 32]);
    let mom = IdentityRootKey::from_seed([12; 32]);

    let my_primary = DeviceKey::from_seed([20; 32]);
    let my_nas = DeviceKey::from_seed([21; 32]);
    let e0 = PrimaryEpoch::genesis(&me, my_primary.public_key(), 100).unwrap();
    let my_primary_cert = DeviceCert::issue_by_root(
        &me,
        my_primary.public_key(),
        DeviceRole::Primary,
        "MacBook",
        "macos",
        100,
    )
    .unwrap();
    let my_nas_cert = DeviceCert::issue_standard_by_primary(
        me.public_key(),
        &my_primary,
        my_nas.public_key(),
        "NAS",
        "linux",
        101,
    )
    .unwrap();

    // 普通设备（NAS）无权签发空间成员链。
    assert!(matches!(
        SpaceMemberEpoch::genesis_by_primary(
            me.public_key(),
            &my_nas,
            vec![e0.clone()],
            my_nas_cert,
            "home_family",
            "我们家",
            200,
        ),
        Err(IdError::UnauthorizedIssuer(_))
    ));

    // 主设备创建「我们家」空间（epoch 0）。
    let s0 = SpaceMemberEpoch::genesis_by_primary(
        me.public_key(),
        &my_primary,
        vec![e0.clone()],
        my_primary_cert.clone(),
        "home_family",
        "我们家",
        200,
    )
    .unwrap();

    // 尝试构造双所有者成员表（#11 防分叉）必须被拒绝。
    assert!(matches!(
        SpaceMemberEpoch::next_by_primary(
            &s0,
            &my_primary,
            vec![e0.clone()],
            my_primary_cert.clone(),
            "我们家",
            me.public_key(),
            vec![
                SpaceMember {
                    person: me.public_key(),
                    role: SpaceRole::Owner,
                    added_at: 200,
                },
                SpaceMember {
                    person: dad.public_key(),
                    role: SpaceRole::Owner,
                    added_at: 210,
                },
            ],
            210,
        ),
        Err(IdError::InvalidField(_))
    ));

    // epoch 1：加入爸爸（可编辑）与妈妈（只读）。
    let s1 = SpaceMemberEpoch::next_by_primary(
        &s0,
        &my_primary,
        vec![e0.clone()],
        my_primary_cert.clone(),
        "我们家",
        me.public_key(),
        vec![
            SpaceMember {
                person: me.public_key(),
                role: SpaceRole::Owner,
                added_at: 200,
            },
            SpaceMember {
                person: dad.public_key(),
                role: SpaceRole::Editor,
                added_at: 210,
            },
            SpaceMember {
                person: mom.public_key(),
                role: SpaceRole::Viewer,
                added_at: 210,
            },
        ],
        210,
    )
    .unwrap();

    // epoch 2：由当前 Owner 显式移交所有权给爸爸，我降为 Editor。
    let s2 = SpaceMemberEpoch::next_by_root(
        &s1,
        &me,
        "我们家",
        dad.public_key(),
        vec![
            SpaceMember {
                person: me.public_key(),
                role: SpaceRole::Editor,
                added_at: 200,
            },
            SpaceMember {
                person: dad.public_key(),
                role: SpaceRole::Owner,
                added_at: 210,
            },
            SpaceMember {
                person: mom.public_key(),
                role: SpaceRole::Viewer,
                added_at: 210,
            },
        ],
        220,
    )
    .unwrap();

    // epoch 3：移交后旧 Owner 再想推进必须被拒；新 Owner（爸爸）可以推进把妈妈升级为 Editor。
    assert!(matches!(
        SpaceMemberEpoch::next_by_root(
            &s2,
            &me,
            "我们家",
            me.public_key(),
            s2.members.clone(),
            230
        ),
        Err(IdError::UnauthorizedIssuer(_))
    ));
    let s3 = SpaceMemberEpoch::next_by_root(
        &s2,
        &dad,
        "我们家",
        dad.public_key(),
        vec![
            SpaceMember {
                person: me.public_key(),
                role: SpaceRole::Editor,
                added_at: 200,
            },
            SpaceMember {
                person: dad.public_key(),
                role: SpaceRole::Owner,
                added_at: 210,
            },
            SpaceMember {
                person: mom.public_key(),
                role: SpaceRole::Editor,
                added_at: 210,
            },
        ],
        230,
    )
    .unwrap();

    let verified = verify_space_chain(
        &[s0.clone(), s1.clone(), s2.clone(), s3.clone()],
        &BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(verified.owner, dad.public_key());
    assert_eq!(verified.latest_epoch, 3);
    assert_eq!(verified.role_of(&mom.public_key()), Some(SpaceRole::Editor));
    assert!(verified.can_write(&me.public_key()));

    // 篡改任一字段（如把妈妈角色偷改）立即验签失败。
    let mut tampered = s1.clone();
    tampered.members[0].added_at += 1;
    assert!(matches!(
        verify_space_chain(&[s0.clone(), tampered], &BTreeMap::new()),
        Err(IdError::InvalidSignature)
    ));

    // 若签发者主设备已被吊销，验链立即拒绝。
    let rev = Revocation::by_root(&me, my_primary.public_key(), 250, "lost").unwrap();
    let mut revs = BTreeMap::new();
    revs.insert(me.public_key(), vec![rev]);
    assert!(matches!(
        verify_space_chain(&[s0, s1], &revs),
        Err(IdError::DeviceRevoked)
    ));
}
