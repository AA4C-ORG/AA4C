//! S3 本地状态库、配置原子读写、升级备份与发现密钥擦除测试（ADR 0006 / #7）。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aa4c_id::{DeviceCert, DeviceKey, DeviceRole, IdentityRootKey, PrimaryEpoch, Revocation};
use aa4c_state::{
    AddressCacheEntry, AppConfig, CURRENT_SCHEMA_VERSION, ContactRecord, DiscoverySecret,
    FileSecretStore, LocalIdentityRecord, PublishedService, ReceiveMode, ReceivePolicy,
    SecretBytes, SecretStore, StateError, StateStore,
};

#[test]
fn state_store_persists_identity_contacts_revocations_policy_services_and_erases_discovery_secret()
{
    let tmp = tempfile::tempdir().unwrap();
    let me = IdentityRootKey::from_seed([1u8; 32]);
    let dev = DeviceKey::from_seed([2u8; 32]);
    let alice = IdentityRootKey::from_seed([3u8; 32]);
    let stolen_std = DeviceKey::from_seed([4u8; 32]);

    let e0 = PrimaryEpoch::genesis(&me, dev.public_key(), 100).unwrap();
    let cert = DeviceCert::issue_by_root(
        &me,
        dev.public_key(),
        DeviceRole::Primary,
        "MacBook",
        "macos",
        100,
    )
    .unwrap();
    let local = LocalIdentityRecord {
        person: me.public_key(),
        device: dev.public_key(),
        epoch_chain: vec![e0],
        device_cert: cert,
        root_offline: false,
    };

    let contact = ContactRecord {
        person: alice.public_key(),
        remark: "张三".to_string(),
        auto_accept: true,
        allow_social_relay: false,
        added_at: 200,
    };
    let secret = DiscoverySecret::from_bytes([0xAB; 32]);
    assert!(!format!("{secret:?}").contains("ab"));

    let rev = Revocation::by_primary(
        me.public_key(),
        &dev,
        stolen_std.public_key(),
        300,
        "retired",
    )
    .unwrap();
    let svc = PublishedService {
        name: "ssh".to_string(),
        target_addr: "127.0.0.1:22".to_string(),
        max_connections: 8,
        max_bandwidth_mbps: 50,
    };

    {
        let store = StateStore::open(tmp.path()).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        store.save_local_identity(&local).unwrap();
        store.accept_contact(&contact, &secret).unwrap();
        store.record_revocation(&rev).unwrap();
        store
            .set_receive_policy(&ReceivePolicy {
                mode: ReceiveMode::Everyone,
                everyone_until: Some(1_700_000_600),
            })
            .unwrap();
        store.publish_service(&svc).unwrap();
        store
            .put_address_cache(&AddressCacheEntry {
                device_hex: dev.public_key().to_hex(),
                addr: "192.168.1.10:41234".to_string(),
                kind: "lan".to_string(),
                observed_at: 400,
                failed_attempts: 0,
                ttl_secs: aa4c_state::DEFAULT_ADDRESS_TTL_SECS,
            })
            .unwrap();
    }

    // 模拟重启重新打开数据库，所有强持久化数据完整恢复。
    {
        let mut store = StateStore::open(tmp.path()).unwrap();
        assert_eq!(store.load_local_identity().unwrap(), Some(local));
        assert_eq!(store.list_contacts().unwrap(), vec![contact]);
        let secrets = store.list_contact_discovery_secrets().unwrap();
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].0, alice.public_key());
        assert_eq!(secrets[0].1.expose_bytes(), &[0xAB; 32]);

        assert_eq!(
            store.list_revocations_for(&me.public_key()).unwrap(),
            vec![rev]
        );
        assert_eq!(store.receive_policy().unwrap().mode, ReceiveMode::Everyone);
        assert_eq!(store.list_services().unwrap(), vec![svc]);
        assert_eq!(store.list_address_cache().unwrap().len(), 1);
        assert_eq!(
            store
                .list_valid_addresses_for(&dev.public_key().to_hex(), 500)
                .unwrap()
                .len(),
            1
        );
        // 连续 3 次失败后地址缓存标为失效（S8 定案 #8）。
        for _ in 0..3 {
            let _ = store
                .record_address_failure(&dev.public_key().to_hex(), "192.168.1.10:41234")
                .unwrap();
        }
        assert!(
            store
                .list_valid_addresses_for(&dev.public_key().to_hex(), 500)
                .unwrap()
                .is_empty()
        );
        // 连接成功后重置失败计数；超过 7 天 TTL 自动过期。
        store
            .record_address_success(&dev.public_key().to_hex(), "192.168.1.10:41234", "lan", 600)
            .unwrap();
        assert_eq!(
            store
                .list_valid_addresses_for(&dev.public_key().to_hex(), 700)
                .unwrap()
                .len(),
            1
        );
        assert!(
            store
                .list_valid_addresses_for(
                    &dev.public_key().to_hex(),
                    600 + aa4c_state::DEFAULT_ADDRESS_TTL_SECS + 1
                )
                .unwrap()
                .is_empty()
        );

        // 删除联系人后，其发现密钥一并清除（#7）。
        assert!(store.remove_contact(&alice.public_key()).unwrap());
        assert!(store.list_contacts().unwrap().is_empty());
        assert!(store.list_contact_discovery_secrets().unwrap().is_empty());
        assert!(store.unpublish_service("ssh").unwrap());
        assert!(store.list_services().unwrap().is_empty());

        // compact 正常执行。
        let _ = store.compact().unwrap();
    }
}

#[test]
fn schema_migration_backs_up_old_db_and_rejects_future_schema() {
    let tmp = tempfile::tempdir().unwrap();

    // 创建库并模拟降为旧版本 0。
    {
        let store = StateStore::open(tmp.path()).unwrap();
        store.set_schema_version_for_migration_test(0).unwrap();
    }

    // 重新打开应自动备份为 state.redb.bak-v0 并升级到 CURRENT_SCHEMA_VERSION。
    {
        let store = StateStore::open(tmp.path()).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(tmp.path().join("state.redb.bak-v0").exists());

        // 模拟更高版本（未来引擎写入的库）。
        store.set_schema_version_for_migration_test(99).unwrap();
    }

    let err = StateStore::open(tmp.path()).unwrap_err();
    assert!(matches!(
        err,
        StateError::UnsupportedSchemaVersion {
            found: 99,
            max_supported: CURRENT_SCHEMA_VERSION
        }
    ));
}

#[test]
fn config_toml_atomic_save_load_and_validation() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.toml");

    // 不存在时返回默认配置。
    let mut cfg = AppConfig::load_or_default(&path).unwrap();
    assert!(!cfg.relay.enabled);
    assert!(cfg.network.remote);

    cfg.me.device_name = "家里 NAS".to_string();
    cfg.relay.enabled = true;
    cfg.relay.max_bandwidth_mbps = 100;
    cfg.save_atomic(&path).unwrap();

    let reloaded = AppConfig::load_or_default(&path).unwrap();
    assert_eq!(reloaded, cfg);

    // 非法配置（控制字符、0 带宽）被拒绝，不会破坏已保存文件。
    let mut bad = reloaded.clone();
    bad.me.device_name = "bad\nname".to_string();
    assert!(matches!(
        bad.save_atomic(&path),
        Err(StateError::InvalidData(_))
    ));

    let mut bad_bw = reloaded.clone();
    bad_bw.relay.max_bandwidth_mbps = 0;
    assert!(matches!(
        bad_bw.save_atomic(&path),
        Err(StateError::InvalidData(_))
    ));
    assert_eq!(AppConfig::load_or_default(&path).unwrap(), reloaded);
}

#[test]
fn file_secret_store_roundtrip_and_zeroized_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let store = FileSecretStore::new(tmp.path().join("secrets")).unwrap();

    let secret = SecretBytes::new(b"top-secret-key-material".to_vec());
    assert!(!format!("{secret:?}").contains("top-secret"));

    store.put_secret("device_key", secret.expose()).unwrap();
    let loaded = store.get_secret("device_key").unwrap().unwrap();
    assert_eq!(loaded.expose(), secret.expose());

    // 非法 slot 名拒绝路径穿越。
    assert!(matches!(
        store.put_secret("../escape", b"x"),
        Err(StateError::InvalidData(_))
    ));

    assert!(store.delete_secret("device_key").unwrap());
    assert!(store.get_secret("device_key").unwrap().is_none());
    assert!(!store.delete_secret("device_key").unwrap());
}
