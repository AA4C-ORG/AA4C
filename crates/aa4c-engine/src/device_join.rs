//! P1-01 自有设备端到端入组、多主设备二次验证联签、整机丢失恢复码恢复与身份/吊销传播。
//!
//! 落地 [book/src/identity/flows.md] 第 2/7/8 条与
//! [ADR 0021](../../docs/adr/0021-primary-devices-and-two-step-trust.md)：
//! - 不在设备间复制任何私钥，只由有效主设备为新设备签发独立证书；
//! - 两台全新设备经一次性 5 分钟加入码（`aa4c://join#...`）与对称 6 位核对码双向人工确认后入组；
//! - 单主设备时可直接升主；已有 ≥ 2 台主设备时变更主设备清单必须 2-of-N 联签或恢复码单签；
//! - 吊销设备立即终止未发队列、切断活跃通道并经 `identity.sync` 向其他设备传播。

use std::net::SocketAddr;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use aa4c_id::{
    DeviceCert, DeviceRole, IssuerType, PrimaryEpoch, PrimaryEpochDraft, PublicKey, Revocation,
    decode_recovery_code, derive_safety_code,
};
use aa4c_net::{
    ConnectionTier, DirectCandidate, PeerConnection, PeerRelation, derive_voucher_digest,
    finish_gracefully, hex_decode_exact, hex_encode, read_frame, write_frame,
};
use aa4c_state::{ContactRecord, DiscoverySecret, LocalIdentityRecord, SecretStore};
use aa4c_types::{CommandError, ErrorCode};
use aa4c_wire::{DeviceJoinAck, DeviceJoinOffer, IdentitySync, WireMessage};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use zeroize::Zeroize;

use crate::relay_runtime::{
    base64url_decode, base64url_encode, generate_random_token_hex, hash_token_hex,
    resolve_socket_addr,
};
use crate::runtime::{LiveRuntime, MyDeviceSummary, SECRET_SLOT_IDENTITY_ROOT, now_secs};

pub const DEVICE_JOIN_URI_PREFIX: &str = "aa4c://join#";
/// 加入码默认 5 分钟过期（flows.md 第 2 & 8 条）。
pub const DEFAULT_JOIN_CODE_TTL_SECS: u64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DeviceJoinCodePayload {
    pub v: u32,
    pub device: String,
    pub name: String,
    pub platform: String,
    pub token: String,
    #[serde(default)]
    pub addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_control_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_tcp_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_device: Option<String>,
    pub expires_at: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct ActiveJoinTicket {
    pub token_hash_hex: String,
    pub expires_at: u64,
    pub in_flight: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingDeviceJoinSummary {
    pub approval_id: String,
    pub inviter_name: String,
    pub inviter_person_fingerprint: String,
    pub inviter_device_fingerprint: String,
    pub safety_digits: String,
    pub safety_symbols: String,
    pub received_at: u64,
}

pub(crate) struct PendingDeviceJoinRequest {
    pub summary: PendingDeviceJoinSummary,
    pub decision_tx: Option<oneshot::Sender<bool>>,
}

impl std::fmt::Debug for PendingDeviceJoinRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingDeviceJoinRequest")
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncedDeviceItem {
    device_hex: String,
    name: String,
    platform: String,
    role: DeviceRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    addr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncedContactItem {
    record: ContactRecord,
    discovery_secret_hex: String,
}

impl LiveRuntime {
    /// P1-01：在新设备上生成 5 分钟有效的一次性加入码（`aa4c://join#...`），仅保存口令哈希于内存不落盘。
    pub(crate) fn create_device_join_code(
        &self,
        ttl_secs: Option<u64>,
        include_direct_addr: bool,
    ) -> Result<Value, CommandError> {
        let now = now_secs();
        let ttl = ttl_secs
            .unwrap_or(DEFAULT_JOIN_CODE_TTL_SECS)
            .clamp(60, 900);
        let expires_at = now.saturating_add(ttl);
        let token = generate_random_token_hex()?;
        let token_hash_hex = hash_token_hex(&token);

        let (relay_control_addr, relay_tcp_addr, relay_device, voucher_transport) =
            self.register_voucher_if_relay_available(&token, expires_at);

        let direct_addrs = if include_direct_addr {
            self.advertise_addr()
                .map(|addr| vec![addr.to_string()])
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if direct_addrs.is_empty() && relay_control_addr.is_none() {
            return Err(CommandError::new(
                ErrorCode::Unreachable,
                "当前既无可用直连地址，也未能向自建中转站登记担保凭证，无法生成可达的设备加入码",
            )
            .with_hint("请确保设备接入局域网，或先配置可达的自建中转站后再生成加入码"));
        }

        let local = self.local_identity();
        let device_name = self.config().me.device_name;
        let payload = DeviceJoinCodePayload {
            v: 1,
            device: local.device.to_hex(),
            name: device_name.clone(),
            platform: local.device_cert.platform.clone(),
            token: token.clone(),
            addrs: direct_addrs.clone(),
            relay_control_addr: relay_control_addr.clone(),
            relay_tcp_addr,
            relay_device,
            expires_at,
        };
        let encoded = serde_json::to_vec(&payload)
            .map_err(|e| CommandError::internal(format!("encode join code: {e}")))?;
        let join_code = format!("{DEVICE_JOIN_URI_PREFIX}{}", base64url_encode(&encoded));

        // 为无摄像头场景派生 6 位可读核对数字。
        let short_code = derive_safety_code(&local.device, &local.device, token.as_bytes()).digits;

        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.active_join_ticket = Some(ActiveJoinTicket {
                token_hash_hex,
                expires_at,
                in_flight: false,
            });
        }

        Ok(json!({
            "join_code": join_code,
            "short_code": short_code,
            "device_name": device_name,
            "device_fingerprint": local.device.fingerprint().short_hex(),
            "platform": local.device_cert.platform,
            "addrs": direct_addrs,
            "has_relay_voucher": relay_control_addr.is_some(),
            "voucher_transport": voucher_transport,
            "expires_at": expires_at,
            "ttl_secs": ttl,
            "notice": "加入码 5 分钟有效且仅单次可用；安全性由双端核对码人工确认保证。",
        }))
    }

    /// P1-01：在已有主设备上离线预览新设备的加入码元数据与双方对称核对码（不联网、不消耗加入码）。
    pub(crate) fn preview_device_join_code(&self, code: &str) -> Result<Value, CommandError> {
        let payload = parse_join_code_payload(code)?;
        let new_device = PublicKey::from_hex(&payload.device)
            .map_err(|_| CommandError::invalid_params("invalid new device public key"))?;
        let my_device = self.local_identity().device;
        let safety = derive_safety_code(&my_device, &new_device, payload.token.as_bytes());
        Ok(json!({
            "new_device_name": payload.name,
            "new_device_platform": payload.platform,
            "new_device_fingerprint": new_device.fingerprint().short_hex(),
            "expires_at": payload.expires_at,
            "expired": payload.expires_at <= now_secs(),
            "has_relay_voucher": payload.relay_control_addr.is_some(),
            "safety_code": {
                "digits": safety.digits,
                "symbols": safety.symbols,
            },
            "is_self": new_device == my_device,
        }))
    }

    /// P1-01：在已有主设备上核对预览后连接新设备，签发普通设备证书并等待新设备人工确认。
    pub(crate) fn approve_device_join(
        self: &Arc<Self>,
        code: &str,
        custom_name: Option<String>,
    ) -> Result<Value, CommandError> {
        let payload = parse_join_code_payload(code)?;
        if payload.expires_at <= now_secs() {
            return Err(CommandError::invalid_params("device join code has expired"));
        }
        let new_device = PublicKey::from_hex(&payload.device)
            .map_err(|_| CommandError::invalid_params("invalid new device public key"))?;

        let local_id = self.local_identity();
        if new_device == local_id.device {
            return Err(CommandError::invalid_params(
                "cannot join the current device to itself",
            ));
        }
        let active_epoch = local_id
            .epoch_chain
            .last()
            .ok_or_else(|| CommandError::internal("empty primary epoch chain"))?;
        if !active_epoch.contains_primary(&local_id.device) {
            return Err(CommandError::permission_denied(
                "only an active primary device can approve a new device joining",
            )
            .with_hint("perform devices.join.approve on one of your primary devices"));
        }

        let target_name = custom_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| payload.name.clone());
        let dev_key = self.load_device_key()?;
        let issued_cert = DeviceCert::issue_standard_by_primary(
            local_id.person,
            &dev_key,
            new_device,
            &target_name,
            &payload.platform,
            now_secs(),
        )
        .map_err(|e| CommandError::invalid_params(e.to_string()))?;

        // 组装要同步给新设备的身份上下文（主设备链、未吊销设备表、联系人及发现密钥、吊销列表）。
        let epoch_chain_val: Vec<Value> = local_id
            .epoch_chain
            .iter()
            .filter_map(|e| serde_json::to_value(e).ok())
            .collect();
        let cert_val = serde_json::to_value(&issued_cert)
            .map_err(|e| CommandError::internal(format!("serialize device cert: {e}")))?;

        let self_adv_addr = self.advertise_addr().map(|a| a.to_string());
        let known_devices: Vec<Value> = self
            .list_my_devices()
            .into_iter()
            .filter(|d| !d.revoked)
            .filter_map(|d| {
                let addr = if d.is_self {
                    self_adv_addr.clone()
                } else {
                    d.addr.map(|a| a.to_string())
                };
                serde_json::to_value(SyncedDeviceItem {
                    device_hex: d.device_hex,
                    name: d.name,
                    platform: d.platform,
                    role: d.role,
                    addr,
                })
                .ok()
            })
            .collect();

        let (contacts_val, revocations_val) = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            let contacts = store.list_contacts().unwrap_or_default();
            let secrets = store.list_contact_discovery_secrets().unwrap_or_default();
            let synced_contacts: Vec<Value> = contacts
                .into_iter()
                .filter_map(|rec| {
                    let sec = secrets.iter().find(|(p, _)| *p == rec.person)?;
                    serde_json::to_value(SyncedContactItem {
                        record: rec,
                        discovery_secret_hex: hex_encode(sec.1.expose_bytes()),
                    })
                    .ok()
                })
                .collect();
            let revs: Vec<Value> = store
                .list_revocations_for(&local_id.person)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|r| serde_json::to_value(r).ok())
                .collect();
            (synced_contacts, revs)
        };

        let direct_candidates: Vec<DirectCandidate> = payload
            .addrs
            .iter()
            .filter_map(|s| resolve_socket_addr(s))
            .map(|addr| DirectCandidate {
                addr,
                tier: ConnectionTier::Lan,
            })
            .collect();
        let explicit_relay = match (&payload.relay_device, &payload.relay_control_addr) {
            (Some(dev_hex), Some(addr_str)) => {
                let tcp_opt = payload
                    .relay_tcp_addr
                    .as_deref()
                    .and_then(resolve_socket_addr);
                match (PublicKey::from_hex(dev_hex), resolve_socket_addr(addr_str)) {
                    (Ok(dev), Some(addr)) => Some((dev, addr, tcp_opt)),
                    _ => None,
                }
            }
            _ => None,
        };
        let voucher_digest = hex_encode(&derive_voucher_digest(&payload.token));
        let inviter_name = self.config().me.device_name;
        let offer = DeviceJoinOffer {
            token: payload.token.clone(),
            person: local_id.person.to_hex(),
            inviter_name,
            epoch_chain: epoch_chain_val,
            device_cert: cert_val,
            known_devices,
            contacts: contacts_val,
            revocations: revocations_val,
        };

        let (ack, tier, peer_remote_addr) = self.runtime.block_on(async {
            let conn = self
                .dial_peer_via_ladder(
                    new_device,
                    direct_candidates,
                    explicit_relay,
                    Some(voucher_digest),
                )
                .await?;
            let tier = conn.tier;
            let remote_addr = conn.remote_addr;
            let (mut send, mut recv) = conn
                .peer
                .open_bi()
                .await
                .map_err(|e| CommandError::new(ErrorCode::Unreachable, e.to_string()))?;
            write_frame(&mut send, &WireMessage::DeviceJoinOffer(offer))
                .await
                .map_err(|e| CommandError::new(ErrorCode::Unreachable, e.to_string()))?;
            let reply = tokio::time::timeout(Duration::from_secs(35), read_frame(&mut recv))
                .await
                .map_err(|_| {
                    CommandError::new(
                        ErrorCode::Unreachable,
                        "new device did not confirm join in time",
                    )
                })?
                .map_err(|e| CommandError::new(ErrorCode::Unreachable, e.to_string()))?;
            finish_gracefully(&mut send, &mut recv).await;
            conn.peer.close(b"done");
            drop(conn.bridge);
            match reply {
                WireMessage::DeviceJoinAck(ack) => Ok((ack, tier, remote_addr)),
                WireMessage::Error(err) => Err(CommandError::new(err.code, err.message)),
                _ => Err(CommandError::internal(
                    "unexpected reply to device.join.offer",
                )),
            }
        })?;

        if !ack.accepted {
            return Err(CommandError::permission_denied(ack.reason.unwrap_or_else(
                || "new device rejected the join request".to_string(),
            )));
        }

        let final_name = ack.device_name.unwrap_or(target_name);
        let final_platform = ack.platform.unwrap_or(payload.platform);
        let learned_addr = payload
            .addrs
            .first()
            .and_then(|s| resolve_socket_addr(s))
            .or(Some(peer_remote_addr));

        let summary = MyDeviceSummary {
            device_hex: new_device.to_hex(),
            device_fingerprint: new_device.fingerprint().short_hex(),
            name: final_name.clone(),
            platform: final_platform.clone(),
            role: DeviceRole::Standard,
            addr: learned_addr,
            is_self: false,
            revoked: false,
        };
        self.register_my_device(summary);

        // 向其他在线的「我的设备」广播新成员与最新链/吊销列表。
        let added_cert_val = serde_json::to_value(&issued_cert).ok();
        self.broadcast_identity_sync(added_cert_val);

        let safety = derive_safety_code(&local_id.device, &new_device, payload.token.as_bytes());
        Ok(json!({
            "joined": true,
            "device_hex": new_device.to_hex(),
            "device_fingerprint": new_device.fingerprint().short_hex(),
            "name": final_name,
            "platform": final_platform,
            "role": DeviceRole::Standard,
            "connection_tier": tier.as_str(),
            "connection_tier_label": tier.label_zh(),
            "safety_code": {
                "digits": safety.digits,
                "symbols": safety.symbols,
            },
        }))
    }

    /// 列出新设备上等待用户确认的入组请求（`devices.join.pending`）。
    pub(crate) fn list_pending_device_join_requests(&self) -> Vec<PendingDeviceJoinSummary> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .pending_device_join_requests
            .values()
            .map(|r| r.summary.clone())
            .collect()
    }

    /// 新设备用户人工同意或拒绝入组请求（`devices.join.confirm`）。
    pub(crate) fn confirm_device_join_request(
        &self,
        approval_id: &str,
        approve: bool,
    ) -> Result<Value, CommandError> {
        let entry = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.pending_device_join_requests.remove(approval_id)
        };
        let Some(mut pending) = entry else {
            return Err(CommandError::not_found(format!(
                "no pending device join request `{approval_id}`"
            )));
        };
        let Some(tx) = pending.decision_tx.take() else {
            return Err(CommandError::internal(
                "device join request already decided",
            ));
        };
        let _ = tx.send(approve);
        Ok(json!({
            "approval_id": pending.summary.approval_id,
            "approved": approve,
            "inviter_person_fingerprint": pending.summary.inviter_person_fingerprint,
        }))
    }

    /// P1-01 / ADR 0021：将一台已加入的普通设备提升为主设备。
    /// - 当前仅 1 台主设备时单签生效，并提示导出恢复码将身份根离线；
    /// - 当前 ≥ 2 台主设备时，须由第二台主设备经 `devices.primary.cosign` 完成 2-of-N 联签或提供 `recovery_code`。
    pub(crate) fn promote_primary_device(
        self: &Arc<Self>,
        target_device: PublicKey,
        recovery_code: Option<&str>,
        cosigned_epoch: Option<Value>,
    ) -> Result<Value, CommandError> {
        {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(dev) = state.my_devices.get(&target_device.to_hex()) else {
                return Err(CommandError::not_found(format!(
                    "device `{}` is not in my devices",
                    target_device.fingerprint().short_hex()
                )));
            };
            if dev.revoked {
                return Err(CommandError::permission_denied(
                    "cannot promote a revoked device to primary",
                ));
            }
        }

        let mut id_guard = self.identity.lock().unwrap_or_else(PoisonError::into_inner);
        let active_epoch = id_guard
            .epoch_chain
            .last()
            .cloned()
            .ok_or_else(|| CommandError::internal("empty primary epoch chain"))?;
        if active_epoch.contains_primary(&target_device) {
            return Ok(json!({
                "promoted": true,
                "status": "already_primary",
                "device_fingerprint": target_device.fingerprint().short_hex(),
                "active_epoch": active_epoch.epoch,
                "primary_count": active_epoch.primaries.len(),
            }));
        }

        let mut new_primaries = active_epoch.primaries.clone();
        new_primaries.push(target_device);

        // 路径 A：已提交完成 2-of-N 联签的新 Epoch，直接验签落盘。
        if let Some(cosigned_val) = cosigned_epoch {
            let next_epoch: PrimaryEpoch = serde_json::from_value(cosigned_val).map_err(|e| {
                CommandError::invalid_params(format!("invalid cosigned_epoch: {e}"))
            })?;
            if !next_epoch.contains_primary(&target_device) {
                return Err(CommandError::invalid_params(
                    "cosigned_epoch does not include target device as primary",
                ));
            }
            let mut candidate_chain = id_guard.epoch_chain.clone();
            candidate_chain.push(next_epoch.clone());
            PrimaryEpoch::verify_chain(&id_guard.person, &candidate_chain).map_err(|e| {
                CommandError::permission_denied(format!("invalid primary quorum: {e}"))
            })?;
            id_guard.epoch_chain = candidate_chain;
            {
                let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                store
                    .save_local_identity(&id_guard)
                    .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            }
            let active_epoch_num = next_epoch.epoch;
            let primary_count = next_epoch.primaries.len();
            drop(id_guard);
            self.refresh_my_device_roles_from_epoch();
            self.broadcast_identity_sync(None);
            return Ok(json!({
                "promoted": true,
                "status": "promoted",
                "device_fingerprint": target_device.fingerprint().short_hex(),
                "active_epoch": active_epoch_num,
                "primary_count": primary_count,
            }));
        }

        // 路径 B：使用恢复码（身份根）单签直接生效。
        if let Some(code) = recovery_code {
            let root = decode_recovery_code(code)
                .map_err(|e| CommandError::invalid_params(format!("invalid recovery code: {e}")))?;
            if root.public_key() != id_guard.person {
                return Err(CommandError::permission_denied(
                    "recovery code does not belong to this person",
                ));
            }
            let next_epoch = active_epoch
                .propose_next(new_primaries, now_secs(), IssuerType::IdentityRoot)
                .and_then(|d| d.sign_with_root(&root))
                .map_err(|e| CommandError::internal(e.to_string()))?;
            let active_epoch_num = next_epoch.epoch;
            let primary_count = next_epoch.primaries.len();
            id_guard.epoch_chain.push(next_epoch);
            {
                let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                store
                    .save_local_identity(&id_guard)
                    .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            }
            drop(id_guard);
            self.refresh_my_device_roles_from_epoch();
            self.broadcast_identity_sync(None);
            return Ok(json!({
                "promoted": true,
                "status": "promoted",
                "device_fingerprint": target_device.fingerprint().short_hex(),
                "active_epoch": active_epoch_num,
                "primary_count": primary_count,
            }));
        }

        if !active_epoch.contains_primary(&id_guard.device) {
            return Err(CommandError::permission_denied(
                "standard devices cannot promote primary devices",
            ));
        }

        let dev_key = self.load_device_key()?;
        // 路径 C：当前仅 1 台主设备 → 单签推进主设备清单并提示导出恢复码（ADR 0021）。
        if active_epoch.primaries.len() == 1 {
            let mut draft = active_epoch
                .propose_next(new_primaries, now_secs(), IssuerType::PrimaryDevice)
                .map_err(|e| CommandError::internal(e.to_string()))?;
            draft
                .add_primary_signature(&dev_key)
                .map_err(|e| CommandError::internal(e.to_string()))?;
            let next_epoch = draft
                .finalize(&active_epoch)
                .map_err(|e| CommandError::internal(e.to_string()))?;
            let active_epoch_num = next_epoch.epoch;
            let primary_count = next_epoch.primaries.len();
            id_guard.epoch_chain.push(next_epoch);
            {
                let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                store
                    .save_local_identity(&id_guard)
                    .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            }
            drop(id_guard);
            self.refresh_my_device_roles_from_epoch();
            self.broadcast_identity_sync(None);
            return Ok(json!({
                "promoted": true,
                "status": "promoted",
                "device_fingerprint": target_device.fingerprint().short_hex(),
                "active_epoch": active_epoch_num,
                "primary_count": primary_count,
                "warning": "现已有 2 台主设备：请尽快导出恢复码并将身份根离线，避免任一台丢失导致 2-of-2 无法单独移除。",
            }));
        }

        // 路径 D：当前 ≥ 2 台主设备 → 生成第一签名的联签草案，交由第二台主设备完成二次验证（ADR 0021）。
        let mut draft = active_epoch
            .propose_next(new_primaries, now_secs(), IssuerType::PrimaryQuorum)
            .map_err(|e| CommandError::internal(e.to_string()))?;
        draft
            .add_primary_signature(&dev_key)
            .map_err(|e| CommandError::internal(e.to_string()))?;
        let partial_epoch = draft.into_unverified_epoch();
        Ok(json!({
            "promoted": false,
            "status": "awaiting_cosign",
            "device_fingerprint": target_device.fingerprint().short_hex(),
            "pending_epoch": partial_epoch,
            "hint": "当前已有 ≥2 台主设备：请将 pending_epoch 交由另一台有效主设备执行 devices.primary.cosign 完成二次验证联签。",
        }))
    }

    /// P1-01 / ADR 0021：在第二台有效主设备上对主设备清单草案执行二次验证联签（2-of-N 达标即生效并广播）。
    pub(crate) fn cosign_primary_epoch(
        self: &Arc<Self>,
        pending_epoch_val: Value,
    ) -> Result<Value, CommandError> {
        let pending: PrimaryEpoch = serde_json::from_value(pending_epoch_val)
            .map_err(|e| CommandError::invalid_params(format!("invalid pending_epoch: {e}")))?;

        let mut id_guard = self.identity.lock().unwrap_or_else(PoisonError::into_inner);
        let active_epoch = id_guard
            .epoch_chain
            .last()
            .cloned()
            .ok_or_else(|| CommandError::internal("empty primary epoch chain"))?;
        if !active_epoch.contains_primary(&id_guard.device) {
            return Err(CommandError::permission_denied(
                "only an active primary device can cosign a primary epoch",
            ));
        }
        if pending.person != id_guard.person {
            return Err(CommandError::permission_denied(
                "pending_epoch does not belong to this person",
            ));
        }
        if pending
            .signatures
            .iter()
            .any(|s| s.signer == id_guard.device)
        {
            return Err(CommandError::invalid_params(
                "this primary device has already signed; a different primary device must cosign",
            ));
        }

        let dev_key = self.load_device_key()?;
        let mut draft = PrimaryEpochDraft::from_unverified_epoch(pending);
        draft
            .add_primary_signature(&dev_key)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let finalized = draft.finalize(&active_epoch).map_err(|e| {
            CommandError::permission_denied(format!("cosigned epoch verification failed: {e}"))
        })?;

        let mut candidate_chain = id_guard.epoch_chain.clone();
        candidate_chain.push(finalized.clone());
        PrimaryEpoch::verify_chain(&id_guard.person, &candidate_chain).map_err(|e| {
            CommandError::permission_denied(format!("cosigned epoch verification failed: {e}"))
        })?;

        let active_epoch_num = finalized.epoch;
        let primary_count = finalized.primaries.len();
        id_guard.epoch_chain = candidate_chain;
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .save_local_identity(&id_guard)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        drop(id_guard);

        self.refresh_my_device_roles_from_epoch();
        self.broadcast_identity_sync(None);

        Ok(json!({
            "cosigned": true,
            "active_epoch": active_epoch_num,
            "primary_count": primary_count,
            "epoch": finalized,
        }))
    }

    /// P1-01：全部主设备遗失时，在新设备上凭恢复码恢复对「我」的身份根控制权并签发本机主设备证书。
    pub(crate) fn restore_from_recovery_code(
        &self,
        recovery_code: &str,
        go_offline: bool,
        previous_epoch_chain: Option<Vec<PrimaryEpoch>>,
    ) -> Result<Value, CommandError> {
        let root = decode_recovery_code(recovery_code)
            .map_err(|e| CommandError::invalid_params(format!("invalid recovery code: {e}")))?;
        let person = root.public_key();
        let dev_key = self.load_device_key()?;
        let my_device = dev_key.public_key();
        let now = now_secs();
        let device_name = self.config().me.device_name;
        let platform = self.local_identity().device_cert.platform;

        let new_chain = if let Some(mut chain) = previous_epoch_chain {
            let latest = PrimaryEpoch::verify_chain(&person, &chain)
                .map_err(|e| {
                    CommandError::invalid_params(format!("invalid previous_epoch_chain: {e}"))
                })?
                .clone();
            let next = latest
                .propose_next(vec![my_device], now, IssuerType::IdentityRoot)
                .and_then(|d| d.sign_with_root(&root))
                .map_err(|e| CommandError::internal(e.to_string()))?;
            chain.push(next);
            chain
        } else {
            vec![
                PrimaryEpoch::genesis(&root, my_device, now)
                    .map_err(|e| CommandError::internal(e.to_string()))?,
            ]
        };

        let cert = DeviceCert::issue_by_root(
            &root,
            my_device,
            DeviceRole::Primary,
            &device_name,
            &platform,
            now,
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;

        // 3.1 P0 分阶段可恢复提交：
        // 1) 备份原身份根秘密；2) 需要在线持根时先写入新根；
        // 3) 单笔 redb 事务原子提交身份与设备表（失败立即回滚秘密槽位，绝不修改内存身份）；
        // 4) 落盘全部成功后再切换内存身份并清理旧根（若 go_offline）。
        let previous_root_secret = self
            .secrets
            .get_secret(SECRET_SLOT_IDENTITY_ROOT)
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;

        let active_epoch_num = new_chain.last().map_or(0, |e| e.epoch);
        let new_record = LocalIdentityRecord {
            person,
            device: my_device,
            epoch_chain: new_chain,
            device_cert: cert,
            root_offline: go_offline,
        };
        let persisted_self = vec![aa4c_state::PersistedMyDevice {
            device_hex: my_device.to_hex(),
            device_fingerprint: my_device.fingerprint().short_hex(),
            name: device_name.clone(),
            platform: platform.clone(),
            role: DeviceRole::Primary,
            revoked: false,
        }];

        if !go_offline {
            let mut seed = root.to_seed_bytes();
            let put_res = self.secrets.put_secret(SECRET_SLOT_IDENTITY_ROOT, &seed);
            seed.zeroize();
            put_res.map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }

        let commit_res = if self
            .fail_next_identity_commit
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            Err(aa4c_state::StateError::Database(
                "injected identity transition commit failure".to_string(),
            ))
        } else {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store.commit_identity_transition(&new_record, &[], &[], &persisted_self)
        };

        if let Err(err) = commit_res {
            if !go_offline {
                match previous_root_secret {
                    Some(old) => {
                        let _ = self
                            .secrets
                            .put_secret(SECRET_SLOT_IDENTITY_ROOT, old.expose());
                    }
                    None => {
                        let _ = self.secrets.delete_secret(SECRET_SLOT_IDENTITY_ROOT);
                    }
                }
            }
            return Err(CommandError::new(
                ErrorCode::Io,
                format!("failed to persist restored identity: {err}"),
            ));
        }

        {
            let mut id_guard = self.identity.lock().unwrap_or_else(PoisonError::into_inner);
            *id_guard = new_record;
        }
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.my_devices.clear();
            state.my_devices.insert(
                my_device.to_hex(),
                MyDeviceSummary {
                    device_hex: my_device.to_hex(),
                    device_fingerprint: my_device.fingerprint().short_hex(),
                    name: device_name.clone(),
                    platform,
                    role: DeviceRole::Primary,
                    addr: Some(self.local_addr),
                    is_self: true,
                    revoked: false,
                },
            );
        }
        if go_offline {
            let _ = self.secrets.delete_secret(SECRET_SLOT_IDENTITY_ROOT);
        }

        self.events.publish(
            "identity.restored",
            json!({
                "person_fingerprint": person.fingerprint().short_hex(),
                "device_fingerprint": my_device.fingerprint().short_hex(),
                "active_epoch": active_epoch_num,
                "root_offline": go_offline,
            }),
        );

        Ok(json!({
            "restored": true,
            "person_fingerprint": person.fingerprint().short_hex(),
            "device_fingerprint": my_device.fingerprint().short_hex(),
            "role": DeviceRole::Primary,
            "active_epoch": active_epoch_num,
            "root_offline": go_offline,
        }))
    }

    /// 根据当前最新主设备清单同步刷新 `my_devices` 中所有设备的 `Primary`/`Standard` 角色，
    /// 若本机自己刚被提升为主设备，同步自签更新本机 `DeviceCert` 角色为 `Primary`。
    pub(crate) fn refresh_my_device_roles_from_epoch(&self) {
        let mut id_guard = self.identity.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(latest_epoch) = id_guard.epoch_chain.last().cloned() else {
            return;
        };
        let self_is_primary = latest_epoch.contains_primary(&id_guard.device);
        if self_is_primary
            && id_guard.device_cert.role != DeviceRole::Primary
            && let Ok(dev_key) = self.load_device_key()
            && let Ok(upgraded) = DeviceCert::issue_primary_self_signed(
                id_guard.person,
                &dev_key,
                &id_guard.device_cert.name,
                &id_guard.device_cert.platform,
                now_secs(),
            )
        {
            id_guard.device_cert = upgraded;
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = store.save_local_identity(&id_guard);
        }
        drop(id_guard);

        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            for dev in state.my_devices.values_mut() {
                if let Ok(pk) = PublicKey::from_hex(&dev.device_hex) {
                    dev.role = if latest_epoch.contains_primary(&pk) {
                        DeviceRole::Primary
                    } else {
                        DeviceRole::Standard
                    };
                }
            }
        }
        let _ = self.persist_my_devices();
    }

    /// 异步向所有在线或已知地址的「我的其他设备」广播最新主设备清单、吊销列表与可选新成员证书。
    pub(crate) fn broadcast_identity_sync(self: &Arc<Self>, added_device_cert: Option<Value>) {
        let id = self.local_identity();
        let epoch_chain: Vec<Value> = id
            .epoch_chain
            .iter()
            .filter_map(|e| serde_json::to_value(e).ok())
            .collect();
        let revocations: Vec<Value> = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .list_revocations_for(&id.person)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|r| serde_json::to_value(r).ok())
                .collect()
        };

        let targets: Vec<(PublicKey, Option<SocketAddr>)> = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state
                .my_devices
                .values()
                .filter(|d| !d.is_self && !d.revoked)
                .filter_map(|d| {
                    let pk = PublicKey::from_hex(&d.device_hex).ok()?;
                    let addr = state.nearby.get(&d.device_hex).map(|p| p.addr).or(d.addr);
                    Some((pk, addr))
                })
                .collect()
        };

        if targets.is_empty() {
            return;
        }
        let msg = IdentitySync {
            epoch_chain,
            revocations,
            added_device: added_device_cert,
        };
        let this = Arc::clone(self);
        self.runtime.spawn(async move {
            for (peer_key, addr) in targets {
                let cands = addr
                    .map(|a| {
                        vec![DirectCandidate {
                            addr: a,
                            tier: ConnectionTier::Lan,
                        }]
                    })
                    .unwrap_or_default();
                if let Ok(conn) = this.dial_peer_via_ladder(peer_key, cands, None, None).await {
                    if let Ok((mut send, mut recv)) = conn.peer.open_bi().await {
                        let _ =
                            write_frame(&mut send, &WireMessage::IdentitySync(msg.clone())).await;
                        finish_gracefully(&mut send, &mut recv).await;
                    }
                    conn.peer.close(b"sync");
                    drop(conn.bridge);
                }
            }
        });
    }

    /// 当设备吊销生效后，立刻终止本地全部指向该设备的待发队列并清除其附近在线记录（P1-01）。
    pub(crate) fn purge_revoked_device_state(&self, target_device: PublicKey) {
        let hex = target_device.to_hex();
        let mut queue_changed = false;
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(dev) = state.my_devices.get_mut(&hex) {
                dev.revoked = true;
            }
            state.nearby.remove(&hex);
            state.discovered_nearby_keys.remove(&hex);
            for active in state.inbound_tunnels.values() {
                if active.peer_device == target_device {
                    let _ = active.cancel_tx.send(true);
                }
            }
            for entry in state.send_queue.values_mut() {
                if entry.peer_key == target_device
                    && matches!(
                        entry.summary.status.as_str(),
                        "waiting_peer" | "delivering" | "needs_reconfirm"
                    )
                {
                    entry.summary.status = "cancelled".to_string();
                    entry.summary.last_error = Some("target device has been revoked".to_string());
                    queue_changed = true;
                }
            }
        }
        let _ = self.persist_my_devices();
        if queue_changed {
            let _ = self.persist_send_queue();
        }
        self.relay_server.revoke_device(target_device);
    }
}

struct VerifiedJoinBundle {
    person: PublicKey,
    chain: Vec<PrimaryEpoch>,
    cert: DeviceCert,
    devices: Vec<SyncedDeviceItem>,
    contacts: Vec<SyncedContactItem>,
    revocations: Vec<Revocation>,
}

/// 处理新设备收到的入站 `device.join.offer`：验签 → 弹出核对码等待人工确认 → 原子切换身份。
pub(crate) async fn handle_inbound_device_join_offer(
    live: Arc<LiveRuntime>,
    peer: &PeerConnection,
    mut send: aa4c_net::SendStream,
    mut recv: aa4c_net::RecvStream,
    offer: DeviceJoinOffer,
) {
    let now = now_secs();
    let token_hash = hash_token_hex(&offer.token);

    // 1. 校验并排他预留本机 5 分钟加入码。
    let ticket_ok = {
        let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
        match state.active_join_ticket.as_mut() {
            Some(t) if t.token_hash_hex == token_hash && t.expires_at > now && !t.in_flight => {
                t.in_flight = true;
                true
            }
            _ => false,
        }
    };
    if !ticket_ok {
        let _ = write_frame(
            &mut send,
            &WireMessage::DeviceJoinAck(DeviceJoinAck {
                accepted: false,
                device_name: None,
                platform: None,
                reason: Some("join code is invalid, expired, or already in use".to_string()),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    }

    // 2. 严格密码学验签：主设备链、新设备证书必须签发给本机公钥、所有吊销均有效。
    let my_device = live.local_identity().device;
    let verified_bundle = (|| -> Result<VerifiedJoinBundle, String> {
        let person = PublicKey::from_hex(&offer.person)
            .map_err(|_| "invalid person public key".to_string())?;
        let mut chain = Vec::with_capacity(offer.epoch_chain.len());
        for v in &offer.epoch_chain {
            let ep: PrimaryEpoch = serde_json::from_value(v.clone())
                .map_err(|e| format!("malformed primary epoch: {e}"))?;
            chain.push(ep);
        }
        let latest_epoch = PrimaryEpoch::verify_chain(&person, &chain)
            .map_err(|e| format!("epoch chain verification failed: {e}"))?
            .clone();
        if !latest_epoch.contains_primary(&peer.peer_device()) {
            return Err(
                "connecting peer is not an active primary device in epoch chain".to_string(),
            );
        }
        let cert: DeviceCert = serde_json::from_value(offer.device_cert.clone())
            .map_err(|e| format!("malformed device cert: {e}"))?;
        if cert.device != my_device || cert.person != person {
            return Err("device cert does not match this device or person".to_string());
        }
        cert.verify(&latest_epoch)
            .map_err(|e| format!("device cert verification failed: {e}"))?;

        let mut revocations = Vec::with_capacity(offer.revocations.len());
        for v in &offer.revocations {
            let rev: Revocation = serde_json::from_value(v.clone())
                .map_err(|e| format!("malformed revocation: {e}"))?;
            rev.verify(&latest_epoch)
                .map_err(|e| format!("revocation verification failed: {e}"))?;
            revocations.push(rev);
        }
        if revocations.iter().any(|r| r.target_device == my_device) {
            return Err("this device is already listed in revocations".to_string());
        }

        let devices: Vec<SyncedDeviceItem> = offer
            .known_devices
            .iter()
            .filter_map(|v| serde_json::from_value::<SyncedDeviceItem>(v.clone()).ok())
            .collect();
        let contacts: Vec<SyncedContactItem> = offer
            .contacts
            .iter()
            .filter_map(|v| serde_json::from_value::<SyncedContactItem>(v.clone()).ok())
            .collect();

        Ok(VerifiedJoinBundle {
            person,
            chain,
            cert,
            devices,
            contacts,
            revocations,
        })
    })();

    let VerifiedJoinBundle {
        person,
        chain,
        cert,
        devices: synced_devices,
        contacts: synced_contacts,
        revocations: synced_revocations,
    } = match verified_bundle {
        Ok(b) => b,
        Err(reason) => {
            release_join_ticket_in_flight(&live);
            let _ = write_frame(
                &mut send,
                &WireMessage::DeviceJoinAck(DeviceJoinAck {
                    accepted: false,
                    device_name: None,
                    platform: None,
                    reason: Some(reason),
                }),
            )
            .await;
            finish_gracefully(&mut send, &mut recv).await;
            return;
        }
    };

    // 3. 派发 `device.join_request`（带双方一致的 6 位核对码），挂起等待新设备人工确认。
    let inviter_device = peer.peer_device();
    let safety = derive_safety_code(&inviter_device, &my_device, offer.token.as_bytes());
    let approval_id = format!("djoin-{}", live.next_seq());
    let (decision_tx, decision_rx) = oneshot::channel();
    let summary = PendingDeviceJoinSummary {
        approval_id: approval_id.clone(),
        inviter_name: offer.inviter_name.clone(),
        inviter_person_fingerprint: person.fingerprint().short_hex(),
        inviter_device_fingerprint: inviter_device.fingerprint().short_hex(),
        safety_digits: safety.digits.clone(),
        safety_symbols: safety.symbols.join(" "),
        received_at: now,
    };
    {
        let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.pending_device_join_requests.insert(
            approval_id.clone(),
            PendingDeviceJoinRequest {
                summary: summary.clone(),
                decision_tx: Some(decision_tx),
            },
        );
    }
    live.events.publish(
        "device.join_request",
        json!({
            "approval_id": summary.approval_id,
            "inviter_name": summary.inviter_name,
            "inviter_person_fingerprint": summary.inviter_person_fingerprint,
            "inviter_device_fingerprint": summary.inviter_device_fingerprint,
            "safety_code": {
                "digits": summary.safety_digits,
                "symbols": summary.safety_symbols,
            },
        }),
    );

    let decision = tokio::time::timeout(Duration::from_secs(30), decision_rx).await;
    {
        let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.pending_device_join_requests.remove(&approval_id);
    }

    let approved = matches!(decision, Ok(Ok(true)));
    if !approved {
        release_join_ticket_in_flight(&live);
        let reason = if matches!(decision, Ok(Ok(false))) {
            "join request rejected on new device"
        } else {
            "join confirmation timed out on new device"
        };
        let _ = write_frame(
            &mut send,
            &WireMessage::DeviceJoinAck(DeviceJoinAck {
                accepted: false,
                device_name: None,
                platform: None,
                reason: Some(reason.to_string()),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    }

    // 4. 用户同意：3.1 P0 分阶段可恢复原子提交！
    // 严格顺序：先单事务落盘（身份 + 吊销 + 联系人及发现密钥 + 我的设备）并校验成功 →
    // 再切换内存身份与设备列表 → 最后才擦除临时自建的旧身份根（保留设备私钥）。
    // 任一步落盘失败均立即中止，原身份、原根私钥与磁盘状态 100% 保持原样并允许重新加入。
    let new_local_record = LocalIdentityRecord {
        person,
        device: my_device,
        epoch_chain: chain,
        device_cert: cert.clone(),
        root_offline: true,
    };

    let inviter_remote_addr = peer.quic().remote_address();
    let mut next_my_devices_mem: std::collections::BTreeMap<String, MyDeviceSummary> =
        std::collections::BTreeMap::new();
    let mut next_my_devices_disk: Vec<aa4c_state::PersistedMyDevice> = Vec::new();
    for item in synced_devices {
        if let Ok(pk) = PublicKey::from_hex(&item.device_hex) {
            if pk == my_device {
                continue;
            }
            let parsed_addr = item
                .addr
                .as_deref()
                .and_then(resolve_socket_addr)
                .or_else(|| (pk == inviter_device).then_some(inviter_remote_addr));
            let fp = pk.fingerprint().short_hex();
            next_my_devices_disk.push(aa4c_state::PersistedMyDevice {
                device_hex: item.device_hex.clone(),
                device_fingerprint: fp.clone(),
                name: item.name.clone(),
                platform: item.platform.clone(),
                role: item.role,
                revoked: false,
            });
            next_my_devices_mem.insert(
                item.device_hex.clone(),
                MyDeviceSummary {
                    device_hex: item.device_hex,
                    device_fingerprint: fp,
                    name: item.name,
                    platform: item.platform,
                    role: item.role,
                    addr: parsed_addr,
                    is_self: false,
                    revoked: false,
                },
            );
        }
    }
    next_my_devices_disk.push(aa4c_state::PersistedMyDevice {
        device_hex: my_device.to_hex(),
        device_fingerprint: my_device.fingerprint().short_hex(),
        name: cert.name.clone(),
        platform: cert.platform.clone(),
        role: cert.role,
        revoked: false,
    });
    next_my_devices_mem.insert(
        my_device.to_hex(),
        MyDeviceSummary {
            device_hex: my_device.to_hex(),
            device_fingerprint: my_device.fingerprint().short_hex(),
            name: cert.name.clone(),
            platform: cert.platform.clone(),
            role: cert.role,
            addr: Some(live.local_addr),
            is_self: true,
            revoked: false,
        },
    );

    let mut contacts_to_commit = Vec::with_capacity(synced_contacts.len());
    for item in &synced_contacts {
        let Some(sec_bytes) = hex_decode_exact::<32>(&item.discovery_secret_hex) else {
            release_join_ticket_in_flight(&live);
            let _ = write_frame(
                &mut send,
                &WireMessage::DeviceJoinAck(DeviceJoinAck {
                    accepted: false,
                    device_name: None,
                    platform: None,
                    reason: Some("invalid synced contact discovery secret".to_string()),
                }),
            )
            .await;
            finish_gracefully(&mut send, &mut recv).await;
            return;
        };
        contacts_to_commit.push((item.record.clone(), DiscoverySecret::from_bytes(sec_bytes)));
    }

    let save_res = if live
        .fail_next_identity_commit
        .swap(false, std::sync::atomic::Ordering::SeqCst)
    {
        Err(aa4c_state::StateError::Database(
            "injected identity transition commit failure".to_string(),
        ))
    } else {
        let store = live.store.lock().unwrap_or_else(PoisonError::into_inner);
        store.commit_identity_transition(
            &new_local_record,
            &synced_revocations,
            &contacts_to_commit,
            &next_my_devices_disk,
        )
    };
    if let Err(err) = save_res {
        release_join_ticket_in_flight(&live);
        let _ = write_frame(
            &mut send,
            &WireMessage::DeviceJoinAck(DeviceJoinAck {
                accepted: false,
                device_name: None,
                platform: None,
                reason: Some(format!("failed to persist joined identity: {err}")),
            }),
        )
        .await;
        finish_gracefully(&mut send, &mut recv).await;
        return;
    }

    // 落盘事务成功后才原子切换内存身份、作废加入码并最后清理旧的临时身份根私钥。
    {
        let mut id_guard = live.identity.lock().unwrap_or_else(PoisonError::into_inner);
        *id_guard = new_local_record;
    }
    {
        let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.active_join_ticket = None;
        state.my_devices = next_my_devices_mem;
    }
    let _ = live.secrets.delete_secret(SECRET_SLOT_IDENTITY_ROOT);

    let _ = write_frame(
        &mut send,
        &WireMessage::DeviceJoinAck(DeviceJoinAck {
            accepted: true,
            device_name: Some(cert.name.clone()),
            platform: Some(cert.platform.clone()),
            reason: None,
        }),
    )
    .await;
    finish_gracefully(&mut send, &mut recv).await;

    live.events.publish(
        "device.joined",
        json!({
            "person_fingerprint": person.fingerprint().short_hex(),
            "device_fingerprint": my_device.fingerprint().short_hex(),
            "name": cert.name,
            "role": cert.role,
        }),
    );
}

/// 处理来自「我的设备」的 `identity.sync`（单调推进主设备清单、记录已验签吊销并同步新增设备）。
pub(crate) async fn handle_inbound_identity_sync(
    live: Arc<LiveRuntime>,
    peer: &PeerConnection,
    mut send: aa4c_net::SendStream,
    mut recv: aa4c_net::RecvStream,
    sync: IdentitySync,
) {
    // 仅接受已认证为「我的设备」的对端推送（陌生人/联系人不得改写我的主设备链）。
    if !matches!(peer.relation(), PeerRelation::MyDevice(_)) {
        finish_gracefully(&mut send, &mut recv).await;
        return;
    }

    let my_id = live.local_identity();
    let my_person = my_id.person;
    let my_device = my_id.device;

    // 1. 若收到更长且密码学验签通过的主设备清单，单调递增替换。
    let mut latest_epoch = match my_id.epoch_chain.last() {
        Some(e) => e.clone(),
        None => {
            finish_gracefully(&mut send, &mut recv).await;
            return;
        }
    };
    if !sync.epoch_chain.is_empty() {
        let parsed: Result<Vec<PrimaryEpoch>, _> = sync
            .epoch_chain
            .iter()
            .cloned()
            .map(serde_json::from_value)
            .collect();
        if let Ok(new_chain) = parsed
            && let Ok(new_latest) = PrimaryEpoch::verify_chain(&my_person, &new_chain)
            && new_latest.epoch > latest_epoch.epoch
        {
            latest_epoch = new_latest.clone();
            {
                let mut id_guard = live.identity.lock().unwrap_or_else(PoisonError::into_inner);
                id_guard.epoch_chain = new_chain;
                let store = live.store.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = store.save_local_identity(&id_guard);
            }
            live.refresh_my_device_roles_from_epoch();
        }
    }

    // 2. 逐条验签吊销记录，立刻落盘并清理发往被吊销设备的队列与通道。
    let mut self_revoked = false;
    for rev_val in &sync.revocations {
        if let Ok(rev) = serde_json::from_value::<Revocation>(rev_val.clone())
            && rev.person == my_person
            && rev.verify(&latest_epoch).is_ok()
        {
            {
                let store = live.store.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = store.record_revocation(&rev);
            }
            live.purge_revoked_device_state(rev.target_device);
            if rev.target_device == my_device {
                self_revoked = true;
            }
        }
    }

    // 3. 若附带新加入设备的有效证书，验签通过即加入本地 `my_devices`。
    if let Some(cert_val) = &sync.added_device
        && let Ok(cert) = serde_json::from_value::<DeviceCert>(cert_val.clone())
        && cert.person == my_person
        && cert.device != my_device
        && cert.verify(&latest_epoch).is_ok()
    {
        let already_revoked = {
            let store = live.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .list_revocations_for(&my_person)
                .unwrap_or_default()
                .iter()
                .any(|r| r.target_device == cert.device)
        };
        if !already_revoked {
            live.register_my_device(MyDeviceSummary {
                device_hex: cert.device.to_hex(),
                device_fingerprint: cert.device.fingerprint().short_hex(),
                name: cert.name,
                platform: cert.platform,
                role: cert.role,
                addr: None,
                is_self: false,
                revoked: false,
            });
        }
    }

    if self_revoked {
        live.events.publish(
            "device.revoked_self",
            json!({
                "device_fingerprint": my_device.fingerprint().short_hex(),
                "message": "本设备已被其他主设备移除吊销",
            }),
        );
    }

    finish_gracefully(&mut send, &mut recv).await;
}

fn release_join_ticket_in_flight(live: &LiveRuntime) {
    let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(ticket) = state.active_join_ticket.as_mut() {
        ticket.in_flight = false;
    }
}

fn parse_join_code_payload(code: &str) -> Result<DeviceJoinCodePayload, CommandError> {
    let trimmed = code.trim();
    let Some(encoded) = trimmed.strip_prefix(DEVICE_JOIN_URI_PREFIX) else {
        return Err(CommandError::invalid_params(
            "device join code must start with aa4c://join#",
        ));
    };
    let raw = base64url_decode(encoded)?;
    serde_json::from_slice(&raw)
        .map_err(|e| CommandError::invalid_params(format!("invalid device join payload: {e}")))
}
