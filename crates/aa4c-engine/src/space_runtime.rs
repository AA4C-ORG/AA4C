//! S14 共享空间、签名成员链、共享文件夹同步、回收站、冲突保留两份、相册上传与按需拉取运行时。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use aa4c_files::{
    CameraUploadFailure, ConflictFetch, fetch_space_file_over_connection, hash_file_blake3,
    ingest_camera_uploads, list_trash, reconcile_remote_entries, scan_local_folder,
    serve_space_fetch_on_stream,
};
use aa4c_id::{
    DeviceRole, PublicKey, SpaceMember, SpaceMemberEpoch, SpaceRole, VerifiedSpace,
    verify_space_chain,
};
use aa4c_net::{
    ConnectionTier, DirectCandidate, PeerConnection, PeerRelation, RecvStream, SendStream,
    finish_gracefully, read_frame, write_frame,
};
use aa4c_state::{
    FolderIndexEntry, FolderSyncMode, SharedFolderRecord, SpaceRecord, SpaceSyncCheckpoint,
    SpaceSyncStatusRecord,
};
use aa4c_types::{CommandError, ErrorCode};
use aa4c_wire::{
    MAX_FRAME_BYTES, MAX_SEND_ENTRIES, SpaceFetch, SpaceFetchAck, SpaceIndex, SpaceIndexPageAck,
    SpaceInvite, SpaceInviteAck, WireErrorMessage, WireMessage, encode_frame,
    validate_relative_path,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::runtime::LiveRuntime;

/// 收到并等待人确认的空间邀请。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingSpaceInvite {
    pub space_id: String,
    pub space_name: String,
    pub inviter_person: String,
    pub inviter_name: String,
    pub inviter_device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inviter_addr: Option<String>,
    pub chain: Vec<SpaceMemberEpoch>,
    pub folders: Vec<SharedFolderRecord>,
    pub received_at: u64,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn random_id(prefix: &str) -> Result<String, CommandError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| CommandError::internal("system rng failed"))?;
    let mut hex = String::with_capacity(prefix.len() + 16);
    hex.push_str(prefix);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn default_folder_dir(save_dir: &Path, space_id: &str, folder_id: &str) -> PathBuf {
    save_dir.join("Spaces").join(space_id).join(folder_id)
}

fn resolve_folder_dir(save_dir: &Path, folder: &SharedFolderRecord) -> PathBuf {
    match &folder.local_path {
        Some(p) if !p.trim().is_empty() => PathBuf::from(p),
        _ => default_folder_dir(save_dir, &folder.space_id, &folder.folder_id),
    }
}

fn parse_chain_values(values: &[Value]) -> Result<Vec<SpaceMemberEpoch>, CommandError> {
    let mut chain = Vec::with_capacity(values.len());
    for v in values {
        let ep: SpaceMemberEpoch = serde_json::from_value(v.clone())
            .map_err(|e| CommandError::invalid_params(format!("malformed space epoch: {e}")))?;
        chain.push(ep);
    }
    Ok(chain)
}

fn parse_folder_values(values: &[Value]) -> Result<Vec<SharedFolderRecord>, CommandError> {
    let mut folders = Vec::with_capacity(values.len());
    for v in values {
        let f: SharedFolderRecord = serde_json::from_value(v.clone())
            .map_err(|e| CommandError::invalid_params(format!("malformed shared folder: {e}")))?;
        folders.push(f);
    }
    Ok(folders)
}

fn parse_entry_values(values: &[Value]) -> Result<Vec<FolderIndexEntry>, CommandError> {
    let mut entries = Vec::with_capacity(values.len());
    for v in values {
        let entry: FolderIndexEntry = serde_json::from_value(v.clone())
            .map_err(|e| CommandError::invalid_params(format!("malformed folder entry: {e}")))?;
        entries.push(entry);
    }
    Ok(entries)
}

fn encode_json_vec<T: Serialize>(items: &[T]) -> Result<Vec<Value>, CommandError> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(
            serde_json::to_value(item)
                .map_err(|e| CommandError::internal(format!("serialize failed: {e}")))?,
        );
    }
    Ok(out)
}

impl LiveRuntime {
    /// 收集当前状态库全部已知吊销（用于验证空间成员签名链）。
    fn all_known_revocations(&self) -> BTreeMap<PublicKey, Vec<aa4c_id::Revocation>> {
        let identity = self.local_identity();
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let mut map = BTreeMap::new();
        if let Ok(revs) = store.list_revocations_for(&identity.person)
            && !revs.is_empty()
        {
            map.insert(identity.person, revs);
        }
        if let Ok(contacts) = store.list_contacts() {
            for c in contacts {
                if let Ok(revs) = store.list_revocations_for(&c.person)
                    && !revs.is_empty()
                {
                    map.insert(c.person, revs);
                }
            }
        }
        if let Ok(spaces) = store.list_spaces() {
            for sp in spaces {
                if let Some(head) = sp.chain.last() {
                    for m in &head.members {
                        if !map.contains_key(&m.person)
                            && let Ok(revs) = store.list_revocations_for(&m.person)
                            && !revs.is_empty()
                        {
                            map.insert(m.person, revs);
                        }
                    }
                }
            }
        }
        map
    }

    fn verify_space_record(&self, space: &SpaceRecord) -> Result<VerifiedSpace, CommandError> {
        let revs = self.all_known_revocations();
        verify_space_chain(&space.chain, &revs)
            .map_err(|e| CommandError::permission_denied(format!("invalid space chain: {e}")))
    }

    /// 用本机主设备密钥（或身份根）签发创世空间成员链。
    fn sign_space_genesis(
        &self,
        space_id: &str,
        space_name: &str,
        issued_at: u64,
    ) -> Result<SpaceMemberEpoch, CommandError> {
        let identity = self.local_identity();
        if identity.device_cert.role == DeviceRole::Primary {
            let dev_key = self.load_device_key()?;
            return SpaceMemberEpoch::genesis_by_primary(
                identity.person,
                &dev_key,
                identity.epoch_chain,
                identity.device_cert,
                space_id,
                space_name,
                issued_at,
            )
            .map_err(|e| CommandError::permission_denied(e.to_string()));
        }
        if let Some(root) = self.load_root_key_optional()? {
            return SpaceMemberEpoch::genesis_by_root(&root, space_id, space_name, issued_at)
                .map_err(|e| CommandError::permission_denied(e.to_string()));
        }
        Err(CommandError::permission_denied(
            "创建空间或管理成员需要在主设备上完成（普通设备无权签发空间成员链）",
        ))
    }

    /// 用本机主设备密钥（或身份根）推进空间成员链。
    fn sign_space_next(
        &self,
        prev: &SpaceMemberEpoch,
        space_name: &str,
        new_owner: PublicKey,
        members: Vec<SpaceMember>,
        issued_at: u64,
    ) -> Result<SpaceMemberEpoch, CommandError> {
        let identity = self.local_identity();
        if prev.owner != identity.person {
            return Err(CommandError::permission_denied(
                "只有当前空间所有者才能修改成员或角色",
            ));
        }
        if identity.device_cert.role == DeviceRole::Primary {
            let dev_key = self.load_device_key()?;
            return SpaceMemberEpoch::next_by_primary(
                prev,
                &dev_key,
                identity.epoch_chain,
                identity.device_cert,
                space_name,
                new_owner,
                members,
                issued_at,
            )
            .map_err(|e| CommandError::permission_denied(e.to_string()));
        }
        if let Some(root) = self.load_root_key_optional()? {
            return SpaceMemberEpoch::next_by_root(
                prev, &root, space_name, new_owner, members, issued_at,
            )
            .map_err(|e| CommandError::permission_denied(e.to_string()));
        }
        Err(CommandError::permission_denied(
            "修改空间成员需要在主设备上完成（普通设备无权签发空间成员链）",
        ))
    }

    /// `spaces.create`：创建一个新空间，当前 Person 为唯一 Owner（v1 单所有者防分叉）。
    pub(crate) fn create_space(&self, name: &str) -> Result<Value, CommandError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(CommandError::invalid_params("space name must not be empty"));
        }
        let now = now_secs();
        let space_id = random_id("sp_")?;
        let genesis = self.sign_space_genesis(&space_id, trimmed, now)?;
        let record = SpaceRecord {
            space_id: space_id.clone(),
            chain: vec![genesis],
            folders: Vec::new(),
            left: false,
            updated_at: now,
        };
        let verified = self.verify_space_record(&record)?;
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .save_space(&record)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        self.events.publish(
            "space.changed",
            json!({ "space_id": space_id, "name": verified.space_name, "epoch": verified.latest_epoch }),
        );
        Ok(self.space_summary_json(&record, &verified))
    }

    /// `spaces.list`：列出已加入空间及待接受的空间邀请。
    pub(crate) fn list_spaces_json(&self) -> Result<Value, CommandError> {
        let records = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .list_spaces()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        };
        let mut spaces_out = Vec::new();
        for rec in &records {
            if let Ok(verified) = self.verify_space_record(rec) {
                spaces_out.push(self.space_summary_json(rec, &verified));
            }
        }
        let pending_invites: Vec<Value> = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state
                .pending_space_invites
                .values()
                .map(|inv| {
                    json!({
                        "space_id": inv.space_id,
                        "space_name": inv.space_name,
                        "inviter_person": inv.inviter_person,
                        "inviter_name": inv.inviter_name,
                        "folders_count": inv.folders.len(),
                        "received_at": inv.received_at,
                    })
                })
                .collect()
        };
        Ok(json!({
            "spaces": spaces_out,
            "pending_invites": pending_invites,
        }))
    }

    fn space_summary_json(&self, rec: &SpaceRecord, verified: &VerifiedSpace) -> Value {
        let identity = self.local_identity();
        let contacts = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store.list_contacts().unwrap_or_default()
        };
        let my_role = verified
            .role_of(&identity.person)
            .map(SpaceRole::as_str)
            .unwrap_or("none");
        let members: Vec<Value> = verified
            .members
            .iter()
            .map(|m| {
                let display = if m.person == identity.person {
                    self.config().me.device_name
                } else {
                    contacts
                        .iter()
                        .find(|c| c.person == m.person)
                        .map(|c| c.remark.clone())
                        .unwrap_or_else(|| m.person.fingerprint().short_hex())
                };
                json!({
                    "person": m.person.to_hex(),
                    "fingerprint": m.person.fingerprint().short_hex(),
                    "display_name": display,
                    "role": m.role.as_str(),
                    "added_at": m.added_at,
                })
            })
            .collect();
        let folders: Vec<Value> = rec
            .folders
            .iter()
            .map(|f| {
                json!({
                    "folder_id": f.folder_id,
                    "name": f.name,
                    "sync_mode": f.sync_mode.as_str(),
                    "local_path": resolve_folder_dir(self.save_dir_path(), f).to_string_lossy(),
                    "camera_upload_dir": f.camera_upload_dir,
                })
            })
            .collect();
        let last_sync = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .list_space_sync_statuses()
                .ok()
                .and_then(|map| map.get(&verified.space_id).cloned())
        };
        json!({
            "space_id": verified.space_id,
            "name": verified.space_name,
            "epoch": verified.latest_epoch,
            "owner": verified.owner.to_hex(),
            "my_role": my_role,
            "left": rec.left,
            "members": members,
            "folders": folders,
            "last_sync": last_sync,
        })
    }

    /// 解析目标成员（支持联系人备注名、个人公钥 hex 或短指纹）。
    fn resolve_person_query(
        &self,
        query: &str,
        must_be_contact: bool,
    ) -> Result<PublicKey, CommandError> {
        let q = query.trim();
        if q.is_empty() {
            return Err(CommandError::invalid_params(
                "member query must not be empty",
            ));
        }
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let contacts = store
            .list_contacts()
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        if let Some(c) = contacts.iter().find(|c| {
            c.remark == q || c.person.to_hex() == q || c.person.fingerprint().short_hex() == q
        }) {
            return Ok(c.person);
        }
        if must_be_contact {
            return Err(CommandError::permission_denied(
                "只能邀请已是联系人的人加入空间，请先添加对方为联系人",
            ));
        }
        PublicKey::from_hex(q)
            .map_err(|_| CommandError::not_found(format!("unknown person or contact: {q}")))
    }

    /// `spaces.member.add`：邀请联系人成为空间成员（`trust` 级），推进签名链并推送邀请。
    pub(crate) fn add_space_member(
        self: &Arc<Self>,
        space_id: &str,
        member_query: &str,
        role_str: &str,
        target_device_hex: Option<&str>,
        target_addr_str: Option<&str>,
    ) -> Result<Value, CommandError> {
        let role = SpaceRole::parse(role_str)
            .ok_or_else(|| CommandError::invalid_params("role must be editor or viewer"))?;
        if role == SpaceRole::Owner {
            return Err(CommandError::invalid_params(
                "v1 空间只允许一位所有者；请先以 editor/viewer 加入，必要时再经 spaces.member.role 移交所有权",
            ));
        }
        let target_person = self.resolve_person_query(member_query, true)?;
        let mut space = self.load_space_or_err(space_id)?;
        let verified = self.verify_space_record(&space)?;
        if verified.is_member(&target_person) {
            return Err(CommandError::invalid_params(
                "该联系人已经是空间成员；如需改角色请用 spaces.member.role",
            ));
        }
        let prev = space
            .chain
            .last()
            .ok_or_else(|| CommandError::internal("space chain empty"))?
            .clone();
        let now = now_secs();
        let mut next_members = prev.members.clone();
        next_members.push(SpaceMember {
            person: target_person,
            role,
            added_at: now,
        });
        let next_ep =
            self.sign_space_next(&prev, &prev.space_name, prev.owner, next_members, now)?;
        space.chain.push(next_ep);
        space.updated_at = now;
        let updated_verified = self.verify_space_record(&space)?;
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .save_space(&space)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        self.refresh_relay_limits();
        self.events.publish(
            "space.changed",
            json!({
                "space_id": space_id,
                "epoch": updated_verified.latest_epoch,
                "added_person": target_person.to_hex(),
                "role": role.as_str(),
            }),
        );

        // 记录可选直连目标并尝试在线推送 `space.invite`。
        if let (Some(dev_hex), Some(addr_str)) = (target_device_hex, target_addr_str)
            && let (Ok(dev_pk), Ok(addr)) =
                (PublicKey::from_hex(dev_hex), addr_str.parse::<SocketAddr>())
        {
            self.record_member_device(target_person, dev_pk, addr);
        }

        let delivered = self.try_deliver_space_invite(&space, target_person);
        let invite_package = json!({
            "space_id": space.space_id,
            "inviter_name": self.config().me.device_name,
            "chain": encode_json_vec(&space.chain)?,
            "folders": encode_json_vec(&space.folders)?,
        });
        Ok(json!({
            "space": self.space_summary_json(&space, &updated_verified),
            "delivered_online": delivered,
            "invite_package": invite_package,
        }))
    }

    fn try_deliver_space_invite(
        self: &Arc<Self>,
        space: &SpaceRecord,
        target_person: PublicKey,
    ) -> bool {
        let candidates = self.candidate_devices_for_person(target_person);
        if candidates.is_empty() {
            return false;
        }
        let Ok(chain_vals) = encode_json_vec(&space.chain) else {
            return false;
        };
        let Ok(folder_vals) = encode_json_vec(&space.folders) else {
            return false;
        };
        let invite_msg = WireMessage::SpaceInvite(SpaceInvite {
            space_id: space.space_id.clone(),
            inviter_name: self.config().me.device_name,
            chain: chain_vals,
            folders: folder_vals,
        });

        let this = Arc::clone(self);
        self.runtime.block_on(async move {
            for (dev_pk, direct) in candidates {
                if let Ok(conn) = this.dial_peer_via_ladder(dev_pk, direct, None, None).await {
                    let ok = async {
                        let (mut send, mut recv) = conn.peer.open_bi().await.ok()?;
                        write_frame(&mut send, &invite_msg).await.ok()?;
                        let reply = read_frame(&mut recv).await.ok()?;
                        finish_gracefully(&mut send, &mut recv).await;
                        Some(matches!(
                            reply,
                            WireMessage::SpaceInviteAck(SpaceInviteAck { accepted: true, .. })
                        ))
                    }
                    .await
                    .unwrap_or(false);
                    conn.peer.close(b"done");
                    drop(conn.bridge);
                    drop(conn.tcp_guard);
                    if ok {
                        return true;
                    }
                }
            }
            false
        })
    }

    /// `spaces.invite.accept`：受邀方确认接受空间邀请（`trust` 级），验链入库并默认按需挂载文件夹。
    pub(crate) fn accept_space_invite(
        &self,
        space_id: &str,
        invite_package: Option<&Value>,
    ) -> Result<Value, CommandError> {
        let (chain, remote_folders) = if let Some(pkg) = invite_package {
            let chain_vals = pkg
                .get("chain")
                .and_then(Value::as_array)
                .ok_or_else(|| CommandError::invalid_params("invite_package.chain missing"))?;
            let folder_vals = pkg
                .get("folders")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            (
                parse_chain_values(chain_vals)?,
                parse_folder_values(folder_vals)?,
            )
        } else {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let pending = state
                .pending_space_invites
                .remove(space_id)
                .ok_or_else(|| {
                    CommandError::not_found(format!("no pending space invite for {space_id}"))
                })?;
            (pending.chain, pending.folders)
        };

        let identity = self.local_identity();
        let revs = self.all_known_revocations();
        let verified = verify_space_chain(&chain, &revs).map_err(|e| {
            CommandError::permission_denied(format!("invalid space invite chain: {e}"))
        })?;
        if verified.space_id != space_id {
            return Err(CommandError::invalid_params(
                "space_id does not match chain",
            ));
        }
        if !verified.is_member(&identity.person) {
            return Err(CommandError::permission_denied(
                "local person is not a member in the invited space chain",
            ));
        }

        // 受邀方本机默认按 `on_demand` 按需挂载，避免手机/轻薄本瞬间塞满磁盘（#12）。
        let local_folders: Vec<SharedFolderRecord> = remote_folders
            .into_iter()
            .map(|mut f| {
                f.local_path = None;
                f.sync_mode = FolderSyncMode::OnDemand;
                f.camera_upload_dir = None;
                f
            })
            .collect();
        let now = now_secs();
        let rec = SpaceRecord {
            space_id: verified.space_id.clone(),
            chain,
            folders: local_folders,
            left: false,
            updated_at: now,
        };
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .save_space(&rec)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        self.events.publish(
            "space.changed",
            json!({ "space_id": verified.space_id, "epoch": verified.latest_epoch, "joined": true }),
        );
        Ok(self.space_summary_json(&rec, &verified))
    }

    /// `spaces.member.role`：由当前所有者修改成员角色（支持移交所有权给其他成员）。
    pub(crate) fn set_space_member_role(
        &self,
        space_id: &str,
        member_query: &str,
        role_str: &str,
    ) -> Result<Value, CommandError> {
        let new_role = SpaceRole::parse(role_str)
            .ok_or_else(|| CommandError::invalid_params("role must be owner, editor, or viewer"))?;
        let target_person = self.resolve_person_query(member_query, false)?;
        let mut space = self.load_space_or_err(space_id)?;
        let prev = space
            .chain
            .last()
            .ok_or_else(|| CommandError::internal("space chain empty"))?
            .clone();
        if !prev.members.iter().any(|m| m.person == target_person) {
            return Err(CommandError::not_found(
                "target person is not in this space",
            ));
        }

        let mut next_members = prev.members.clone();
        let next_owner = if new_role == SpaceRole::Owner {
            for m in &mut next_members {
                if m.person == target_person {
                    m.role = SpaceRole::Owner;
                } else if m.role == SpaceRole::Owner {
                    m.role = SpaceRole::Editor;
                }
            }
            target_person
        } else {
            if target_person == prev.owner {
                return Err(CommandError::invalid_params(
                    "不能直接降级唯一所有者；请先将所有权移交给另一位成员",
                ));
            }
            for m in &mut next_members {
                if m.person == target_person {
                    m.role = new_role;
                }
            }
            prev.owner
        };

        let now = now_secs();
        let next_ep =
            self.sign_space_next(&prev, &prev.space_name, next_owner, next_members, now)?;
        space.chain.push(next_ep);
        space.updated_at = now;
        let verified = self.verify_space_record(&space)?;
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .save_space(&space)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        self.events.publish(
            "space.changed",
            json!({ "space_id": space_id, "epoch": verified.latest_epoch }),
        );
        Ok(self.space_summary_json(&space, &verified))
    }

    /// `spaces.member.remove`：由当前所有者移除成员（移除后立即停止向其同步；已同步副本不可收回）。
    pub(crate) fn remove_space_member(
        &self,
        space_id: &str,
        member_query: &str,
    ) -> Result<Value, CommandError> {
        let target_person = self.resolve_person_query(member_query, false)?;
        let mut space = self.load_space_or_err(space_id)?;
        let prev = space
            .chain
            .last()
            .ok_or_else(|| CommandError::internal("space chain empty"))?
            .clone();
        if target_person == prev.owner {
            return Err(CommandError::invalid_params(
                "不能移除空间所有者；如需离开请先移交所有权再使用 spaces.leave",
            ));
        }
        let before = prev.members.len();
        let next_members: Vec<SpaceMember> = prev
            .members
            .iter()
            .filter(|m| m.person != target_person)
            .cloned()
            .collect();
        if next_members.len() == before {
            return Err(CommandError::not_found(
                "target person is not in this space",
            ));
        }
        let now = now_secs();
        let next_ep =
            self.sign_space_next(&prev, &prev.space_name, prev.owner, next_members, now)?;
        space.chain.push(next_ep);
        space.updated_at = now;
        let verified = self.verify_space_record(&space)?;
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .save_space(&space)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        self.refresh_relay_limits();
        self.events.publish(
            "space.changed",
            json!({
                "space_id": space_id,
                "epoch": verified.latest_epoch,
                "removed_person": target_person.to_hex(),
            }),
        );
        Ok(json!({
            "space": self.space_summary_json(&space, &verified),
            "note": "已停止向该成员同步后续更新（其设备上已下载的旧副本无法收回）",
        }))
    }

    /// `spaces.leave`：主动退出空间。
    pub(crate) fn leave_space(&self, space_id: &str) -> Result<Value, CommandError> {
        let mut space = self.load_space_or_err(space_id)?;
        let verified = self.verify_space_record(&space)?;
        let identity = self.local_identity();
        if verified.owner == identity.person && verified.members.len() > 1 {
            return Err(CommandError::invalid_params(
                "你是当前空间唯一所有者且仍有其他成员，请先移交所有权或移除其他成员后再退出",
            ));
        }
        space.left = true;
        space.updated_at = now_secs();
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .save_space(&space)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        self.events.publish(
            "space.changed",
            json!({ "space_id": space_id, "left": true }),
        );
        Ok(json!({ "space_id": space_id, "left": true }))
    }

    /// `folders.create`：在空间中新建共享文件夹，或调整已有共享文件夹在本机的副本模式/目录（支持经 `devices.run` 远程配置 NAS 为 `full`）。
    pub(crate) fn create_or_configure_folder(
        &self,
        space_id: &str,
        name: &str,
        folder_id_opt: Option<&str>,
        sync_mode_str: Option<&str>,
        local_path_opt: Option<&str>,
    ) -> Result<Value, CommandError> {
        let sync_mode = match sync_mode_str {
            Some(s) => FolderSyncMode::parse(s).ok_or_else(|| {
                CommandError::invalid_params("sync_mode must be full or on_demand")
            })?,
            None => FolderSyncMode::Full,
        };
        let mut space = self.load_space_or_err(space_id)?;
        if space.left {
            return Err(CommandError::permission_denied("already left this space"));
        }
        let verified = self.verify_space_record(&space)?;
        let identity = self.local_identity();
        let my_role = verified
            .role_of(&identity.person)
            .ok_or_else(|| CommandError::permission_denied("not a member of this space"))?;

        let existing_pos = space.folders.iter().position(|f| {
            folder_id_opt.is_some_and(|fid| f.folder_id == fid) || f.name == name.trim()
        });

        let folder = if let Some(idx) = existing_pos {
            // 调整已有共享文件夹在本机的同步模式（所有成员含只读均可调整自己的本地副本模式）。
            if let Some(f) = space.folders.get_mut(idx) {
                f.sync_mode = sync_mode;
                if let Some(p) = local_path_opt {
                    f.local_path = Some(p.to_string());
                }
                f.clone()
            } else {
                return Err(CommandError::internal("folder index out of bounds"));
            }
        } else {
            // 新建共享文件夹需要写权限（Owner 或 Editor）。
            if !my_role.can_write() {
                return Err(CommandError::permission_denied(
                    "只读成员无权在空间内创建新的共享文件夹",
                ));
            }
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(CommandError::invalid_params(
                    "folder name must not be empty",
                ));
            }
            let fid = match folder_id_opt {
                Some(id) if !id.trim().is_empty() => id.trim().to_string(),
                _ => random_id("fld_")?,
            };
            let created = SharedFolderRecord {
                folder_id: fid,
                space_id: space_id.to_string(),
                name: trimmed.to_string(),
                local_path: local_path_opt.map(str::to_string),
                sync_mode,
                camera_upload_dir: None,
                created_at: now_secs(),
            };
            space.folders.push(created.clone());
            created
        };

        let dir = resolve_folder_dir(self.save_dir_path(), &folder);
        fs::create_dir_all(&dir).map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;

        space.updated_at = now_secs();
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .save_space(&space)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }

        // 首次扫描目录生成索引。
        let scan_info = self.scan_and_persist_folder(&space, &verified, &folder)?;
        self.events.publish(
            "folder.changed",
            json!({
                "space_id": space_id,
                "folder_id": folder.folder_id,
                "name": folder.name,
                "sync_mode": folder.sync_mode.as_str(),
            }),
        );
        Ok(json!({
            "space_id": space_id,
            "folder_id": folder.folder_id,
            "name": folder.name,
            "sync_mode": folder.sync_mode.as_str(),
            "local_path": dir.to_string_lossy(),
            "indexed_updates": scan_info.updated_entries.len(),
            "read_only_local_changes": scan_info.read_only_local_changes,
        }))
    }

    /// `folders.list`：列出本机全部或指定空间的共享文件夹摘要。
    pub(crate) fn list_folders_json(
        &self,
        space_id_opt: Option<&str>,
    ) -> Result<Value, CommandError> {
        let spaces = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .list_spaces()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        };
        let mut out = Vec::new();
        for sp in spaces {
            if sp.left {
                continue;
            }
            if let Some(filter) = space_id_opt
                && sp.space_id != filter
            {
                continue;
            }
            let space_name = sp
                .chain
                .last()
                .map(|e| e.space_name.clone())
                .unwrap_or_else(|| sp.space_id.clone());
            for f in &sp.folders {
                let entries = {
                    let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                    store
                        .list_folder_index(&sp.space_id, &f.folder_id, None, None)
                        .unwrap_or_default()
                };
                let active_count = entries.iter().filter(|e| !e.deleted).count();
                let trash_count = list_trash(self.data_dir_path(), &sp.space_id, &f.folder_id)
                    .map(|t| t.len())
                    .unwrap_or(0);
                out.push(json!({
                    "space_id": sp.space_id,
                    "space_name": space_name,
                    "folder_id": f.folder_id,
                    "name": f.name,
                    "sync_mode": f.sync_mode.as_str(),
                    "local_path": resolve_folder_dir(self.save_dir_path(), f).to_string_lossy(),
                    "camera_upload_dir": f.camera_upload_dir,
                    "file_count": active_count,
                    "trash_count": trash_count,
                }));
            }
        }
        Ok(json!({ "folders": out }))
    }

    /// `folders.browse`：浏览共享文件夹元数据索引与回收站（即使 `on_demand` 未下载文件也能浏览）。
    pub(crate) fn browse_folder_json(
        &self,
        space_id: &str,
        folder_id: &str,
        prefix: Option<&str>,
        include_deleted: bool,
    ) -> Result<Value, CommandError> {
        let space = self.load_space_or_err(space_id)?;
        let folder = space
            .folders
            .iter()
            .find(|f| f.folder_id == folder_id || f.name == folder_id)
            .ok_or_else(|| CommandError::not_found(format!("folder not found: {folder_id}")))?;
        let local_dir = resolve_folder_dir(self.save_dir_path(), folder);
        let raw_entries = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .list_folder_index(space_id, &folder.folder_id, prefix, None)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        };
        let entries: Vec<Value> = raw_entries
            .into_iter()
            .filter(|e| include_deleted || !e.deleted)
            .map(|e| {
                let local_present = !e.deleted && local_dir.join(&e.rel_path).is_file();
                json!({
                    "rel_path": e.rel_path,
                    "size": e.size,
                    "modified_at": e.modified_at,
                    "blake3": e.blake3_hex,
                    "version": e.version,
                    "author_person": e.author_person_hex,
                    "author_name": e.author_name,
                    "deleted": e.deleted,
                    "local_present": local_present,
                    "holders": e.holders,
                })
            })
            .collect();
        let trash: Vec<Value> = list_trash(self.data_dir_path(), space_id, &folder.folder_id)
            .unwrap_or_default()
            .into_iter()
            .map(|t| {
                json!({
                    "rel_path": t.original_rel_path,
                    "trash_path": t.trash_path.to_string_lossy(),
                    "deleted_at": t.deleted_at,
                    "expires_at": t.expires_at,
                    "size": t.size,
                })
            })
            .collect();
        Ok(json!({
            "space_id": space_id,
            "folder_id": folder.folder_id,
            "name": folder.name,
            "sync_mode": folder.sync_mode.as_str(),
            "local_path": local_dir.to_string_lossy(),
            "entries": entries,
            "trash": trash,
        }))
    }

    /// `folders.camera_upload.set`：配置相册自动上传源目录并立即执行一次增量导入与索引更新。
    pub(crate) fn set_camera_upload(
        self: &Arc<Self>,
        space_id: &str,
        folder_id: &str,
        enabled: bool,
        source_dir: Option<&str>,
    ) -> Result<Value, CommandError> {
        let mut space = self.load_space_or_err(space_id)?;
        let verified = self.verify_space_record(&space)?;
        let identity = self.local_identity();
        if !verified.can_write(&identity.person) {
            return Err(CommandError::permission_denied(
                "只读成员无权开启相册上传到此共享文件夹",
            ));
        }
        let idx = space
            .folders
            .iter()
            .position(|f| f.folder_id == folder_id || f.name == folder_id)
            .ok_or_else(|| CommandError::not_found(format!("folder not found: {folder_id}")))?;
        let folder = if let Some(f) = space.folders.get_mut(idx) {
            if enabled {
                let dir = source_dir
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        CommandError::invalid_params("source_dir is required when enabled = true")
                    })?;
                f.camera_upload_dir = Some(dir.to_string());
            } else {
                f.camera_upload_dir = None;
            }
            f.clone()
        } else {
            return Err(CommandError::internal("folder index out of bounds"));
        };

        space.updated_at = now_secs();
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .save_space(&space)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }

        let mut uploaded_paths = Vec::new();
        let mut skipped_existing = 0usize;
        let mut failed_files: Vec<CameraUploadFailure> = Vec::new();
        let mut source_dir_missing = false;
        let mut source_dir_error: Option<String> = None;
        if let Some(cam_dir) = &folder.camera_upload_dir {
            let folder_dir = resolve_folder_dir(self.save_dir_path(), &folder);
            fs::create_dir_all(&folder_dir)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            let device_sub = self.config().me.device_name;
            let res = ingest_camera_uploads(Path::new(cam_dir), &folder_dir, &device_sub)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            uploaded_paths = res.copied_rel_paths;
            skipped_existing = res.skipped_existing;
            failed_files = res.failed_files;
            source_dir_missing = res.source_dir_missing;
            source_dir_error = res.source_dir_error;
            let _ = self.scan_and_persist_folder(&space, &verified, &folder)?;
        }

        // 顺手触发一次向在线设备/常开 NAS 同步，并如实带回分层送达状态（绝不把本机导入等同于远端确认）。
        let sync_res = if enabled {
            self.sync_space(space_id, Some(&folder.folder_id), None, None, &[])
                .ok()
        } else {
            None
        };
        let synced_peers = sync_res
            .as_ref()
            .and_then(|v| v.get("synced_peers").and_then(Value::as_u64))
            .unwrap_or(0);
        let delivery_status = sync_res
            .as_ref()
            .and_then(|v| v.get("delivery_status").and_then(Value::as_str))
            .unwrap_or(if enabled { "waiting_peer" } else { "idle" });

        let failed_files_json: Vec<Value> = failed_files
            .iter()
            .map(|f| {
                json!({
                    "path": f.path,
                    "code": f.code,
                    "message": f.message,
                })
            })
            .collect();
        Ok(json!({
            "space_id": space_id,
            "folder_id": folder.folder_id,
            "enabled": enabled,
            "camera_upload_dir": folder.camera_upload_dir,
            "ingested_files": uploaded_paths,
            "skipped_existing": skipped_existing,
            "failed_files": failed_files_json,
            "source_dir_missing": source_dir_missing,
            "source_dir_error": source_dir_error,
            "synced_peers": synced_peers,
            "delivery_status": delivery_status,
        }))
    }

    /// `folders.sync`：扫描本机变更（含相册上传），并与空间内所有在线设备（含常开 NAS 与其他成员）
    /// 按字节分页双向同步索引与文件，明确区分「调用完成 / 本地导入 / 等待目标 / 部分完成 / 被拒 / 已在目标校验确认」（P1-03 / P1-04）。
    pub(crate) fn sync_space(
        self: &Arc<Self>,
        space_id: &str,
        folder_id_opt: Option<&str>,
        explicit_peer_device: Option<&str>,
        explicit_peer_addr: Option<&str>,
        required_peers_raw: &[String],
    ) -> Result<Value, CommandError> {
        let space = self.load_space_or_err(space_id)?;
        if space.left {
            return Err(CommandError::permission_denied("already left this space"));
        }
        let verified = self.verify_space_record(&space)?;
        let identity = self.local_identity();
        if !verified.is_member(&identity.person) {
            return Err(CommandError::permission_denied(
                "not a member of this space",
            ));
        }

        // 1. 先执行本地相册导入（若已开启）与目录扫描；保留全部导入与失败明细，绝不吞错。
        let mut read_only_warnings = Vec::new();
        let mut camera_imported_files = Vec::new();
        let mut camera_skipped_existing = 0usize;
        let mut camera_failed_files: Vec<CameraUploadFailure> = Vec::new();
        let mut camera_dir_missing = false;
        let mut camera_dir_errors: Vec<String> = Vec::new();
        let mut synced_folder_ids = BTreeSet::new();

        for f in &space.folders {
            if let Some(fid) = folder_id_opt
                && f.folder_id != fid
                && f.name != fid
            {
                continue;
            }
            synced_folder_ids.insert(f.folder_id.clone());
            if let Some(cam_dir) = &f.camera_upload_dir
                && verified.can_write(&identity.person)
            {
                let folder_dir = resolve_folder_dir(self.save_dir_path(), f);
                if let Err(err) = fs::create_dir_all(&folder_dir) {
                    camera_dir_errors.push(format!("create folder dir: {err}"));
                } else {
                    match ingest_camera_uploads(
                        Path::new(cam_dir),
                        &folder_dir,
                        &self.config().me.device_name,
                    ) {
                        Ok(cam_res) => {
                            camera_imported_files.extend(cam_res.copied_rel_paths);
                            camera_skipped_existing =
                                camera_skipped_existing.saturating_add(cam_res.skipped_existing);
                            camera_failed_files.extend(cam_res.failed_files);
                            if cam_res.source_dir_missing {
                                camera_dir_missing = true;
                            }
                            if let Some(err_msg) = cam_res.source_dir_error {
                                camera_dir_errors.push(err_msg);
                            }
                        }
                        Err(err) => {
                            camera_dir_errors.push(err.to_string());
                        }
                    }
                }
            }
            let scan = self.scan_and_persist_folder(&space, &verified, f)?;
            read_only_warnings.extend(scan.read_only_local_changes);
        }

        // 解析调用方显式要求的必需确认目标（例如家里常开 NAS 的指纹或完整公钥 hex）。
        let required_peer_keys = self.resolve_required_peer_keys(required_peers_raw)?;

        // 2. 组装待同步对端设备列表（显式指定 + 必需目标 + 我的其他设备 + 所有空间成员已知在线设备）。
        let mut targets: BTreeMap<PublicKey, Vec<DirectCandidate>> = BTreeMap::new();
        if let Some(dev_hex) = explicit_peer_device {
            let pk = PublicKey::from_hex(dev_hex)
                .map_err(|_| CommandError::invalid_params("invalid peer_device hex"))?;
            let mut cands = Vec::new();
            if let Some(addr_s) = explicit_peer_addr {
                let addr: SocketAddr = addr_s
                    .parse()
                    .map_err(|_| CommandError::invalid_params("invalid peer_addr"))?;
                cands.push(DirectCandidate {
                    addr,
                    tier: ConnectionTier::Lan,
                });
            }
            targets.insert(pk, cands);
        } else {
            for m in &verified.members {
                for (dev_pk, cands) in self.candidate_devices_for_person(m.person) {
                    if dev_pk == identity.device {
                        continue;
                    }
                    let entry = targets.entry(dev_pk).or_default();
                    for c in cands {
                        if !entry.iter().any(|x| x.addr == c.addr) {
                            entry.push(c);
                        }
                    }
                }
            }
            for req_pk in &required_peer_keys {
                if *req_pk != identity.device && !targets.contains_key(req_pk) {
                    let direct = self.direct_candidates_for_device(*req_pk);
                    targets.insert(*req_pk, direct);
                }
            }
        }

        // 3. 逐台设备执行分页/兼容 `SpaceIndex` 交换 + 文件按需/完整拉取 + 冲突副本落盘 + 回收站处理。
        let mut synced_peers = 0u64;
        let mut fetched_files = Vec::new();
        let mut conflict_copies = Vec::new();
        let mut trashed_files = Vec::new();
        let mut rejected_peers = Vec::new();
        let mut unreachable_peers = Vec::new();
        let mut peer_results = Vec::new();

        let this = Arc::clone(self);
        let space_id_owned = space_id.to_string();
        let (s_peers, f_files, c_copies, t_files, r_peers, u_peers, p_results) =
            self.runtime.block_on(async move {
                let mut synced = 0u64;
                let mut fetched = Vec::new();
                let mut conflicts = Vec::new();
                let mut trashed = Vec::new();
                let mut rejected = Vec::new();
                let mut unreachable = Vec::new();
                let mut results = Vec::new();

                for (dev_pk, direct) in targets {
                    let dev_hex = dev_pk.to_hex();
                    let dev_fp = dev_pk.fingerprint().short_hex();
                    let conn = match this.dial_peer_via_ladder(dev_pk, direct, None, None).await {
                        Ok(c) => c,
                        Err(err) if err.code == ErrorCode::PermissionDenied => {
                            rejected.push(json!({
                                "device": dev_hex,
                                "device_fingerprint": dev_fp,
                                "code": err.code,
                                "message": err.message,
                            }));
                            results.push(json!({
                                "device": dev_hex,
                                "device_fingerprint": dev_fp,
                                "status": "rejected",
                                "error_code": err.code,
                                "error_message": err.message,
                                "pages_sent": 0,
                                "pages_received": 0,
                                "resumed_from_checkpoint": false,
                            }));
                            continue;
                        }
                        Err(err) => {
                            unreachable.push(json!({
                                "device": dev_hex,
                                "device_fingerprint": dev_fp,
                                "code": err.code,
                                "message": err.message,
                            }));
                            results.push(json!({
                                "device": dev_hex,
                                "device_fingerprint": dev_fp,
                                "status": "unreachable",
                                "error_code": err.code,
                                "error_message": err.message,
                                "pages_sent": 0,
                                "pages_received": 0,
                                "resumed_from_checkpoint": false,
                            }));
                            continue;
                        }
                    };
                    match this
                        .exchange_space_index_on_conn(&conn.peer, &space_id_owned)
                        .await
                    {
                        Ok(stats) => {
                            synced += 1;
                            fetched.extend(stats.fetched);
                            conflicts.extend(stats.conflicts);
                            trashed.extend(stats.trashed);
                            results.push(json!({
                                "device": dev_hex,
                                "device_fingerprint": dev_fp,
                                "status": "synced",
                                "pages_sent": stats.pages_sent,
                                "pages_received": stats.pages_received,
                                "resumed_from_checkpoint": stats.resumed_from_checkpoint,
                            }));
                        }
                        Err(err) if err.code == ErrorCode::Unreachable => {
                            unreachable.push(json!({
                                "device": dev_hex,
                                "device_fingerprint": dev_fp,
                                "code": err.code,
                                "message": err.message,
                            }));
                            results.push(json!({
                                "device": dev_hex,
                                "device_fingerprint": dev_fp,
                                "status": "unreachable",
                                "error_code": err.code,
                                "error_message": err.message,
                                "pages_sent": 0,
                                "pages_received": 0,
                                "resumed_from_checkpoint": false,
                            }));
                        }
                        Err(err) => {
                            rejected.push(json!({
                                "device": dev_hex,
                                "device_fingerprint": dev_fp,
                                "code": err.code,
                                "message": err.message,
                            }));
                            results.push(json!({
                                "device": dev_hex,
                                "device_fingerprint": dev_fp,
                                "status": "rejected",
                                "error_code": err.code,
                                "error_message": err.message,
                                "pages_sent": 0,
                                "pages_received": 0,
                                "resumed_from_checkpoint": false,
                            }));
                        }
                    }
                    conn.peer.close(b"done");
                    drop(conn.bridge);
                    drop(conn.tcp_guard);
                }
                (
                    synced,
                    fetched,
                    conflicts,
                    trashed,
                    rejected,
                    unreachable,
                    results,
                )
            });
        synced_peers += s_peers;
        fetched_files.extend(f_files);
        conflict_copies.extend(c_copies);
        trashed_files.extend(t_files);
        rejected_peers.extend(r_peers);
        unreachable_peers.extend(u_peers);
        peer_results.extend(p_results);

        // 4. 基于同步后最新持久化索引的 `holders`（由对端实际校验落盘后回传）精确核算送达确认度（P1-03）。
        let refreshed_space = self.load_space_or_err(space_id).unwrap_or(space);
        let my_dev_hex = identity.device.to_hex();
        let required_hexes: Vec<String> = required_peer_keys
            .iter()
            .filter(|pk| **pk != identity.device)
            .map(PublicKey::to_hex)
            .collect();

        let mut total_local_active_files = 0usize;
        let mut confirmed_local_files = 0usize;
        let mut unconfirmed_local_files = Vec::new();
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            for f in &refreshed_space.folders {
                if !synced_folder_ids.is_empty() && !synced_folder_ids.contains(&f.folder_id) {
                    continue;
                }
                let entries = store
                    .list_folder_index(space_id, &f.folder_id, None, None)
                    .unwrap_or_default();
                for entry in entries {
                    if entry.deleted {
                        continue;
                    }
                    let held_locally = entry.holders.iter().any(|h| h == &my_dev_hex);
                    if !held_locally {
                        continue;
                    }
                    total_local_active_files = total_local_active_files.saturating_add(1);
                    let confirmed_on_targets = if !required_hexes.is_empty() {
                        required_hexes
                            .iter()
                            .all(|req_hex| entry.holders.iter().any(|h| h == req_hex))
                    } else {
                        entry.holders.iter().any(|h| h != &my_dev_hex)
                    };
                    if confirmed_on_targets {
                        confirmed_local_files = confirmed_local_files.saturating_add(1);
                    } else {
                        let missing_required: Vec<String> = required_hexes
                            .iter()
                            .filter(|req_hex| !entry.holders.iter().any(|h| h == *req_hex))
                            .cloned()
                            .collect();
                        unconfirmed_local_files.push(json!({
                            "folder_id": entry.folder_id,
                            "rel_path": entry.rel_path,
                            "size": entry.size,
                            "blake3": entry.blake3_hex,
                            "holders": entry.holders,
                            "missing_required_peers": missing_required,
                        }));
                    }
                }
            }
        }

        let has_camera_errors = !camera_failed_files.is_empty() || !camera_dir_errors.is_empty();
        let has_rejected = !rejected_peers.is_empty() || !read_only_warnings.is_empty();
        let has_unconfirmed = !unconfirmed_local_files.is_empty();
        let has_unreachable = !unreachable_peers.is_empty();

        // 计算清晰无歧义的分层送达状态：idle | waiting_peer | partial | rejected | confirmed。
        let delivery_status = if has_rejected {
            if synced_peers == 0 || (confirmed_local_files == 0 && fetched_files.is_empty()) {
                "rejected"
            } else {
                "partial"
            }
        } else if has_unconfirmed {
            if synced_peers == 0 && confirmed_local_files == 0 {
                "waiting_peer"
            } else {
                "partial"
            }
        } else if has_camera_errors {
            "partial"
        } else if total_local_active_files == 0 && fetched_files.is_empty() {
            if has_unreachable {
                "waiting_peer"
            } else {
                "idle"
            }
        } else if required_hexes.is_empty() && has_unreachable {
            "partial"
        } else {
            "confirmed"
        };

        let last_error = if let Some(rej) = rejected_peers.first() {
            rej.get("message")
                .and_then(Value::as_str)
                .map(str::to_string)
        } else if !read_only_warnings.is_empty() {
            Some("你是此空间的只读成员，本机修改未上传".to_string())
        } else if let Some(err) = camera_dir_errors.first() {
            Some(err.clone())
        } else if let Some(f) = camera_failed_files.first() {
            Some(format!("{}: {}", f.path, f.message))
        } else if let Some(u) = unreachable_peers.first() {
            u.get("message").and_then(Value::as_str).map(str::to_string)
        } else if delivery_status == "waiting_peer" {
            Some("等待目标设备在线确认到达".to_string())
        } else {
            None
        };

        let now = now_secs();
        let prev_status = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .list_space_sync_statuses()
                .ok()
                .and_then(|m| m.get(space_id).cloned())
        };
        let last_confirmed_at = if delivery_status == "confirmed" {
            Some(now)
        } else {
            prev_status.and_then(|p| p.last_confirmed_at)
        };
        let status_record = SpaceSyncStatusRecord {
            space_id: space_id.to_string(),
            delivery_status: delivery_status.to_string(),
            last_sync_at: now,
            last_confirmed_at,
            unconfirmed_count: unconfirmed_local_files.len(),
            camera_imported_count: camera_imported_files.len(),
            camera_failed_count: camera_failed_files.len(),
            last_error: last_error.clone(),
        };
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = store.upsert_space_sync_status(&status_record);
        }

        let read_only_notice = if !read_only_warnings.is_empty() {
            Some("你是此空间的只读成员，本机修改未上传")
        } else {
            None
        };

        let camera_failed_json: Vec<Value> = camera_failed_files
            .iter()
            .map(|f| {
                json!({
                    "path": f.path,
                    "code": f.code,
                    "message": f.message,
                })
            })
            .collect();

        Ok(json!({
            "space_id": space_id,
            "delivery_status": delivery_status,
            "confirmed_on_target": delivery_status == "confirmed",
            "last_sync_at": now,
            "last_confirmed_at": last_confirmed_at,
            "last_error": last_error,
            "synced_peers": synced_peers,
            "unreachable_peers": unreachable_peers,
            "peer_results": peer_results,
            "total_local_files": total_local_active_files,
            "confirmed_local_files": confirmed_local_files,
            "unconfirmed_local_files": unconfirmed_local_files,
            "camera_import": {
                "imported_count": camera_imported_files.len(),
                "imported_files": camera_imported_files,
                "skipped_existing": camera_skipped_existing,
                "failed_count": camera_failed_files.len(),
                "failed_files": camera_failed_json,
                "source_dir_missing": camera_dir_missing,
                "source_dir_errors": camera_dir_errors,
            },
            "fetched_files": fetched_files,
            "conflict_copies": conflict_copies,
            "trashed_files": trashed_files,
            "read_only_local_changes": read_only_warnings,
            "read_only_notice": read_only_notice,
            "rejected_peers": rejected_peers,
        }))
    }

    fn resolve_required_peer_keys(
        &self,
        queries: &[String],
    ) -> Result<Vec<PublicKey>, CommandError> {
        let mut out = Vec::new();
        for raw in queries {
            let q = raw.trim();
            if q.is_empty() {
                continue;
            }
            if let Ok(pk) = PublicKey::from_hex(q) {
                if !out.contains(&pk) {
                    out.push(pk);
                }
                continue;
            }
            let normalized = q.strip_prefix("my:").unwrap_or(q);
            let mut matched = None;
            {
                let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                for dev in state.my_devices.values() {
                    if (dev.device_fingerprint == normalized
                        || dev.device_hex == normalized
                        || dev.name == normalized)
                        && let Ok(pk) = PublicKey::from_hex(&dev.device_hex)
                    {
                        matched = Some(pk);
                        break;
                    }
                }
                if matched.is_none() {
                    for list in state.known_member_devices.values() {
                        for (pk, _) in list {
                            if pk.fingerprint().short_hex() == normalized
                                || pk.to_hex() == normalized
                            {
                                matched = Some(*pk);
                                break;
                            }
                        }
                        if matched.is_some() {
                            break;
                        }
                    }
                }
            }
            let Some(pk) = matched else {
                return Err(CommandError::not_found(format!(
                    "required_peers target `{q}` not found"
                )));
            };
            if !out.contains(&pk) {
                out.push(pk);
            }
        }
        Ok(out)
    }

    /// `folders.fetch`：从持有完整副本的在线设备（如家里常开 NAS）按需取回单个文件到本地。
    pub(crate) fn fetch_folder_file(
        self: &Arc<Self>,
        space_id: &str,
        folder_id: &str,
        rel_path: &str,
        preferred_device: Option<&str>,
    ) -> Result<Value, CommandError> {
        validate_relative_path(rel_path)
            .map_err(|e| CommandError::invalid_params(format!("invalid rel_path: {e}")))?;
        let space = self.load_space_or_err(space_id)?;
        if space.left {
            return Err(CommandError::permission_denied("already left this space"));
        }
        let verified = self.verify_space_record(&space)?;
        let identity = self.local_identity();
        if !verified.is_member(&identity.person) {
            return Err(CommandError::permission_denied(
                "not a member of this space",
            ));
        }
        let folder = space
            .folders
            .iter()
            .find(|f| f.folder_id == folder_id || f.name == folder_id)
            .ok_or_else(|| CommandError::not_found(format!("folder not found: {folder_id}")))?
            .clone();

        let entry = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .get_folder_index_entry(space_id, &folder.folder_id, rel_path)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
                .ok_or_else(|| CommandError::not_found(format!("file not in index: {rel_path}")))?
        };
        if entry.deleted {
            return Err(CommandError::not_found(
                "file has been deleted in shared folder",
            ));
        }

        // 优先联系索引里声明的 `holders`（如常开 NAS），其次尝试空间内其他已知设备。
        let mut candidate_keys: Vec<PublicKey> = Vec::new();
        if let Some(pref) = preferred_device
            && let Ok(pk) = PublicKey::from_hex(pref)
        {
            candidate_keys.push(pk);
        }
        for h in &entry.holders {
            if let Ok(pk) = PublicKey::from_hex(h)
                && pk != identity.device
                && !candidate_keys.contains(&pk)
            {
                candidate_keys.push(pk);
            }
        }
        for m in &verified.members {
            for (pk, _) in self.candidate_devices_for_person(m.person) {
                if pk != identity.device && !candidate_keys.contains(&pk) {
                    candidate_keys.push(pk);
                }
            }
        }
        if candidate_keys.is_empty() {
            return Err(CommandError::new(
                ErrorCode::Unreachable,
                "没有找到持有该文件的在线设备，请确认常开设备或对方在线",
            ));
        }

        let dest_path = resolve_folder_dir(self.save_dir_path(), &folder).join(rel_path);
        let req = SpaceFetch {
            space_id: space_id.to_string(),
            folder_id: folder.folder_id.clone(),
            rel_path: rel_path.to_string(),
            expected_blake3: Some(entry.blake3_hex.clone()),
        };

        let this = Arc::clone(self);
        let dest_clone = dest_path.clone();
        let fetched = self.runtime.block_on(async move {
            for dev_pk in candidate_keys {
                let direct = this.direct_candidates_for_device(dev_pk);
                let Ok(conn) = this.dial_peer_via_ladder(dev_pk, direct, None, None).await else {
                    continue;
                };
                let res =
                    fetch_space_file_over_connection(&conn.peer, req.clone(), &dest_clone).await;
                conn.peer.close(b"done");
                drop(conn.bridge);
                drop(conn.tcp_guard);
                if let Ok((size, b3)) = res {
                    return Ok((dev_pk, size, b3));
                }
            }
            Err(CommandError::new(
                ErrorCode::Unreachable,
                "无法从任何在线持有者拉取该文件",
            ))
        })?;

        let (from_dev, size, blake3_hex) = fetched;
        // 把本机加入 `holders`。
        let mut updated = entry;
        let my_dev_hex = identity.device.to_hex();
        if !updated.holders.iter().any(|h| h == &my_dev_hex) {
            updated.holders.push(my_dev_hex);
            updated.holders.sort();
            updated.holders.dedup();
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = store.upsert_folder_index_entry(&updated);
        }

        Ok(json!({
            "space_id": space_id,
            "folder_id": folder.folder_id,
            "rel_path": rel_path,
            "local_path": dest_path.to_string_lossy(),
            "size": size,
            "blake3": blake3_hex,
            "from_device": from_dev.to_hex(),
        }))
    }

    fn scan_and_persist_folder(
        &self,
        space: &SpaceRecord,
        verified: &VerifiedSpace,
        folder: &SharedFolderRecord,
    ) -> Result<aa4c_files::ScanOutcome, CommandError> {
        let identity = self.local_identity();
        let my_role = verified
            .role_of(&identity.person)
            .ok_or_else(|| CommandError::permission_denied("not a member of this space"))?;
        let existing = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .list_folder_index(&space.space_id, &folder.folder_id, None, None)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        };
        let dir = resolve_folder_dir(self.save_dir_path(), folder);
        let author_name = self.config().me.device_name;
        let scan = scan_local_folder(
            &space.space_id,
            &folder.folder_id,
            &dir,
            folder.sync_mode,
            &existing,
            my_role,
            &identity.person.to_hex(),
            &author_name,
            &identity.device.to_hex(),
            now_secs(),
        )
        .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;

        if !scan.updated_entries.is_empty() {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .upsert_folder_index_batch(&scan.updated_entries)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }
        Ok(scan)
    }

    async fn exchange_space_index_on_conn(
        self: &Arc<Self>,
        peer: &PeerConnection,
        space_id: &str,
    ) -> Result<SyncExchangeStats, CommandError> {
        let space = self.load_space_or_err(space_id)?;
        let entries = self.collect_all_space_entries(&space)?;
        let peer_supports_paged = peer
            .shared_features()
            .iter()
            .any(|f| f == "space-sync-paged");

        // 在同一条已建好的端到端 QUIC 连接上同时受理对端反向发起的 `SpaceFetch` 流，
        // 让常开 NAS / 对端成员在 NAT 后无需反向重拨即可直接拉取本机新增文件。
        let (stop_serve_tx, mut stop_serve_rx) = tokio::sync::watch::channel(false);
        let serve_live = Arc::clone(self);
        let serve_peer = peer.clone();
        let serve_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_serve_rx.changed() => {
                        if *stop_serve_rx.borrow() {
                            break;
                        }
                    }
                    accepted = serve_peer.accept_bi() => {
                        let Ok((send, mut recv)) = accepted else {
                            break;
                        };
                        if let Ok(WireMessage::SpaceFetch(req)) = read_frame(&mut recv).await {
                            handle_inbound_space_fetch(
                                Arc::clone(&serve_live),
                                &serve_peer,
                                send,
                                recv,
                                req,
                            )
                            .await;
                        }
                    }
                }
            }
        });

        let res = if peer_supports_paged {
            self.exchange_space_index_paged(peer, &space, &entries)
                .await
        } else {
            self.exchange_space_index_legacy_single_frame(peer, &space, &entries)
                .await
        };

        let _ = stop_serve_tx.send(true);
        let _ = serve_handle.await;
        res
    }

    /// 兼容不支持 `"space-sync-paged"` 的旧客户端：仅允许单帧完整发送；超限时明确报 `Unsupported`，严禁静默截断（P1-04）。
    async fn exchange_space_index_legacy_single_frame(
        self: &Arc<Self>,
        peer: &PeerConnection,
        space: &SpaceRecord,
        entries: &[FolderIndexEntry],
    ) -> Result<SyncExchangeStats, CommandError> {
        if entries.len() > MAX_SEND_ENTRIES {
            return Err(CommandError::unsupported(format!(
                "peer does not support paged space.index sync; {} entries exceed single-frame limit ({MAX_SEND_ENTRIES})",
                entries.len()
            ))
            .with_hint("upgrade the peer device to enable byte-budgeted paged space sync"));
        }
        let outbound = WireMessage::SpaceIndex(SpaceIndex {
            space_id: space.space_id.clone(),
            chain: encode_json_vec(&space.chain)?,
            folders: encode_json_vec(&space.folders)?,
            entries: encode_json_vec(entries)?,
            is_reply: false,
            snapshot_id: None,
            page_index: 0,
            has_more: false,
            paged: false,
            cursor_folder_id: None,
            cursor_rel_path: None,
            total_entries: Some(entries.len() as u64),
        });
        if let Err(err) = encode_frame(&outbound) {
            return Err(CommandError::unsupported(format!(
                "peer does not support paged space.index sync; full snapshot exceeds 1 MiB single-frame limit ({err})"
            ))
            .with_hint("upgrade the peer device to enable byte-budgeted paged space sync"));
        }

        let (mut send, mut recv) = peer.open_bi().await.map_err(map_space_transport_err)?;
        write_frame(&mut send, &outbound)
            .await
            .map_err(map_space_transport_err)?;
        let reply = read_frame(&mut recv)
            .await
            .map_err(map_space_transport_err)?;
        finish_gracefully(&mut send, &mut recv).await;

        match reply {
            WireMessage::SpaceIndex(remote_idx) => {
                let peer_person = peer_person_of(peer)?;
                let mut stats = self
                    .apply_remote_space_index(peer, peer_person, remote_idx)
                    .await?;
                stats.pages_sent = 1;
                stats.pages_received = 1;
                Ok(stats)
            }
            WireMessage::Error(e) => Err(CommandError::new(e.code, e.message)),
            _ => Err(CommandError::internal("unexpected reply to space.index")),
        }
    }

    /// P1-04：按真实编码字节预算切页的流式 `space.index` 双向交换与断点继续。
    async fn exchange_space_index_paged(
        self: &Arc<Self>,
        peer: &PeerConnection,
        space: &SpaceRecord,
        entries: &[FolderIndexEntry],
    ) -> Result<SyncExchangeStats, CommandError> {
        let (mut send, mut recv) = peer.open_bi().await.map_err(map_space_transport_err)?;

        // 1. 发起方按字节预算逐页推送本机快照，并尊重对端回执中的持久化断点跳页续传。
        let (pages_sent, resumed_outbound) = self
            .send_paged_space_index(&mut send, &mut recv, space, entries, false)
            .await?;

        // 2. 同一条双向流上逐页接收对端回传的最新索引（此时对端已就地拉取完毕并更新 holders），
        //    先收齐全部页并优雅关闭索引流（让对端立即回到 `accept_bi()` 循环），
        //    再沿存活 QUIC 连接拉取本机缺失文件与冲突副本，彻底消除双向互等。
        let peer_person = peer_person_of(peer)?;
        let (mut stats, pending_fetches, pending_conflicts) = self
            .receive_paged_space_index_reply(peer, peer_person, &mut send, &mut recv)
            .await?;
        finish_gracefully(&mut send, &mut recv).await;

        if !pending_fetches.is_empty() || !pending_conflicts.is_empty() {
            let (fetched, conflicts) = self
                .execute_pending_space_fetches(peer, &pending_fetches, &pending_conflicts)
                .await;
            stats.fetched.extend(fetched);
            stats.conflicts.extend(conflicts);
            if !stats.fetched.is_empty() || !stats.conflicts.is_empty() {
                self.events.publish(
                    "folder.changed",
                    json!({
                        "space_id": space.space_id,
                        "fetched": stats.fetched.len(),
                        "conflicts": stats.conflicts.len(),
                        "trashed": stats.trashed.len(),
                    }),
                );
            }
        }
        stats.pages_sent = pages_sent;
        stats.resumed_from_checkpoint = stats.resumed_from_checkpoint || resumed_outbound;

        Ok(stats)
    }

    /// 将本机空间快照按真实编码字节数切页发送，每页等待对端 `SpaceIndexPageAck` 并支持从断点跳页继续。
    async fn send_paged_space_index(
        &self,
        send: &mut SendStream,
        recv: &mut RecvStream,
        space: &SpaceRecord,
        entries: &[FolderIndexEntry],
        is_reply: bool,
    ) -> Result<(u32, bool), CommandError> {
        let latest_epoch = space.chain.last().map_or(0, |e| e.epoch);
        let snapshot_id = compute_space_snapshot_id(&space.space_id, latest_epoch, entries);
        let budget = self.effective_space_page_budget();
        let chain_vals = encode_json_vec(&space.chain)?;
        let folder_vals = encode_json_vec(&space.folders)?;

        let mut cursor_idx: usize = 0;
        let mut page_index: u32 = 0;
        let mut pages_sent: u32 = 0;
        let mut resumed = false;

        loop {
            let include_header = page_index == 0;
            let (page, next_idx) = build_next_space_index_page(
                &space.space_id,
                if include_header { &chain_vals } else { &[] },
                if include_header { &folder_vals } else { &[] },
                entries,
                cursor_idx,
                page_index,
                &snapshot_id,
                is_reply,
                budget,
            )?;
            let page_has_more = page.has_more;

            write_frame(send, &WireMessage::SpaceIndex(page))
                .await
                .map_err(map_space_transport_err)?;
            pages_sent = pages_sent.saturating_add(1);

            let ack_msg = read_frame(recv).await.map_err(map_space_transport_err)?;
            let ack = match ack_msg {
                WireMessage::SpaceIndexPageAck(a) => a,
                WireMessage::Error(e) => return Err(CommandError::new(e.code, e.message)),
                _ => {
                    return Err(CommandError::internal(
                        "unexpected reply to paged space.index",
                    ));
                }
            };
            if !ack.accepted {
                return Err(CommandError::permission_denied(
                    ack.reason
                        .unwrap_or_else(|| "peer rejected space.index page".to_string()),
                ));
            }

            let mut target_next_idx = next_idx;
            if let (Some(rf), Some(rp)) = (
                ack.resume_after_folder_id.as_deref(),
                ack.resume_after_rel_path.as_deref(),
            ) {
                let resume_idx = entries
                    .partition_point(|e| (e.folder_id.as_str(), e.rel_path.as_str()) <= (rf, rp));
                if resume_idx > target_next_idx {
                    target_next_idx = resume_idx;
                    resumed = true;
                }
            }

            if !page_has_more {
                break;
            }
            cursor_idx = target_next_idx;
            page_index = page_index.saturating_add(1);
            // 若对端断点已覆盖完余下全部条目，补发一页空尾帧 (`has_more = false`) 告知对端本轮结束。
            if cursor_idx >= entries.len() {
                let eof_page = SpaceIndex {
                    space_id: space.space_id.clone(),
                    chain: Vec::new(),
                    folders: Vec::new(),
                    entries: Vec::new(),
                    is_reply,
                    snapshot_id: Some(snapshot_id.clone()),
                    page_index,
                    has_more: false,
                    paged: true,
                    cursor_folder_id: entries.last().map(|e| e.folder_id.clone()),
                    cursor_rel_path: entries.last().map(|e| e.rel_path.clone()),
                    total_entries: Some(entries.len() as u64),
                };
                write_frame(send, &WireMessage::SpaceIndex(eof_page))
                    .await
                    .map_err(map_space_transport_err)?;
                pages_sent = pages_sent.saturating_add(1);
                let tail_ack = read_frame(recv).await.map_err(map_space_transport_err)?;
                match tail_ack {
                    WireMessage::SpaceIndexPageAck(a) if a.accepted => break,
                    WireMessage::SpaceIndexPageAck(a) => {
                        return Err(CommandError::permission_denied(a.reason.unwrap_or_else(
                            || "peer rejected space.index tail page".to_string(),
                        )));
                    }
                    WireMessage::Error(e) => return Err(CommandError::new(e.code, e.message)),
                    _ => {
                        return Err(CommandError::internal(
                            "unexpected reply to paged space.index tail",
                        ));
                    }
                }
            }
        }

        Ok((pages_sent, resumed))
    }

    /// 发起方接收对端按页回传的 `SpaceIndex`，逐页落盘元数据与断点，并返回待拉取清单（在关闭索引流后执行拉取）。
    async fn receive_paged_space_index_reply(
        self: &Arc<Self>,
        peer: &PeerConnection,
        peer_person: PublicKey,
        send: &mut SendStream,
        recv: &mut RecvStream,
    ) -> Result<PagedConsumeOutcome, CommandError> {
        let first_msg = read_frame(recv).await.map_err(map_space_transport_err)?;
        let first_page = match first_msg {
            WireMessage::SpaceIndex(p) => p,
            WireMessage::Error(e) => return Err(CommandError::new(e.code, e.message)),
            _ => return Err(CommandError::internal("expected space.index reply page")),
        };
        if !first_page.paged {
            let mut stats = self
                .apply_remote_space_index(peer, peer_person, first_page)
                .await?;
            stats.pages_received = 1;
            return Ok((stats, Vec::new(), Vec::new()));
        }

        self.consume_paged_space_index_stream(peer, peer_person, first_page, send, recv, false)
            .await
    }

    /// 通用多页接收器（入站与回传共用）：首帧验链、每页立刻合并元数据并写断点；
    /// 入站端（`allow_inbound_fault_hook = true`）在发尾页 ACK 前就地拉取并更新 holders，
    /// 回传端（`false`）将待拉取清单返回给调用方在关闭索引流之后立即拉取。
    async fn consume_paged_space_index_stream(
        self: &Arc<Self>,
        peer: &PeerConnection,
        peer_person: PublicKey,
        first_page: SpaceIndex,
        send: &mut SendStream,
        recv: &mut RecvStream,
        allow_inbound_fault_hook: bool,
    ) -> Result<PagedConsumeOutcome, CommandError> {
        let space_id = first_page.space_id.clone();
        let peer_dev_hex = peer.peer_device().to_hex();
        let snapshot_id = first_page
            .snapshot_id
            .clone()
            .unwrap_or_else(|| format!("snap-{}", now_secs()));

        let (space, active_verified, remote_can_write) =
            self.validate_and_merge_space_header(peer, peer_person, &first_page)?;
        // 先扫描一次本机各文件夹最新磁盘状态，确保离线并发修改会被正确检测为冲突。
        for folder in &space.folders {
            let _ = self.scan_and_persist_folder(&space, &active_verified, folder);
        }

        let existing_cp = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .get_space_sync_checkpoint(&space_id, &peer_dev_hex)
                .ok()
                .flatten()
                .filter(|cp| !cp.completed && cp.snapshot_id == snapshot_id)
        };
        let resumed_from_checkpoint = existing_cp.is_some();
        let mut furthest_cursor: Option<(String, String)> = existing_cp
            .as_ref()
            .and_then(|cp| Some((cp.last_folder_id.clone()?, cp.last_rel_path.clone()?)));
        let mut total_applied: u64 = existing_cp.as_ref().map_or(0, |cp| cp.entries_applied);
        let mut pages_received: u32 = 0;

        let mut pending_fetches: Vec<(SharedFolderRecord, FolderIndexEntry)> = Vec::new();
        let mut pending_conflicts: Vec<(SharedFolderRecord, ConflictFetch)> = Vec::new();
        let mut stats = SyncExchangeStats {
            resumed_from_checkpoint,
            ..SyncExchangeStats::default()
        };

        let mut current_page = first_page;
        loop {
            if current_page.space_id != space_id {
                return Err(CommandError::invalid_params("space_id changed mid-stream"));
            }
            let page_index = current_page.page_index;
            let has_more = current_page.has_more;
            let remote_entries = parse_entry_values(&current_page.entries)?;
            let page_count = remote_entries.len() as u64;

            let batch = self.reconcile_space_entries_batch(
                &space,
                &remote_entries,
                remote_can_write,
                now_secs(),
            )?;
            stats.trashed.extend(batch.trashed);
            pending_fetches.extend(batch.fetches);
            pending_conflicts.extend(batch.conflicts);

            if let (Some(cf), Some(cp)) = (
                current_page.cursor_folder_id.clone(),
                current_page.cursor_rel_path.clone(),
            ) {
                let should_advance = match &furthest_cursor {
                    None => true,
                    Some((old_f, old_p)) => (&cf, &cp) > (old_f, old_p),
                };
                if should_advance {
                    furthest_cursor = Some((cf, cp));
                }
            } else if let Some(last_entry) = remote_entries.last() {
                let candidate = (last_entry.folder_id.clone(), last_entry.rel_path.clone());
                let should_advance = match &furthest_cursor {
                    None => true,
                    Some(old) => &candidate > old,
                };
                if should_advance {
                    furthest_cursor = Some(candidate);
                }
            }

            pages_received = pages_received.saturating_add(1);
            total_applied = total_applied.saturating_add(page_count);

            // 持久化当前页断点（即使马上断线，重连时也可直接从该游标之后续传）。
            {
                let cp = SpaceSyncCheckpoint {
                    space_id: space_id.clone(),
                    peer_device_hex: peer_dev_hex.clone(),
                    snapshot_id: snapshot_id.clone(),
                    last_folder_id: furthest_cursor.as_ref().map(|(f, _)| f.clone()),
                    last_rel_path: furthest_cursor.as_ref().map(|(_, p)| p.clone()),
                    pages_applied: pages_received,
                    entries_applied: total_applied,
                    completed: !has_more,
                    updated_at: now_secs(),
                };
                let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = store.save_space_sync_checkpoint(&cp);
            }

            if !has_more && allow_inbound_fault_hook {
                // 入站方（B）：A 端已有后台 serve_handle 随时响应 SpaceFetch，
                // 因此在回发尾页 ACK 之前完成拉取并更新本机 holders，随后即可在回传页中带回确认证据。
                let (fetched, conflicts) = self
                    .execute_pending_space_fetches(peer, &pending_fetches, &pending_conflicts)
                    .await;
                stats.fetched.extend(fetched);
                stats.conflicts.extend(conflicts);
                {
                    let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                    let _ = store.clear_space_sync_checkpoint(&space_id, &peer_dev_hex);
                }
            }

            let ack = SpaceIndexPageAck {
                space_id: space_id.clone(),
                snapshot_id: Some(snapshot_id.clone()),
                page_index,
                accepted: true,
                entries_applied: total_applied,
                resume_after_folder_id: if page_index == 0 {
                    furthest_cursor.as_ref().map(|(f, _)| f.clone())
                } else {
                    None
                },
                resume_after_rel_path: if page_index == 0 {
                    furthest_cursor.as_ref().map(|(_, p)| p.clone())
                } else {
                    None
                },
                reason: None,
            };
            write_frame(send, &WireMessage::SpaceIndexPageAck(ack))
                .await
                .map_err(map_space_transport_err)?;

            if !has_more {
                if !allow_inbound_fault_hook {
                    let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                    let _ = store.clear_space_sync_checkpoint(&space_id, &peer_dev_hex);
                }
                break;
            }

            // 测试断点中断钩子：落盘第 K 页断点并回执后主动中断一次，验证重连断点续传。
            if allow_inbound_fault_hook {
                let target_fail = self
                    .fail_space_sync_after_inbound_pages
                    .load(Ordering::Relaxed);
                if target_fail > 0
                    && pages_received >= target_fail
                    && self
                        .fail_space_sync_after_inbound_pages
                        .compare_exchange(target_fail, 0, Ordering::SeqCst, Ordering::Relaxed)
                        .is_ok()
                {
                    return Err(CommandError::new(
                        ErrorCode::Unreachable,
                        "simulated mid-sync interruption after checkpoint persisted",
                    ));
                }
            }

            let next_msg = read_frame(recv).await.map_err(map_space_transport_err)?;
            current_page = match next_msg {
                WireMessage::SpaceIndex(p) => p,
                WireMessage::Error(e) => return Err(CommandError::new(e.code, e.message)),
                _ => return Err(CommandError::internal("expected next space.index page")),
            };
        }

        stats.pages_received = pages_received;
        if !stats.fetched.is_empty() || !stats.conflicts.is_empty() || !stats.trashed.is_empty() {
            self.events.publish(
                "folder.changed",
                json!({
                    "space_id": space.space_id,
                    "fetched": stats.fetched.len(),
                    "conflicts": stats.conflicts.len(),
                    "trashed": stats.trashed.len(),
                }),
            );
        }
        if allow_inbound_fault_hook {
            Ok((stats, Vec::new(), Vec::new()))
        } else {
            Ok((stats, pending_fetches, pending_conflicts))
        }
    }

    fn effective_space_page_budget(&self) -> usize {
        self.space_sync_page_max_bytes
            .clamp(2 * 1024, MAX_FRAME_BYTES.saturating_sub(16 * 1024))
    }

    /// 校验首帧成员链、权限并合并文件夹定义。
    fn validate_and_merge_space_header(
        &self,
        peer: &PeerConnection,
        peer_person: PublicKey,
        remote: &SpaceIndex,
    ) -> Result<(SpaceRecord, VerifiedSpace, bool), CommandError> {
        let identity = self.local_identity();
        let remote_chain = parse_chain_values(&remote.chain)?;
        let remote_folders = parse_folder_values(&remote.folders)?;

        // 记录对端成员设备地址，方便后续反向同步或按需取回。
        self.record_member_device(
            peer_person,
            peer.peer_device(),
            peer.quic().remote_address(),
        );

        let revs = self.all_known_revocations();
        let remote_verified = verify_space_chain(&remote_chain, &revs).map_err(|e| {
            CommandError::permission_denied(format!("invalid remote space chain: {e}"))
        })?;
        if remote_verified.space_id != remote.space_id {
            return Err(CommandError::invalid_params("space_id mismatch"));
        }

        let local_opt = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .get_space(&remote.space_id)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        };

        let mut space = match local_opt {
            Some(existing) => {
                if existing.left {
                    return Err(CommandError::permission_denied(
                        "local device left this space",
                    ));
                }
                let local_verified = self.verify_space_record(&existing)?;
                let mut merged = existing;
                // 若远端成员链严格更新且合法，采纳新版成员链。
                if remote_verified.latest_epoch > local_verified.latest_epoch {
                    merged.chain = remote_chain;
                    merged.updated_at = now_secs();
                }
                merged
            }
            None => {
                // 仅当对端是「我的设备」（例如主设备同步给我的常开 NAS）时才自动建空间记录；
                // 他人邀请必须走 `space.invite` + 人确认 `spaces.invite.accept`。
                if !matches!(peer.relation(), PeerRelation::MyDevice(_)) {
                    return Err(CommandError::permission_denied(
                        "space not joined locally; must accept space invite first",
                    ));
                }
                if !remote_verified.is_member(&identity.person) {
                    return Err(CommandError::permission_denied("local person not in space"));
                }
                SpaceRecord {
                    space_id: remote.space_id.clone(),
                    chain: remote_chain,
                    folders: Vec::new(),
                    left: false,
                    updated_at: now_secs(),
                }
            }
        };

        // 用最终生效的成员链严格校验：本机与对端都必须仍在有效成员表中！
        let active_verified = self.verify_space_record(&space)?;
        if !active_verified.is_member(&identity.person) {
            return Err(CommandError::permission_denied(
                "local person removed from space",
            ));
        }
        let peer_role = active_verified.role_of(&peer_person).ok_or_else(|| {
            CommandError::permission_denied("peer is not an active member of this space")
        })?;
        let remote_can_write = peer_role.can_write();

        // 合并远端声明的新共享文件夹（只有有写权限的成员或我的设备才可传播新文件夹定义）。
        if remote_can_write || matches!(peer.relation(), PeerRelation::MyDevice(_)) {
            for rf in remote_folders {
                if !space.folders.iter().any(|f| f.folder_id == rf.folder_id) {
                    space.folders.push(SharedFolderRecord {
                        folder_id: rf.folder_id,
                        space_id: space.space_id.clone(),
                        name: rf.name,
                        local_path: None,
                        sync_mode: FolderSyncMode::OnDemand,
                        camera_upload_dir: None,
                        created_at: rf.created_at,
                    });
                }
            }
        }
        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .save_space(&space)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }

        Ok((space, active_verified, remote_can_write))
    }

    /// 对一批远端条目执行合并、冲突检测与回收站动作并落盘，返回待拉取的文件与冲突副本清单。
    fn reconcile_space_entries_batch(
        &self,
        space: &SpaceRecord,
        remote_entries: &[FolderIndexEntry],
        remote_can_write: bool,
        now: u64,
    ) -> Result<ReconcileBatchOutcome, CommandError> {
        let my_dev_hex = self.local_identity().device.to_hex();
        let mut by_folder: BTreeMap<String, Vec<FolderIndexEntry>> = BTreeMap::new();
        for entry in remote_entries {
            if entry.space_id == space.space_id {
                by_folder
                    .entry(entry.folder_id.clone())
                    .or_default()
                    .push(entry.clone());
            }
        }

        let mut trashed = Vec::new();
        let mut fetches = Vec::new();
        let mut conflicts = Vec::new();

        for folder in &space.folders {
            let Some(rem_list) = by_folder.get(&folder.folder_id) else {
                continue;
            };
            // P1-04 性能优化：只按本页出现的 rel_path 精准点查 redb，避免大目录分页同步退化为 O(N^2) 全表扫描。
            let local_entries: Vec<FolderIndexEntry> = {
                let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                rem_list
                    .iter()
                    .filter_map(|r| {
                        store
                            .get_folder_index_entry(&space.space_id, &folder.folder_id, &r.rel_path)
                            .ok()
                            .flatten()
                    })
                    .collect()
            };
            let folder_dir = resolve_folder_dir(self.save_dir_path(), folder);
            let plan = reconcile_remote_entries(
                &local_entries,
                rem_list,
                remote_can_write,
                Some(&folder_dir),
                folder.sync_mode,
                &my_dev_hex,
                self.data_dir_path(),
                now,
            )
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;

            if !plan.updated_entries.is_empty() {
                let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                store
                    .upsert_folder_index_batch(&plan.updated_entries)
                    .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            }
            trashed.extend(plan.trashed_paths);
            for item in plan.to_fetch {
                fetches.push((folder.clone(), item));
            }
            for cf in plan.conflict_fetches {
                conflicts.push((folder.clone(), cf));
            }
        }

        Ok(ReconcileBatchOutcome {
            trashed,
            fetches,
            conflicts,
        })
    }

    /// 沿已建好的端到端 QUIC 连接拉取缺失文件与冲突副本，并经 BLAKE3 校验落盘后将本机加入 `holders`。
    async fn execute_pending_space_fetches(
        &self,
        peer: &PeerConnection,
        fetches: &[(SharedFolderRecord, FolderIndexEntry)],
        conflicts: &[(SharedFolderRecord, ConflictFetch)],
    ) -> (Vec<String>, Vec<String>) {
        let my_dev_hex = self.local_identity().device.to_hex();
        let mut fetched_paths = Vec::new();
        let mut conflict_paths = Vec::new();

        for (folder, item) in fetches {
            let folder_dir = resolve_folder_dir(self.save_dir_path(), folder);
            let dest = folder_dir.join(&item.rel_path);
            let req = SpaceFetch {
                space_id: folder.space_id.clone(),
                folder_id: folder.folder_id.clone(),
                rel_path: item.rel_path.clone(),
                expected_blake3: Some(item.blake3_hex.clone()),
            };
            if fetch_space_file_over_connection(peer, req, &dest)
                .await
                .is_ok()
            {
                let mut held = item.clone();
                if !held.holders.iter().any(|h| h == &my_dev_hex) {
                    held.holders.push(my_dev_hex.clone());
                    held.holders.sort();
                    held.holders.dedup();
                }
                let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = store.upsert_folder_index_entry(&held);
                fetched_paths.push(item.rel_path.clone());
            }
        }

        for (folder, cf) in conflicts {
            let folder_dir = resolve_folder_dir(self.save_dir_path(), folder);
            let dest = folder_dir.join(&cf.conflict_rel_path);
            let req = SpaceFetch {
                space_id: folder.space_id.clone(),
                folder_id: folder.folder_id.clone(),
                rel_path: cf.remote_rel_path.clone(),
                expected_blake3: Some(cf.expected_blake3.clone()),
            };
            if fetch_space_file_over_connection(peer, req, &dest)
                .await
                .is_ok()
            {
                let mut entry = cf.remote_entry.clone();
                if !entry.holders.iter().any(|h| h == &my_dev_hex) {
                    entry.holders.push(my_dev_hex.clone());
                    entry.holders.sort();
                    entry.holders.dedup();
                }
                let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = store.upsert_folder_index_entry(&entry);
                conflict_paths.push(cf.conflict_rel_path.clone());
            }
        }

        (fetched_paths, conflict_paths)
    }

    /// 将单帧对端传来的 `SpaceIndex` 验链、合并文件夹定义、合并元数据并按本机副本模式拉取缺失文件与冲突副本。
    async fn apply_remote_space_index(
        self: &Arc<Self>,
        peer: &PeerConnection,
        peer_person: PublicKey,
        remote: SpaceIndex,
    ) -> Result<SyncExchangeStats, CommandError> {
        let remote_entries = parse_entry_values(&remote.entries)?;
        let (space, active_verified, remote_can_write) =
            self.validate_and_merge_space_header(peer, peer_person, &remote)?;
        for folder in &space.folders {
            let _ = self.scan_and_persist_folder(&space, &active_verified, folder);
        }
        let batch = self.reconcile_space_entries_batch(
            &space,
            &remote_entries,
            remote_can_write,
            now_secs(),
        )?;
        let (fetched, conflict_paths) = self
            .execute_pending_space_fetches(peer, &batch.fetches, &batch.conflicts)
            .await;

        let stats = SyncExchangeStats {
            fetched,
            conflicts: conflict_paths,
            trashed: batch.trashed,
            pages_sent: 0,
            pages_received: 1,
            resumed_from_checkpoint: false,
        };
        if !stats.fetched.is_empty() || !stats.conflicts.is_empty() || !stats.trashed.is_empty() {
            self.events.publish(
                "folder.changed",
                json!({
                    "space_id": space.space_id,
                    "fetched": stats.fetched.len(),
                    "conflicts": stats.conflicts.len(),
                    "trashed": stats.trashed.len(),
                }),
            );
        }
        Ok(stats)
    }

    fn collect_all_space_entries(
        &self,
        space: &SpaceRecord,
    ) -> Result<Vec<FolderIndexEntry>, CommandError> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let mut all = Vec::new();
        for f in &space.folders {
            let mut entries = store
                .list_folder_index(&space.space_id, &f.folder_id, None, None)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            all.append(&mut entries);
        }
        all.sort_by(|a, b| {
            a.folder_id
                .cmp(&b.folder_id)
                .then_with(|| a.rel_path.cmp(&b.rel_path))
        });
        Ok(all)
    }

    fn load_space_or_err(&self, space_id: &str) -> Result<SpaceRecord, CommandError> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        store
            .get_space(space_id)
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
            .ok_or_else(|| CommandError::not_found(format!("space not found: {space_id}")))
    }

    pub(crate) fn record_member_device(
        &self,
        person: PublicKey,
        device: PublicKey,
        addr: SocketAddr,
    ) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = state.known_member_devices.entry(person).or_default();
        if let Some(existing) = entry.iter_mut().find(|(pk, _)| *pk == device) {
            existing.1 = addr;
        } else {
            entry.push((device, addr));
        }
    }

    fn direct_candidates_for_device(&self, device: PublicKey) -> Vec<DirectCandidate> {
        let dev_hex = device.to_hex();
        let mut out = Vec::new();
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(my) = state.my_devices.get(&dev_hex)
            && let Some(addr) = my.addr
        {
            out.push(DirectCandidate {
                addr,
                tier: ConnectionTier::Lan,
            });
        }
        if let Some(nb) = state.nearby.get(&dev_hex)
            && !out.iter().any(|c| c.addr == nb.addr)
        {
            out.push(DirectCandidate {
                addr: nb.addr,
                tier: ConnectionTier::Lan,
            });
        }
        for list in state.known_member_devices.values() {
            for (pk, addr) in list {
                if *pk == device && !out.iter().any(|c| c.addr == *addr) {
                    out.push(DirectCandidate {
                        addr: *addr,
                        tier: ConnectionTier::Lan,
                    });
                }
            }
        }
        out
    }

    fn candidate_devices_for_person(
        &self,
        person: PublicKey,
    ) -> Vec<(PublicKey, Vec<DirectCandidate>)> {
        let identity = self.local_identity();
        let contact_remark = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .list_contacts()
                .ok()
                .and_then(|list| list.into_iter().find(|c| c.person == person))
                .map(|c| c.remark)
        };
        let mut map: BTreeMap<PublicKey, Vec<DirectCandidate>> = BTreeMap::new();
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);

        if person == identity.person {
            for dev in state.my_devices.values() {
                if dev.is_self || dev.revoked {
                    continue;
                }
                if let Ok(pk) = PublicKey::from_hex(&dev.device_hex) {
                    let list = map.entry(pk).or_default();
                    if let Some(addr) = dev.addr
                        && !list.iter().any(|c| c.addr == addr)
                    {
                        list.push(DirectCandidate {
                            addr,
                            tier: ConnectionTier::Lan,
                        });
                    }
                }
            }
        }

        if let Some(known) = state.known_member_devices.get(&person) {
            for (pk, addr) in known {
                let list = map.entry(*pk).or_default();
                if !list.iter().any(|c| c.addr == *addr) {
                    list.push(DirectCandidate {
                        addr: *addr,
                        tier: ConnectionTier::Lan,
                    });
                }
            }
        }

        if let Some(remark) = contact_remark {
            for nb in state.nearby.values() {
                if nb.display_name == remark
                    && nb.relation == "contact"
                    && let Ok(pk) = PublicKey::from_hex(&nb.device_hex)
                {
                    let list = map.entry(pk).or_default();
                    if !list.iter().any(|c| c.addr == nb.addr) {
                        list.push(DirectCandidate {
                            addr: nb.addr,
                            tier: ConnectionTier::Lan,
                        });
                    }
                }
            }
        }

        map.into_iter().collect()
    }

    /// 供 `relay_runtime` 汇总「允许社交中转的所有 Person」（含按人授权 + 按空间授权的所有活跃成员）。
    pub(crate) fn effective_social_allowed_persons(
        &self,
        settings: &aa4c_state::RelaySettings,
    ) -> BTreeSet<PublicKey> {
        let mut set: BTreeSet<PublicKey> =
            settings.social_allowed_persons.iter().copied().collect();
        if settings.social_allowed_spaces.is_empty() {
            return set;
        }
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let spaces = store.list_spaces().unwrap_or_default();
        drop(store);
        for sp in spaces {
            if sp.left || !settings.social_allowed_spaces.contains(&sp.space_id) {
                continue;
            }
            if let Ok(verified) = self.verify_space_record(&sp) {
                for m in verified.members {
                    set.insert(m.person);
                }
            }
        }
        set
    }
}

type PagedConsumeOutcome = (
    SyncExchangeStats,
    Vec<(SharedFolderRecord, FolderIndexEntry)>,
    Vec<(SharedFolderRecord, ConflictFetch)>,
);

struct ReconcileBatchOutcome {
    trashed: Vec<String>,
    fetches: Vec<(SharedFolderRecord, FolderIndexEntry)>,
    conflicts: Vec<(SharedFolderRecord, ConflictFetch)>,
}

#[derive(Debug, Default)]
struct SyncExchangeStats {
    fetched: Vec<String>,
    conflicts: Vec<String>,
    trashed: Vec<String>,
    pages_sent: u32,
    pages_received: u32,
    resumed_from_checkpoint: bool,
}

fn map_space_transport_err(e: aa4c_net::NetError) -> CommandError {
    let msg = e.to_string();
    if msg.contains("auth rejected")
        || matches!(
            e,
            aa4c_net::NetError::PeerRevoked | aa4c_net::NetError::StrangerRejected
        )
    {
        CommandError::permission_denied(msg)
    } else {
        CommandError::new(ErrorCode::Unreachable, msg)
    }
}

/// 根据空间 ID、成员链版本与排序后的全量条目确定性派生快照标识（P1-04）。
fn compute_space_snapshot_id(
    space_id: &str,
    latest_epoch: u64,
    sorted_entries: &[FolderIndexEntry],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(space_id.as_bytes());
    hasher.update(&latest_epoch.to_be_bytes());
    for entry in sorted_entries {
        hasher.update(entry.folder_id.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(entry.rel_path.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(entry.blake3_hex.as_bytes());
        hasher.update(&entry.version.to_be_bytes());
        hasher.update(&[u8::from(entry.deleted)]);
        for h in &entry.holders {
            hasher.update(h.as_bytes());
            hasher.update(&[0u8]);
        }
    }
    let digest = hasher.finalize().to_hex();
    let short = digest.as_str().get(..16).unwrap_or(digest.as_str());
    format!("snap-{short}")
}

/// 按真实编码后字节预算构造下一页 `SpaceIndex`，确保每帧严格不超过 1 MiB 硬顶（P1-04）。
#[allow(clippy::too_many_arguments)]
fn build_next_space_index_page(
    space_id: &str,
    chain_vals: &[Value],
    folder_vals: &[Value],
    entries: &[FolderIndexEntry],
    start_idx: usize,
    page_index: u32,
    snapshot_id: &str,
    is_reply: bool,
    page_byte_budget: usize,
) -> Result<(SpaceIndex, usize), CommandError> {
    const MAX_ENTRIES_PER_PAGE: usize = 1000;
    let hard_cap = MAX_FRAME_BYTES.saturating_sub(8 * 1024);
    let effective_budget = page_byte_budget.min(hard_cap);

    let header_overhead = serde_json::to_vec(&SpaceIndex {
        space_id: space_id.to_string(),
        chain: chain_vals.to_vec(),
        folders: folder_vals.to_vec(),
        entries: Vec::new(),
        is_reply,
        snapshot_id: Some(snapshot_id.to_string()),
        page_index,
        has_more: true,
        paged: true,
        cursor_folder_id: Some("placeholder-folder".to_string()),
        cursor_rel_path: Some("placeholder/path".to_string()),
        total_entries: Some(entries.len() as u64),
    })
    .map(|v| v.len())
    .unwrap_or(512)
    .saturating_add(128);

    let mut page_entries = Vec::new();
    let mut used_bytes = header_overhead;
    let mut idx = start_idx;
    let mut last_cursor: Option<(String, String)> = None;

    while idx < entries.len() && page_entries.len() < MAX_ENTRIES_PER_PAGE {
        let Some(entry) = entries.get(idx) else {
            break;
        };
        let val = serde_json::to_value(entry)
            .map_err(|e| CommandError::internal(format!("serialize folder entry: {e}")))?;
        let item_bytes = serde_json::to_vec(&val)
            .map(|b| b.len().saturating_add(2))
            .map_err(|e| CommandError::internal(format!("encode folder entry: {e}")))?;

        if !page_entries.is_empty() && used_bytes.saturating_add(item_bytes) > effective_budget {
            break;
        }
        used_bytes = used_bytes.saturating_add(item_bytes);
        last_cursor = Some((entry.folder_id.clone(), entry.rel_path.clone()));
        page_entries.push(val);
        idx = idx.saturating_add(1);
    }

    let has_more = idx < entries.len();
    let page = SpaceIndex {
        space_id: space_id.to_string(),
        chain: chain_vals.to_vec(),
        folders: folder_vals.to_vec(),
        entries: page_entries,
        is_reply,
        snapshot_id: Some(snapshot_id.to_string()),
        page_index,
        has_more,
        paged: true,
        cursor_folder_id: last_cursor.as_ref().map(|(f, _)| f.clone()),
        cursor_rel_path: last_cursor.as_ref().map(|(_, p)| p.clone()),
        total_entries: Some(entries.len() as u64),
    };

    // 最终帧编码硬断言：每页绝不超出 1 MiB 协议帧上限。
    encode_frame(&WireMessage::SpaceIndex(page.clone())).map_err(|e| {
        CommandError::internal(format!("paged space.index exceeded wire limit: {e}"))
    })?;
    Ok((page, idx))
}

fn peer_person_of(peer: &PeerConnection) -> Result<PublicKey, CommandError> {
    match peer.relation() {
        PeerRelation::MyDevice(v) => Ok(v.person),
        PeerRelation::Contact { verified, .. } | PeerRelation::SpaceMember { verified, .. } => {
            Ok(verified.person)
        }
        PeerRelation::Stranger { .. } => Err(CommandError::permission_denied(
            "stranger cannot access shared space",
        )),
    }
}

/// 入站处理 `space.invite`：验链后暂存待用户调用 `spaces.invite.accept` 确认，并推送 `space.invite` 事件。
pub(crate) async fn handle_inbound_space_invite(
    live: Arc<LiveRuntime>,
    peer: &PeerConnection,
    mut send: SendStream,
    mut recv: RecvStream,
    invite: SpaceInvite,
) {
    let reply = match handle_space_invite_inner(&live, peer, invite) {
        Ok(()) => WireMessage::SpaceInviteAck(SpaceInviteAck {
            accepted: true,
            reason: None,
        }),
        Err(err) => WireMessage::SpaceInviteAck(SpaceInviteAck {
            accepted: false,
            reason: Some(err.message),
        }),
    };
    let _ = write_frame(&mut send, &reply).await;
    finish_gracefully(&mut send, &mut recv).await;
}

fn handle_space_invite_inner(
    live: &LiveRuntime,
    peer: &PeerConnection,
    invite: SpaceInvite,
) -> Result<(), CommandError> {
    let inviter_person = match peer.relation() {
        PeerRelation::Contact { verified, .. } => verified.person,
        _ => {
            return Err(CommandError::permission_denied(
                "space invite must come from an existing contact",
            ));
        }
    };
    let chain = parse_chain_values(&invite.chain)?;
    let folders = parse_folder_values(&invite.folders)?;
    let revs = live.all_known_revocations();
    let verified = verify_space_chain(&chain, &revs)
        .map_err(|e| CommandError::permission_denied(format!("invalid space invite chain: {e}")))?;
    let identity = live.local_identity();
    if verified.owner != inviter_person {
        return Err(CommandError::permission_denied(
            "space invite sender is not the space owner",
        ));
    }
    if !verified.is_member(&identity.person) {
        return Err(CommandError::permission_denied(
            "local person is not included in space invite",
        ));
    }
    live.record_member_device(
        inviter_person,
        peer.peer_device(),
        peer.quic().remote_address(),
    );

    let pending = PendingSpaceInvite {
        space_id: verified.space_id.clone(),
        space_name: verified.space_name.clone(),
        inviter_person: inviter_person.to_hex(),
        inviter_name: invite.inviter_name.clone(),
        inviter_device: peer.peer_device().to_hex(),
        inviter_addr: Some(peer.quic().remote_address().to_string()),
        chain,
        folders,
        received_at: now_secs(),
    };
    {
        let mut state = live.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .pending_space_invites
            .insert(verified.space_id.clone(), pending);
    }
    live.events.publish(
        "space.invite",
        json!({
            "space_id": verified.space_id,
            "space_name": verified.space_name,
            "inviter_name": invite.inviter_name,
        }),
    );
    Ok(())
}

/// 入站处理 `space.index`：校验同空间成员身份，支持 P1-04 按字节分页与断点续传及旧客户端单帧兼容。
pub(crate) async fn handle_inbound_space_index(
    live: Arc<LiveRuntime>,
    peer: &PeerConnection,
    mut send: SendStream,
    mut recv: RecvStream,
    idx: SpaceIndex,
) {
    let space_id = idx.space_id.clone();

    if idx.paged {
        let res: Result<(), CommandError> = async {
            let peer_person = peer_person_of(peer)?;
            // 1. 逐页接收、持久化元数据与断点、收齐后拉取缺失文件并更新本机 holders。
            let _ = live
                .consume_paged_space_index_stream(
                    peer,
                    peer_person,
                    idx,
                    &mut send,
                    &mut recv,
                    true,
                )
                .await?;
            // 2. 将本机更新后的完整索引按字节分页发回发起方（携带新 holders 作为送达确认证据）。
            let space = live.load_space_or_err(&space_id)?;
            let entries = live.collect_all_space_entries(&space)?;
            let _ = live
                .send_paged_space_index(&mut send, &mut recv, &space, &entries, true)
                .await?;
            Ok(())
        }
        .await;

        if let Err(err) = res {
            // 模拟断流钩子返回 Unreachable 时直接重置连接，真实模拟中途断网并保留已落盘断点。
            if err.code == ErrorCode::Unreachable {
                peer.close(b"interrupted");
                return;
            }
            let _ = write_frame(
                &mut send,
                &WireMessage::Error(WireErrorMessage {
                    code: err.code,
                    message: err.message,
                    hint: err.hint,
                    retryable: err.retryable,
                }),
            )
            .await;
        }
        finish_gracefully(&mut send, &mut recv).await;
        return;
    }

    // 兼容旧版单帧协议：如果回传索引超出单帧 1 MiB / 条目上限，明确报错拒绝静默截断。
    let res: Result<WireMessage, CommandError> = async {
        let peer_person = peer_person_of(peer)?;
        let _ = live
            .apply_remote_space_index(peer, peer_person, idx)
            .await?;
        let space = live.load_space_or_err(&space_id)?;
        let entries = live.collect_all_space_entries(&space)?;
        if entries.len() > MAX_SEND_ENTRIES {
            return Err(CommandError::unsupported(format!(
                "peer does not support paged space.index sync; reply with {} entries exceeds single-frame limit ({MAX_SEND_ENTRIES})",
                entries.len()
            )));
        }
        let msg = WireMessage::SpaceIndex(SpaceIndex {
            space_id,
            chain: encode_json_vec(&space.chain)?,
            folders: encode_json_vec(&space.folders)?,
            entries: encode_json_vec(&entries)?,
            is_reply: true,
            snapshot_id: None,
            page_index: 0,
            has_more: false,
            paged: false,
            cursor_folder_id: None,
            cursor_rel_path: None,
            total_entries: Some(entries.len() as u64),
        });
        if let Err(err) = encode_frame(&msg) {
            return Err(CommandError::unsupported(format!(
                "peer does not support paged space.index sync; reply exceeds 1 MiB single-frame limit ({err})"
            )));
        }
        Ok(msg)
    }
    .await;

    let reply = match res {
        Ok(msg) => msg,
        Err(err) => WireMessage::Error(WireErrorMessage {
            code: err.code,
            message: err.message,
            hint: err.hint,
            retryable: err.retryable,
        }),
    };
    let _ = write_frame(&mut send, &reply).await;
    finish_gracefully(&mut send, &mut recv).await;
}

/// 入站处理 `space.fetch`：校验对端仍在空间有效成员表内，流式发送本机共享文件裸字节。
pub(crate) async fn handle_inbound_space_fetch(
    live: Arc<LiveRuntime>,
    peer: &PeerConnection,
    mut send: SendStream,
    mut recv: RecvStream,
    req: SpaceFetch,
) {
    let folder_dir_res: Result<PathBuf, CommandError> = (|| {
        let peer_person = peer_person_of(peer)?;
        let space = live.load_space_or_err(&req.space_id)?;
        if space.left {
            return Err(CommandError::permission_denied(
                "local device left this space",
            ));
        }
        let verified = live.verify_space_record(&space)?;
        if !verified.is_member(&peer_person) {
            return Err(CommandError::permission_denied(
                "requester is not an active member of this space",
            ));
        }
        let folder = space
            .folders
            .iter()
            .find(|f| f.folder_id == req.folder_id)
            .ok_or_else(|| CommandError::not_found("shared folder not found"))?;
        Ok(resolve_folder_dir(live.save_dir_path(), folder))
    })();

    match folder_dir_res {
        Ok(dir) => {
            let _ = serve_space_fetch_on_stream(send, recv, req, &dir).await;
        }
        Err(err) => {
            let _ = write_frame(
                &mut send,
                &WireMessage::SpaceFetchAck(SpaceFetchAck {
                    ok: false,
                    size: 0,
                    blake3: None,
                    reason: Some(err.message),
                }),
            )
            .await;
            finish_gracefully(&mut send, &mut recv).await;
        }
    }
}

#[allow(dead_code)]
fn _touch_hash_fn() -> fn(&Path) -> Result<(u64, String), aa4c_files::FilesError> {
    hash_file_blake3
}
