//! S14 共享空间、签名成员链、共享文件夹同步、回收站、冲突保留两份、相册上传与按需拉取运行时。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use aa4c_files::{
    fetch_space_file_over_connection, hash_file_blake3, ingest_camera_uploads, list_trash,
    reconcile_remote_entries, scan_local_folder, serve_space_fetch_on_stream,
};
use aa4c_id::{
    DeviceRole, PublicKey, SpaceMember, SpaceMemberEpoch, SpaceRole, VerifiedSpace,
    verify_space_chain,
};
use aa4c_net::{
    ConnectionTier, DirectCandidate, PeerConnection, PeerRelation, RecvStream, SendStream,
    finish_gracefully, read_frame, write_frame,
};
use aa4c_state::{FolderIndexEntry, FolderSyncMode, SharedFolderRecord, SpaceRecord};
use aa4c_types::{CommandError, ErrorCode};
use aa4c_wire::{
    SpaceFetch, SpaceFetchAck, SpaceIndex, SpaceInvite, SpaceInviteAck, WireErrorMessage,
    WireMessage, validate_relative_path,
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
        json!({
            "space_id": verified.space_id,
            "name": verified.space_name,
            "epoch": verified.latest_epoch,
            "owner": verified.owner.to_hex(),
            "my_role": my_role,
            "left": rec.left,
            "members": members,
            "folders": folders,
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
        if let Some(cam_dir) = &folder.camera_upload_dir {
            let folder_dir = resolve_folder_dir(self.save_dir_path(), &folder);
            fs::create_dir_all(&folder_dir)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            let device_sub = self.config().me.device_name;
            let res = ingest_camera_uploads(Path::new(cam_dir), &folder_dir, &device_sub)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            uploaded_paths = res.copied_rel_paths;
            let _ = self.scan_and_persist_folder(&space, &verified, &folder)?;
        }

        // 顺手触发一次向在线设备/常开 NAS 同步。
        let synced_peers = if enabled {
            self.sync_space(space_id, Some(&folder.folder_id), None, None)
                .ok()
                .and_then(|v| v.get("synced_peers").and_then(Value::as_u64))
                .unwrap_or(0)
        } else {
            0
        };

        Ok(json!({
            "space_id": space_id,
            "folder_id": folder.folder_id,
            "enabled": enabled,
            "camera_upload_dir": folder.camera_upload_dir,
            "ingested_files": uploaded_paths,
            "synced_peers": synced_peers,
        }))
    }

    /// `folders.sync`：扫描本机变更（含相册上传），并与空间内所有在线设备（含常开 NAS 与其他成员）双向同步索引与文件。
    pub(crate) fn sync_space(
        self: &Arc<Self>,
        space_id: &str,
        folder_id_opt: Option<&str>,
        explicit_peer_device: Option<&str>,
        explicit_peer_addr: Option<&str>,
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

        // 1. 先执行本地相册导入（若已开启）与目录扫描。
        let mut read_only_warnings = Vec::new();
        for f in &space.folders {
            if let Some(fid) = folder_id_opt
                && f.folder_id != fid
                && f.name != fid
            {
                continue;
            }
            if let Some(cam_dir) = &f.camera_upload_dir
                && verified.can_write(&identity.person)
            {
                let folder_dir = resolve_folder_dir(self.save_dir_path(), f);
                let _ = fs::create_dir_all(&folder_dir);
                let _ = ingest_camera_uploads(
                    Path::new(cam_dir),
                    &folder_dir,
                    &self.config().me.device_name,
                );
            }
            let scan = self.scan_and_persist_folder(&space, &verified, f)?;
            read_only_warnings.extend(scan.read_only_local_changes);
        }

        // 2. 组装待同步对端设备列表（显式指定 + 我的其他设备 + 所有空间成员已知在线设备）。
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
        }

        // 3. 逐台设备执行 `SpaceIndex` 交换 + 文件按需/完整拉取 + 冲突副本落盘 + 回收站处理。
        let mut synced_peers = 0u64;
        let mut fetched_files = Vec::new();
        let mut conflict_copies = Vec::new();
        let mut trashed_files = Vec::new();
        let mut rejected_peers = Vec::new();

        let this = Arc::clone(self);
        let space_id_owned = space_id.to_string();
        let (s_peers, f_files, c_copies, t_files, r_peers) = self.runtime.block_on(async move {
            let mut synced = 0u64;
            let mut fetched = Vec::new();
            let mut conflicts = Vec::new();
            let mut trashed = Vec::new();
            let mut rejected = Vec::new();

            for (dev_pk, direct) in targets {
                let conn = match this.dial_peer_via_ladder(dev_pk, direct, None, None).await {
                    Ok(c) => c,
                    Err(err) if err.code == ErrorCode::PermissionDenied => {
                        rejected.push(json!({
                            "device": dev_pk.to_hex(),
                            "code": err.code,
                            "message": err.message,
                        }));
                        continue;
                    }
                    Err(_) => continue,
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
                    }
                    Err(err) => {
                        rejected.push(json!({
                            "device": dev_pk.to_hex(),
                            "code": err.code,
                            "message": err.message,
                        }));
                    }
                }
                conn.peer.close(b"done");
                drop(conn.bridge);
                drop(conn.tcp_guard);
            }
            (synced, fetched, conflicts, trashed, rejected)
        });
        synced_peers += s_peers;
        fetched_files.extend(f_files);
        conflict_copies.extend(c_copies);
        trashed_files.extend(t_files);
        rejected_peers.extend(r_peers);

        let read_only_notice = if !read_only_warnings.is_empty() {
            Some("你是此空间的只读成员，本机修改未上传")
        } else {
            None
        };

        Ok(json!({
            "space_id": space_id,
            "synced_peers": synced_peers,
            "fetched_files": fetched_files,
            "conflict_copies": conflict_copies,
            "trashed_files": trashed_files,
            "read_only_local_changes": read_only_warnings,
            "read_only_notice": read_only_notice,
            "rejected_peers": rejected_peers,
        }))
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
        let outbound = WireMessage::SpaceIndex(SpaceIndex {
            space_id: space_id.to_string(),
            chain: encode_json_vec(&space.chain)?,
            folders: encode_json_vec(&space.folders)?,
            entries: encode_json_vec(&entries)?,
            is_reply: false,
        });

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

        let map_transport_err = |e: aa4c_net::NetError| {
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
        };
        let (mut send, mut recv) = peer.open_bi().await.map_err(map_transport_err)?;
        write_frame(&mut send, &outbound)
            .await
            .map_err(map_transport_err)?;
        let reply = read_frame(&mut recv).await.map_err(map_transport_err)?;
        finish_gracefully(&mut send, &mut recv).await;

        let _ = stop_serve_tx.send(true);
        let _ = serve_handle.await;

        match reply {
            WireMessage::SpaceIndex(remote_idx) => {
                let peer_person = peer_person_of(peer)?;
                self.apply_remote_space_index(peer, peer_person, remote_idx)
                    .await
            }
            WireMessage::Error(e) => Err(CommandError::new(e.code, e.message)),
            _ => Err(CommandError::internal("unexpected reply to space.index")),
        }
    }

    /// 将对端传来的 `SpaceIndex` 验链、合并文件夹定义、合并元数据并按本机副本模式拉取缺失文件与冲突副本。
    async fn apply_remote_space_index(
        self: &Arc<Self>,
        peer: &PeerConnection,
        peer_person: PublicKey,
        remote: SpaceIndex,
    ) -> Result<SyncExchangeStats, CommandError> {
        let identity = self.local_identity();
        let remote_chain = parse_chain_values(&remote.chain)?;
        let remote_folders = parse_folder_values(&remote.folders)?;
        let remote_entries = parse_entry_values(&remote.entries)?;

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

        // 按文件夹合并元数据索引并执行拉取 / 冲突副本 / 回收站动作。
        let mut stats = SyncExchangeStats::default();
        let my_dev_hex = identity.device.to_hex();
        let now = now_secs();

        let mut by_folder: BTreeMap<String, Vec<FolderIndexEntry>> = BTreeMap::new();
        for entry in remote_entries {
            if entry.space_id == space.space_id {
                by_folder
                    .entry(entry.folder_id.clone())
                    .or_default()
                    .push(entry);
            }
        }

        for folder in &space.folders {
            // 先扫描本机最新磁盘状态，确保离线编辑能正确触发冲突检测。
            let _ = self.scan_and_persist_folder(&space, &active_verified, folder);
            let Some(rem_list) = by_folder.get(&folder.folder_id) else {
                continue;
            };
            let local_entries = {
                let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                store
                    .list_folder_index(&space.space_id, &folder.folder_id, None, None)
                    .unwrap_or_default()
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
            stats.trashed.extend(plan.trashed_paths);

            // `Full` 模式下就地沿当前连接拉取新文件。
            for item in plan.to_fetch {
                let dest = folder_dir.join(&item.rel_path);
                let req = SpaceFetch {
                    space_id: space.space_id.clone(),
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
                    stats.fetched.push(item.rel_path);
                }
            }

            // `Full` 模式下处理并发冲突：保留原文件并把对端内容存为 `文件名（<成员名>的版本）`。
            for cf in plan.conflict_fetches {
                let dest = folder_dir.join(&cf.conflict_rel_path);
                let req = SpaceFetch {
                    space_id: space.space_id.clone(),
                    folder_id: folder.folder_id.clone(),
                    rel_path: cf.remote_rel_path.clone(),
                    expected_blake3: Some(cf.expected_blake3.clone()),
                };
                if fetch_space_file_over_connection(peer, req, &dest)
                    .await
                    .is_ok()
                {
                    let mut entry = cf.remote_entry;
                    if !entry.holders.iter().any(|h| h == &my_dev_hex) {
                        entry.holders.push(my_dev_hex.clone());
                        entry.holders.sort();
                        entry.holders.dedup();
                    }
                    let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                    let _ = store.upsert_folder_index_entry(&entry);
                    stats.conflicts.push(cf.conflict_rel_path);
                }
            }
        }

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

#[derive(Debug, Default)]
struct SyncExchangeStats {
    fetched: Vec<String>,
    conflicts: Vec<String>,
    trashed: Vec<String>,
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

/// 入站处理 `space.index`：校验同空间成员身份，合并远端索引（并按需拉取），然后回传本机最新索引。
pub(crate) async fn handle_inbound_space_index(
    live: Arc<LiveRuntime>,
    peer: &PeerConnection,
    mut send: SendStream,
    mut recv: RecvStream,
    idx: SpaceIndex,
) {
    let space_id = idx.space_id.clone();
    let res: Result<WireMessage, CommandError> = async {
        let peer_person = peer_person_of(peer)?;
        let _ = live
            .apply_remote_space_index(peer, peer_person, idx)
            .await?;
        let space = live.load_space_or_err(&space_id)?;
        let entries = live.collect_all_space_entries(&space)?;
        Ok(WireMessage::SpaceIndex(SpaceIndex {
            space_id,
            chain: encode_json_vec(&space.chain)?,
            folders: encode_json_vec(&space.folders)?,
            entries: encode_json_vec(&entries)?,
            is_reply: true,
        }))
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
