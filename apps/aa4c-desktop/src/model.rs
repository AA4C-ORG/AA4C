//! 桌面端可序列化视图模型与瘦壳命令适配器（book/src/surfaces/desktop.md）。
//!
//! 原则：
//! - 所有状态变更与读取都通过 `Engine::run(&CallerContext::ui(true), ...)` 完成；
//! - 视图模型可完整序列化为 JSON，便于自动化检查与回归；
//! - 文案面向普通人，不出现技术黑话，失败时给出原因与可做的事。

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};

use aa4c_engine::{CallerContext, Engine, EngineClient};
use aa4c_types::{CommandError, Event};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::actions::DesktopAction;

/// 桌面版四项主导航（book/src/surfaces/desktop.md）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NavPage {
    Home,
    Inbox,
    Spaces,
    Settings,
}

impl NavPage {
    pub fn title_zh(self) -> &'static str {
        match self {
            Self::Home => "首页",
            Self::Inbox => "收到的",
            Self::Spaces => "空间",
            Self::Settings => "设置",
        }
    }

    pub fn subtitle_zh(self) -> &'static str {
        match self {
            Self::Home => "附近的人、联系人与我的设备",
            Self::Inbox => "待确认的请求与已收到的内容",
            Self::Spaces => "家庭与团队共享文件夹",
            Self::Settings => "名字、接收模式、中转站与安全",
        }
    }
}

/// 提示横幅严重程度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BannerKind {
    Info,
    Success,
    Warning,
    Error,
}

/// 顶部可见反馈横幅（失败时展示「原因 + 建议」）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedbackBanner {
    pub kind: BannerKind,
    pub title: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
}

/// 桌面通知记录（对应系统通知事件，可审计、可测试）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopNotification {
    pub title: String,
    pub body: String,
    pub event_kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCardVm {
    pub device_hex: String,
    pub short_id: String,
    pub name: String,
    pub platform: String,
    pub role: String,
    pub is_self: bool,
    pub revoked: bool,
    pub connection_tier: Option<String>,
    pub connection_label: String,
    pub has_addr: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactCardVm {
    pub short_id: String,
    pub remark: String,
    pub auto_accept: bool,
    pub allow_social_relay: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NearbyCardVm {
    pub device_hex: String,
    pub short_id: String,
    pub display_name: String,
    pub relation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingInboxVm {
    pub transfer_id: String,
    pub from_device: String,
    pub relation: String,
    pub files: Vec<String>,
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceivedInboxVm {
    pub transfer_id: String,
    pub from_device: String,
    pub relation: String,
    pub status: String,
    pub files: Vec<String>,
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferVm {
    pub id: String,
    pub direction: String,
    pub peer_device: String,
    pub status: String,
    pub files: Vec<String>,
    pub text: Option<String>,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceVm {
    pub name: String,
    pub target_addr: String,
    pub max_connections: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelVm {
    pub id: String,
    pub device: String,
    pub service: String,
    pub local_addr: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayVm {
    pub enabled: bool,
    pub control_addr: String,
    pub data_addr: String,
    pub reachability_note: String,
    pub max_bandwidth_mbps: u32,
    pub active_circuits: u64,
    pub total_bytes_forwarded: u64,
    pub registered_peers: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceMemberVm {
    pub display_name: String,
    pub role: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedFolderVm {
    pub space_id: String,
    pub folder_id: String,
    pub name: String,
    pub sync_mode: String,
    pub local_path: String,
    pub file_count: u64,
    pub trash_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceCardVm {
    pub space_id: String,
    pub name: String,
    pub epoch: u64,
    pub my_role: String,
    pub members: Vec<SpaceMemberVm>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingContactRequestVm {
    pub approval_id: String,
    pub invite_id: String,
    pub peer_person_fingerprint: String,
    pub peer_name: String,
    pub safety_digits: String,
    pub safety_symbols: String,
    pub received_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitePreviewVm {
    pub link: String,
    pub inviter_name: String,
    pub inviter_fingerprint: String,
    pub expires_at: u64,
    pub expired: bool,
    pub has_relay_voucher: bool,
    pub safety_digits: String,
    pub safety_symbols: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharePreviewVm {
    pub link: String,
    pub sender_name: String,
    pub sender_device_fingerprint: String,
    pub entries_count: u64,
    pub total_bytes: u64,
    pub expires_at: u64,
    pub expired: bool,
    pub has_relay_voucher: bool,
    pub notice: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDeviceJoinVm {
    pub approval_id: String,
    pub inviter_name: String,
    pub inviter_person_fingerprint: String,
    pub inviter_device_fingerprint: String,
    pub safety_digits: String,
    pub safety_symbols: String,
    pub received_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceJoinPreviewVm {
    pub code: String,
    pub new_device_name: String,
    pub new_device_platform: String,
    pub new_device_fingerprint: String,
    pub expires_at: u64,
    pub expired: bool,
    pub has_relay_voucher: bool,
    pub safety_digits: String,
    pub safety_symbols: String,
    pub is_self: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSpaceInviteVm {
    pub space_id: String,
    pub space_name: String,
    pub inviter_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendTarget {
    pub target_id: String,
    pub display_name: String,
    pub category_zh: String,
}

/// 可完整序列化的桌面视图模型快照。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopViewModel {
    pub active_page: NavPage,
    pub device_name: String,
    pub receive_mode: String,
    pub save_to: String,
    pub remote_enabled: bool,
    pub port_mapping_enabled: bool,
    pub close_to_tray: bool,
    pub launch_at_login: bool,
    pub devices: Vec<DeviceCardVm>,
    pub contacts: Vec<ContactCardVm>,
    pub nearby: Vec<NearbyCardVm>,
    pub pending_inbox: Vec<PendingInboxVm>,
    pub pending_contact_requests: Vec<PendingContactRequestVm>,
    pub pending_device_joins: Vec<PendingDeviceJoinVm>,
    pub received_inbox: Vec<ReceivedInboxVm>,
    pub transfers: Vec<TransferVm>,
    pub services: Vec<ServiceVm>,
    pub tunnels: Vec<TunnelVm>,
    pub relay: RelayVm,
    pub spaces: Vec<SpaceCardVm>,
    pub pending_space_invites: Vec<PendingSpaceInviteVm>,
    pub folders: Vec<SharedFolderVm>,
    pub selected_target: Option<SendTarget>,
    pub staged_files: Vec<PathBuf>,
    pub draft_text: String,
    pub draft_file_input: String,
    pub draft_device_name: String,
    pub draft_invite_link_input: String,
    pub draft_share_link_input: String,
    pub draft_device_join_code_input: String,
    pub invite_preview: Option<InvitePreviewVm>,
    pub share_preview: Option<SharePreviewVm>,
    pub device_join_preview: Option<DeviceJoinPreviewVm>,
    pub async_link_busy: bool,
    pub last_generated_join_code: Option<String>,
    pub last_generated_join_short_code: Option<String>,
    pub draft_service_name: String,
    pub draft_service_addr: String,
    pub draft_space_name: String,
    pub draft_folder_name: String,
    pub draft_folder_full_copy: bool,
    pub last_generated_invite: Option<String>,
    pub last_generated_share: Option<String>,
    pub last_recovery_code: Option<String>,
    pub banner: Option<FeedbackBanner>,
    pub notifications: Vec<DesktopNotification>,
    pub loaded_cjk_font: Option<String>,
}

impl Default for DesktopViewModel {
    fn default() -> Self {
        Self {
            active_page: NavPage::Home,
            device_name: "AA4C 设备".to_string(),
            receive_mode: "contacts_only".to_string(),
            save_to: "Downloads/AA4C".to_string(),
            remote_enabled: true,
            port_mapping_enabled: true,
            close_to_tray: true,
            launch_at_login: true,
            devices: Vec::new(),
            contacts: Vec::new(),
            nearby: Vec::new(),
            pending_inbox: Vec::new(),
            pending_contact_requests: Vec::new(),
            pending_device_joins: Vec::new(),
            received_inbox: Vec::new(),
            transfers: Vec::new(),
            services: Vec::new(),
            tunnels: Vec::new(),
            relay: RelayVm::default(),
            spaces: Vec::new(),
            pending_space_invites: Vec::new(),
            folders: Vec::new(),
            selected_target: None,
            staged_files: Vec::new(),
            draft_text: String::new(),
            draft_file_input: String::new(),
            draft_device_name: String::new(),
            draft_invite_link_input: String::new(),
            draft_share_link_input: String::new(),
            draft_device_join_code_input: String::new(),
            invite_preview: None,
            share_preview: None,
            device_join_preview: None,
            async_link_busy: false,
            last_generated_join_code: None,
            last_generated_join_short_code: None,
            draft_service_name: "ssh".to_string(),
            draft_service_addr: "127.0.0.1:22".to_string(),
            draft_space_name: String::new(),
            draft_folder_name: String::new(),
            draft_folder_full_copy: true,
            last_generated_invite: None,
            last_generated_share: None,
            last_recovery_code: None,
            banner: None,
            notifications: Vec::new(),
            loaded_cjk_font: None,
        }
    }
}

enum AsyncLinkResult {
    InviteAccepted(Result<Value, CommandError>),
    ShareAccepted(Result<Value, CommandError>),
    DeviceJoinApproved(Result<Value, CommandError>),
}

/// 桌面外壳控制器：持有统一引擎客户端（本地宿主或 IPC 远程连接）、事件订阅与视图模型，所有业务操作一律走命令注册表。
pub struct DesktopController {
    client: Arc<EngineClient>,
    events_rx: Receiver<Event>,
    async_tx: Sender<AsyncLinkResult>,
    async_rx: Receiver<AsyncLinkResult>,
    pub vm: DesktopViewModel,
}

impl std::fmt::Debug for DesktopController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopController")
            .field("active_page", &self.vm.active_page)
            .field("device_name", &self.vm.device_name)
            .field("remote_ipc", &self.client.is_remote())
            .finish_non_exhaustive()
    }
}

impl DesktopController {
    pub fn new(engine: Arc<Engine>) -> Self {
        let client = Arc::new(EngineClient::from_local(engine, CallerContext::ui(true)));
        Self::from_client(client)
    }

    pub fn from_client(client: Arc<EngineClient>) -> Self {
        let events_rx = client.subscribe().unwrap_or_else(|_| {
            let (_tx, rx) = mpsc::channel();
            rx
        });
        let (async_tx, async_rx) = mpsc::channel();
        let mut controller = Self {
            client,
            events_rx,
            async_tx,
            async_rx,
            vm: DesktopViewModel::default(),
        };
        controller.refresh_all();
        controller.vm.draft_device_name = controller.vm.device_name.clone();
        controller
    }

    /// 通过引擎命令注册表执行一个桌面动作（唯一业务入口）。
    pub fn invoke(&mut self, action: DesktopAction, params: Value) -> Result<Value, CommandError> {
        let res = self.client.run(action.command_id(), params);
        if let Err(ref err) = res {
            self.vm.banner = Some(FeedbackBanner {
                kind: BannerKind::Error,
                title: "操作未完成".to_string(),
                detail: err.message.clone(),
                suggestion: err.hint.clone(),
            });
        }
        res
    }

    /// 从引擎事件流与后台链接任务拉取异步通知（收到请求、联系人审批、传输完成/失败、链接取件完成）。
    pub fn poll_events(&mut self) -> bool {
        let mut changed = false;
        while let Ok(res) = self.async_rx.try_recv() {
            changed = true;
            self.vm.async_link_busy = false;
            match res {
                AsyncLinkResult::InviteAccepted(Ok(val)) => {
                    self.vm.draft_invite_link_input.clear();
                    self.vm.invite_preview = None;
                    let digits = val
                        .get("safety_code")
                        .and_then(|s| s.get("digits"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    self.vm.banner = Some(FeedbackBanner {
                        kind: BannerKind::Success,
                        title: "双方已确认，联系人添加成功".to_string(),
                        detail: format!("核对码：{digits}"),
                        suggestion: Some("不确定对方身份时，请打个电话核对核对码".to_string()),
                    });
                }
                AsyncLinkResult::InviteAccepted(Err(err)) => {
                    self.vm.banner = Some(FeedbackBanner {
                        kind: BannerKind::Error,
                        title: "联系人邀请未完成".to_string(),
                        detail: err.message,
                        suggestion: err.hint,
                    });
                }
                AsyncLinkResult::ShareAccepted(Ok(_val)) => {
                    self.vm.draft_share_link_input.clear();
                    self.vm.share_preview = None;
                    self.vm.banner = Some(FeedbackBanner {
                        kind: BannerKind::Success,
                        title: "取件已完成".to_string(),
                        detail: "内容已通过预览清单一比对并保存到收件目录，未建立联系人关系。"
                            .to_string(),
                        suggestion: None,
                    });
                }
                AsyncLinkResult::ShareAccepted(Err(err)) => {
                    self.vm.banner = Some(FeedbackBanner {
                        kind: BannerKind::Error,
                        title: "取件未完成".to_string(),
                        detail: err.message,
                        suggestion: err.hint,
                    });
                }
                AsyncLinkResult::DeviceJoinApproved(Ok(val)) => {
                    self.vm.draft_device_join_code_input.clear();
                    self.vm.device_join_preview = None;
                    let dev_name = str_field(&val, "name");
                    let dev_fp = str_field(&val, "device_fingerprint");
                    self.vm.banner = Some(FeedbackBanner {
                        kind: BannerKind::Success,
                        title: format!("新设备「{dev_name}」已加入我的设备"),
                        detail: format!("设备指纹：{dev_fp}（独立设备证书，未复制私钥）。"),
                        suggestion: None,
                    });
                }
                AsyncLinkResult::DeviceJoinApproved(Err(err)) => {
                    self.vm.banner = Some(FeedbackBanner {
                        kind: BannerKind::Error,
                        title: "加入我的设备未完成".to_string(),
                        detail: err.message,
                        suggestion: err.hint,
                    });
                }
            }
        }
        while let Ok(ev) = self.events_rx.try_recv() {
            changed = true;
            match ev.kind.as_str() {
                "device.join_request" => {
                    let inviter = ev
                        .data
                        .get("inviter_name")
                        .and_then(Value::as_str)
                        .unwrap_or("主设备");
                    let digits = ev
                        .data
                        .get("safety_code")
                        .and_then(|s| s.get("digits"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    self.push_notification(
                        "收到设备入组确认请求",
                        format!(
                            "主设备「{inviter}」邀请本机加入我的设备（核对码 {digits}），请在「收到的」页核对后确认。"
                        ),
                        &ev.kind,
                    );
                    self.vm.banner = Some(FeedbackBanner {
                        kind: BannerKind::Info,
                        title: format!("主设备「{inviter}」请求将本机加入我的设备"),
                        detail: format!("核对码：{digits}（请到「收到的」页面核对一致后点同意）"),
                        suggestion: None,
                    });
                }
                "device.joined" => {
                    self.vm.last_generated_join_code = None;
                    self.vm.last_generated_join_short_code = None;
                    self.vm.banner = Some(FeedbackBanner {
                        kind: BannerKind::Success,
                        title: "已加入我的设备".to_string(),
                        detail: "身份证书与联系人已同步完成，现在可以直接与你的其他设备互通。"
                            .to_string(),
                        suggestion: None,
                    });
                }
                "device.revoked_self" => {
                    self.vm.banner = Some(FeedbackBanner {
                        kind: BannerKind::Warning,
                        title: "本设备已被主设备移除".to_string(),
                        detail: "本机已不再属于原身份的受信设备列表。".to_string(),
                        suggestion: None,
                    });
                }
                "contact.request" => {
                    let peer_name = ev
                        .data
                        .get("peer_name")
                        .and_then(Value::as_str)
                        .unwrap_or("对方设备");
                    let digits = ev
                        .data
                        .get("safety_code")
                        .and_then(|s| s.get("digits"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    self.push_notification(
                        "收到联系人邀请申请",
                        format!(
                            "来自「{peer_name}」（核对码 {digits}），请在「收到的」页面核对并同意或拒绝。"
                        ),
                        &ev.kind,
                    );
                    self.vm.banner = Some(FeedbackBanner {
                        kind: BannerKind::Info,
                        title: format!("收到「{peer_name}」的联系人邀请申请"),
                        detail: format!("核对码：{digits}（请在「收到的」页面确认同意或拒绝）"),
                        suggestion: Some("核对一致后再同意添加，防止陌生人冒领链接".to_string()),
                    });
                }
                "send.queue_needs_reconfirm" => {
                    let reason = ev
                        .data
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("源文件在排队后发生变化");
                    self.push_notification(
                        "待发文件已变更，已暂停发送",
                        reason.to_string(),
                        &ev.kind,
                    );
                    self.vm.banner = Some(FeedbackBanner {
                        kind: BannerKind::Warning,
                        title: "待发文件在确认后发生变化，已停止发送".to_string(),
                        detail: reason.to_string(),
                        suggestion: Some("请检查文件内容无误后重新发起发送".to_string()),
                    });
                }
                "share.finalize_failed" => {
                    self.push_notification(
                        "一次性取件已交付但核销记录待确认",
                        "文件已发往对端，已锁定链接防止重复取件，请检查磁盘空间。".to_string(),
                        &ev.kind,
                    );
                }
                "inbox.request" => {
                    let from = ev
                        .data
                        .get("from_device")
                        .and_then(Value::as_str)
                        .unwrap_or("其他设备");
                    self.push_notification(
                        "收到新的发送请求",
                        format!("来自 {from}，请在「收到的」页面确认接收或拒绝。"),
                        &ev.kind,
                    );
                }
                "transfer.done" => {
                    self.push_notification(
                        "传输已完成",
                        "文件已校验并保存完毕。".to_string(),
                        &ev.kind,
                    );
                }
                "transfer.failed" => {
                    let msg = ev
                        .data
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("请检查对方设备是否在线");
                    self.push_notification("传输未完成", msg.to_string(), &ev.kind);
                    self.vm.banner = Some(FeedbackBanner {
                        kind: BannerKind::Warning,
                        title: "传输未完成".to_string(),
                        detail: msg.to_string(),
                        suggestion: Some(
                            "确认对方设备在线，或在设置中开启常开中转站以便跨网连接".to_string(),
                        ),
                    });
                }
                "space.invite" => {
                    let sname = ev
                        .data
                        .get("space_name")
                        .and_then(Value::as_str)
                        .unwrap_or("共享空间");
                    self.push_notification(
                        "收到空间邀请",
                        format!("受邀加入「{sname}」，请在「空间」页面确认加入。"),
                        &ev.kind,
                    );
                }
                _ => {}
            }
        }
        if changed {
            self.refresh_all();
        }
        changed
    }

    fn push_notification(&mut self, title: &str, body: String, event_kind: &str) {
        self.vm.notifications.insert(
            0,
            DesktopNotification {
                title: title.to_string(),
                body,
                event_kind: event_kind.to_string(),
            },
        );
        self.vm.notifications.truncate(20);
    }

    /// 刷新全部四个页面所需快照（全部走只读命令）。
    pub fn refresh_all(&mut self) {
        if let Ok(status) = self
            .client
            .run(DesktopAction::RefreshStatus.command_id(), json!({}))
            && let Some(mode) = status.get("receive_mode").and_then(Value::as_str)
        {
            self.vm.receive_mode = mode.to_string();
        }

        if let Ok(cfg) = self
            .client
            .run(DesktopAction::RefreshConfig.command_id(), json!({}))
        {
            if let Some(name) = cfg
                .get("me")
                .and_then(|v| v.get("device_name"))
                .and_then(Value::as_str)
            {
                self.vm.device_name = name.to_string();
            }
            if let Some(save) = cfg
                .get("receive")
                .and_then(|v| v.get("save_to"))
                .and_then(Value::as_str)
            {
                self.vm.save_to = save.to_string();
            }
            if let Some(net) = cfg.get("network") {
                if let Some(r) = net.get("remote").and_then(Value::as_bool) {
                    self.vm.remote_enabled = r;
                }
                if let Some(pm) = net.get("port_mapping").and_then(Value::as_bool) {
                    self.vm.port_mapping_enabled = pm;
                }
            }
        }

        if let Ok(val) = self
            .client
            .run(DesktopAction::ListDevices.command_id(), json!({}))
            && let Some(arr) = val.get("devices").and_then(Value::as_array)
        {
            self.vm.devices = arr
                .iter()
                .map(|d| {
                    let is_self = d.get("is_self").and_then(Value::as_bool).unwrap_or(false);
                    let revoked = d.get("revoked").and_then(Value::as_bool).unwrap_or(false);
                    let has_addr = d.get("addr").and_then(Value::as_str).is_some();
                    let tier = d
                        .get("connection_tier")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let tier_label = d
                        .get("connection_tier_label")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let connection_label = if revoked {
                        "已移除".to_string()
                    } else if is_self {
                        "本机在线".to_string()
                    } else if let Some(lbl) = tier_label {
                        format!("已连接 · {lbl}")
                    } else if has_addr {
                        "同一网络可达".to_string()
                    } else {
                        "暂未直连 · 可经中转站连接".to_string()
                    };
                    DeviceCardVm {
                        device_hex: str_field(d, "device_hex"),
                        short_id: str_field(d, "device_fingerprint"),
                        name: str_field(d, "name"),
                        platform: str_field(d, "platform"),
                        role: str_field(d, "role"),
                        is_self,
                        revoked,
                        connection_tier: tier,
                        connection_label,
                        has_addr,
                    }
                })
                .collect();
        }

        if let Ok(val) = self
            .client
            .run(DesktopAction::ListContacts.command_id(), json!({}))
            && let Some(arr) = val.get("contacts").and_then(Value::as_array)
        {
            self.vm.contacts = arr
                .iter()
                .map(|c| ContactCardVm {
                    short_id: str_field(c, "person_fingerprint"),
                    remark: str_field(c, "remark"),
                    auto_accept: c
                        .get("auto_accept")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    allow_social_relay: c
                        .get("allow_social_relay")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                })
                .collect();
        }

        if let Ok(val) = self
            .client
            .run(DesktopAction::ListNearby.command_id(), json!({}))
            && let Some(arr) = val.get("peers").and_then(Value::as_array)
        {
            self.vm.nearby = arr
                .iter()
                .map(|n| NearbyCardVm {
                    device_hex: str_field(n, "device_hex"),
                    short_id: str_field(n, "device_fingerprint"),
                    display_name: str_field(n, "display_name"),
                    relation: str_field(n, "relation"),
                })
                .collect();
        }

        if let Ok(val) = self
            .client
            .run(DesktopAction::ListInbox.command_id(), json!({}))
        {
            if let Some(arr) = val.get("pending").and_then(Value::as_array) {
                self.vm.pending_inbox = arr
                    .iter()
                    .map(|p| PendingInboxVm {
                        transfer_id: str_field(p, "transfer_id"),
                        from_device: str_field(p, "from_device"),
                        relation: str_field(p, "relation"),
                        files: string_vec_field(p, "files"),
                        text: p.get("text").and_then(Value::as_str).map(str::to_string),
                    })
                    .collect();
            }
            if let Some(arr) = val.get("received").and_then(Value::as_array) {
                self.vm.received_inbox = arr
                    .iter()
                    .map(|r| ReceivedInboxVm {
                        transfer_id: str_field(r, "transfer_id"),
                        from_device: str_field(r, "from_device"),
                        relation: str_field(r, "relation"),
                        status: str_field(r, "status"),
                        files: string_vec_field(r, "files"),
                        text: r.get("text").and_then(Value::as_str).map(str::to_string),
                    })
                    .collect();
            }
        }

        // P0-04：无论界面是否错过 `contact.request` 事件，刷新时都通过 `contacts.invite.pending` 补查。
        if let Ok(val) = self.client.run(
            DesktopAction::ListPendingContactRequests.command_id(),
            json!({}),
        ) && let Some(arr) = val.get("requests").and_then(Value::as_array)
        {
            self.vm.pending_contact_requests = arr
                .iter()
                .map(|r| PendingContactRequestVm {
                    approval_id: str_field(r, "approval_id"),
                    invite_id: str_field(r, "invite_id"),
                    peer_person_fingerprint: str_field(r, "peer_person_fingerprint"),
                    peer_name: str_field(r, "peer_name"),
                    safety_digits: str_field(r, "safety_digits"),
                    safety_symbols: str_field(r, "safety_symbols"),
                    received_at: r.get("received_at").and_then(Value::as_u64).unwrap_or(0),
                })
                .collect();
        }

        if let Ok(val) = self.client.run(
            DesktopAction::ListPendingDeviceJoinRequests.command_id(),
            json!({}),
        ) && let Some(arr) = val.get("requests").and_then(Value::as_array)
        {
            self.vm.pending_device_joins = arr
                .iter()
                .map(|r| PendingDeviceJoinVm {
                    approval_id: str_field(r, "approval_id"),
                    inviter_name: str_field(r, "inviter_name"),
                    inviter_person_fingerprint: str_field(r, "inviter_person_fingerprint"),
                    inviter_device_fingerprint: str_field(r, "inviter_device_fingerprint"),
                    safety_digits: str_field(r, "safety_digits"),
                    safety_symbols: str_field(r, "safety_symbols"),
                    received_at: r.get("received_at").and_then(Value::as_u64).unwrap_or(0),
                })
                .collect();
        }

        if let Ok(val) = self
            .client
            .run(DesktopAction::ListTransfers.command_id(), json!({}))
            && let Some(arr) = val.get("transfers").and_then(Value::as_array)
        {
            self.vm.transfers = arr
                .iter()
                .map(|t| TransferVm {
                    id: str_field(t, "id"),
                    direction: str_field(t, "direction"),
                    peer_device: str_field(t, "peer_device"),
                    status: str_field(t, "status"),
                    files: string_vec_field(t, "files"),
                    text: t.get("text").and_then(Value::as_str).map(str::to_string),
                    bytes_done: t.get("bytes_done").and_then(Value::as_u64).unwrap_or(0),
                    bytes_total: t.get("bytes_total").and_then(Value::as_u64).unwrap_or(0),
                    error: t.get("error").and_then(Value::as_str).map(str::to_string),
                })
                .collect();
        }

        if let Ok(val) = self
            .client
            .run(DesktopAction::ListServices.command_id(), json!({}))
            && let Some(arr) = val.get("services").and_then(Value::as_array)
        {
            self.vm.services = arr
                .iter()
                .map(|s| ServiceVm {
                    name: str_field(s, "name"),
                    target_addr: str_field(s, "target_addr"),
                    max_connections: s
                        .get("max_connections")
                        .and_then(Value::as_u64)
                        .unwrap_or(8) as u32,
                })
                .collect();
        }

        if let Ok(val) = self
            .client
            .run(DesktopAction::ListTunnels.command_id(), json!({}))
            && let Some(arr) = val.get("tunnels").and_then(Value::as_array)
        {
            self.vm.tunnels = arr
                .iter()
                .map(|t| TunnelVm {
                    id: str_field(t, "id"),
                    device: str_field(t, "device"),
                    service: str_field(t, "service"),
                    local_addr: str_field(t, "local_addr"),
                })
                .collect();
        }

        if let Ok(val) = self
            .client
            .run(DesktopAction::RelayStatus.command_id(), json!({}))
        {
            self.vm.relay = RelayVm {
                enabled: val.get("enabled").and_then(Value::as_bool).unwrap_or(false),
                control_addr: str_field(&val, "control_addr"),
                data_addr: str_field(&val, "data_addr"),
                reachability_note: str_field(&val, "reachability_note"),
                max_bandwidth_mbps: val
                    .get("limits")
                    .and_then(|l| l.get("max_bandwidth_mbps"))
                    .and_then(Value::as_u64)
                    .unwrap_or(20) as u32,
                active_circuits: val
                    .get("stats")
                    .and_then(|s| s.get("active_circuits"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                total_bytes_forwarded: val
                    .get("stats")
                    .and_then(|s| s.get("total_bytes_forwarded"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                registered_peers: val
                    .get("stats")
                    .and_then(|s| s.get("registered_peers"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            };
        }

        if let Ok(val) = self
            .client
            .run(DesktopAction::ListSpaces.command_id(), json!({}))
        {
            if let Some(arr) = val.get("spaces").and_then(Value::as_array) {
                self.vm.spaces = arr
                    .iter()
                    .filter(|s| !s.get("left").and_then(Value::as_bool).unwrap_or(false))
                    .map(|s| {
                        let members = s
                            .get("members")
                            .and_then(Value::as_array)
                            .map(|ms| {
                                ms.iter()
                                    .map(|m| SpaceMemberVm {
                                        display_name: str_field(m, "display_name"),
                                        role: str_field(m, "role"),
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        SpaceCardVm {
                            space_id: str_field(s, "space_id"),
                            name: str_field(s, "name"),
                            epoch: s.get("epoch").and_then(Value::as_u64).unwrap_or(0),
                            my_role: str_field(s, "my_role"),
                            members,
                        }
                    })
                    .collect();
            }
            if let Some(arr) = val.get("pending_invites").and_then(Value::as_array) {
                self.vm.pending_space_invites = arr
                    .iter()
                    .map(|inv| PendingSpaceInviteVm {
                        space_id: str_field(inv, "space_id"),
                        space_name: str_field(inv, "space_name"),
                        inviter_name: str_field(inv, "inviter_name"),
                    })
                    .collect();
            }
        }

        if let Ok(val) = self
            .client
            .run(DesktopAction::ListFolders.command_id(), json!({}))
            && let Some(arr) = val.get("folders").and_then(Value::as_array)
        {
            self.vm.folders = arr
                .iter()
                .map(|f| SharedFolderVm {
                    space_id: str_field(f, "space_id"),
                    folder_id: str_field(f, "folder_id"),
                    name: str_field(f, "name"),
                    sync_mode: str_field(f, "sync_mode"),
                    local_path: str_field(f, "local_path"),
                    file_count: f.get("file_count").and_then(Value::as_u64).unwrap_or(0),
                    trash_count: f.get("trash_count").and_then(Value::as_u64).unwrap_or(0),
                })
                .collect();
        }
    }

    /// 接受拖入窗口的文件列表，聚焦首页并准备选择发送对象。
    pub fn stage_dropped_files(&mut self, paths: Vec<PathBuf>) {
        if paths.is_empty() {
            return;
        }
        for p in paths {
            if !self.vm.staged_files.contains(&p) {
                self.vm.staged_files.push(p);
            }
        }
        self.vm.active_page = NavPage::Home;
        self.vm.banner = Some(FeedbackBanner {
            kind: BannerKind::Info,
            title: format!("已添加 {} 个待发送文件", self.vm.staged_files.len()),
            detail: "在下方选择接收人或我的设备，点击「立即发送」即可开始。".to_string(),
            suggestion: None,
        });
    }

    /// 触发发送动作（文件优先；若无文件则发送文字）。
    pub fn trigger_send(&mut self) {
        let Some(target) = self.vm.selected_target.clone() else {
            self.vm.banner = Some(FeedbackBanner {
                kind: BannerKind::Warning,
                title: "还没有选择接收对象".to_string(),
                detail: "请先在首页点击一位联系人、附近的人或你的另一台设备。".to_string(),
                suggestion: None,
            });
            return;
        };

        if !self.vm.staged_files.is_empty() {
            let paths: Vec<String> = self
                .vm
                .staged_files
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            if self
                .invoke(
                    DesktopAction::SendFiles,
                    json!({
                        "to": target.target_id,
                        "paths": paths,
                    }),
                )
                .is_ok()
            {
                self.vm.staged_files.clear();
                self.vm.banner = Some(FeedbackBanner {
                    kind: BannerKind::Success,
                    title: format!("已开始向「{}」发送文件", target.display_name),
                    detail: "可在首页底部查看传输进度。".to_string(),
                    suggestion: None,
                });
                self.refresh_all();
            }
        } else if !self.vm.draft_text.trim().is_empty() {
            let text = self.vm.draft_text.clone();
            if self
                .invoke(
                    DesktopAction::SendText,
                    json!({
                        "to": target.target_id,
                        "text": text,
                    }),
                )
                .is_ok()
            {
                self.vm.draft_text.clear();
                self.vm.banner = Some(FeedbackBanner {
                    kind: BannerKind::Success,
                    title: format!("已向「{}」发送文字", target.display_name),
                    detail: "内容已加密发往对方设备。".to_string(),
                    suggestion: None,
                });
                self.refresh_all();
            }
        } else {
            self.vm.banner = Some(FeedbackBanner {
                kind: BannerKind::Warning,
                title: "没有待发送内容".to_string(),
                detail: "请把文件拖入窗口、填写路径，或输入要发送的文字。".to_string(),
                suggestion: None,
            });
        }
    }

    pub fn set_receive_mode(&mut self, mode: &str) {
        if self
            .invoke(DesktopAction::SetReceiveMode, json!({ "mode": mode }))
            .is_ok()
        {
            self.vm.banner = Some(FeedbackBanner {
                kind: BannerKind::Success,
                title: "接收模式已更新".to_string(),
                detail: format!("当前模式：{}", receive_mode_label_zh(mode)),
                suggestion: None,
            });
            self.refresh_all();
        }
    }

    pub fn save_device_name(&mut self) {
        let name = self.vm.draft_device_name.trim().to_string();
        if name.is_empty() {
            return;
        }
        if self
            .invoke(
                DesktopAction::UpdateConfig,
                json!({ "key": "me.device_name", "value": name }),
            )
            .is_ok()
        {
            self.vm.banner = Some(FeedbackBanner {
                kind: BannerKind::Success,
                title: "设备名字已保存".to_string(),
                detail: format!("其他设备现在会看到你叫「{}」。", name),
                suggestion: None,
            });
            self.refresh_all();
        }
    }

    pub fn toggle_relay(&mut self, enable: bool) {
        let action = if enable {
            DesktopAction::EnableRelay
        } else {
            DesktopAction::DisableRelay
        };
        if self.invoke(action, json!({})).is_ok() {
            self.vm.banner = Some(FeedbackBanner {
                kind: BannerKind::Success,
                title: if enable {
                    "本机中转站已开启".to_string()
                } else {
                    "本机中转站已关闭".to_string()
                },
                detail: if enable {
                    "默认仅为你的其他设备服务，不转发陌生人流量。".to_string()
                } else {
                    "已停止转发并关闭所有中转通道。".to_string()
                },
                suggestion: None,
            });
            self.refresh_all();
        }
    }

    /// P0-04：离线预览邀请链接元数据与核对码（不发起任何网络连接、不消耗链接）。
    pub fn preview_invite_link(&mut self, raw_link: &str) -> Result<(), CommandError> {
        let link = raw_link.trim().to_string();
        if link.is_empty() {
            return Err(CommandError::invalid_params("请先粘贴邀请链接"));
        }
        let val = self.invoke(DesktopAction::PreviewInviteLink, json!({ "link": link }))?;
        let safety_digits = val
            .get("safety_code")
            .and_then(|s| s.get("digits"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let safety_symbols = val
            .get("safety_code")
            .and_then(|s| s.get("symbols"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        self.vm.invite_preview = Some(InvitePreviewVm {
            link,
            inviter_name: str_field(&val, "inviter_name"),
            inviter_fingerprint: str_field(&val, "inviter_fingerprint"),
            expires_at: val.get("expires_at").and_then(Value::as_u64).unwrap_or(0),
            expired: val.get("expired").and_then(Value::as_bool).unwrap_or(false),
            has_relay_voucher: val
                .get("has_relay_voucher")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            safety_digits,
            safety_symbols,
        });
        Ok(())
    }

    pub fn clear_invite_preview(&mut self) {
        self.vm.invite_preview = None;
    }

    /// P0-04：用户核对预览无误后，在后台线程发起 `contacts.invite.accept`（不冻结桌面 UI）。
    pub fn submit_previewed_invite_async(&mut self) {
        if self.vm.async_link_busy {
            return;
        }
        let Some(preview) = self.vm.invite_preview.clone() else {
            return;
        };
        if preview.expired {
            self.vm.banner = Some(FeedbackBanner {
                kind: BannerKind::Warning,
                title: "邀请链接已过期".to_string(),
                detail: "请让对方重新生成新的邀请链接。".to_string(),
                suggestion: None,
            });
            return;
        }
        self.vm.async_link_busy = true;
        self.vm.banner = Some(FeedbackBanner {
            kind: BannerKind::Info,
            title: format!("已向「{}」发出联系人申请", preview.inviter_name),
            detail: format!(
                "核对码：{}。正在等待对方在「收到的」页面点击同意（最长 30 秒），窗口仍可正常操作。",
                preview.safety_digits
            ),
            suggestion: None,
        });
        let client = Arc::clone(&self.client);
        let tx = self.async_tx.clone();
        let link = preview.link;
        std::thread::spawn(move || {
            let res = client.run(
                DesktopAction::AcceptInviteLink.command_id(),
                json!({ "link": link }),
            );
            let _ = tx.send(AsyncLinkResult::InviteAccepted(res));
        });
    }

    /// P0-04：邀请方人工决定批准或拒绝入站联系人邀请申请（走 UI 人在场上下文）。
    pub fn approve_contact_request(
        &mut self,
        approval_id: &str,
        approve: bool,
    ) -> Result<Value, CommandError> {
        let res = self.invoke(
            DesktopAction::ApproveContactInvite,
            json!({
                "approval_id": approval_id,
                "approve": approve,
            }),
        );
        if res.is_ok() {
            self.vm.banner = Some(FeedbackBanner {
                kind: if approve {
                    BannerKind::Success
                } else {
                    BannerKind::Info
                },
                title: if approve {
                    "已同意对方成为联系人".to_string()
                } else {
                    "已拒绝该联系人邀请".to_string()
                },
                detail: if approve {
                    "双方联系人列表已更新。".to_string()
                } else {
                    "未建立任何联系人关系。".to_string()
                },
                suggestion: None,
            });
            self.refresh_all();
        }
        res
    }

    /// P0-04：离线预览一次性取件链接（发送人、设备指纹、条目数、总字节数与期限，不触发传输不消耗链接）。
    pub fn preview_share_link(&mut self, raw_link: &str) -> Result<(), CommandError> {
        let link = raw_link.trim().to_string();
        if link.is_empty() {
            return Err(CommandError::invalid_params("请先粘贴一次性取件链接"));
        }
        let val = self.invoke(DesktopAction::PreviewShareLink, json!({ "link": link }))?;
        self.vm.share_preview = Some(SharePreviewVm {
            link,
            sender_name: str_field(&val, "sender_name"),
            sender_device_fingerprint: str_field(&val, "sender_device_fingerprint"),
            entries_count: val
                .get("entries_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            total_bytes: val.get("total_bytes").and_then(Value::as_u64).unwrap_or(0),
            expires_at: val.get("expires_at").and_then(Value::as_u64).unwrap_or(0),
            expired: val.get("expired").and_then(Value::as_bool).unwrap_or(false),
            has_relay_voucher: val
                .get("has_relay_voucher")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            notice: str_field(&val, "notice"),
        });
        Ok(())
    }

    pub fn clear_share_preview(&mut self) {
        self.vm.share_preview = None;
    }

    /// P0-04：用户核对预览后，在后台线程发起 `share.accept`（不冻结桌面 UI）。
    pub fn submit_previewed_share_async(&mut self) {
        if self.vm.async_link_busy {
            return;
        }
        let Some(preview) = self.vm.share_preview.clone() else {
            return;
        };
        if preview.expired {
            self.vm.banner = Some(FeedbackBanner {
                kind: BannerKind::Warning,
                title: "一次性取件链接已过期".to_string(),
                detail: "请让发送方重新生成取件链接。".to_string(),
                suggestion: None,
            });
            return;
        }
        self.vm.async_link_busy = true;
        self.vm.banner = Some(FeedbackBanner {
            kind: BannerKind::Info,
            title: format!("正在从「{}」加密取回内容", preview.sender_name),
            detail: format!(
                "共 {} 个文件（{}），接收前会再次核对清单。",
                preview.entries_count,
                format_bytes_human(preview.total_bytes)
            ),
            suggestion: None,
        });
        let client = Arc::clone(&self.client);
        let tx = self.async_tx.clone();
        let link = preview.link;
        std::thread::spawn(move || {
            let res = client.run(
                DesktopAction::AcceptShareLink.command_id(),
                json!({ "link": link }),
            );
            let _ = tx.send(AsyncLinkResult::ShareAccepted(res));
        });
    }

    /// P1-01：在新设备上生成 5 分钟有效的一次性加入码（`aa4c://join#...`）。
    pub fn generate_device_join_code(&mut self) -> Result<Value, CommandError> {
        let val = self.invoke(DesktopAction::GenerateDeviceJoinCode, json!({}))?;
        let code = str_field(&val, "join_code");
        let short_code = str_field(&val, "short_code");
        self.vm.last_generated_join_code = Some(code);
        self.vm.last_generated_join_short_code = Some(short_code.clone());
        self.vm.banner = Some(FeedbackBanner {
            kind: BannerKind::Success,
            title: "5 分钟设备加入码已生成".to_string(),
            detail: format!("6 位核对短码：{short_code}。请复制到你已有的主设备粘贴并核对。"),
            suggestion: Some(
                "加入码 5 分钟后自动失效，单次可用；核对码一致后再在两台设备上确认".to_string(),
            ),
        });
        Ok(val)
    }

    /// P1-01：在已有主设备上离线预览新设备的加入码与对称 6 位核对码（不联网、不消耗加入码）。
    pub fn preview_device_join_code(&mut self, raw_code: &str) -> Result<(), CommandError> {
        let code = raw_code.trim().to_string();
        if code.is_empty() {
            return Err(CommandError::invalid_params("请先粘贴新设备的加入码"));
        }
        let val = self.invoke(
            DesktopAction::PreviewDeviceJoinCode,
            json!({ "code": code }),
        )?;
        let safety_digits = val
            .get("safety_code")
            .and_then(|s| s.get("digits"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let safety_symbols = val
            .get("safety_code")
            .and_then(|s| s.get("symbols"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        self.vm.device_join_preview = Some(DeviceJoinPreviewVm {
            code,
            new_device_name: str_field(&val, "new_device_name"),
            new_device_platform: str_field(&val, "new_device_platform"),
            new_device_fingerprint: str_field(&val, "new_device_fingerprint"),
            expires_at: val.get("expires_at").and_then(Value::as_u64).unwrap_or(0),
            expired: val.get("expired").and_then(Value::as_bool).unwrap_or(false),
            has_relay_voucher: val
                .get("has_relay_voucher")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            safety_digits,
            safety_symbols,
            is_self: val.get("is_self").and_then(Value::as_bool).unwrap_or(false),
        });
        Ok(())
    }

    pub fn clear_device_join_preview(&mut self) {
        self.vm.device_join_preview = None;
    }

    /// P1-01：主设备核对预览无误后在后台线程发起 `devices.join.approve`（不冻结桌面界面）。
    pub fn submit_previewed_device_join_async(&mut self) {
        if self.vm.async_link_busy {
            return;
        }
        let Some(preview) = self.vm.device_join_preview.clone() else {
            return;
        };
        if preview.expired || preview.is_self {
            self.vm.banner = Some(FeedbackBanner {
                kind: BannerKind::Warning,
                title: "加入码无效或已过期".to_string(),
                detail: "请在新设备上重新生成 5 分钟加入码。".to_string(),
                suggestion: None,
            });
            return;
        }
        self.vm.async_link_busy = true;
        self.vm.banner = Some(FeedbackBanner {
            kind: BannerKind::Info,
            title: format!("已向新设备「{}」发出加入确认", preview.new_device_name),
            detail: format!(
                "核对码：{}。请在新设备的「收到的」页面核对一致并点击同意（最长 30 秒）。",
                preview.safety_digits
            ),
            suggestion: None,
        });
        let client = Arc::clone(&self.client);
        let tx = self.async_tx.clone();
        let code = preview.code;
        std::thread::spawn(move || {
            let res = client.run(
                DesktopAction::ApproveDeviceJoin.command_id(),
                json!({ "code": code }),
            );
            let _ = tx.send(AsyncLinkResult::DeviceJoinApproved(res));
        });
    }

    /// P1-01：在新设备上人工确认或拒绝来自主设备的入组请求。
    pub fn confirm_device_join_request(
        &mut self,
        approval_id: &str,
        approve: bool,
    ) -> Result<Value, CommandError> {
        let res = self.invoke(
            DesktopAction::ConfirmDeviceJoinRequest,
            json!({
                "approval_id": approval_id,
                "approve": approve,
            }),
        );
        if res.is_ok() {
            self.vm.banner = Some(FeedbackBanner {
                kind: if approve {
                    BannerKind::Success
                } else {
                    BannerKind::Info
                },
                title: if approve {
                    "已同意加入我的设备".to_string()
                } else {
                    "已拒绝该入组请求".to_string()
                },
                detail: if approve {
                    "本机身份已更新为同一账号组下的受信设备。".to_string()
                } else {
                    "本机保留原独立身份不变。".to_string()
                },
                suggestion: None,
            });
            self.refresh_all();
        }
        res
    }

    /// 从「我的设备」列表选中具体设备作为接收人（3.6 P1：全程透传稳定唯一 `device_hex`，避免同名设备发送歧义）。
    pub fn select_my_device(&mut self, dev: &DeviceCardVm) {
        self.vm.selected_target = Some(SendTarget {
            target_id: format!("my:{}", dev.device_hex),
            display_name: format!("{} ({})", dev.name, dev.short_id),
            category_zh: "我的设备".to_string(),
        });
    }

    pub fn open_service_shortcut(
        &mut self,
        device_id: &str,
        device_name: &str,
        service_name: &str,
    ) {
        let target = format!("my:{device_id}");
        if let Ok(val) = self.invoke(
            DesktopAction::OpenTunnel,
            json!({
                "device": target,
                "service": service_name,
                "local_port": 0,
            }),
        ) {
            let local = str_field(&val, "local_addr");
            self.vm.banner = Some(FeedbackBanner {
                kind: BannerKind::Success,
                title: format!("已打开「{device_name}」的 {service_name} 入口"),
                detail: format!("本机专用入口：{local}（仅本机可连）。"),
                suggestion: Some("可在终端或远程桌面客户端中连接上述本地地址".to_string()),
            });
            self.refresh_all();
        }
    }
}

pub fn receive_mode_label_zh(mode: &str) -> &'static str {
    match mode {
        "contacts_only" => "仅联系人（推荐）",
        "everyone" => "所有人 · 最多 10 分钟",
        "off" => "关闭接收",
        _ => "仅联系人",
    }
}

pub fn relation_label_zh(rel: &str) -> &'static str {
    match rel {
        "my_device" => "我的设备",
        "contact" => "联系人",
        "stranger" => "附近的人",
        "web_drop" => "扫码网页",
        "share_link" => "一次性链接",
        _ => "其他设备",
    }
}

pub fn format_bytes_human(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn str_field(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn string_vec_field(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}
