//! 桌面界面可点击动作到引擎命令注册表的显式映射（book/src/surfaces/desktop.md）。
//!
//! 约束（experience.md 第 8 条）：
//! 界面上每一个可点击业务动作，都必须对应 `aa4c commands` 里的一条真实命令。
//! 测试会遍历 [`ALL_DESKTOP_ACTIONS`] 核验 100% 存在于引擎命令注册表。

use serde::{Deserialize, Serialize};

/// 桌面外壳全部可触发的业务动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopAction {
    RefreshStatus,
    RefreshConfig,
    UpdateConfig,
    SetReceiveMode,
    ListNearby,
    ListDevices,
    ListContacts,
    ListInbox,
    ListTransfers,
    ListServices,
    ListTunnels,
    RelayStatus,
    SendFiles,
    SendText,
    CancelTransfer,
    AcceptInbox,
    AcceptStrangerInbox,
    RejectInbox,
    EnableRelay,
    DisableRelay,
    SetSocialRelay,
    UseRelay,
    CreateInviteLink,
    ListInvites,
    RevokeInviteLink,
    PreviewInviteLink,
    ListPendingContactRequests,
    ApproveContactInvite,
    AcceptInviteLink,
    CreateShareLink,
    ListShares,
    RevokeShareLink,
    PreviewShareLink,
    AcceptShareLink,
    PublishService,
    UnpublishService,
    OpenTunnel,
    CloseTunnel,
    RevokeDevice,
    GenerateDeviceJoinCode,
    PreviewDeviceJoinCode,
    ApproveDeviceJoin,
    ListPendingDeviceJoinRequests,
    ConfirmDeviceJoinRequest,
    PromotePrimaryDevice,
    CosignPrimaryEpoch,
    ExportRecoveryCode,
    RestoreFromRecoveryCode,
    RemoveContact,
    UpdateContactSettings,
    ListSpaces,
    CreateSpace,
    AcceptSpaceInvite,
    ListFolders,
    CreateFolder,
    BrowseFolder,
    SyncFolder,
    FetchFolderFile,
}

/// 单条动作与引擎命令 ID 的对应规格。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopActionSpec {
    pub action: DesktopAction,
    pub command_id: &'static str,
    pub label_zh: &'static str,
}

/// 桌面界面完整动作映射清单（自动化测试据此核验 100% 命中 `aa4c commands`）。
pub const ALL_DESKTOP_ACTIONS: &[DesktopActionSpec] = &[
    DesktopActionSpec {
        action: DesktopAction::RefreshStatus,
        command_id: "status.show",
        label_zh: "刷新本机状态",
    },
    DesktopActionSpec {
        action: DesktopAction::RefreshConfig,
        command_id: "config.get",
        label_zh: "读取设置",
    },
    DesktopActionSpec {
        action: DesktopAction::UpdateConfig,
        command_id: "config.set",
        label_zh: "保存基础设置",
    },
    DesktopActionSpec {
        action: DesktopAction::SetReceiveMode,
        command_id: "nearby.receive_mode.set",
        label_zh: "切换接收模式",
    },
    DesktopActionSpec {
        action: DesktopAction::ListNearby,
        command_id: "nearby.list",
        label_zh: "刷新附近的人",
    },
    DesktopActionSpec {
        action: DesktopAction::ListDevices,
        command_id: "devices.list",
        label_zh: "刷新我的设备",
    },
    DesktopActionSpec {
        action: DesktopAction::ListContacts,
        command_id: "contacts.list",
        label_zh: "刷新联系人",
    },
    DesktopActionSpec {
        action: DesktopAction::ListInbox,
        command_id: "inbox.list",
        label_zh: "刷新收到的",
    },
    DesktopActionSpec {
        action: DesktopAction::ListTransfers,
        command_id: "transfers.list",
        label_zh: "刷新传输列表",
    },
    DesktopActionSpec {
        action: DesktopAction::ListServices,
        command_id: "services.list",
        label_zh: "刷新本机开放服务",
    },
    DesktopActionSpec {
        action: DesktopAction::ListTunnels,
        command_id: "tunnel.list",
        label_zh: "刷新远程访问通道",
    },
    DesktopActionSpec {
        action: DesktopAction::RelayStatus,
        command_id: "relay.status",
        label_zh: "刷新中转站状态",
    },
    DesktopActionSpec {
        action: DesktopAction::SendFiles,
        command_id: "send.files",
        label_zh: "发送文件",
    },
    DesktopActionSpec {
        action: DesktopAction::SendText,
        command_id: "send.text",
        label_zh: "发送文字",
    },
    DesktopActionSpec {
        action: DesktopAction::CancelTransfer,
        command_id: "send.cancel",
        label_zh: "取消传输",
    },
    DesktopActionSpec {
        action: DesktopAction::AcceptInbox,
        command_id: "inbox.accept",
        label_zh: "接收请求",
    },
    DesktopActionSpec {
        action: DesktopAction::AcceptStrangerInbox,
        command_id: "inbox.accept_stranger",
        label_zh: "确认接收附近的人发来的内容",
    },
    DesktopActionSpec {
        action: DesktopAction::RejectInbox,
        command_id: "inbox.reject",
        label_zh: "拒绝请求",
    },
    DesktopActionSpec {
        action: DesktopAction::EnableRelay,
        command_id: "relay.enable",
        label_zh: "开启本机中转站",
    },
    DesktopActionSpec {
        action: DesktopAction::DisableRelay,
        command_id: "relay.disable",
        label_zh: "关闭本机中转站",
    },
    DesktopActionSpec {
        action: DesktopAction::SetSocialRelay,
        command_id: "relay.social.set",
        label_zh: "切换联系人社交中转",
    },
    DesktopActionSpec {
        action: DesktopAction::UseRelay,
        command_id: "relay.use",
        label_zh: "登记使用中转站",
    },
    DesktopActionSpec {
        action: DesktopAction::CreateInviteLink,
        command_id: "contacts.invite.create",
        label_zh: "生成邀请联系人链接",
    },
    DesktopActionSpec {
        action: DesktopAction::ListInvites,
        command_id: "contacts.invite.list",
        label_zh: "查看邀请链接列表",
    },
    DesktopActionSpec {
        action: DesktopAction::RevokeInviteLink,
        command_id: "contacts.invite.revoke",
        label_zh: "撤销邀请链接",
    },
    DesktopActionSpec {
        action: DesktopAction::PreviewInviteLink,
        command_id: "contacts.invite.preview",
        label_zh: "离线预览邀请链接",
    },
    DesktopActionSpec {
        action: DesktopAction::ListPendingContactRequests,
        command_id: "contacts.invite.pending",
        label_zh: "查看待审批的联系人邀请",
    },
    DesktopActionSpec {
        action: DesktopAction::ApproveContactInvite,
        command_id: "contacts.invite.approve",
        label_zh: "批准或拒绝联系人邀请",
    },
    DesktopActionSpec {
        action: DesktopAction::AcceptInviteLink,
        command_id: "contacts.invite.accept",
        label_zh: "申请添加邀请方为联系人",
    },
    DesktopActionSpec {
        action: DesktopAction::CreateShareLink,
        command_id: "share.create",
        label_zh: "生成一次性发送链接",
    },
    DesktopActionSpec {
        action: DesktopAction::ListShares,
        command_id: "share.list",
        label_zh: "查看一次性发送链接",
    },
    DesktopActionSpec {
        action: DesktopAction::RevokeShareLink,
        command_id: "share.revoke",
        label_zh: "撤销一次性发送链接",
    },
    DesktopActionSpec {
        action: DesktopAction::PreviewShareLink,
        command_id: "share.preview",
        label_zh: "离线预览一次性取件链接",
    },
    DesktopActionSpec {
        action: DesktopAction::AcceptShareLink,
        command_id: "share.accept",
        label_zh: "确认通过链接取件",
    },
    DesktopActionSpec {
        action: DesktopAction::PublishService,
        command_id: "services.publish",
        label_zh: "开放本机服务给我的设备",
    },
    DesktopActionSpec {
        action: DesktopAction::UnpublishService,
        command_id: "services.unpublish",
        label_zh: "取消开放本机服务",
    },
    DesktopActionSpec {
        action: DesktopAction::OpenTunnel,
        command_id: "tunnel.open",
        label_zh: "打开远程访问入口",
    },
    DesktopActionSpec {
        action: DesktopAction::CloseTunnel,
        command_id: "tunnel.close",
        label_zh: "关闭远程访问入口",
    },
    DesktopActionSpec {
        action: DesktopAction::RevokeDevice,
        command_id: "devices.revoke",
        label_zh: "移除设备",
    },
    DesktopActionSpec {
        action: DesktopAction::GenerateDeviceJoinCode,
        command_id: "devices.join.code",
        label_zh: "生成 5 分钟设备加入码",
    },
    DesktopActionSpec {
        action: DesktopAction::PreviewDeviceJoinCode,
        command_id: "devices.join.preview",
        label_zh: "离线预览设备加入码",
    },
    DesktopActionSpec {
        action: DesktopAction::ApproveDeviceJoin,
        command_id: "devices.join.approve",
        label_zh: "批准新设备加入我的设备",
    },
    DesktopActionSpec {
        action: DesktopAction::ListPendingDeviceJoinRequests,
        command_id: "devices.join.pending",
        label_zh: "查看待确认的设备入组请求",
    },
    DesktopActionSpec {
        action: DesktopAction::ConfirmDeviceJoinRequest,
        command_id: "devices.join.confirm",
        label_zh: "确认或拒绝加入请求",
    },
    DesktopActionSpec {
        action: DesktopAction::PromotePrimaryDevice,
        command_id: "devices.primary.promote",
        label_zh: "提升为主设备",
    },
    DesktopActionSpec {
        action: DesktopAction::CosignPrimaryEpoch,
        command_id: "devices.primary.cosign",
        label_zh: "主设备二次验证联签",
    },
    DesktopActionSpec {
        action: DesktopAction::ExportRecoveryCode,
        command_id: "me.recovery.export",
        label_zh: "导出恢复码",
    },
    DesktopActionSpec {
        action: DesktopAction::RestoreFromRecoveryCode,
        command_id: "me.recovery.restore",
        label_zh: "凭恢复码恢复身份",
    },
    DesktopActionSpec {
        action: DesktopAction::RemoveContact,
        command_id: "contacts.remove",
        label_zh: "删除联系人",
    },
    DesktopActionSpec {
        action: DesktopAction::UpdateContactSettings,
        command_id: "contacts.settings.set",
        label_zh: "修改联系人免确认设置",
    },
    DesktopActionSpec {
        action: DesktopAction::ListSpaces,
        command_id: "spaces.list",
        label_zh: "刷新共享空间",
    },
    DesktopActionSpec {
        action: DesktopAction::CreateSpace,
        command_id: "spaces.create",
        label_zh: "创建共享空间",
    },
    DesktopActionSpec {
        action: DesktopAction::AcceptSpaceInvite,
        command_id: "spaces.invite.accept",
        label_zh: "接受空间邀请",
    },
    DesktopActionSpec {
        action: DesktopAction::ListFolders,
        command_id: "folders.list",
        label_zh: "刷新共享文件夹",
    },
    DesktopActionSpec {
        action: DesktopAction::CreateFolder,
        command_id: "folders.create",
        label_zh: "创建或调整共享文件夹",
    },
    DesktopActionSpec {
        action: DesktopAction::BrowseFolder,
        command_id: "folders.browse",
        label_zh: "浏览共享文件夹",
    },
    DesktopActionSpec {
        action: DesktopAction::SyncFolder,
        command_id: "folders.sync",
        label_zh: "立即同步空间",
    },
    DesktopActionSpec {
        action: DesktopAction::FetchFolderFile,
        command_id: "folders.fetch",
        label_zh: "按需取回文件",
    },
];

impl DesktopAction {
    pub fn command_id(self) -> &'static str {
        ALL_DESKTOP_ACTIONS
            .iter()
            .find(|spec| spec.action == self)
            .map_or("status.show", |spec| spec.command_id)
    }
}
