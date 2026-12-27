use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use aa4c_state::GrantedRoot;
use aa4c_types::Tier;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Ui,
    Cli,
    Mcp,
    Plugin,
    Device,
    Test,
}

/// 文件根目录的授权范围（ADR 0020）。
#[derive(Debug, Clone)]
pub enum RootScope {
    /// 继承系统用户权限（CLI、人在场的界面）。
    Unrestricted,
    /// 受限调用者只持有预打开的命名根目录句柄，拿不到原始路径；空映射表示无权限。
    Granted(BTreeMap<String, Arc<GrantedRoot>>),
}

/// 接收目标的授权策略（ADR 0018）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetScope {
    /// 继承系统用户权限（CLI、界面）。
    Unrestricted,
    /// 受限会话：默认可发给我的设备（除非显式 `--no-my-devices`），联系人须显式授予。
    Restricted {
        allow_my_devices: bool,
        allowed_contacts: BTreeSet<String>,
    },
}

impl TargetScope {
    pub fn allows_my_device(&self) -> bool {
        match self {
            Self::Unrestricted => true,
            Self::Restricted {
                allow_my_devices, ..
            } => *allow_my_devices,
        }
    }

    pub fn allows_contact(&self, target: &str) -> bool {
        match self {
            Self::Unrestricted => true,
            Self::Restricted {
                allowed_contacts, ..
            } => allowed_contacts.contains(target),
        }
    }
}

/// 通用集合授权范围。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope<T: Ord> {
    Unrestricted,
    Only(BTreeSet<T>),
}

impl<T: Ord> Scope<T> {
    pub fn allows(&self, item: &T) -> bool {
        match self {
            Self::Unrestricted => true,
            Self::Only(set) => set.contains(item),
        }
    }
}

/// 由可信入口创建；命令参数里的同名字段一律拒绝，不会进入这里。
#[derive(Debug, Clone)]
pub struct CallerContext {
    pub origin: Origin,
    pub max_tier: Tier,
    pub human_present: bool,
    pub read_roots: RootScope,
    pub write_roots: RootScope,
    pub allowed_targets: TargetScope,
    /// 是否允许创建无指定接收人的一次性发送链接（MCP 需 `--allow-share`）。
    pub allow_share: bool,
    /// 是否允许打开远程访问端口转发（MCP 需 `--allow-tunnel`）。
    pub allow_tunnel: bool,
    /// 单次发送的字节预算；`None` 表示不限。
    pub max_send_bytes: Option<u64>,
    /// 整个会话累计发送字节预算；`None` 表示不限。
    pub max_session_send_bytes: Option<u64>,
    pub request_id: Option<String>,
    pub deadline_epoch_ms: Option<u64>,
}

impl CallerContext {
    fn restricted(origin: Origin, allow_my_devices: bool) -> Self {
        Self {
            origin,
            max_tier: Tier::Act,
            human_present: false,
            read_roots: RootScope::Granted(BTreeMap::new()),
            write_roots: RootScope::Granted(BTreeMap::new()),
            allowed_targets: TargetScope::Restricted {
                allow_my_devices,
                allowed_contacts: BTreeSet::new(),
            },
            allow_share: false,
            allow_tunnel: false,
            max_send_bytes: Some(0),
            max_session_send_bytes: None,
            request_id: None,
            deadline_epoch_ms: None,
        }
    }

    fn unrestricted(origin: Origin, max_tier: Tier, human_present: bool) -> Self {
        Self {
            origin,
            max_tier,
            human_present,
            read_roots: RootScope::Unrestricted,
            write_roots: RootScope::Unrestricted,
            allowed_targets: TargetScope::Unrestricted,
            allow_share: true,
            allow_tunnel: true,
            max_send_bytes: None,
            max_session_send_bytes: None,
            request_id: None,
            deadline_epoch_ms: None,
        }
    }

    /// MCP 会话默认上下文（ADR 0011 / ADR 0018 / ADR 0020）：
    /// 最高 `act`；默认允许发给我的设备，联系人须显式 `--allow-to`；
    /// 没有任何文件根与字节预算，默认不允许分享链接与端口转发。
    pub fn mcp() -> Self {
        Self::restricted(Origin::Mcp, true)
    }

    /// 跨设备调用（`devices.run`）在目标设备上重新生成的受限上下文（ADR 0018）：
    /// 来源为 `Origin::Device`，最高 `act`，路径仅限目标设备的 `inbox` 根目录句柄。
    pub fn remote_device(inbox_root: Arc<GrantedRoot>) -> Self {
        let mut read_roots = BTreeMap::new();
        read_roots.insert("inbox".to_string(), Arc::clone(&inbox_root));
        let mut write_roots = BTreeMap::new();
        write_roots.insert("inbox".to_string(), inbox_root);
        Self {
            origin: Origin::Device,
            max_tier: Tier::Act,
            human_present: false,
            read_roots: RootScope::Granted(read_roots),
            write_roots: RootScope::Granted(write_roots),
            allowed_targets: TargetScope::Restricted {
                allow_my_devices: true,
                allowed_contacts: BTreeSet::new(),
            },
            allow_share: false,
            allow_tunnel: false,
            max_send_bytes: Some(1024 * 1024 * 1024),
            max_session_send_bytes: None,
            request_id: None,
            deadline_epoch_ms: None,
        }
    }

    /// 命令行：继承系统用户权限，最高 `act`（信任变更走界面）。
    pub fn cli() -> Self {
        Self::unrestricted(Origin::Cli, Tier::Act, false)
    }

    /// 界面：`human_present` 为真时才可能进入 `trust`。
    pub fn ui(human_present: bool) -> Self {
        let max = if human_present {
            Tier::Trust
        } else {
            Tier::Act
        };
        Self::unrestricted(Origin::Ui, max, human_present)
    }

    /// 测试台：不限，但不假装人在场。
    pub fn test() -> Self {
        Self::unrestricted(Origin::Test, Tier::Trust, false)
    }

    pub fn allow_trust(mut self) -> Self {
        self.max_tier = Tier::Trust;
        self
    }

    /// 授予一个预打开的只读根目录句柄（绑定根 id）。
    pub fn with_read_root(mut self, root_id: impl Into<String>, root: GrantedRoot) -> Self {
        if let RootScope::Granted(map) = &mut self.read_roots {
            map.insert(root_id.into(), Arc::new(root));
        }
        self
    }

    /// 授予一个预打开的可写根目录句柄（绑定根 id）。
    pub fn with_write_root(mut self, root_id: impl Into<String>, root: GrantedRoot) -> Self {
        if let RootScope::Granted(map) = &mut self.write_roots {
            map.insert(root_id.into(), Arc::new(root));
        }
        self
    }

    /// 显式授予某个联系人发送目标（对应 `--allow-to`）。
    pub fn with_allowed_target(mut self, target: impl Into<String>) -> Self {
        if let TargetScope::Restricted {
            allowed_contacts, ..
        } = &mut self.allowed_targets
        {
            allowed_contacts.insert(target.into());
        }
        self
    }

    /// 禁用「默认允许发给我的设备」（对应 `--no-my-devices`）。
    pub fn with_no_my_devices(mut self) -> Self {
        if let TargetScope::Restricted {
            allow_my_devices, ..
        } = &mut self.allowed_targets
        {
            *allow_my_devices = false;
        }
        self
    }

    pub fn with_allow_share(mut self, allow: bool) -> Self {
        self.allow_share = allow;
        self
    }

    pub fn with_allow_tunnel(mut self, allow: bool) -> Self {
        self.allow_tunnel = allow;
        self
    }

    pub fn with_max_send_bytes(mut self, bytes: u64) -> Self {
        self.max_send_bytes = Some(bytes);
        self
    }

    pub fn with_max_session_send_bytes(mut self, bytes: u64) -> Self {
        self.max_session_send_bytes = Some(bytes);
        self
    }
}
