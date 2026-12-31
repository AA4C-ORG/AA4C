use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aa4c_state::GrantedRoot;
use aa4c_types::{CommandError, Tier};
use serde_json::{Value, json};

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
    /// 当前会话已累计发起发送/排队的字节数（跨单会话内所有调用共享，新会话归零，P1-05）。
    pub session_bytes_used: Arc<AtomicU64>,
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
            session_bytes_used: Arc::new(AtomicU64::new(0)),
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
            session_bytes_used: Arc::new(AtomicU64::new(0)),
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
            session_bytes_used: Arc::new(AtomicU64::new(0)),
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

    /// 引擎层强制只读模式（`aa4c mcp --read-only`）：
    /// 仅允许 `Tier::Read` 命令可见与执行，彻底禁止任何 `act` / `trust` 命令（含分享与端口转发）。
    pub fn read_only(mut self) -> Self {
        self.max_tier = Tier::Read;
        self.allow_share = false;
        self.allow_tunnel = false;
        self.max_send_bytes = Some(0);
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

    /// 校验本次待发字节数是否同时满足单次预算与整个会话累计预算（P1-05）。
    pub fn check_send_budget(&self, bytes: u64) -> Result<(), CommandError> {
        if let Some(budget) = self.max_send_bytes
            && bytes > budget
        {
            return Err(
                CommandError::permission_denied("request exceeds the byte budget")
                    .with_hint("ask the user to raise it with --max-send-bytes"),
            );
        }
        if let Some(session_budget) = self.max_session_send_bytes {
            let used = self.session_bytes_used.load(Ordering::Relaxed);
            if used.saturating_add(bytes) > session_budget {
                return Err(CommandError::permission_denied(format!(
                    "request exceeds the session byte budget (used {used} + requested {bytes} > limit {session_budget})"
                ))
                .with_hint("start a new session or ask the user to raise --max-session-send-bytes"));
            }
        }
        Ok(())
    }

    /// 在发送/排队/分享成功受理后累加当前会话已消耗的发送字节数（P1-05）。
    pub fn record_send_bytes(&self, bytes: u64) {
        self.session_bytes_used.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn session_bytes_used(&self) -> u64 {
        self.session_bytes_used.load(Ordering::Relaxed)
    }

    /// 生成面向 MCP/人核对的当前会话能力边界摘要（不泄露任何系统绝对路径，P1-05）。
    pub fn session_summary_json(&self) -> Value {
        let origin_str = match self.origin {
            Origin::Ui => "ui",
            Origin::Cli => "cli",
            Origin::Mcp => "mcp",
            Origin::Plugin => "plugin",
            Origin::Device => "device",
            Origin::Test => "test",
        };
        let (read_roots, read_roots_unrestricted) = match &self.read_roots {
            RootScope::Unrestricted => (Vec::new(), true),
            RootScope::Granted(map) => (map.keys().cloned().collect::<Vec<_>>(), false),
        };
        let (write_roots, write_roots_unrestricted) = match &self.write_roots {
            RootScope::Unrestricted => (Vec::new(), true),
            RootScope::Granted(map) => (map.keys().cloned().collect::<Vec<_>>(), false),
        };
        let (allow_my_devices, allowed_contacts, targets_unrestricted) = match &self.allowed_targets
        {
            TargetScope::Unrestricted => (true, Vec::new(), true),
            TargetScope::Restricted {
                allow_my_devices,
                allowed_contacts,
            } => (
                *allow_my_devices,
                allowed_contacts.iter().cloned().collect::<Vec<_>>(),
                false,
            ),
        };
        let mut hidden_groups = Vec::new();
        if self.max_tier < Tier::Act {
            hidden_groups.push(json!({
                "group": "act",
                "reason": "disabled by engine-enforced --read-only mode; only read-tier inspection commands are visible and callable",
                "flag": "remove --read-only to allow act commands within granted scopes"
            }));
        }
        if self.max_tier < Tier::Trust {
            hidden_groups.push(json!({
                "group": "trust",
                "reason": "hidden by default under ADR 0011; trust changes require a person in the AA4C app",
                "flag": "--allow-trust (still requires human_present=true to execute)"
            }));
        }
        if !self.allow_share {
            hidden_groups.push(json!({
                "group": "share_links",
                "commands": ["share.create", "share.revoke"],
                "reason": "creating one-time share links is disabled by default in MCP sessions",
                "flag": "--allow-share"
            }));
        }
        if !self.allow_tunnel {
            hidden_groups.push(json!({
                "group": "tunnels",
                "commands": ["tunnel.open", "tunnel.close"],
                "reason": "opening remote service port forwards is disabled by default in MCP sessions",
                "flag": "--allow-tunnel"
            }));
        }

        json!({
            "origin": origin_str,
            "max_tier": self.max_tier,
            "read_only": self.max_tier == Tier::Read,
            "human_present": self.human_present,
            "human_step_policy": "Commands with human_step=true cannot be completed by MCP even when visible; stop and hand back to the user in the AA4C app.",
            "read_roots_unrestricted": read_roots_unrestricted,
            "granted_read_roots": read_roots,
            "write_roots_unrestricted": write_roots_unrestricted,
            "granted_write_roots": write_roots,
            "targets_unrestricted": targets_unrestricted,
            "allow_my_devices": allow_my_devices,
            "allowed_contacts": allowed_contacts,
            "allow_share": self.allow_share,
            "allow_tunnel": self.allow_tunnel,
            "allow_trust_listing": self.max_tier >= Tier::Trust,
            "max_send_bytes": self.max_send_bytes,
            "max_session_send_bytes": self.max_session_send_bytes,
            "session_bytes_used": self.session_bytes_used(),
            "hidden_tool_groups": hidden_groups,
        })
    }
}
