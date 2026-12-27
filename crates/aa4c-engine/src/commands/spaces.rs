use aa4c_types::{CommandDescriptor, CommandError, Effect, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{describe, empty_object_schema};
use crate::context::CallerContext;
use crate::engine::{Command, Engine, Session};

struct SpacesList(CommandDescriptor);

impl Command for SpacesList {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(&self, session: &Session, _: &CallerContext, _: &Value) -> Result<Value, CommandError> {
        let Some(live) = session.live() else {
            return Ok(json!({ "spaces": [], "pending_invites": [] }));
        };
        live.list_spaces_json()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateParams {
    name: String,
}

struct SpacesCreate(CommandDescriptor);

impl Command for SpacesCreate {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = CreateParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.create_space(&parsed.name)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberAddParams {
    space_id: String,
    member: String,
    #[serde(default = "default_editor")]
    role: String,
    #[serde(default)]
    target_device: Option<String>,
    #[serde(default)]
    target_addr: Option<String>,
}

fn default_editor() -> String {
    "editor".to_string()
}

struct SpacesMemberAdd(CommandDescriptor);

impl Command for SpacesMemberAdd {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = MemberAddParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.add_space_member(
            &parsed.space_id,
            &parsed.member,
            &parsed.role,
            parsed.target_device.as_deref(),
            parsed.target_addr.as_deref(),
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteAcceptParams {
    space_id: String,
    #[serde(default)]
    invite_package: Option<Value>,
}

struct SpacesInviteAccept(CommandDescriptor);

impl Command for SpacesInviteAccept {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = InviteAcceptParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.accept_space_invite(&parsed.space_id, parsed.invite_package.as_ref())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberRoleParams {
    space_id: String,
    member: String,
    role: String,
}

struct SpacesMemberRole(CommandDescriptor);

impl Command for SpacesMemberRole {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = MemberRoleParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.set_space_member_role(&parsed.space_id, &parsed.member, &parsed.role)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberRemoveParams {
    space_id: String,
    member: String,
}

struct SpacesMemberRemove(CommandDescriptor);

impl Command for SpacesMemberRemove {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = MemberRemoveParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.remove_space_member(&parsed.space_id, &parsed.member)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaveParams {
    space_id: String,
}

struct SpacesLeave(CommandDescriptor);

impl Command for SpacesLeave {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = LeaveParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.leave_space(&parsed.space_id)
    }
}

pub(super) fn register(engine: &mut Engine) {
    engine.register(Box::new(SpacesList(describe(
        "spaces.list",
        "列出已加入的共享空间、成员角色与待接受的空间邀请。",
        Tier::Read,
        empty_object_schema(),
        json!({"type": "object"}),
    ))));

    let mut create = describe(
        "spaces.create",
        "创建一个新的共享空间（当前身份作为唯一所有者签发创世成员链）。",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["name"],
            "properties": { "name": {"type": "string", "minLength": 1} },
            "additionalProperties": false
        }),
        json!({"type": "object"}),
    );
    create.effects = vec![Effect::LocalWrite];
    create.idempotent = false;
    engine.register(Box::new(SpacesCreate(create)));

    let mut add = describe(
        "spaces.member.add",
        "邀请联系人加入共享空间并推进签名成员链（信任级，仅所有者本人可执行）。",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["space_id", "member"],
            "properties": {
                "space_id": {"type": "string"},
                "member": {"type": "string"},
                "role": {"type": "string", "enum": ["editor", "viewer"]},
                "target_device": {"type": "string"},
                "target_addr": {"type": "string"}
            },
            "additionalProperties": false
        }),
        json!({"type": "object"}),
    );
    add.effects = vec![Effect::Trust, Effect::LocalWrite, Effect::Network];
    add.human_step = true;
    add.idempotent = false;
    engine.register(Box::new(SpacesMemberAdd(add)));

    let mut accept = describe(
        "spaces.invite.accept",
        "确认接受空间邀请并验签成员链入库（信任级，需本人确认）。",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["space_id"],
            "properties": {
                "space_id": {"type": "string"},
                "invite_package": {"type": "object"}
            },
            "additionalProperties": false
        }),
        json!({"type": "object"}),
    );
    accept.effects = vec![Effect::Trust, Effect::LocalWrite];
    accept.human_step = true;
    accept.idempotent = false;
    engine.register(Box::new(SpacesInviteAccept(accept)));

    let mut role = describe(
        "spaces.member.role",
        "修改空间成员角色或显式移交空间所有权（信任级，仅所有者本人可执行）。",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["space_id", "member", "role"],
            "properties": {
                "space_id": {"type": "string"},
                "member": {"type": "string"},
                "role": {"type": "string", "enum": ["owner", "editor", "viewer"]}
            },
            "additionalProperties": false
        }),
        json!({"type": "object"}),
    );
    role.effects = vec![Effect::Trust, Effect::LocalWrite];
    role.human_step = true;
    role.idempotent = false;
    engine.register(Box::new(SpacesMemberRole(role)));

    let mut remove = describe(
        "spaces.member.remove",
        "从共享空间移除成员并停止后续同步（信任级，仅所有者本人可执行）。",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["space_id", "member"],
            "properties": {
                "space_id": {"type": "string"},
                "member": {"type": "string"}
            },
            "additionalProperties": false
        }),
        json!({"type": "object"}),
    );
    remove.effects = vec![Effect::Trust, Effect::LocalWrite];
    remove.human_step = true;
    remove.idempotent = false;
    engine.register(Box::new(SpacesMemberRemove(remove)));

    let mut leave = describe(
        "spaces.leave",
        "主动退出指定共享空间并停止后续同步（信任级）。",
        Tier::Trust,
        json!({
            "type": "object",
            "required": ["space_id"],
            "properties": { "space_id": {"type": "string"} },
            "additionalProperties": false
        }),
        json!({"type": "object"}),
    );
    leave.effects = vec![Effect::Trust, Effect::LocalWrite];
    leave.human_step = true;
    engine.register(Box::new(SpacesLeave(leave)));
}
