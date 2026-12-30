use aa4c_types::{CommandDescriptor, CommandError, Effect, PathAccess, Tier};
use serde::Deserialize;
use serde_json::{Value, json};

use super::describe;
use crate::context::CallerContext;
use crate::engine::{Command, Engine, Session};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListParams {
    #[serde(default)]
    space_id: Option<String>,
}

struct FoldersList(CommandDescriptor);

impl Command for FoldersList {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = ListParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Ok(json!({ "folders": [] }));
        };
        live.list_folders_json(parsed.space_id.as_deref())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateParams {
    space_id: String,
    name: String,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    sync_mode: Option<String>,
    #[serde(default)]
    local_path: Option<String>,
}

struct FoldersCreate(CommandDescriptor);

impl Command for FoldersCreate {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        ctx: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = CreateParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        if parsed.local_path.is_some()
            && !matches!(ctx.write_roots, crate::context::RootScope::Unrestricted)
        {
            return Err(CommandError::permission_denied(
                "restricted caller cannot specify arbitrary local_path; omit local_path to use managed folder root",
            ));
        }
        live.create_or_configure_folder(
            &parsed.space_id,
            &parsed.name,
            parsed.folder_id.as_deref(),
            parsed.sync_mode.as_deref(),
            parsed.local_path.as_deref(),
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowseParams {
    space_id: String,
    folder_id: String,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    include_deleted: bool,
}

struct FoldersBrowse(CommandDescriptor);

impl Command for FoldersBrowse {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = BrowseParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.browse_folder_json(
            &parsed.space_id,
            &parsed.folder_id,
            parsed.prefix.as_deref(),
            parsed.include_deleted,
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FetchParams {
    space_id: String,
    folder_id: String,
    rel_path: String,
    #[serde(default)]
    preferred_device: Option<String>,
}

struct FoldersFetch(CommandDescriptor);

impl Command for FoldersFetch {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = FetchParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.fetch_folder_file(
            &parsed.space_id,
            &parsed.folder_id,
            &parsed.rel_path,
            parsed.preferred_device.as_deref(),
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncParams {
    space_id: String,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    peer_device: Option<String>,
    #[serde(default)]
    peer_addr: Option<String>,
    /// P1-03：可选指定必须确认送达的设备列表（设备公钥 hex 或短指纹，例如常开 NAS）；
    /// 若指定设备未确认持有全部最新文件，结果绝不报 `confirmed`。
    #[serde(default)]
    required_peers: Vec<String>,
}

struct FoldersSync(CommandDescriptor);

impl Command for FoldersSync {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        _: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = SyncParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        live.sync_space(
            &parsed.space_id,
            parsed.folder_id.as_deref(),
            parsed.peer_device.as_deref(),
            parsed.peer_addr.as_deref(),
            &parsed.required_peers,
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CameraUploadSetParams {
    space_id: String,
    folder_id: String,
    enabled: bool,
    #[serde(default)]
    source_dir: Option<String>,
}

struct FoldersCameraUploadSet(CommandDescriptor);

impl Command for FoldersCameraUploadSet {
    fn descriptor(&self) -> &CommandDescriptor {
        &self.0
    }

    fn run(
        &self,
        session: &Session,
        ctx: &CallerContext,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let parsed = CameraUploadSetParams::deserialize(params)
            .map_err(|e| CommandError::invalid_params(e.to_string()))?;
        let Some(live) = session.live() else {
            return Err(CommandError::unsupported("engine runtime is not started"));
        };
        if parsed.source_dir.is_some()
            && !matches!(ctx.read_roots, crate::context::RootScope::Unrestricted)
        {
            return Err(CommandError::permission_denied(
                "restricted caller cannot specify arbitrary camera source_dir",
            ));
        }
        live.set_camera_upload(
            &parsed.space_id,
            &parsed.folder_id,
            parsed.enabled,
            parsed.source_dir.as_deref(),
        )
    }
}

pub(super) fn register(engine: &mut Engine) {
    engine.register(Box::new(FoldersList(describe(
        "folders.list",
        "列出已加入空间中的共享文件夹、副本模式与回收站统计。",
        Tier::Read,
        json!({
            "type": "object",
            "properties": { "space_id": {"type": "string"} },
            "additionalProperties": false
        }),
        json!({"type": "object"}),
    ))));

    let mut create = describe(
        "folders.create",
        "在共享空间中创建共享文件夹，或调整本机副本模式（full 完整副本 / on_demand 按需取回）。",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["space_id", "name"],
            "properties": {
                "space_id": {"type": "string"},
                "name": {"type": "string", "minLength": 1},
                "folder_id": {"type": "string"},
                "sync_mode": {"type": "string", "enum": ["full", "on_demand"]},
                "local_path": {"type": "string"}
            },
            "additionalProperties": false
        }),
        json!({"type": "object"}),
    );
    create.effects = vec![Effect::LocalWrite];
    create.path_access = PathAccess::Write;
    engine.register(Box::new(FoldersCreate(create)));

    engine.register(Box::new(FoldersBrowse(describe(
        "folders.browse",
        "浏览共享文件夹的元数据索引与 30 天回收站（按需模式未下载文件也可直接浏览）。",
        Tier::Read,
        json!({
            "type": "object",
            "required": ["space_id", "folder_id"],
            "properties": {
                "space_id": {"type": "string"},
                "folder_id": {"type": "string"},
                "prefix": {"type": "string"},
                "include_deleted": {"type": "boolean"}
            },
            "additionalProperties": false
        }),
        json!({"type": "object"}),
    ))));

    let mut fetch = describe(
        "folders.fetch",
        "从持有完整副本的在线设备（如家里常开 NAS）按需取回共享文件夹中的指定文件。",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["space_id", "folder_id", "rel_path"],
            "properties": {
                "space_id": {"type": "string"},
                "folder_id": {"type": "string"},
                "rel_path": {"type": "string"},
                "preferred_device": {"type": "string"}
            },
            "additionalProperties": false
        }),
        json!({"type": "object"}),
    );
    fetch.effects = vec![Effect::Network, Effect::LocalWrite];
    engine.register(Box::new(FoldersFetch(fetch)));

    let mut sync = describe(
        "folders.sync",
        "扫描本机目录与相册备份，并与在线成员及常开设备同步共享文件夹索引与内容。",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["space_id"],
            "properties": {
                "space_id": {"type": "string"},
                "folder_id": {"type": "string"},
                "peer_device": {"type": "string"},
                "peer_addr": {"type": "string"},
                "required_peers": {"type": "array", "items": {"type": "string"}}
            },
            "additionalProperties": false
        }),
        json!({"type": "object"}),
    );
    sync.effects = vec![Effect::Network, Effect::LocalWrite];
    engine.register(Box::new(FoldersSync(sync)));

    let mut cam = describe(
        "folders.camera_upload.set",
        "配置共享文件夹的相机相册自动上传目录并立即触发增量上传。",
        Tier::Act,
        json!({
            "type": "object",
            "required": ["space_id", "folder_id", "enabled"],
            "properties": {
                "space_id": {"type": "string"},
                "folder_id": {"type": "string"},
                "enabled": {"type": "boolean"},
                "source_dir": {"type": "string"}
            },
            "additionalProperties": false
        }),
        json!({"type": "object"}),
    );
    cam.effects = vec![Effect::LocalWrite, Effect::Network];
    cam.path_access = PathAccess::Read;
    engine.register(Box::new(FoldersCameraUploadSet(cam)));
}
