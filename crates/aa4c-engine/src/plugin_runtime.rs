//! S16 Wasm 插件安装、动态命令注册、事件钩子与受限意图执行器（ADR 0008 / book/src/plugins.md）。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::PoisonError;
use std::time::{SystemTime, UNIX_EPOCH};

use aa4c_plugins::{PluginHook, PluginIntent, PluginManifest, WasmPluginHost, split_semantic_dir};
use aa4c_state::InstalledPluginRecord;
use aa4c_types::{CommandDescriptor, CommandError, Effect, ErrorCode, PathAccess, Tier};
use serde_json::{Value, json};

use crate::runtime::LiveRuntime;

/// `inspect_received_prefix` 授权后最多提供的文件头部字节数：64 KiB。
const MAX_INSPECT_PREFIX_BYTES: usize = 64 * 1024;
/// 插件通知频控：每插件每 60 秒最多推送 10 条 `plugin.notify`。
const MAX_NOTIFY_PER_MINUTE: usize = 10;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn hex_encode_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// 意图执行结果摘要。
#[derive(Debug, Default)]
pub(crate) struct IntentExecReport {
    pub moved: Vec<Value>,
    pub tagged: Vec<Value>,
    pub notified: Vec<String>,
    pub rejected: Vec<Value>,
}

impl LiveRuntime {
    fn plugins_dir(&self) -> PathBuf {
        self.data_dir_path().join("plugins")
    }

    /// 列出已安装插件及当前文件标签（`plugin.list`）。
    pub(crate) fn list_plugins_json(&self) -> Result<Value, CommandError> {
        let (records, tags) = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            let plugins = store
                .list_plugins()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            let tags = store
                .list_file_tags()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            (plugins, tags)
        };
        let items: Vec<Value> = records
            .into_iter()
            .map(|r| {
                let manifest: Option<PluginManifest> = serde_json::from_str(&r.manifest_json).ok();
                let commands: Vec<String> = manifest
                    .as_ref()
                    .map(|m| {
                        m.commands
                            .iter()
                            .map(|c| m.full_command_id(&c.name))
                            .collect()
                    })
                    .unwrap_or_default();
                let hooks: Vec<&str> = manifest
                    .as_ref()
                    .map(|m| m.hooks.iter().copied().map(PluginHook::as_str).collect())
                    .unwrap_or_default();
                json!({
                    "id": r.id,
                    "name": r.name,
                    "version": r.version,
                    "wasm_blake3": r.wasm_blake3,
                    "hooks": hooks,
                    "commands": commands,
                    "granted_dirs": r.granted_dirs,
                    "grant_inspect_prefix": r.grant_inspect_prefix,
                    "installed_at": r.installed_at,
                })
            })
            .collect();
        Ok(json!({
            "plugins": items,
            "file_tags": tags,
        }))
    }

    /// 安装 `.wasm` 插件（`plugin.install`，`Tier::Trust` 人类专属）。
    ///
    /// 宿主只信任 `.wasm` 导出的 manifest；拒绝任何带宿主导入、畸形或越界模块。
    pub(crate) fn install_plugin(
        &self,
        wasm_path: &str,
        granted_dirs_input: BTreeMap<String, String>,
        grant_inspect_prefix: bool,
    ) -> Result<Value, CommandError> {
        let wasm_bytes = fs::read(Path::new(wasm_path))
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("read wasm plugin: {e}")))?;
        let host = WasmPluginHost::default();
        let manifest = host.inspect_wasm(&wasm_bytes).map_err(|e| {
            CommandError::permission_denied(format!("plugin rejected by sandbox: {e}"))
        })?;

        // 核验安装人授予的目录槽位必须都在插件申请的 `move_within` 列表内。
        let allowed_slots: BTreeSet<&str> = manifest
            .capabilities
            .move_within
            .iter()
            .map(String::as_str)
            .collect();
        let mut granted_dirs = BTreeMap::new();
        for (slot, dir) in granted_dirs_input {
            if !allowed_slots.contains(slot.as_str()) {
                return Err(CommandError::invalid_params(format!(
                    "slot `{slot}` was not requested in plugin manifest.capabilities.move_within"
                )));
            }
            let dir_path = PathBuf::from(&dir);
            fs::create_dir_all(&dir_path).map_err(|e| {
                CommandError::new(ErrorCode::Io, format!("prepare granted dir: {e}"))
            })?;
            granted_dirs.insert(slot, dir);
        }
        // 若插件申请了 `inbox` 且调用者未显式覆盖，默认映射为本机「收到的」目录。
        if allowed_slots.contains("inbox") && !granted_dirs.contains_key("inbox") {
            granted_dirs.insert(
                "inbox".to_string(),
                self.save_dir_path().to_string_lossy().into_owned(),
            );
        }
        let effective_inspect_prefix =
            grant_inspect_prefix && manifest.capabilities.inspect_received_prefix;

        let plugins_dir = self.plugins_dir();
        fs::create_dir_all(&plugins_dir)
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        let wasm_filename = format!("{}.wasm", manifest.id);
        let dest_wasm = plugins_dir.join(&wasm_filename);
        fs::write(&dest_wasm, &wasm_bytes)
            .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;

        let wasm_blake3 = blake3::hash(&wasm_bytes).to_hex().to_string();
        let manifest_json = serde_json::to_string(&manifest)
            .map_err(|e| CommandError::internal(format!("encode manifest: {e}")))?;
        let registered_commands: Vec<String> = manifest
            .commands
            .iter()
            .map(|c| manifest.full_command_id(&c.name))
            .collect();

        let rec = InstalledPluginRecord {
            id: manifest.id.clone(),
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            wasm_filename,
            wasm_blake3: wasm_blake3.clone(),
            manifest_json,
            granted_dirs: granted_dirs.clone(),
            grant_inspect_prefix: effective_inspect_prefix,
            installed_at: now_secs(),
        };

        {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            let mut list = store
                .list_plugins()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            list.retain(|p| p.id != rec.id);
            list.push(rec);
            store
                .save_plugins(&list)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
        }

        Ok(json!({
            "id": manifest.id,
            "name": manifest.name,
            "version": manifest.version,
            "wasm_blake3": wasm_blake3,
            "registered_commands": registered_commands,
            "granted_dirs": granted_dirs,
            "grant_inspect_prefix": effective_inspect_prefix,
        }))
    }

    /// 卸载插件并清理 `.wasm` 与持久化记录（`plugin.remove`，`Tier::Trust` 人类专属）。
    pub(crate) fn remove_plugin(&self, plugin_id: &str) -> Result<Value, CommandError> {
        let removed = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            let mut list = store
                .list_plugins()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            let pos = list
                .iter()
                .position(|p| p.id == plugin_id)
                .ok_or_else(|| CommandError::not_found(format!("plugin not found: {plugin_id}")))?;
            let rec = list.remove(pos);
            store
                .save_plugins(&list)
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?;
            rec
        };
        let _ = fs::remove_file(self.plugins_dir().join(&removed.wasm_filename));
        Ok(json!({
            "removed": true,
            "id": removed.id,
        }))
    }

    /// 生成所有已安装插件声明的动态命令描述（`plugin.<id>.<name>`，静态 `Tier::Act`，永不为 `Trust`）。
    pub(crate) fn plugin_command_descriptors(&self) -> Vec<CommandDescriptor> {
        let records = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store.list_plugins().unwrap_or_default()
        };
        let mut out = Vec::new();
        for rec in records {
            let Ok(manifest) = serde_json::from_str::<PluginManifest>(&rec.manifest_json) else {
                continue;
            };
            for cmd in &manifest.commands {
                out.push(CommandDescriptor {
                    id: manifest.full_command_id(&cmd.name),
                    summary: format!("[插件 {}] {}", manifest.name, cmd.summary),
                    params: cmd.params.clone(),
                    result: json!({"type": "object"}),
                    tier: Tier::Act,
                    effects: vec![Effect::LocalWrite],
                    path_access: PathAccess::None,
                    long_running: false,
                    human_step: false,
                    idempotent: false,
                });
            }
        }
        out
    }

    /// 查找指定 `plugin.<id>.<name>` 对应的动态命令描述。
    pub(crate) fn find_plugin_command_descriptor(
        &self,
        full_id: &str,
    ) -> Option<CommandDescriptor> {
        self.plugin_command_descriptors()
            .into_iter()
            .find(|d| d.id == full_id)
    }

    /// 执行已安装插件声明的命令 `plugin.<id>.<name>` 并受限执行返回的意图。
    pub(crate) fn invoke_plugin_command(
        &self,
        full_id: &str,
        params: &Value,
    ) -> Result<Value, CommandError> {
        let (rec, manifest, cmd_name) = self.resolve_plugin_command(full_id)?;
        let wasm_bytes = fs::read(self.plugins_dir().join(&rec.wasm_filename))
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("load plugin wasm: {e}")))?;

        // 收集当前收件箱目录内的普通文件列表交给插件（仅限 `save_dir` 内的既有收件文件）。
        let inbox_files = list_inbox_relative_files(self.save_dir_path());
        let dry_run = params
            .get("dry_run")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let event = json!({
            "kind": "command",
            "command": cmd_name,
            "params": params,
            "files": inbox_files,
        });
        let host = WasmPluginHost::default();
        let intents = host.invoke(&wasm_bytes, &event).map_err(|e| {
            CommandError::permission_denied(format!("plugin execution rejected: {e}"))
        })?;

        if dry_run {
            return Ok(json!({
                "plugin_id": rec.id,
                "command": full_id,
                "dry_run": true,
                "intents": intents,
            }));
        }

        let allowed_files: BTreeSet<String> = inbox_files.into_iter().collect();
        let report = self.execute_plugin_intents(&rec, &manifest, &allowed_files, &intents);
        Ok(json!({
            "plugin_id": rec.id,
            "command": full_id,
            "dry_run": false,
            "moved": report.moved,
            "tagged": report.tagged,
            "notified": report.notified,
            "rejected": report.rejected,
        }))
    }

    /// 收到文件落盘后触发所有订阅 `on_receive` 的已安装插件（单个插件异常绝不影响主流程）。
    pub(crate) fn run_on_receive_plugins(
        &self,
        received_files: &[String],
        from_device: &str,
        relation: &str,
    ) {
        if received_files.is_empty() {
            return;
        }
        let records = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store.list_plugins().unwrap_or_default()
        };
        if records.is_empty() {
            return;
        }
        let host = WasmPluginHost::default();
        let allowed_files: BTreeSet<String> = received_files.iter().cloned().collect();

        for rec in records {
            let Ok(manifest) = serde_json::from_str::<PluginManifest>(&rec.manifest_json) else {
                continue;
            };
            if !manifest.hooks.contains(&PluginHook::OnReceive) {
                continue;
            }
            let Ok(wasm_bytes) = fs::read(self.plugins_dir().join(&rec.wasm_filename)) else {
                continue;
            };

            let prefixes = if rec.grant_inspect_prefix {
                let mut map = serde_json::Map::new();
                for rel in received_files {
                    let abs = self.save_dir_path().join(rel);
                    if let Ok(mut f) = fs::File::open(&abs) {
                        let mut buf = vec![0u8; MAX_INSPECT_PREFIX_BYTES];
                        if let Ok(n) = f.read(&mut buf)
                            && let Some(slice) = buf.get(..n)
                        {
                            map.insert(rel.clone(), Value::String(hex_encode_bytes(slice)));
                        }
                    }
                }
                Some(Value::Object(map))
            } else {
                None
            };

            let event = json!({
                "kind": "hook",
                "hook": "on_receive",
                "from_device": from_device,
                "relation": relation,
                "files": received_files,
                "prefixes_hex": prefixes,
            });
            if let Ok(intents) = host.invoke(&wasm_bytes, &event) {
                let _ = self.execute_plugin_intents(&rec, &manifest, &allowed_files, &intents);
            }
        }
    }

    fn resolve_plugin_command(
        &self,
        full_id: &str,
    ) -> Result<(InstalledPluginRecord, PluginManifest, String), CommandError> {
        let records = {
            let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            store
                .list_plugins()
                .map_err(|e| CommandError::new(ErrorCode::Io, e.to_string()))?
        };
        for rec in records {
            let Ok(manifest) = serde_json::from_str::<PluginManifest>(&rec.manifest_json) else {
                continue;
            };
            if let Some(cmd_name) = manifest
                .commands
                .iter()
                .find(|cmd| manifest.full_command_id(&cmd.name) == full_id)
                .map(|cmd| cmd.name.clone())
            {
                return Ok((rec, manifest, cmd_name));
            }
        }
        Err(CommandError::not_found(format!(
            "unknown plugin command: {full_id}"
        )))
    }

    /// 按安装时人确认的能力边界逐条校验并执行插件意图。
    fn execute_plugin_intents(
        &self,
        rec: &InstalledPluginRecord,
        manifest: &PluginManifest,
        allowed_files: &BTreeSet<String>,
        intents: &[PluginIntent],
    ) -> IntentExecReport {
        let mut report = IntentExecReport::default();
        let mut current_locations: BTreeMap<String, PathBuf> = allowed_files
            .iter()
            .map(|rel| (rel.clone(), self.save_dir_path().join(rel)))
            .collect();

        for intent in intents {
            match intent {
                PluginIntent::MoveTo { file, dir } => {
                    // 1. 只能操作本次钩子/命令明确交出的文件，绝不允许凭路径碰其他文件！
                    let Some(src_path) = current_locations.get(file).cloned() else {
                        report.rejected.push(json!({
                            "intent": "move_to",
                            "file": file,
                            "reason": "file was not handed to this plugin invocation",
                        }));
                        continue;
                    };
                    let Ok((slot, subpath)) = split_semantic_dir(dir) else {
                        report.rejected.push(json!({
                            "intent": "move_to",
                            "dir": dir,
                            "reason": "invalid semantic target dir",
                        }));
                        continue;
                    };
                    // 2. 目标槽位必须同时在 manifest 申请清单与安装人确认授予的目录表里！
                    if !manifest.capabilities.move_within.iter().any(|s| s == slot) {
                        report.rejected.push(json!({
                            "intent": "move_to",
                            "dir": dir,
                            "reason": format!("slot `{slot}` not declared in plugin capabilities"),
                        }));
                        continue;
                    }
                    let Some(granted_root_str) = rec.granted_dirs.get(slot) else {
                        report.rejected.push(json!({
                            "intent": "move_to",
                            "dir": dir,
                            "reason": format!("slot `{slot}` was not granted during installation"),
                        }));
                        continue;
                    };
                    let mut target_dir = PathBuf::from(granted_root_str);
                    if let Some(sub) = subpath {
                        target_dir = target_dir.join(sub);
                    }
                    let Some(file_name) = Path::new(file).file_name() else {
                        continue;
                    };
                    let dst_path = target_dir.join(file_name);
                    if !src_path.is_file() {
                        report.rejected.push(json!({
                            "intent": "move_to",
                            "file": file,
                            "reason": "source file no longer exists",
                        }));
                        continue;
                    }
                    if fs::create_dir_all(&target_dir).is_err() {
                        report.rejected.push(json!({
                            "intent": "move_to",
                            "dir": dir,
                            "reason": "cannot create destination directory",
                        }));
                        continue;
                    }
                    let moved_ok = if fs::rename(&src_path, &dst_path).is_ok() {
                        true
                    } else if fs::copy(&src_path, &dst_path).is_ok() {
                        fs::remove_file(&src_path).is_ok()
                    } else {
                        false
                    };
                    if moved_ok {
                        current_locations.insert(file.clone(), dst_path.clone());
                        report.moved.push(json!({
                            "file": file,
                            "to": dst_path.to_string_lossy(),
                        }));
                    } else {
                        report.rejected.push(json!({
                            "intent": "move_to",
                            "file": file,
                            "reason": "io error while moving file",
                        }));
                    }
                }
                PluginIntent::Tag { file, tags } => {
                    if !allowed_files.contains(file) {
                        report.rejected.push(json!({
                            "intent": "tag",
                            "file": file,
                            "reason": "file was not handed to this plugin invocation",
                        }));
                        continue;
                    }
                    let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                    let mut all_tags = store.list_file_tags().unwrap_or_default();
                    let entry = all_tags.entry(file.clone()).or_default();
                    for t in tags {
                        if !entry.iter().any(|existing| existing == t) {
                            entry.push(t.clone());
                        }
                    }
                    let _ = store.save_file_tags(&all_tags);
                    report.tagged.push(json!({
                        "file": file,
                        "tags": tags,
                    }));
                }
                PluginIntent::Notify { text } => {
                    let allowed_notify = {
                        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                        let now = now_secs();
                        let window = state
                            .plugin_notify_windows
                            .entry(rec.id.clone())
                            .or_default();
                        while let Some(&front) = window.front() {
                            if now.saturating_sub(front) >= 60 {
                                window.pop_front();
                            } else {
                                break;
                            }
                        }
                        if window.len() < MAX_NOTIFY_PER_MINUTE {
                            window.push_back(now);
                            true
                        } else {
                            false
                        }
                    };
                    if allowed_notify {
                        self.events.publish(
                            "plugin.notify",
                            json!({
                                "plugin_id": rec.id,
                                "plugin_name": rec.name,
                                "text": text,
                            }),
                        );
                        report.notified.push(text.clone());
                    } else {
                        report.rejected.push(json!({
                            "intent": "notify",
                            "reason": "notification rate limit exceeded (max 10/min)",
                        }));
                    }
                }
            }
        }
        report
    }
}

fn list_inbox_relative_files(save_dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(save_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".aa4c-part") && !name.starts_with(".aa4c-") {
                out.push(name);
            }
        }
    }
    out.sort();
    out
}
