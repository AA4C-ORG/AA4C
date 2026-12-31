//! 授予的文件根句柄沙箱（ADR 0020）。
//!
//! - `cap_std::ambient_authority()` 全仓只允许出现在 [`GrantedRoot::open_ambient`] 这一处；
//! - 所有读写相对预打开目录句柄完成，拒绝符号链接（含指向根内与根外）、`..`、绝对路径、
//!   反斜杠、Windows 盘符/UNC/`\\?\` 与保留设备名；
//! - 引擎与命令层只持有 `GrantedRoot`，拿不到原始文件系统路径。

use std::fmt;
use std::io::{self, Write};
use std::path::Path;

use aa4c_wire::validate_relative_path;
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, File, OpenOptions};

use crate::error::StateError;

/// 目录列举返回的安全条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

/// 预打开的授予根目录句柄（不可导出原始路径）。
pub struct GrantedRoot {
    dir: Dir,
}

impl fmt::Debug for GrantedRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GrantedRoot(<dir-handle>)")
    }
}

impl GrantedRoot {
    /// 启动入口唯一允许的 `ambient_authority()` 调用：把用户显式授予的目录打开为目录句柄。
    pub fn open_ambient(path: &Path) -> Result<Self, StateError> {
        let dir = Dir::open_ambient_dir(path, cap_std::ambient_authority())?;
        Ok(Self { dir })
    }

    /// 以只读方式打开相对路径指向的普通文件（不跟随任何中间或末尾符号链接）。
    pub fn open_read(&self, rel_path: &str) -> Result<File, StateError> {
        let components = split_validated_components(rel_path)?;
        let (parent, file_name) = self.open_parent_dir(&components)?;
        ensure_not_symlink_if_exists(&parent, file_name)?;
        // Windows 上对目录调用 CreateFileW(GENERIC_READ) 会返回 ERROR_ACCESS_DENIED，
        // 先经预打开父目录句柄判别非普通文件，保证三平台返回一致的 "target is not a regular file"。
        if let Ok(meta) = parent.symlink_metadata(file_name)
            && !meta.is_file()
        {
            return Err(StateError::SandboxDenied("target is not a regular file"));
        }

        let mut opts = OpenOptions::new();
        opts.read(true);
        opts.follow(FollowSymlinks::No);
        let file = parent.open_with(file_name, &opts).map_err(map_open_error)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(StateError::SandboxDenied("target is not a regular file"));
        }
        Ok(file)
    }

    /// 通过预打开句柄安全打开文件并返回其字节长度（避免 check-then-use 竞态）。
    pub fn file_len(&self, rel_path: &str) -> Result<u64, StateError> {
        let file = self.open_read(rel_path)?;
        let meta = file.metadata()?;
        Ok(meta.len())
    }

    /// 独占创建新普通文件（拒绝覆写已有文件或符号链接）。
    pub fn create_new(&self, rel_path: &str) -> Result<File, StateError> {
        let components = split_validated_components(rel_path)?;
        let (parent, file_name) = self.open_parent_dir(&components)?;
        ensure_not_symlink_if_exists(&parent, file_name)?;

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        opts.follow(FollowSymlinks::No);
        parent.open_with(file_name, &opts).map_err(map_open_error)
    }

    /// 逐级创建目录（每一级都不允许是符号链接）。
    pub fn create_dir(&self, rel_path: &str) -> Result<(), StateError> {
        let components = split_validated_components(rel_path)?;
        let mut current = self.dir.try_clone()?;
        for component in components {
            match current.symlink_metadata(component) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(StateError::SandboxDenied("symlink component is forbidden"));
                    }
                    if !meta.is_dir() {
                        return Err(StateError::SandboxDenied(
                            "non-directory component blocks directory creation",
                        ));
                    }
                    current = open_subdir_no_symlink(&current, component)?;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    current.create_dir(component)?;
                    current = open_subdir_no_symlink(&current, component)?;
                }
                Err(err) => return Err(map_open_error(err)),
            }
        }
        Ok(())
    }

    /// 同目录临时文件 + `sync_all` + 原子重命名写入（拒绝覆写或跟随符号链接）。
    pub fn atomic_write(&self, rel_path: &str, data: &[u8]) -> Result<(), StateError> {
        let components = split_validated_components(rel_path)?;
        let (parent, file_name) = self.open_parent_dir(&components)?;
        ensure_not_symlink_if_exists(&parent, file_name)?;

        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).map_err(|_| StateError::RngFailed)?;
        let tmp_name = format!(".aa4c-tmp-{}", hex_8(&rand_bytes));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        opts.follow(FollowSymlinks::No);
        let mut tmp_file = parent.open_with(&tmp_name, &opts).map_err(map_open_error)?;

        let write_result = (|| -> Result<(), StateError> {
            tmp_file.write_all(data)?;
            tmp_file.sync_all()?;
            Ok(())
        })();
        drop(tmp_file);

        if let Err(err) = write_result {
            let _ = parent.remove_file(&tmp_name);
            return Err(err);
        }

        // 重命名前再次确认目标不是符号链接或目录，降低竞态风险。
        if let Err(err) = ensure_not_symlink_or_dir_if_exists(&parent, file_name) {
            let _ = parent.remove_file(&tmp_name);
            return Err(err);
        }

        if let Err(err) = parent.rename(&tmp_name, &parent, file_name) {
            let _ = parent.remove_file(&tmp_name);
            return Err(map_open_error(err));
        }
        Ok(())
    }

    /// 以读写方式打开或创建普通文件（用于 `.aa4c-part` 续传写入，严禁符号链接）。
    pub fn open_read_write(&self, rel_path: &str) -> Result<File, StateError> {
        let components = split_validated_components(rel_path)?;
        let (parent, file_name) = self.open_parent_dir(&components)?;
        ensure_not_symlink_or_dir_if_exists(&parent, file_name)?;

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        opts.follow(FollowSymlinks::No);
        let file = parent.open_with(file_name, &opts).map_err(map_open_error)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(StateError::SandboxDenied("target is not a regular file"));
        }
        Ok(file)
    }

    /// 在同一父目录句柄内将未完成文件（如 `.aa4c-part`）原子重命名为最终文件（拒绝覆写符号链接或目录）。
    pub fn rename_file(&self, from_rel: &str, to_rel: &str) -> Result<(), StateError> {
        let from_parts = split_validated_components(from_rel)?;
        let to_parts = split_validated_components(to_rel)?;
        let (from_parent, from_name) = self.open_parent_dir(&from_parts)?;
        let (to_parent, to_name) = self.open_parent_dir(&to_parts)?;
        ensure_not_symlink_or_dir_if_exists(&from_parent, from_name)?;
        ensure_not_symlink_or_dir_if_exists(&to_parent, to_name)?;
        from_parent
            .rename(from_name, &to_parent, to_name)
            .map_err(map_open_error)?;
        Ok(())
    }

    /// 安全删除普通文件（用于显式取消时清理 `.aa4c-part`，拒绝删除符号链接或目录）。
    pub fn remove_file_if_exists(&self, rel_path: &str) -> Result<bool, StateError> {
        let components = split_validated_components(rel_path)?;
        let (parent, file_name) = self.open_parent_dir(&components)?;
        match parent.symlink_metadata(file_name) {
            Ok(meta) if meta.file_type().is_symlink() => {
                Err(StateError::SandboxDenied("refusing to remove symlink"))
            }
            Ok(meta) if meta.is_dir() => Err(StateError::SandboxDenied(
                "refusing to remove directory as file",
            )),
            Ok(_) => {
                parent.remove_file(file_name).map_err(map_open_error)?;
                Ok(true)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(map_open_error(err)),
        }
    }

    /// 列出根目录或指定子目录下的非符号链接条目（按名称排序）。
    pub fn read_dir(&self, rel_path: Option<&str>) -> Result<Vec<RootEntry>, StateError> {
        let target = match rel_path {
            None => self.dir.try_clone()?,
            Some(path) => {
                let components = split_validated_components(path)?;
                let mut current = self.dir.try_clone()?;
                for component in components {
                    current = open_subdir_no_symlink(&current, component)?;
                }
                current
            }
        };

        let mut entries = Vec::new();
        for item in target.entries()? {
            let entry = item?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let meta = match target.symlink_metadata(&name) {
                Ok(m) => m,
                Err(_) => continue,
            };
            // 严禁把符号链接暴露给受限调用者。
            if meta.file_type().is_symlink() {
                continue;
            }
            entries.push(RootEntry {
                name,
                is_dir: meta.is_dir(),
                size: if meta.is_file() { meta.len() } else { 0 },
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    fn open_parent_dir<'a>(&self, components: &[&'a str]) -> Result<(Dir, &'a str), StateError> {
        let (last, parents) = components
            .split_last()
            .ok_or(StateError::SandboxDenied("empty relative path"))?;
        let mut current = self.dir.try_clone()?;
        for &parent in parents {
            current = open_subdir_no_symlink(&current, parent)?;
        }
        Ok((current, *last))
    }
}

fn split_validated_components(rel_path: &str) -> Result<Vec<&str>, StateError> {
    // 复用 L0 严格相对路径检查：拒绝绝对路径、..、.、反斜杠、盘符、UNC、Windows 设备名、控制字符等。
    validate_relative_path(rel_path)
        .map_err(|_| StateError::SandboxDenied("path rejected by lexical sandbox check"))?;
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.is_empty() {
        return Err(StateError::SandboxDenied("empty relative path"));
    }
    Ok(parts)
}

fn open_subdir_no_symlink(parent: &Dir, component: &str) -> Result<Dir, StateError> {
    let meta = parent.symlink_metadata(component).map_err(map_open_error)?;
    if meta.file_type().is_symlink() {
        return Err(StateError::SandboxDenied(
            "intermediate symlink component is forbidden",
        ));
    }
    if !meta.is_dir() {
        return Err(StateError::SandboxDenied(
            "intermediate path component is not a directory",
        ));
    }
    // 再次通过 cap-std 的 open_dir 校验句柄边界（防目录被替换为逃逸链接）。
    let sub = parent.open_dir(component).map_err(map_open_error)?;
    // 复检父目录中该条目仍非符号链接，收窄检查与打开之间的窗口。
    let after = parent.symlink_metadata(component).map_err(map_open_error)?;
    if after.file_type().is_symlink() {
        return Err(StateError::SandboxDenied(
            "intermediate symlink swap detected",
        ));
    }
    Ok(sub)
}

fn ensure_not_symlink_if_exists(parent: &Dir, name: &str) -> Result<(), StateError> {
    match parent.symlink_metadata(name) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(StateError::SandboxDenied("target symlink is forbidden"))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(map_open_error(err)),
    }
}

fn ensure_not_symlink_or_dir_if_exists(parent: &Dir, name: &str) -> Result<(), StateError> {
    match parent.symlink_metadata(name) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(StateError::SandboxDenied("target symlink is forbidden"))
        }
        Ok(meta) if meta.is_dir() => Err(StateError::SandboxDenied("cannot overwrite a directory")),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(map_open_error(err)),
    }
}

fn map_open_error(err: io::Error) -> StateError {
    match err.kind() {
        io::ErrorKind::NotFound => StateError::NotFound("no such file or directory"),
        io::ErrorKind::AlreadyExists => StateError::AlreadyExists("target already exists"),
        // Unix O_NOFOLLOW 命中符号链接时返回 ELOOP；Windows 重解析点/沙箱拒绝常映射为 PermissionDenied / Other
        io::ErrorKind::PermissionDenied => {
            StateError::SandboxDenied("path access denied by sandbox")
        }
        _ => {
            // Unix ELOOP (errno 40 on Linux, 62 on macOS) 或 cap-std 越界错误统一归类为 SandboxDenied。
            if err.raw_os_error() == Some(40) || err.raw_os_error() == Some(62) {
                return StateError::SandboxDenied("symlink refused by kernel");
            }
            let lower = err.to_string().to_ascii_lowercase();
            if lower.contains("symlink")
                || lower.contains("escape")
                || lower.contains("too many levels")
                || lower.contains("outside")
            {
                return StateError::SandboxDenied("path rejected by directory handle sandbox");
            }
            StateError::Io(err)
        }
    }
}

fn hex_8(bytes: &[u8; 8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for &b in bytes {
        if let (Some(&hi), Some(&lo)) =
            (HEX.get(usize::from(b >> 4)), HEX.get(usize::from(b & 0x0f)))
        {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    out
}
