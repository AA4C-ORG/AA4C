//! 授权检查：句柄级根目录沙箱、目标与字节预算（ADR 0018 / ADR 0020）。
//!
//! 在受限上下文（MCP / 插件 / 跨设备调用）下，彻底禁用 `std::fs` 按路径访问，
//! 所有文件检查与打开一律经 [`aa4c_state::GrantedRoot`] 预打开目录句柄完成。

use std::fs;
use std::io;
use std::path::Path;

use aa4c_state::StateError;
use aa4c_types::{CommandError, ErrorCode};
use serde::Deserialize;

use crate::context::{CallerContext, RootScope};

/// 命令参数中的文件路径表达：
/// - 受限上下文（MCP）只接受 `{"root": "<id>", "path": "<rel>"}`；
/// - 非受限上下文（CLI / UI）接受本机路径字符串或上述对象。
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum PathSpec {
    Rooted { root: String, path: String },
    Raw(String),
}

/// 校验发送目标是否在当前调用上下文允许范围内（ADR 0018）。
///
/// 约定：以 `"my:"` 前缀标识「我的设备」（待 S7 接入真实设备表后由设备指纹解析）；
/// 其他目标按联系人授权名单检查。
pub(crate) fn check_target(ctx: &CallerContext, to: &str) -> Result<(), CommandError> {
    if to.is_empty() {
        return Err(CommandError::invalid_params("target cannot be empty"));
    }
    if let Some(dev_name) = to.strip_prefix("my:") {
        if dev_name.is_empty() {
            return Err(CommandError::invalid_params(
                "device target cannot be empty",
            ));
        }
        if ctx.allowed_targets.allows_my_device() {
            return Ok(());
        }
        return Err(CommandError::permission_denied(
            "sending to my devices is disabled in this session",
        )
        .with_hint("remove --no-my-devices to allow acting across your own devices"));
    }

    if ctx.allowed_targets.allows_contact(to) {
        Ok(())
    } else {
        Err(
            CommandError::permission_denied("target was not granted to this session")
                .with_hint("ask the user to grant it with --allow-to"),
        )
    }
}

/// 检查 `spec` 可被读取，返回普通文件的字节长度。
///
/// 受限上下文完全走 `cap-std` 预打开目录句柄，绝不调用 `std::fs` 按路径打开。
pub(crate) fn check_read_file_len(
    ctx: &CallerContext,
    spec: &PathSpec,
) -> Result<u64, CommandError> {
    match (&ctx.read_roots, spec) {
        (RootScope::Granted(roots), PathSpec::Rooted { root, path }) => {
            let Some(handle) = roots.get(root) else {
                return Err(denied_root());
            };
            handle.file_len(path).map_err(map_state_error)
        }
        (RootScope::Granted(_), PathSpec::Raw(_)) => Err(denied_root()),
        (RootScope::Unrestricted, PathSpec::Raw(raw)) => {
            let meta = fs::symlink_metadata(Path::new(raw)).map_err(map_io_error)?;
            if !meta.is_file() {
                return Err(CommandError::unsupported(
                    "only regular files are supported; directory or non-file paths cannot be sent or shared directly",
                )
                .with_hint("pass individual regular file paths instead of a directory"));
            }
            Ok(meta.len())
        }
        (RootScope::Unrestricted, PathSpec::Rooted { .. }) => Err(CommandError::invalid_params(
            "rooted path requires a granted root id",
        )),
    }
}

fn denied_root() -> CommandError {
    CommandError::permission_denied("path is outside the granted read roots")
        .with_hint("pass {root, path} relative to a directory granted with --read-root")
}

fn map_state_error(err: StateError) -> CommandError {
    match err {
        StateError::SandboxDenied("target is not a regular file") => CommandError::unsupported(
            "only regular files are supported; directory or non-file paths inside a granted root cannot be sent or shared directly",
        )
        .with_hint("pass individual regular file paths relative to the granted root"),
        StateError::SandboxDenied(_) => denied_root(),
        StateError::NotFound(_) => CommandError::not_found("no such file"),
        StateError::InvalidData(_) => CommandError::invalid_params("invalid path"),
        _ => CommandError::new(ErrorCode::Io, "cannot read file"),
    }
}

fn map_io_error(err: io::Error) -> CommandError {
    match err.kind() {
        io::ErrorKind::NotFound => CommandError::not_found("no such file"),
        io::ErrorKind::InvalidInput => CommandError::invalid_params("invalid path"),
        _ => CommandError::new(ErrorCode::Io, "cannot read file"),
    }
}
