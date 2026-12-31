//! 本地 IPC 常驻引擎服务端与客户端（book/src/architecture/storage.md / P0-3）。
//!
//! 设计要点：
//! - 同一数据目录只允许一个常驻引擎持有 `state.redb` 锁；
//! - Unix 优先使用 `engine.sock`（权限 0600；路径超过 `sun_path` 上限时自动回退到 `127.0.0.1:0` TCP），
//!   Windows 使用 `127.0.0.1:0` TCP；所有连接均须以 0600 权限的 `engine.ipc.json` 中 32 字节随机令牌鉴权；
//! - 可信入口（桌面、`aa4c` CLI、`aa4c mcp`）在连接握手阶段声明并锁定会话的 [`CallerContext`]
//!   （MCP 入口会立即预打开 `GrantedRoot` 句柄并锁定 `human_present = false`），后续单次命令请求无法提权；
//! - 支持三种连接模式：`rpc`（命令与元数据）、`events`（实时 NDJSON 事件流）、`connect`（服务流透传给 `aa4c connect`）。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aa4c_state::GrantedRoot;
use aa4c_types::{CommandDescriptor, CommandError, ErrorCode, Event};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader as TokioBufReader,
};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};

use crate::context::CallerContext;
use crate::engine::{CommandDispatcher, Engine};
use crate::events::EventBus;
use crate::runtime::{EngineOptions, LiveRuntime};

const IPC_PROTOCOL_VERSION: u32 = 1;
const IPC_DESCRIPTOR_FILE: &str = "engine.ipc.json";
#[cfg(unix)]
const IPC_SOCKET_FILE: &str = "engine.sock";
/// 单行 IPC 控制消息最大长度（4 MiB），防止恶意超长行导致内存耗尽。
const MAX_IPC_LINE_BYTES: usize = 4 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

/// 本地 IPC 连接握手阶段由可信入口声明的会话角色与权限边界。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IpcSessionConfig {
    /// 图形界面（桌面版）入口；`human_present` 为真时允许进入 `trust` 与人类确认步骤。
    Ui { human_present: bool },
    /// 普通命令行入口（继承系统用户权限，最高 `act`，`human_present = false`）。
    Cli,
    /// MCP 受限代理入口（ADR 0011 / ADR 0018 / ADR 0020）；`human_present` 恒为 `false`。
    Mcp {
        #[serde(default)]
        read_only: bool,
        #[serde(default)]
        read_roots: BTreeMap<String, PathBuf>,
        #[serde(default)]
        write_roots: BTreeMap<String, PathBuf>,
        #[serde(default = "default_true")]
        allow_my_devices: bool,
        #[serde(default)]
        allowed_contacts: BTreeSet<String>,
        #[serde(default)]
        allow_share: bool,
        #[serde(default)]
        allow_tunnel: bool,
        #[serde(default)]
        allow_trust: bool,
        #[serde(default)]
        max_send_bytes: Option<u64>,
        #[serde(default)]
        max_session_send_bytes: Option<u64>,
    },
}

fn default_true() -> bool {
    true
}

impl IpcSessionConfig {
    pub fn ui(human_present: bool) -> Self {
        Self::Ui { human_present }
    }

    pub fn cli() -> Self {
        Self::Cli
    }

    pub fn allow_tunnel(&self) -> bool {
        match self {
            Self::Ui { .. } | Self::Cli => true,
            Self::Mcp { allow_tunnel, .. } => *allow_tunnel,
        }
    }

    pub fn allow_share(&self) -> bool {
        match self {
            Self::Ui { .. } | Self::Cli => true,
            Self::Mcp { allow_share, .. } => *allow_share,
        }
    }

    /// 构造锁定在该连接上的不可变 [`CallerContext`]（预打开所有 `GrantedRoot` 句柄）。
    pub fn to_caller_context(&self) -> Result<CallerContext, CommandError> {
        match self {
            Self::Ui { human_present } => Ok(CallerContext::ui(*human_present)),
            Self::Cli => Ok(CallerContext::cli()),
            Self::Mcp {
                read_only,
                read_roots,
                write_roots,
                allow_my_devices,
                allowed_contacts,
                allow_share,
                allow_tunnel,
                allow_trust,
                max_send_bytes,
                max_session_send_bytes,
            } => {
                let mut ctx = CallerContext::mcp();
                for (id, path) in read_roots {
                    let root = GrantedRoot::open_ambient(path).map_err(|e| {
                        CommandError::new(
                            ErrorCode::Io,
                            format!("cannot open read_root `{id}`: {e}"),
                        )
                    })?;
                    ctx = ctx.with_read_root(id.clone(), root);
                }
                for (id, path) in write_roots {
                    let root = GrantedRoot::open_ambient(path).map_err(|e| {
                        CommandError::new(
                            ErrorCode::Io,
                            format!("cannot open write_root `{id}`: {e}"),
                        )
                    })?;
                    ctx = ctx.with_write_root(id.clone(), root);
                }
                if !*allow_my_devices {
                    ctx = ctx.with_no_my_devices();
                }
                for target in allowed_contacts {
                    ctx = ctx.with_allowed_target(target.clone());
                }
                ctx = ctx.with_allow_share(*allow_share);
                ctx = ctx.with_allow_tunnel(*allow_tunnel);
                if let Some(limit) = *max_send_bytes {
                    ctx = ctx.with_max_send_bytes(limit);
                }
                if let Some(limit) = *max_session_send_bytes {
                    ctx = ctx.with_max_session_send_bytes(limit);
                }
                if *allow_trust {
                    ctx = ctx.allow_trust();
                }
                if *read_only {
                    ctx = ctx.read_only();
                }
                // MCP 入口永远不得伪造人在场。
                ctx.human_present = false;
                Ok(ctx)
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum IpcTransportKind {
    Unix,
    Tcp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IpcDescriptor {
    version: u32,
    pid: u32,
    transport: IpcTransportKind,
    endpoint: String,
    token: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum IpcHello {
    Rpc {
        token: String,
        session: IpcSessionConfig,
    },
    Events {
        token: String,
    },
    Connect {
        token: String,
        device: String,
        service: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum RpcRequest {
    Run { command: String, params: Value },
    Descriptors,
    VisibleDescriptors,
    SessionSummary,
    Ping,
}

#[derive(Debug, Serialize, Deserialize)]
struct RpcResponse {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    descriptors: Option<Vec<CommandDescriptor>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<CommandError>,
}

impl RpcResponse {
    fn ok_empty() -> Self {
        Self {
            ok: true,
            version: Some(IPC_PROTOCOL_VERSION),
            result: None,
            descriptors: None,
            error: None,
        }
    }

    fn ok_result(result: Value) -> Self {
        Self {
            ok: true,
            version: None,
            result: Some(result),
            descriptors: None,
            error: None,
        }
    }

    fn ok_descriptors(descriptors: Vec<CommandDescriptor>) -> Self {
        Self {
            ok: true,
            version: None,
            result: None,
            descriptors: Some(descriptors),
            error: None,
        }
    }

    fn err(error: CommandError) -> Self {
        Self {
            ok: false,
            version: None,
            result: None,
            descriptors: None,
            error: Some(error),
        }
    }
}

/// 恒定时间字节比较，避免 IPC 令牌比对时序侧信道。
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn generate_ipc_token() -> Result<String, CommandError> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw)
        .map_err(|e| CommandError::internal(format!("generate ipc token: {e}")))?;
    let mut out = String::with_capacity(64);
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

#[cfg(unix)]
fn set_owner_only_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_owner_only_permissions(_path: &Path) {}

fn write_descriptor_atomic(data_dir: &Path, desc: &IpcDescriptor) -> Result<PathBuf, CommandError> {
    let target = data_dir.join(IPC_DESCRIPTOR_FILE);
    let tmp = data_dir.join(format!("{IPC_DESCRIPTOR_FILE}.{}.tmp", std::process::id()));
    let bytes = serde_json::to_vec(desc)
        .map_err(|e| CommandError::internal(format!("serialize ipc descriptor: {e}")))?;
    fs::write(&tmp, bytes)
        .map_err(|e| CommandError::new(ErrorCode::Io, format!("write ipc descriptor: {e}")))?;
    set_owner_only_permissions(&tmp);
    fs::rename(&tmp, &target)
        .map_err(|e| CommandError::new(ErrorCode::Io, format!("publish ipc descriptor: {e}")))?;
    set_owner_only_permissions(&target);
    Ok(target)
}

fn read_descriptor(data_dir: &Path) -> Result<IpcDescriptor, CommandError> {
    let path = data_dir.join(IPC_DESCRIPTOR_FILE);
    let raw = fs::read(&path).map_err(|e| {
        CommandError::new(
            ErrorCode::Unreachable,
            format!("no running AA4C engine in {}: {e}", data_dir.display()),
        )
    })?;
    let desc: IpcDescriptor = serde_json::from_slice(&raw).map_err(|e| {
        CommandError::new(
            ErrorCode::Unreachable,
            format!("invalid ipc descriptor: {e}"),
        )
    })?;
    if desc.version != IPC_PROTOCOL_VERSION {
        return Err(CommandError::unsupported(format!(
            "unsupported ipc protocol version {}",
            desc.version
        )));
    }
    Ok(desc)
}

/// 持有本地 IPC 描述符与套接字文件清理职责的守卫。
pub(crate) struct IpcServerGuard {
    descriptor_path: PathBuf,
    socket_path: Option<PathBuf>,
    token: String,
}

impl fmt::Debug for IpcServerGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcServerGuard")
            .field("descriptor_path", &self.descriptor_path)
            .field("socket_path", &self.socket_path)
            .finish_non_exhaustive()
    }
}

impl IpcServerGuard {
    pub(crate) fn cleanup(&self) {
        // 仅当磁盘上的描述符令牌与本次启动一致时才删除，绝不误删重启后新实例的文件。
        if let Ok(raw) = fs::read(&self.descriptor_path)
            && let Ok(desc) = serde_json::from_slice::<IpcDescriptor>(&raw)
            && ct_eq_bytes(desc.token.as_bytes(), self.token.as_bytes())
        {
            let _ = fs::remove_file(&self.descriptor_path);
            if let Some(sock) = &self.socket_path {
                let _ = fs::remove_file(sock);
            }
        }
    }
}

impl Drop for IpcServerGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

enum BoundIpcListener {
    #[cfg(unix)]
    Unix {
        listener: tokio::net::UnixListener,
        path: PathBuf,
    },
    Tcp {
        listener: TcpListener,
        addr: SocketAddr,
    },
}

/// 在常驻引擎上启动本地 IPC 监听任务（必须在 `dispatcher` 挂载完成后调用）。
pub(crate) fn start_ipc_server(
    data_dir: &Path,
    live: Arc<LiveRuntime>,
    dispatcher: Arc<CommandDispatcher>,
    events: Arc<EventBus>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<IpcServerGuard, CommandError> {
    let token = generate_ipc_token()?;

    let bound: io::Result<BoundIpcListener> = live.runtime.block_on(async {
        #[cfg(unix)]
        {
            let sock_path = data_dir.join(IPC_SOCKET_FILE);
            // macOS `sockaddr_un.sun_path` 限 104 字节，保留安全余量避免深层目录失败。
            if sock_path.as_os_str().len() <= 96 {
                let _ = fs::remove_file(&sock_path);
                if let Ok(listener) = tokio::net::UnixListener::bind(&sock_path) {
                    set_owner_only_permissions(&sock_path);
                    return Ok(BoundIpcListener::Unix {
                        listener,
                        path: sock_path,
                    });
                }
            }
        }

        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        Ok(BoundIpcListener::Tcp { listener, addr })
    });

    let bound =
        bound.map_err(|e| CommandError::new(ErrorCode::Io, format!("bind local ipc: {e}")))?;

    let (transport, endpoint, socket_path) = match &bound {
        #[cfg(unix)]
        BoundIpcListener::Unix { path, .. } => (
            IpcTransportKind::Unix,
            path.to_string_lossy().into_owned(),
            Some(path.clone()),
        ),
        BoundIpcListener::Tcp { addr, .. } => (IpcTransportKind::Tcp, addr.to_string(), None),
    };

    let desc = IpcDescriptor {
        version: IPC_PROTOCOL_VERSION,
        pid: std::process::id(),
        transport,
        endpoint,
        token: token.clone(),
    };
    let descriptor_path = write_descriptor_atomic(data_dir, &desc)?;
    let token_arc: Arc<str> = Arc::from(token.as_str());

    let runtime_handle = live.runtime.clone();
    runtime_handle.spawn(async move {
        match bound {
            #[cfg(unix)]
            BoundIpcListener::Unix { listener, .. } => loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let l = Arc::clone(&live);
                        let d = Arc::clone(&dispatcher);
                        let ev = Arc::clone(&events);
                        let tok = Arc::clone(&token_arc);
                        let srx = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let (rd, wr) = tokio::io::split(stream);
                            handle_ipc_connection(rd, wr, tok, l, d, ev, srx).await;
                        });
                    }
                }
            },
            BoundIpcListener::Tcp { listener, .. } => loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let _ = stream.set_nodelay(true);
                        let l = Arc::clone(&live);
                        let d = Arc::clone(&dispatcher);
                        let ev = Arc::clone(&events);
                        let tok = Arc::clone(&token_arc);
                        let srx = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let (rd, wr) = tokio::io::split(stream);
                            handle_ipc_connection(rd, wr, tok, l, d, ev, srx).await;
                        });
                    }
                }
            },
        }
    });

    Ok(IpcServerGuard {
        descriptor_path,
        socket_path,
        token,
    })
}

async fn read_bounded_line<R: AsyncRead + Unpin>(
    reader: &mut TokioBufReader<R>,
    buf: &mut Vec<u8>,
) -> io::Result<Option<String>> {
    buf.clear();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if total == 0 {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total.saturating_add(take) > MAX_IPC_LINE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ipc frame exceeds size limit",
                ));
            }
            if let Some(slice) = available.get(..take) {
                buf.extend_from_slice(slice);
            }
            reader.consume(take);
            break;
        }
        let len = available.len();
        if total.saturating_add(len) > MAX_IPC_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ipc frame exceeds size limit",
            ));
        }
        buf.extend_from_slice(available);
        total = total.saturating_add(len);
        reader.consume(len);
    }
    let text = String::from_utf8(buf.clone())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ipc line is not valid utf-8"))?;
    Ok(Some(text))
}

async fn write_json_line_async<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    val: &T,
) -> io::Result<()> {
    let mut line = serde_json::to_vec(val)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    line.push(b'\n');
    writer.write_all(&line).await?;
    writer.flush().await
}

async fn handle_ipc_connection<R, W>(
    reader: R,
    mut writer: W,
    expected_token: Arc<str>,
    live: Arc<LiveRuntime>,
    dispatcher: Arc<CommandDispatcher>,
    events: Arc<EventBus>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut buf_reader = TokioBufReader::new(reader);
    let mut line_buf = Vec::new();
    let hello_line = match tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        read_bounded_line(&mut buf_reader, &mut line_buf),
    )
    .await
    {
        Ok(Ok(Some(line))) => line,
        _ => return,
    };

    let hello: IpcHello = match serde_json::from_str(hello_line.trim()) {
        Ok(h) => h,
        Err(e) => {
            let _ = write_json_line_async(
                &mut writer,
                &RpcResponse::err(CommandError::invalid_params(format!(
                    "invalid ipc hello: {e}"
                ))),
            )
            .await;
            return;
        }
    };

    let presented_token = match &hello {
        IpcHello::Rpc { token, .. }
        | IpcHello::Events { token }
        | IpcHello::Connect { token, .. } => token.as_str(),
    };
    if !ct_eq_bytes(presented_token.as_bytes(), expected_token.as_bytes()) {
        let _ = write_json_line_async(
            &mut writer,
            &RpcResponse::err(CommandError::permission_denied("invalid local ipc token")),
        )
        .await;
        return;
    }

    match hello {
        IpcHello::Rpc { session, .. } => {
            let ctx = match session.to_caller_context() {
                Ok(c) => Arc::new(c),
                Err(err) => {
                    let _ = write_json_line_async(&mut writer, &RpcResponse::err(err)).await;
                    return;
                }
            };
            if write_json_line_async(&mut writer, &RpcResponse::ok_empty())
                .await
                .is_err()
            {
                return;
            }
            loop {
                let maybe_line = tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = read_bounded_line(&mut buf_reader, &mut line_buf) => res,
                };
                let line = match maybe_line {
                    Ok(Some(l)) => l,
                    _ => break,
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let req: RpcRequest = match serde_json::from_str(trimmed) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = write_json_line_async(
                            &mut writer,
                            &RpcResponse::err(CommandError::invalid_params(format!(
                                "invalid ipc rpc request: {e}"
                            ))),
                        )
                        .await;
                        continue;
                    }
                };
                let resp = match req {
                    RpcRequest::Ping => RpcResponse::ok_empty(),
                    RpcRequest::Descriptors => {
                        RpcResponse::ok_descriptors(dispatcher.descriptors())
                    }
                    RpcRequest::VisibleDescriptors => {
                        RpcResponse::ok_descriptors(dispatcher.visible_descriptors(&ctx))
                    }
                    RpcRequest::SessionSummary => {
                        RpcResponse::ok_result(ctx.session_summary_json())
                    }
                    RpcRequest::Run { command, params } => {
                        let d = Arc::clone(&dispatcher);
                        let c = Arc::clone(&ctx);
                        // 命令实现内部可能调用 `Handle::block_on`，必须放进阻塞线程池避免 tokio 嵌套阻塞。
                        match tokio::task::spawn_blocking(move || d.run(&c, &command, params)).await
                        {
                            Ok(Ok(val)) => RpcResponse::ok_result(val),
                            Ok(Err(err)) => RpcResponse::err(err),
                            Err(_) => RpcResponse::err(CommandError::internal(
                                "ipc command worker aborted",
                            )),
                        }
                    }
                };
                if write_json_line_async(&mut writer, &resp).await.is_err() {
                    break;
                }
            }
        }
        IpcHello::Events { .. } => {
            if write_json_line_async(&mut writer, &RpcResponse::ok_empty())
                .await
                .is_err()
            {
                return;
            }
            let mut rx = events.subscribe_async();
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    ev = rx.recv() => {
                        match ev {
                            Ok(event) => {
                                if write_json_line_async(&mut writer, &event).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        }
        IpcHello::Connect {
            device, service, ..
        } => {
            let resolved = if device.contains('@') {
                live.resolve_target(&device)
            } else {
                live.resolve_my_device(&device)
            };
            let (peer_key, peer_addr) = match resolved {
                Ok(pair) => pair,
                Err(err) => {
                    let _ = write_json_line_async(&mut writer, &RpcResponse::err(err)).await;
                    return;
                }
            };
            let mut ready_banner = match serde_json::to_vec(&RpcResponse::ok_empty()) {
                Ok(v) => v,
                Err(_) => return,
            };
            ready_banner.push(b'\n');
            let res = live
                .connect_service_over_io(
                    peer_key,
                    peer_addr,
                    service,
                    buf_reader,
                    writer,
                    Some(&ready_banner),
                )
                .await;
            if let Err((err, Some(mut wr))) = res {
                let _ = write_json_line_async(&mut wr, &RpcResponse::err(err)).await;
            }
        }
    }
}

/// 本地 IPC 客户端同步连接流（跨平台支持 Unix Domain Socket 与回环 TCP）。
enum SyncIpcStream {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
    Tcp(TcpStream),
}

impl SyncIpcStream {
    fn connect(desc: &IpcDescriptor) -> Result<Self, CommandError> {
        match desc.transport {
            IpcTransportKind::Unix => {
                #[cfg(unix)]
                {
                    let stream =
                        std::os::unix::net::UnixStream::connect(&desc.endpoint).map_err(|e| {
                            CommandError::new(
                                ErrorCode::Unreachable,
                                format!("connect unix ipc {}: {e}", desc.endpoint),
                            )
                        })?;
                    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
                    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
                    Ok(Self::Unix(stream))
                }
                #[cfg(not(unix))]
                {
                    Err(CommandError::unsupported(
                        "unix domain socket ipc is unsupported on this platform",
                    ))
                }
            }
            IpcTransportKind::Tcp => {
                let addr: SocketAddr = desc.endpoint.parse().map_err(|e| {
                    CommandError::new(ErrorCode::Unreachable, format!("parse ipc tcp addr: {e}"))
                })?;
                if !addr.ip().is_loopback() {
                    return Err(CommandError::permission_denied(
                        "refusing non-loopback ipc tcp endpoint",
                    ));
                }
                let stream = TcpStream::connect_timeout(&addr, HANDSHAKE_TIMEOUT).map_err(|e| {
                    CommandError::new(
                        ErrorCode::Unreachable,
                        format!("connect tcp ipc {addr}: {e}"),
                    )
                })?;
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
                let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
                Ok(Self::Tcp(stream))
            }
        }
    }

    fn clear_timeouts(&self) {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => {
                let _ = s.set_read_timeout(None);
                let _ = s.set_write_timeout(None);
            }
            Self::Tcp(s) => {
                let _ = s.set_read_timeout(None);
                let _ = s.set_write_timeout(None);
            }
        }
    }

    fn try_clone(&self) -> io::Result<Self> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => Ok(Self::Unix(s.try_clone()?)),
            Self::Tcp(s) => Ok(Self::Tcp(s.try_clone()?)),
        }
    }

    fn shutdown_both(&self) {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            Self::Tcp(s) => {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
        }
    }

    fn shutdown_write(&self) {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => {
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
            Self::Tcp(s) => {
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
        }
    }
}

impl Read for SyncIpcStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.read(buf),
            Self::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for SyncIpcStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.write(buf),
            Self::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

fn send_sync_json_line<W: Write, T: Serialize>(w: &mut W, val: &T) -> Result<(), CommandError> {
    let mut line =
        serde_json::to_vec(val).map_err(|e| CommandError::internal(format!("serialize: {e}")))?;
    line.push(b'\n');
    w.write_all(&line)
        .and_then(|()| w.flush())
        .map_err(|e| CommandError::new(ErrorCode::Unreachable, format!("ipc write: {e}")))
}

fn recv_sync_json_line<R: BufRead, T: for<'de> Deserialize<'de>>(
    r: &mut R,
) -> Result<T, CommandError> {
    let mut line = String::new();
    let n = r
        .read_line(&mut line)
        .map_err(|e| CommandError::new(ErrorCode::Unreachable, format!("ipc read: {e}")))?;
    if n == 0 {
        return Err(CommandError::new(
            ErrorCode::Unreachable,
            "local ipc connection closed",
        ));
    }
    if n > MAX_IPC_LINE_BYTES {
        return Err(CommandError::internal("ipc response exceeds size limit"));
    }
    serde_json::from_str(line.trim())
        .map_err(|e| CommandError::internal(format!("invalid ipc json response: {e}")))
}

struct RpcChannel {
    reader: BufReader<SyncIpcStream>,
    writer: SyncIpcStream,
}

impl RpcChannel {
    fn open(desc: &IpcDescriptor, session: &IpcSessionConfig) -> Result<Self, CommandError> {
        let mut writer = SyncIpcStream::connect(desc)?;
        let reader_stream = writer
            .try_clone()
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("clone ipc stream: {e}")))?;
        let mut reader = BufReader::new(reader_stream);

        let hello = IpcHello::Rpc {
            token: desc.token.clone(),
            session: session.clone(),
        };
        send_sync_json_line(&mut writer, &hello)?;
        let resp: RpcResponse = recv_sync_json_line(&mut reader)?;
        if !resp.ok {
            return Err(resp
                .error
                .unwrap_or_else(|| CommandError::permission_denied("ipc handshake rejected")));
        }
        writer.clear_timeouts();
        Ok(Self { reader, writer })
    }

    fn request(&mut self, req: &RpcRequest) -> Result<RpcResponse, CommandError> {
        send_sync_json_line(&mut self.writer, req)?;
        recv_sync_json_line(&mut self.reader)
    }
}

/// 远程本地 IPC 客户端（连接到同一数据目录上已运行的常驻引擎）。
pub(crate) struct IpcClient {
    descriptor: IpcDescriptor,
    session: IpcSessionConfig,
    rpc: Mutex<RpcChannel>,
}

impl fmt::Debug for IpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcClient")
            .field("endpoint", &self.descriptor.endpoint)
            .field("pid", &self.descriptor.pid)
            .finish_non_exhaustive()
    }
}

impl IpcClient {
    fn connect(data_dir: &Path, session: IpcSessionConfig) -> Result<Self, CommandError> {
        let descriptor = read_descriptor(data_dir)?;
        let channel = RpcChannel::open(&descriptor, &session)?;
        Ok(Self {
            descriptor,
            session,
            rpc: Mutex::new(channel),
        })
    }

    fn run(&self, command: &str, params: Value) -> Result<Value, CommandError> {
        let mut guard = self.rpc.lock().unwrap_or_else(PoisonError::into_inner);
        let resp = guard.request(&RpcRequest::Run {
            command: command.to_string(),
            params,
        })?;
        if resp.ok {
            Ok(resp.result.unwrap_or_else(|| json!({})))
        } else {
            Err(resp
                .error
                .unwrap_or_else(|| CommandError::internal("ipc command failed without error body")))
        }
    }

    fn descriptors(&self) -> Result<Vec<CommandDescriptor>, CommandError> {
        let mut guard = self.rpc.lock().unwrap_or_else(PoisonError::into_inner);
        let resp = guard.request(&RpcRequest::Descriptors)?;
        if resp.ok {
            Ok(resp.descriptors.unwrap_or_default())
        } else {
            Err(resp
                .error
                .unwrap_or_else(|| CommandError::internal("ipc descriptors failed")))
        }
    }

    fn visible_descriptors(&self) -> Result<Vec<CommandDescriptor>, CommandError> {
        let mut guard = self.rpc.lock().unwrap_or_else(PoisonError::into_inner);
        let resp = guard.request(&RpcRequest::VisibleDescriptors)?;
        if resp.ok {
            Ok(resp.descriptors.unwrap_or_default())
        } else {
            Err(resp
                .error
                .unwrap_or_else(|| CommandError::internal("ipc visible_descriptors failed")))
        }
    }

    fn session_summary(&self) -> Result<Value, CommandError> {
        let mut guard = self.rpc.lock().unwrap_or_else(PoisonError::into_inner);
        let resp = guard.request(&RpcRequest::SessionSummary)?;
        if resp.ok {
            Ok(resp.result.unwrap_or_else(|| json!({})))
        } else {
            Err(resp
                .error
                .unwrap_or_else(|| CommandError::internal("ipc session_summary failed")))
        }
    }

    fn subscribe(&self) -> Result<Receiver<Event>, CommandError> {
        let mut writer = SyncIpcStream::connect(&self.descriptor)?;
        let reader_stream = writer
            .try_clone()
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("clone ipc stream: {e}")))?;
        let mut reader = BufReader::new(reader_stream);
        send_sync_json_line(
            &mut writer,
            &IpcHello::Events {
                token: self.descriptor.token.clone(),
            },
        )?;
        let resp: RpcResponse = recv_sync_json_line(&mut reader)?;
        if !resp.ok {
            return Err(resp.error.unwrap_or_else(|| {
                CommandError::permission_denied("ipc events handshake failed")
            }));
        }
        writer.clear_timeouts();

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(n) if n > MAX_IPC_LINE_BYTES => break,
                    Ok(_) => {
                        if let Ok(event) = serde_json::from_str::<Event>(line.trim())
                            && tx.send(event).is_err()
                        {
                            break;
                        }
                    }
                }
            }
            writer.shutdown_both();
        });
        Ok(rx)
    }

    fn connect_stdio(&self, device: &str, service: &str) -> Result<(), CommandError> {
        let mut writer = SyncIpcStream::connect(&self.descriptor)?;
        let reader_stream = writer
            .try_clone()
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("clone ipc stream: {e}")))?;
        let mut reader = BufReader::new(reader_stream);
        send_sync_json_line(
            &mut writer,
            &IpcHello::Connect {
                token: self.descriptor.token.clone(),
                device: device.to_string(),
                service: service.to_string(),
            },
        )?;
        let resp: RpcResponse = recv_sync_json_line(&mut reader)?;
        if !resp.ok {
            return Err(resp
                .error
                .unwrap_or_else(|| CommandError::new(ErrorCode::Unreachable, "connect rejected")));
        }
        writer.clear_timeouts();

        let writer_for_in = writer
            .try_clone()
            .map_err(|e| CommandError::new(ErrorCode::Io, format!("clone ipc writer: {e}")))?;
        let in_thread = std::thread::spawn(move || {
            let mut stdin = io::stdin().lock();
            let mut w = writer_for_in;
            let _ = io::copy(&mut stdin, &mut w);
            let _ = w.flush();
            w.shutdown_write();
        });

        let mut stdout = io::stdout().lock();
        let _ = io::copy(&mut reader, &mut stdout);
        let _ = stdout.flush();
        writer.shutdown_both();
        let _ = in_thread.join();
        Ok(())
    }

    fn close(&self) {
        if let Ok(guard) = self.rpc.lock() {
            guard.writer.shutdown_both();
        }
    }
}

enum EngineClientInner {
    Local {
        engine: Arc<Engine>,
        ctx: CallerContext,
        allow_tunnel: bool,
    },
    Remote(IpcClient),
}

/// 统一引擎客户端：透明支持「本地进程内引擎」或「经本地 IPC 连接常驻引擎」。
///
/// - 多个入口（桌面、`aa4c up`、CLI、`aa4c mcp`）指向同一数据目录时自动共享同一常驻引擎；
/// - `Remote` 客户端退出或调用 [`EngineClient::shutdown`] 时仅关闭自身连接，绝不终止常驻引擎。
pub struct EngineClient {
    inner: EngineClientInner,
}

impl fmt::Debug for EngineClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            EngineClientInner::Local { .. } => f.write_str("EngineClient::Local"),
            EngineClientInner::Remote(ipc) => {
                f.debug_tuple("EngineClient::Remote").field(ipc).finish()
            }
        }
    }
}

impl EngineClient {
    /// 包装已有的进程内 [`Engine`]（供离屏渲染与自动化单测零改动复用）。
    pub fn from_local(engine: Arc<Engine>, ctx: CallerContext) -> Self {
        let allow_tunnel = ctx.allow_tunnel;
        Self {
            inner: EngineClientInner::Local {
                engine,
                ctx,
                allow_tunnel,
            },
        }
    }

    /// 仅尝试连接数据目录上已运行的常驻引擎，不会启动新实例。
    pub fn connect(data_dir: &Path, session: IpcSessionConfig) -> Result<Self, CommandError> {
        let client = IpcClient::connect(data_dir, session)?;
        Ok(Self {
            inner: EngineClientInner::Remote(client),
        })
    }

    /// 优先连接已有常驻引擎；若不存在或僵尸残留则按 `options` 启动本地引擎（并处理并发启动竞态）。
    pub fn connect_or_start(
        options: EngineOptions,
        session: IpcSessionConfig,
    ) -> Result<Self, CommandError> {
        let data_dir = options.data_dir.clone();

        // 1. 若存在描述符且可正常握手，直接复用常驻引擎。
        if data_dir.join(IPC_DESCRIPTOR_FILE).exists()
            && let Ok(client) = IpcClient::connect(&data_dir, session.clone())
        {
            return Ok(Self {
                inner: EngineClientInner::Remote(client),
            });
        }

        // 2. 先校验会话本地配置（如 MCP 的 --read-root/--write-root），避免启动引擎后才报参数错。
        let ctx = session.to_caller_context()?;
        let allow_tunnel = session.allow_tunnel();

        match Engine::start(options) {
            Ok(engine) => Ok(Self {
                inner: EngineClientInner::Local {
                    engine: Arc::new(engine),
                    ctx,
                    allow_tunnel,
                },
            }),
            Err(start_err) => {
                // 3. 若另一个入口刚抢先打开 state.redb 并正在发布 engine.ipc.json，做短暂退避连接。
                let is_db_locked = start_err.message.contains("Database already open")
                    || start_err.message.contains("Cannot acquire lock");
                if is_db_locked {
                    for wait_ms in [50u64, 100, 200, 400, 800] {
                        std::thread::sleep(Duration::from_millis(wait_ms));
                        if let Ok(client) = IpcClient::connect(&data_dir, session.clone()) {
                            return Ok(Self {
                                inner: EngineClientInner::Remote(client),
                            });
                        }
                    }
                    return Err(CommandError::new(
                        ErrorCode::Busy,
                        format!(
                            "data directory {} is locked by another AA4C process without an active IPC endpoint",
                            data_dir.display()
                        ),
                    )
                    .with_hint("check whether another aa4c process is starting or using this directory"));
                }
                Err(start_err)
            }
        }
    }

    pub fn is_remote(&self) -> bool {
        matches!(self.inner, EngineClientInner::Remote(_))
    }

    pub fn allow_tunnel(&self) -> bool {
        match &self.inner {
            EngineClientInner::Local { allow_tunnel, .. } => *allow_tunnel,
            EngineClientInner::Remote(ipc) => ipc.session.allow_tunnel(),
        }
    }

    pub fn allow_share(&self) -> bool {
        match &self.inner {
            EngineClientInner::Local { ctx, .. } => ctx.allow_share,
            EngineClientInner::Remote(ipc) => ipc.session.allow_share(),
        }
    }

    /// 返回当前客户端会话的实时能力边界摘要（含单次与累计字节预算，P1-05）。
    pub fn session_summary(&self) -> Result<Value, CommandError> {
        match &self.inner {
            EngineClientInner::Local { ctx, .. } => Ok(ctx.session_summary_json()),
            EngineClientInner::Remote(ipc) => ipc.session_summary(),
        }
    }

    pub fn local_engine(&self) -> Option<&Arc<Engine>> {
        match &self.inner {
            EngineClientInner::Local { engine, .. } => Some(engine),
            EngineClientInner::Remote(_) => None,
        }
    }

    pub fn run(&self, id: &str, params: Value) -> Result<Value, CommandError> {
        match &self.inner {
            EngineClientInner::Local { engine, ctx, .. } => engine.run(ctx, id, params),
            EngineClientInner::Remote(ipc) => ipc.run(id, params),
        }
    }

    pub fn descriptors(&self) -> Result<Vec<CommandDescriptor>, CommandError> {
        match &self.inner {
            EngineClientInner::Local { engine, .. } => Ok(engine.descriptors()),
            EngineClientInner::Remote(ipc) => ipc.descriptors(),
        }
    }

    pub fn visible_descriptors(&self) -> Result<Vec<CommandDescriptor>, CommandError> {
        match &self.inner {
            EngineClientInner::Local { engine, ctx, .. } => Ok(engine.visible_descriptors(ctx)),
            EngineClientInner::Remote(ipc) => ipc.visible_descriptors(),
        }
    }

    pub fn subscribe(&self) -> Result<Receiver<Event>, CommandError> {
        match &self.inner {
            EngineClientInner::Local { engine, .. } => Ok(engine.subscribe()),
            EngineClientInner::Remote(ipc) => ipc.subscribe(),
        }
    }

    pub fn connect_stdio(&self, device: &str, service: &str) -> Result<(), CommandError> {
        match &self.inner {
            EngineClientInner::Local { engine, .. } => engine.connect_stdio(device, service),
            EngineClientInner::Remote(ipc) => ipc.connect_stdio(device, service),
        }
    }

    /// 退出本地客户端：宿主模式会优雅关闭引擎，远程 IPC 模式仅断开自身连接不打断常驻引擎。
    pub fn shutdown(&self) {
        match &self.inner {
            EngineClientInner::Local { engine, .. } => engine.shutdown(),
            EngineClientInner::Remote(ipc) => ipc.close(),
        }
    }
}
