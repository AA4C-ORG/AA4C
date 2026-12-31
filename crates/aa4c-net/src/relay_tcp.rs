//! 仅为中转站保留的极窄 TLS 1.3 over TCP 回退通道（ADR 0022 / S12）。
//!
//! 严格边界：
//! - 仅用于封 UDP 网络下连向自建中转站的最后一档回退，绝不引入第二套直连 TCP 业务协议；
//! - 复用 `rustls 0.23` TLS 1.3 + RFC 7250 Ed25519 原始公钥双向认证（ALPN `aa4c-relay-tcp/1`）；
//! - 两端设备之间依然终止完整的端到端 QUIC，中转站只按 `circuit_id` 转发密文数据报帧；
//! - 每个连接出站数据报队列硬上限 `MAX_TCP_FALLBACK_QUEUE_LEN`（64 帧），拥塞时丢包而非无限缓存。

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aa4c_id::{DeviceCert, DeviceKey, PrimaryEpoch, PublicKey, verify_device};
use aa4c_wire::{
    ObservedAddr, RelayLookup, RelayOpenCircuit, RelayRegister, RelayRegisterAck, RelayVoucherAck,
    RelayVoucherRegister, WireErrorMessage, WireMessage, decode_frame_body, encode_frame,
};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};

use crate::error::NetError;
use crate::ladder::{ConnectionTier, LadderConnection};
use crate::quic::{
    ExpectPeer, QuicEndpoint, QuicIdentity, build_raw_tls_client_config,
    build_raw_tls_server_config, public_key_from_spki,
};
use crate::relay::{MAX_RELAY_PAYLOAD_BYTES, RelayPeerPush, RelayServer, hex_decode_exact};
use crate::session::{LocalHandshakeContext, handshake_outbound};

/// 中转站 TLS/TCP 回退通道 ALPN。
pub const RELAY_TCP_ALPN: &[u8] = b"aa4c-relay-tcp/1";
/// 控制帧类型（承载 `aa4c-wire` JSON 控制消息）。
pub const FRAME_KIND_CONTROL: u8 = 0x01;
/// 数据报封装帧类型（`circuit_id(16B) + side(1B) + raw_quic_datagram`）。
pub const FRAME_KIND_DATAGRAM: u8 = 0x02;
/// 控制帧最大载荷：64 KiB。
pub const MAX_TCP_CONTROL_FRAME_BYTES: usize = 64 * 1024;
/// 数据报帧最大载荷：17 + MAX_RELAY_PAYLOAD_BYTES。
pub const MAX_TCP_DATAGRAM_FRAME_BYTES: usize = 17 + MAX_RELAY_PAYLOAD_BYTES;
/// 有界出站数据报队列长度上限：防止丢包/慢连接下无限缓冲（ADR 0022）。
pub const MAX_TCP_FALLBACK_QUEUE_LEN: usize = 64;
/// 单条 TLS/TCP 连接未消费明文接收缓冲区硬上限（防敌意畸形流内存放大）。
const MAX_TCP_PLAIN_BUFFER_BYTES: usize = 256 * 1024;

/// 服务端动态获取本机握手上下文（证书、联系人、吊销列表）的提供者。
pub type HandshakeContextProvider =
    Arc<dyn Fn() -> Result<LocalHandshakeContext, NetError> + Send + Sync>;

/// 中转站 TLS 1.3 over TCP 回退监听句柄。
pub struct RelayTcpFallbackServer {
    listen_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
}

impl std::fmt::Debug for RelayTcpFallbackServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayTcpFallbackServer")
            .field("listen_addr", &self.listen_addr)
            .finish()
    }
}

impl Drop for RelayTcpFallbackServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl RelayTcpFallbackServer {
    /// 启动中转站 TLS 1.3 over TCP 回退监听（与 UDP `RelayServer` 共享全部授权、限额与 circuit 表）。
    pub async fn bind(
        bind_addr: SocketAddr,
        device_key: &DeviceKey,
        relay: RelayServer,
        ctx_provider: HandshakeContextProvider,
    ) -> Result<Self, NetError> {
        let identity = QuicIdentity::from_device_key(device_key)?;
        let tls_cfg = Arc::new(build_raw_tls_server_config(
            &identity,
            ExpectPeer::Any,
            RELAY_TCP_ALPN,
        )?);
        let listener = TcpListener::bind(bind_addr).await?;
        let listen_addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        tokio::spawn(run_tcp_accept_loop(
            listener,
            tls_cfg,
            relay,
            ctx_provider,
            shutdown_rx,
        ));

        Ok(Self {
            listen_addr,
            shutdown_tx,
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// 保持活跃的 TLS/TCP 回退会话或桥接句柄（Drop 时触发优雅关停）。
pub struct RelayTcpBridgeGuard {
    shutdown_tx: watch::Sender<bool>,
}

impl std::fmt::Debug for RelayTcpBridgeGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayTcpBridgeGuard")
            .finish_non_exhaustive()
    }
}

impl Drop for RelayTcpBridgeGuard {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl RelayTcpBridgeGuard {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// 客户端经 TLS 1.3 over TCP 向中转站登记并持续接收 circuit 推送（用于封 UDP 环境下的被连端）。
pub async fn register_with_relay_via_tcp(
    relay_tcp_addr: SocketAddr,
    relay_device: PublicKey,
    local_device_key: &DeviceKey,
    local_ctx: &LocalHandshakeContext,
    local_quic_listen_addr: SocketAddr,
    advertised_addrs: Vec<ObservedAddr>,
) -> Result<(RelayRegisterAck, RelayTcpBridgeGuard), NetError> {
    let mut tls = connect_tls_tcp_client(relay_tcp_addr, relay_device, local_device_key).await?;
    exchange_client_hello(&mut tls, local_ctx).await?;

    let reg = WireMessage::RelayRegister(RelayRegister {
        addrs: advertised_addrs,
        data_udp_addr: None,
        ttl_secs: 300,
    });
    tls.write_control_message(&reg).await?;
    let ack = match tokio::time::timeout(Duration::from_secs(3), tls.read_control_message())
        .await
        .map_err(|_| NetError::Quic("tcp relay register timed out".to_string()))??
    {
        WireMessage::RelayRegisterAck(a) => a,
        WireMessage::Error(e) => return Err(NetError::RelayRejected(e.message)),
        _ => return Err(NetError::UnexpectedHandshake("expected relay.register.ack")),
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(run_tcp_responder_session(
        tls,
        normalize_loopback_addr(local_quic_listen_addr),
        shutdown_rx,
    ));
    Ok((ack, RelayTcpBridgeGuard { shutdown_tx }))
}

/// 经中转站 TLS 1.3 over TCP 回退通道登记一张一次性担保凭证（3.3 P0 / ADR 0022）。
pub async fn register_voucher_with_relay_via_tcp(
    relay_tcp_addr: SocketAddr,
    relay_device: PublicKey,
    local_device_key: &DeviceKey,
    local_ctx: &LocalHandshakeContext,
    voucher_digest: String,
    expires_at: u64,
    max_bytes: u64,
) -> Result<RelayVoucherAck, NetError> {
    let mut tls = tokio::time::timeout(
        Duration::from_secs(3),
        connect_tls_tcp_client(relay_tcp_addr, relay_device, local_device_key),
    )
    .await
    .map_err(|_| NetError::Quic("tcp relay voucher dial timed out".to_string()))??;
    exchange_client_hello(&mut tls, local_ctx).await?;

    let req = WireMessage::RelayVoucherRegister(RelayVoucherRegister {
        voucher_digest,
        expires_at,
        max_bytes,
    });
    tls.write_control_message(&req).await?;
    match tokio::time::timeout(Duration::from_secs(3), tls.read_control_message())
        .await
        .map_err(|_| NetError::Quic("tcp relay voucher ack timed out".to_string()))??
    {
        WireMessage::RelayVoucherAck(ack) if ack.ok => Ok(ack),
        WireMessage::RelayVoucherAck(_) => Err(NetError::RelayRejected(
            "relay voucher rejected".to_string(),
        )),
        WireMessage::Error(e) => Err(NetError::RelayRejected(e.message)),
        _ => Err(NetError::UnexpectedHandshake("expected relay.voucher.ack")),
    }
}

/// 发起端经中转站 TLS 1.3 over TCP 回退建立完整端到端原始公钥 QUIC 连接（`ConnectionTier::RelayedTcp`）。
#[allow(clippy::too_many_arguments)]
pub async fn connect_via_relay_tcp_fallback(
    endpoint: &QuicEndpoint,
    peer_device: PublicKey,
    relay_tcp_addr: SocketAddr,
    relay_device: PublicKey,
    local_device_key: &DeviceKey,
    local_ctx: &LocalHandshakeContext,
    voucher_digest: Option<String>,
    attempt_timeout: Duration,
) -> Result<LadderConnection, NetError> {
    let mut tls = tokio::time::timeout(
        Duration::from_secs(3),
        connect_tls_tcp_client(relay_tcp_addr, relay_device, local_device_key),
    )
    .await
    .map_err(|_| NetError::Quic("tcp relay dial timed out".to_string()))??;
    exchange_client_hello(&mut tls, local_ctx).await?;

    // 1. 查询目标在线状态。
    tls.write_control_message(&WireMessage::RelayLookup(RelayLookup {
        target_device: peer_device.to_hex(),
        voucher_digest: voucher_digest.clone(),
    }))
    .await?;
    match tokio::time::timeout(Duration::from_secs(3), tls.read_control_message())
        .await
        .map_err(|_| NetError::Quic("tcp relay lookup timed out".to_string()))??
    {
        WireMessage::RelayLookupResult(res) if res.online => {}
        WireMessage::RelayLookupResult(_) => {
            return Err(NetError::RelayRejected(
                "target device is offline".to_string(),
            ));
        }
        WireMessage::Error(err) => return Err(NetError::RelayRejected(err.message)),
        _ => {
            return Err(NetError::UnexpectedHandshake(
                "expected relay.lookup.result",
            ));
        }
    }

    // 2. 申请短期 circuit。
    tls.write_control_message(&WireMessage::RelayOpenCircuit(RelayOpenCircuit {
        target_device: peer_device.to_hex(),
        client_data_addr: "127.0.0.1:0".to_string(),
        voucher_digest,
    }))
    .await?;
    let ready = match tokio::time::timeout(Duration::from_secs(3), tls.read_control_message())
        .await
        .map_err(|_| NetError::Quic("tcp relay open_circuit timed out".to_string()))??
    {
        WireMessage::RelayCircuitReady(r) => r,
        WireMessage::Error(err) => return Err(NetError::RelayRejected(err.message)),
        _ => {
            return Err(NetError::UnexpectedHandshake(
                "expected relay.circuit.ready",
            ));
        }
    };
    let circuit_id = hex_decode_exact::<16>(&ready.circuit_id)
        .ok_or_else(|| NetError::RelayRejected("invalid circuit_id hex".to_string()))?;

    // 3. 在本地绑定回环 UDP 入口，与当前 TLS/TCP 连接建立有界双向数据报桥接。
    let local_sock =
        Arc::new(UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?);
    let entry_addr = local_sock.local_addr()?;

    // 发送空载荷绑定帧让中转站立即把该 TLS/TCP 连接绑定到 circuit side=0。
    let mut bind_frame = Vec::with_capacity(17);
    bind_frame.extend_from_slice(&circuit_id);
    bind_frame.push(0);
    tls.write_raw_frame(FRAME_KIND_DATAGRAM, &bind_frame)
        .await?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(run_tcp_initiator_bridge(
        tls,
        local_sock,
        circuit_id,
        shutdown_rx,
    ));

    // 留出极短时间让对端响应者完成 circuit 绑定。
    tokio::time::sleep(Duration::from_millis(25)).await;

    // 4. 在本地回环入口上直接跑标准端到端原始公钥 QUIC 握手！
    let dial_fut = async {
        let raw = endpoint.dial(entry_addr, peer_device).await?;
        handshake_outbound(raw, local_ctx).await
    };
    let peer = match tokio::time::timeout(attempt_timeout, dial_fut).await {
        Ok(Ok(p)) => p,
        Ok(Err(err)) => {
            let _ = shutdown_tx.send(true);
            return Err(err);
        }
        Err(_) => {
            let _ = shutdown_tx.send(true);
            return Err(NetError::Quic(
                "relayed_tcp QUIC handshake timed out".to_string(),
            ));
        }
    };

    Ok(LadderConnection {
        peer,
        tier: ConnectionTier::RelayedTcp,
        remote_addr: relay_tcp_addr,
        bridge: None,
        tcp_guard: Some(RelayTcpBridgeGuard { shutdown_tx }),
    })
}

async fn run_tcp_accept_loop(
    listener: TcpListener,
    tls_cfg: Arc<rustls::ServerConfig>,
    relay: RelayServer,
    ctx_provider: HandshakeContextProvider,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((tcp, remote)) = accepted else {
                    break;
                };
                let cfg = Arc::clone(&tls_cfg);
                let srv = relay.clone();
                let provider = Arc::clone(&ctx_provider);
                let conn_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    let _ = handle_tcp_relay_connection(tcp, remote, cfg, srv, provider, conn_shutdown).await;
                });
            }
        }
    }
}

async fn handle_tcp_relay_connection(
    tcp: TcpStream,
    remote: SocketAddr,
    tls_cfg: Arc<rustls::ServerConfig>,
    relay: RelayServer,
    ctx_provider: HandshakeContextProvider,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), NetError> {
    let _ = tcp.set_nodelay(true);
    let server_conn = rustls::ServerConnection::new(tls_cfg)
        .map_err(|e| NetError::Crypto(format!("tls server init: {e}")))?;
    let mut tls = TlsTcpStream::new(tcp, rustls::Connection::Server(server_conn));
    tokio::time::timeout(Duration::from_secs(5), tls.complete_handshake())
        .await
        .map_err(|_| NetError::Quic("tls handshake timed out".to_string()))??;
    let peer_device = tls.peer_public_key().ok_or(NetError::UnexpectedHandshake(
        "missing client raw public key",
    ))?;

    // 读取对端 `Hello` 并验签设备证书链（严格校验 device_cert.device == TLS 原始公钥）。
    let local_ctx = ctx_provider()?;
    let peer_hello_msg = tokio::time::timeout(Duration::from_secs(5), tls.read_control_message())
        .await
        .map_err(|_| NetError::UnexpectedHandshake("hello timed out"))??;
    let WireMessage::Hello(peer_hello) = peer_hello_msg else {
        return Err(NetError::UnexpectedHandshake("first message must be hello"));
    };
    let caller_person = verify_hello_person(peer_device, &peer_hello, &local_ctx)?;
    let my_hello = WireMessage::Hello(local_ctx.build_hello()?);
    tls.write_control_message(&my_hello).await?;

    // 有界出站数据报队列（上限 64 帧，满则丢包不阻塞）与控制推送通道。
    let (dgram_tx, mut dgram_rx) = mpsc::channel::<Vec<u8>>(MAX_TCP_FALLBACK_QUEUE_LEN);
    let (push_tx, mut push_rx) = mpsc::channel::<RelayPeerPush>(16);
    let mut registered_self = false;

    let mut net_in = vec![0u8; 8192];
    loop {
        // 先排空缓冲区中已完整的明文帧。
        while let Some((kind, payload)) = tls.try_pop_frame()? {
            match kind {
                FRAME_KIND_CONTROL => {
                    let msg = decode_control_payload(&payload)?;
                    let reply = match msg {
                        WireMessage::RelayRegister(req) => {
                            match relay.handle_register(
                                caller_person,
                                peer_device,
                                remote,
                                &req,
                                Some(push_tx.clone()),
                            ) {
                                Ok(ack) => {
                                    registered_self = true;
                                    WireMessage::RelayRegisterAck(ack)
                                }
                                Err(err) => err_to_wire(err),
                            }
                        }
                        WireMessage::RelayVoucherRegister(req) => {
                            match relay.handle_voucher_register(caller_person, peer_device, &req) {
                                Ok(ack) => WireMessage::RelayVoucherAck(ack),
                                Err(err) => err_to_wire(err),
                            }
                        }
                        WireMessage::RelayLookup(req) => {
                            match relay.handle_lookup(caller_person, peer_device, &req) {
                                Ok(res) => WireMessage::RelayLookupResult(res),
                                Err(err) => err_to_wire(err),
                            }
                        }
                        WireMessage::RelayPunch(req) => {
                            match relay.handle_punch(caller_person, peer_device, &req) {
                                Ok(ack) => WireMessage::RelayPunchAck(ack),
                                Err(err) => err_to_wire(err),
                            }
                        }
                        WireMessage::RelayOpenCircuit(req) => {
                            match relay.handle_open_circuit(caller_person, peer_device, &req) {
                                Ok(ready) => WireMessage::RelayCircuitReady(ready),
                                Err(err) => err_to_wire(err),
                            }
                        }
                        _ => WireMessage::unsupported_for(msg.msg_type()),
                    };
                    tls.write_control_message(&reply).await?;
                }
                FRAME_KIND_DATAGRAM => {
                    if (17..=MAX_TCP_DATAGRAM_FRAME_BYTES).contains(&payload.len())
                        && let (Some(cid_slice), Some(&side)) = (payload.get(..16), payload.get(16))
                        && let Ok(cid) = <[u8; 16]>::try_from(cid_slice)
                    {
                        let inner = payload.get(17..).unwrap_or(&[]);
                        relay
                            .forward_datagram_from_tcp(cid, side, inner, &dgram_tx)
                            .await;
                    }
                }
                _ => {
                    return Err(NetError::RelayRejected(
                        "unknown tcp relay frame kind".to_string(),
                    ));
                }
            }
        }

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            pushed = push_rx.recv() => {
                if let Some(RelayPeerPush::CircuitReady(ready)) = pushed {
                    if let Some(cid) = hex_decode_exact::<16>(&ready.circuit_id) {
                        let _ = relay.bind_tcp_circuit_side(cid, ready.side, dgram_tx.clone());
                    }
                    if tls.write_control_message(&WireMessage::RelayCircuitReady(ready)).await.is_err() {
                        break;
                    }
                }
            }
            outbound = dgram_rx.recv() => {
                if let Some(frame) = outbound
                    && tls.write_raw_frame(FRAME_KIND_DATAGRAM, &frame).await.is_err()
                {
                    break;
                }
            }
            read_res = tls.read_more_into_plain(&mut net_in) => {
                match read_res {
                    Ok(true) => {}
                    Ok(false) | Err(_) => break,
                }
            }
        }
    }

    if registered_self {
        relay.unregister_device(peer_device);
    }
    Ok(())
}

async fn run_tcp_responder_session(
    mut tls: TlsTcpStream,
    local_quic_addr: SocketAddr,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // 为每条推送过来的 circuit 维护一个面向本机 QuicEndpoint 的本地 UDP 套接字。
    let (to_tcp_tx, mut to_tcp_rx) = mpsc::channel::<Vec<u8>>(MAX_TCP_FALLBACK_QUEUE_LEN);
    let mut circuit_socks: HashMap<[u8; 16], Arc<UdpSocket>> = HashMap::new();
    let mut net_in = vec![0u8; 8192];

    loop {
        while let Ok(Some((kind, payload))) = tls.try_pop_frame() {
            match kind {
                FRAME_KIND_CONTROL => {
                    if let Ok(WireMessage::RelayCircuitReady(ready)) =
                        decode_control_payload(&payload)
                        && let Some(cid) = hex_decode_exact::<16>(&ready.circuit_id)
                    {
                        let bind_ip = match local_quic_addr.ip() {
                            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
                        };
                        if let Ok(sock) = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await {
                            let sock = Arc::new(sock);
                            circuit_socks.insert(cid, Arc::clone(&sock));
                            // 立即回发空载荷绑定帧确认 side=1 已就绪。
                            let mut bind_frame = Vec::with_capacity(17);
                            bind_frame.extend_from_slice(&cid);
                            bind_frame.push(1);
                            let _ = to_tcp_tx.try_send(bind_frame);

                            let tx_clone = to_tcp_tx.clone();
                            let mut task_shutdown = shutdown_rx.clone();
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; MAX_RELAY_PAYLOAD_BYTES + 128];
                                loop {
                                    tokio::select! {
                                        _ = task_shutdown.changed() => {
                                            if *task_shutdown.borrow() {
                                                break;
                                            }
                                        }
                                        res = sock.recv_from(&mut buf) => {
                                            let Ok((len, _)) = res else {
                                                break;
                                            };
                                            if len <= MAX_RELAY_PAYLOAD_BYTES
                                                && let Some(data) = buf.get(..len)
                                            {
                                                let mut frame = Vec::with_capacity(17 + len);
                                                frame.extend_from_slice(&cid);
                                                frame.push(1);
                                                frame.extend_from_slice(data);
                                                let _ = tx_clone.try_send(frame);
                                            }
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
                FRAME_KIND_DATAGRAM => {
                    if payload.len() > 17
                        && let Some(cid_slice) = payload.get(..16)
                        && let Ok(cid) = <[u8; 16]>::try_from(cid_slice)
                        && let Some(sock) = circuit_socks.get(&cid)
                        && let Some(inner) = payload.get(17..)
                    {
                        let _ = sock.send_to(inner, local_quic_addr).await;
                    }
                }
                _ => {}
            }
        }

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            outbound = to_tcp_rx.recv() => {
                if let Some(frame) = outbound
                    && tls.write_raw_frame(FRAME_KIND_DATAGRAM, &frame).await.is_err()
                {
                    break;
                }
            }
            read_res = tls.read_more_into_plain(&mut net_in) => {
                match read_res {
                    Ok(true) => {}
                    Ok(false) | Err(_) => break,
                }
            }
        }
    }
}

async fn run_tcp_initiator_bridge(
    mut tls: TlsTcpStream,
    local_sock: Arc<UdpSocket>,
    circuit_id: [u8; 16],
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut local_peer: Option<SocketAddr> = None;
    let mut udp_buf = vec![0u8; MAX_RELAY_PAYLOAD_BYTES + 128];
    let mut net_in = vec![0u8; 8192];
    let mut drain_deadline: Option<tokio::time::Instant> = None;

    loop {
        while let Ok(Some((kind, payload))) = tls.try_pop_frame() {
            if kind == FRAME_KIND_DATAGRAM
                && payload.len() > 17
                && payload.get(..16) == Some(circuit_id.as_slice())
                && let Some(inner) = payload.get(17..)
                && let Some(dst) = local_peer
            {
                let _ = local_sock.send_to(inner, dst).await;
            }
        }

        if let Some(deadline) = drain_deadline {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break,
                res = local_sock.recv_from(&mut udp_buf) => {
                    if let Ok((len, src)) = res {
                        if local_peer.is_none() {
                            local_peer = Some(src);
                        }
                        if len <= MAX_RELAY_PAYLOAD_BYTES
                            && let Some(data) = udp_buf.get(..len)
                        {
                            let mut frame = Vec::with_capacity(17 + len);
                            frame.extend_from_slice(&circuit_id);
                            frame.push(0);
                            frame.extend_from_slice(data);
                            if tls.write_raw_frame(FRAME_KIND_DATAGRAM, &frame).await.is_err() {
                                break;
                            }
                        }
                    } else {
                        break;
                    }
                }
                read_res = tls.read_more_into_plain(&mut net_in) => {
                    match read_res {
                        Ok(true) => {}
                        Ok(false) | Err(_) => break,
                    }
                }
            }
            continue;
        }

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    drain_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(150));
                }
            }
            res = local_sock.recv_from(&mut udp_buf) => {
                let Ok((len, src)) = res else {
                    break;
                };
                if local_peer.is_none() {
                    local_peer = Some(src);
                }
                if len <= MAX_RELAY_PAYLOAD_BYTES
                    && let Some(data) = udp_buf.get(..len)
                {
                    let mut frame = Vec::with_capacity(17 + len);
                    frame.extend_from_slice(&circuit_id);
                    frame.push(0);
                    frame.extend_from_slice(data);
                    if tls.write_raw_frame(FRAME_KIND_DATAGRAM, &frame).await.is_err() {
                        break;
                    }
                }
            }
            read_res = tls.read_more_into_plain(&mut net_in) => {
                match read_res {
                    Ok(true) => {}
                    Ok(false) | Err(_) => break,
                }
            }
        }
    }
}

async fn connect_tls_tcp_client(
    relay_tcp_addr: SocketAddr,
    expected_relay_device: PublicKey,
    local_device_key: &DeviceKey,
) -> Result<TlsTcpStream, NetError> {
    let identity = QuicIdentity::from_device_key(local_device_key)?;
    let tls_cfg = Arc::new(build_raw_tls_client_config(
        &identity,
        expected_relay_device,
        RELAY_TCP_ALPN,
    )?);
    let tcp = TcpStream::connect(relay_tcp_addr).await?;
    let _ = tcp.set_nodelay(true);
    let server_name = ServerName::try_from("aa4c")
        .map_err(|_| NetError::Crypto("invalid server name".to_string()))?;
    let client_conn = rustls::ClientConnection::new(tls_cfg, server_name)
        .map_err(|e| NetError::Crypto(format!("tls client init: {e}")))?;
    let mut tls = TlsTcpStream::new(tcp, rustls::Connection::Client(client_conn));
    tls.complete_handshake().await?;
    Ok(tls)
}

async fn exchange_client_hello(
    tls: &mut TlsTcpStream,
    local_ctx: &LocalHandshakeContext,
) -> Result<(), NetError> {
    let my_hello = WireMessage::Hello(local_ctx.build_hello()?);
    tls.write_control_message(&my_hello).await?;
    let peer_msg = tokio::time::timeout(Duration::from_secs(3), tls.read_control_message())
        .await
        .map_err(|_| NetError::UnexpectedHandshake("relay hello timed out"))??;
    if !matches!(peer_msg, WireMessage::Hello(_)) {
        return Err(NetError::UnexpectedHandshake("expected hello from relay"));
    }
    Ok(())
}

fn verify_hello_person(
    peer_tls_device: PublicKey,
    hello: &aa4c_wire::Hello,
    local: &LocalHandshakeContext,
) -> Result<PublicKey, NetError> {
    let cert: DeviceCert = serde_json::from_value(hello.device_cert.clone())
        .map_err(|_| NetError::UnexpectedHandshake("malformed device_cert"))?;
    if cert.device != peer_tls_device {
        return Err(NetError::IdentityMismatch);
    }
    let mut chain = Vec::with_capacity(hello.epoch_chain.len());
    for item in &hello.epoch_chain {
        let ep: PrimaryEpoch = serde_json::from_value(item.clone())
            .map_err(|_| NetError::UnexpectedHandshake("malformed primary epoch"))?;
        chain.push(ep);
    }
    let known_revs = local
        .revocations
        .get(&cert.person)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if cert.person == local.person
        || local.contacts.contains_key(&cert.person)
        || local.space_members.contains_key(&cert.person)
    {
        let verified = verify_device(&cert.person, &chain, &cert, known_revs).map_err(|e| {
            if e == aa4c_id::IdError::DeviceRevoked {
                NetError::PeerRevoked
            } else {
                NetError::Identity(e)
            }
        })?;
        return Ok(verified.person);
    }
    // 未知用户允许先过 TLS+Hello，由 RelayServer 决定是否持有有效链接担保许可。
    let _ = verify_device(&cert.person, &chain, &cert, known_revs);
    Ok(cert.person)
}

fn decode_control_payload(payload: &[u8]) -> Result<WireMessage, NetError> {
    if payload.len() < 4 {
        return Err(NetError::UnexpectedHandshake("short control frame"));
    }
    Ok(decode_frame_body(payload.get(4..).unwrap_or(&[]))?)
}

fn err_to_wire(err: NetError) -> WireMessage {
    let code = match err {
        NetError::PeerRevoked | NetError::RelayRejected(_) => {
            aa4c_types::ErrorCode::PermissionDenied
        }
        _ => aa4c_types::ErrorCode::Unreachable,
    };
    WireMessage::Error(WireErrorMessage {
        code,
        message: err.to_string(),
        hint: None,
        retryable: false,
    })
}

fn normalize_loopback_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
        }
        other => other,
    }
}

/// 零新增依赖的异步 `rustls::Connection` + `tokio::net::TcpStream` 极简适配器。
struct TlsTcpStream {
    tcp: TcpStream,
    conn: rustls::Connection,
    plain_in: Vec<u8>,
}

impl TlsTcpStream {
    fn new(tcp: TcpStream, conn: rustls::Connection) -> Self {
        Self {
            tcp,
            conn,
            plain_in: Vec::with_capacity(4096),
        }
    }

    fn peer_public_key(&self) -> Option<PublicKey> {
        let certs = self.conn.peer_certificates()?;
        public_key_from_spki(certs.first()?.as_ref())
    }

    async fn complete_handshake(&mut self) -> Result<(), NetError> {
        let mut net_in = [0u8; 4096];
        while self.conn.is_handshaking() {
            self.flush_tls_out().await?;
            if self.conn.wants_read() {
                let n = self.tcp.read(&mut net_in).await?;
                if n == 0 {
                    return Err(NetError::Quic("eof during tls handshake".to_string()));
                }
                let mut slice = net_in.get(..n).unwrap_or(&[]);
                while !slice.is_empty() {
                    let read = self
                        .conn
                        .read_tls(&mut slice)
                        .map_err(|e| NetError::Crypto(format!("read_tls: {e}")))?;
                    if read == 0 {
                        break;
                    }
                    self.conn
                        .process_new_packets()
                        .map_err(|e| NetError::Crypto(format!("tls handshake failed: {e}")))?;
                }
            }
        }
        self.flush_tls_out().await?;
        self.drain_decrypted_plaintext()?;
        Ok(())
    }

    async fn flush_tls_out(&mut self) -> Result<(), NetError> {
        let mut out = Vec::new();
        while self.conn.wants_write() {
            out.clear();
            let written = self
                .conn
                .write_tls(&mut out)
                .map_err(|e| NetError::Crypto(format!("write_tls: {e}")))?;
            if written == 0 {
                break;
            }
            self.tcp.write_all(&out).await?;
        }
        self.tcp.flush().await?;
        Ok(())
    }

    fn drain_decrypted_plaintext(&mut self) -> Result<(), NetError> {
        let mut buf = [0u8; 4096];
        loop {
            match self.conn.reader().read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if self.plain_in.len().saturating_add(n) > MAX_TCP_PLAIN_BUFFER_BYTES {
                        return Err(NetError::RelayRejected(
                            "tcp relay plain buffer limit exceeded".to_string(),
                        ));
                    }
                    if let Some(s) = buf.get(..n) {
                        self.plain_in.extend_from_slice(s);
                    }
                }
                Err(_) => break,
            }
        }
        Ok(())
    }

    async fn read_more_into_plain(&mut self, net_in: &mut [u8]) -> Result<bool, NetError> {
        let n = self.tcp.read(net_in).await?;
        if n == 0 {
            return Ok(false);
        }
        let mut slice = net_in.get(..n).unwrap_or(&[]);
        while !slice.is_empty() {
            let read = self
                .conn
                .read_tls(&mut slice)
                .map_err(|e| NetError::Crypto(format!("read_tls: {e}")))?;
            if read == 0 {
                break;
            }
            self.conn
                .process_new_packets()
                .map_err(|e| NetError::Crypto(format!("tls packet error: {e}")))?;
        }
        self.flush_tls_out().await?;
        self.drain_decrypted_plaintext()?;
        Ok(true)
    }

    fn try_pop_frame(&mut self) -> Result<Option<(u8, Vec<u8>)>, NetError> {
        if self.plain_in.len() < 3 {
            return Ok(None);
        }
        let (Some(&b0), Some(&b1), Some(&kind)) = (
            self.plain_in.first(),
            self.plain_in.get(1),
            self.plain_in.get(2),
        ) else {
            return Ok(None);
        };
        let len = usize::from(u16::from_be_bytes([b0, b1]));
        let max_allowed = match kind {
            FRAME_KIND_CONTROL => MAX_TCP_CONTROL_FRAME_BYTES,
            FRAME_KIND_DATAGRAM => MAX_TCP_DATAGRAM_FRAME_BYTES,
            _ => {
                return Err(NetError::RelayRejected(
                    "invalid tcp relay frame kind".to_string(),
                ));
            }
        };
        if len > max_allowed {
            return Err(NetError::RelayRejected(
                "tcp relay frame exceeds max size".to_string(),
            ));
        }
        if self.plain_in.len() < 3 + len {
            return Ok(None);
        }
        let payload = self.plain_in.get(3..3 + len).unwrap_or(&[]).to_vec();
        self.plain_in.drain(..3 + len);
        Ok(Some((kind, payload)))
    }

    async fn write_raw_frame(&mut self, kind: u8, payload: &[u8]) -> Result<(), NetError> {
        let len_u16 = u16::try_from(payload.len())
            .map_err(|_| NetError::RelayRejected("tcp relay frame too large".to_string()))?;
        let [b0, b1] = len_u16.to_be_bytes();
        let header = [b0, b1, kind];
        self.conn
            .writer()
            .write_all(&header)
            .map_err(|e| NetError::Crypto(format!("tls write header: {e}")))?;
        self.conn
            .writer()
            .write_all(payload)
            .map_err(|e| NetError::Crypto(format!("tls write payload: {e}")))?;
        self.flush_tls_out().await
    }

    async fn write_control_message(&mut self, msg: &WireMessage) -> Result<(), NetError> {
        let framed = encode_frame(msg)?;
        self.write_raw_frame(FRAME_KIND_CONTROL, &framed).await
    }

    async fn read_control_message(&mut self) -> Result<WireMessage, NetError> {
        let mut net_in = [0u8; 4096];
        loop {
            if let Some((kind, payload)) = self.try_pop_frame()? {
                if kind == FRAME_KIND_CONTROL {
                    return decode_control_payload(&payload);
                }
                // 跳过穿插的数据报帧继续等控制应答。
                continue;
            }
            if !self.read_more_into_plain(&mut net_in).await? {
                return Err(NetError::Quic(
                    "tcp relay closed before control reply".to_string(),
                ));
            }
        }
    }
}
