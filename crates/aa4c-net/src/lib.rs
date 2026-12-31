//! 网络与发现层（L2）：私密信标（ADR 0015）、原始公钥 QUIC（ADR 0004/0005）、
//! `Hello` 设备证书链验签与显式关系判定、连接阶梯与自建 UDP 中转站（ADR 0010）、
//! 以及进程内 `netsim` 网络模拟台。

mod beacon;
mod error;
mod ladder;
mod netsim;
mod quic;
mod relay;
mod relay_tcp;
mod session;
mod tunnel;

pub use beacon::{
    BEACON_VERSION, BeaconReceiver, ConnectionCard, DATAGRAM_LEN, DEFAULT_BEACON_MULTICAST_V4,
    DEFAULT_BEACON_PORT, LanBeaconSocket, MAX_ENTRIES, OsRandom, PUBLIC_BEACON_MAGIC,
    PublicBeaconCard, Random, RandomError, Reject, SLOTS_PER_DATAGRAM, TIERS, WINDOW_SECS,
    build_cycle, detect_local_lan_ip,
};
pub use error::NetError;
pub use ladder::{
    ConnectFailureKind, ConnectionTier, DirectCandidate, FakeUpnpMapper, LadderConnection,
    NoopPortMapper, PortMapper, PortMappingLease, connect_direct_candidates,
    connect_via_relay_circuit, diagnose_connect_failure,
};
pub use netsim::{NatBehavior, NetSim, SimZone};
pub use quic::{
    ExpectPeer, IDLE_TIMEOUT, KEEP_ALIVE_INTERVAL, QuicEndpoint, QuicIdentity, bind_udp_socket,
    peer_public_key, public_key_from_spki,
};
pub use quinn::{Connection, RecvStream, SendStream};
pub use relay::{
    DEFAULT_CIRCUIT_IDLE_SECS, DEFAULT_CIRCUIT_MAX_BYTES, DEFAULT_CIRCUIT_MAX_LIFETIME_SECS,
    MAX_RELAY_DATAGRAM_BYTES, MAX_RELAY_PAYLOAD_BYTES, RELAY_HEADER_LEN, RELAY_PACKET_MAGIC,
    RelayClientBridge, RelayPeerPush, RelayPolicyLimits, RelayServer, RelayStats,
    build_relay_packet, derive_voucher_digest, hex_decode_exact, hex_encode,
};
pub use relay_tcp::{
    HandshakeContextProvider, MAX_TCP_FALLBACK_QUEUE_LEN, RELAY_TCP_ALPN, RelayTcpBridgeGuard,
    RelayTcpFallbackServer, connect_via_relay_tcp_fallback, register_voucher_with_relay_via_tcp,
    register_with_relay_via_tcp,
};
pub use session::{
    LocalHandshakeContext, PeerConnection, PeerRelation, finish_gracefully, handshake_inbound,
    handshake_outbound, read_frame, write_frame,
};
pub use tunnel::{TunnelStats, bridge_quic_and_io, bridge_quic_and_tcp};
