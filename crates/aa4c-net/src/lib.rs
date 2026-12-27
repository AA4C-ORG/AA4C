//! 网络与发现层（L2）：私密信标（ADR 0015）、原始公钥 QUIC（ADR 0004/0005）、
//! `Hello` 设备证书链验签与显式关系判定。

mod beacon;
mod error;
mod quic;
mod session;
mod tunnel;

pub use beacon::{
    BEACON_VERSION, BeaconReceiver, ConnectionCard, DATAGRAM_LEN, MAX_ENTRIES, OsRandom,
    PublicBeaconCard, Random, RandomError, Reject, SLOTS_PER_DATAGRAM, TIERS, WINDOW_SECS,
    build_cycle,
};
pub use error::NetError;
pub use quic::{
    ExpectPeer, IDLE_TIMEOUT, KEEP_ALIVE_INTERVAL, QuicEndpoint, QuicIdentity, bind_udp_socket,
    peer_public_key, public_key_from_spki,
};
pub use quinn::{Connection, RecvStream, SendStream};
pub use session::{
    LocalHandshakeContext, PeerConnection, PeerRelation, finish_gracefully, handshake_inbound,
    handshake_outbound, read_frame, write_frame,
};
pub use tunnel::{TunnelStats, bridge_quic_and_io, bridge_quic_and_tcp};
