//! 原始公钥 QUIC 传输层（ADR 0004 / ADR 0005 / book/src/lessons.md）。
//!
//! - 复用 `aa4c_id::DeviceKey` 作为唯一的设备 Ed25519 密钥对，不另生第二套密钥；
//! - TLS 1.3 + RFC 7250 原始公钥双向认证，ALPN `aa4c/1`；
//! - 60 秒空闲超时 + 15 秒保活，避免高负载机器误杀连接；
//! - 双栈 UDP 监听显式关闭 `IPV6_V6ONLY`（Windows IPv4 兼容），端口直接绑定并持有。

use std::fmt;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use aa4c_id::{DeviceKey, PublicKey};
use aa4c_wire::ALPN;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::ResolvesClientCert;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring::default_provider;
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key,
};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use socket2::{Domain, Protocol, Socket, Type};
use zeroize::Zeroize;

use crate::error::NetError;

/// 空闲超时：明显长于应用层等待，避免第一代 8 秒超时在高负载机器上误杀连接。
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// 保活心跳间隔。
pub const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// SubjectPublicKeyInfo 中 Ed25519 公钥前的固定 12 字节前缀（RFC 8410）。
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// RFC 8410 Ed25519 PKCS#8 v2（OneAsymmetricKey 含公钥）固定前缀与中间标签。
const ED25519_PKCS8_V2_PREFIX: [u8; 16] = [
    0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const ED25519_PKCS8_V2_PUB_TAG: [u8; 3] = [0x81, 0x21, 0x00];

/// 从 SPKI 取出 Ed25519 公钥；拒绝一切其他算法或畸形编码。
pub fn public_key_from_spki(spki: &[u8]) -> Option<PublicKey> {
    let raw: [u8; 32] = spki.strip_prefix(&ED25519_SPKI_PREFIX)?.try_into().ok()?;
    PublicKey::from_bytes(raw).ok()
}

fn spki_from_public_key(key: &PublicKey) -> Vec<u8> {
    let mut spki = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + 32);
    spki.extend_from_slice(&ED25519_SPKI_PREFIX);
    spki.extend_from_slice(key.as_bytes());
    spki
}

/// 由 `aa4c_id::DeviceKey` 派生的 QUIC 原始公钥 TLS 凭证。
#[derive(Clone)]
pub struct QuicIdentity {
    certified: Arc<CertifiedKey>,
    public: PublicKey,
}

impl fmt::Debug for QuicIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicIdentity")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl QuicIdentity {
    pub fn from_device_key(device_key: &DeviceKey) -> Result<Self, NetError> {
        let public = device_key.public_key();
        let mut seed = device_key.to_seed_bytes();
        let mut pkcs8 = Vec::with_capacity(16 + 32 + 3 + 32);
        pkcs8.extend_from_slice(&ED25519_PKCS8_V2_PREFIX);
        pkcs8.extend_from_slice(&seed);
        pkcs8.extend_from_slice(&ED25519_PKCS8_V2_PUB_TAG);
        pkcs8.extend_from_slice(public.as_bytes());
        seed.zeroize();

        let key = default_provider()
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                pkcs8.clone(),
            )))
            .map_err(|e| NetError::Crypto(format!("load Ed25519 private key: {e}")));
        pkcs8.zeroize();
        let key = key?;

        let chain = vec![CertificateDer::from(spki_from_public_key(&public))];
        Ok(Self {
            certified: Arc::new(CertifiedKey::new(chain, key)),
            public,
        })
    }

    pub fn public_key(&self) -> PublicKey {
        self.public
    }
}

/// 监听方接受对端公钥的规则。
#[derive(Debug, Clone, Copy)]
pub enum ExpectPeer {
    /// 只接受指定的一把设备公钥。
    Exactly(PublicKey),
    /// 接受任意合法 Ed25519 原始公钥，在握手后的 `Hello` 验签阶段再判定关系或拒绝。
    /// 拨号方永远不使用 `Any`。
    Any,
}

#[derive(Debug)]
struct RawKeyResolver(Arc<CertifiedKey>);

impl ResolvesClientCert for RawKeyResolver {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }

    fn has_certs(&self) -> bool {
        true
    }
}

impl ResolvesServerCert for RawKeyResolver {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct PeerVerifier {
    expect: ExpectPeer,
    algs: WebPkiSupportedAlgorithms,
}

impl PeerVerifier {
    fn new(expect: ExpectPeer, provider: &CryptoProvider) -> Self {
        Self {
            expect,
            algs: provider.signature_verification_algorithms,
        }
    }

    fn check(&self, end_entity: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        let bad = || {
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )
        };
        let key = public_key_from_spki(end_entity.as_ref()).ok_or_else(bad)?;
        match self.expect {
            ExpectPeer::Exactly(expected) if expected != key => Err(bad()),
            _ => Ok(()),
        }
    }

    fn verify_sig(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let spki = SubjectPublicKeyInfoDer::from(cert.as_ref().to_vec());
        verify_tls13_signature_with_raw_key(message, &spki, dss, &self.algs)
    }
}

fn tls12_unsupported() -> rustls::Error {
    rustls::Error::General("TLS 1.2 is not supported".into())
}

impl ServerCertVerifier for PeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity)
            .map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(tls12_unsupported())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for PeerVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity)
            .map(|()| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(tls12_unsupported())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

fn transport_config() -> Result<Arc<quinn::TransportConfig>, NetError> {
    let mut transport = quinn::TransportConfig::default();
    let idle = quinn::IdleTimeout::try_from(IDLE_TIMEOUT)
        .map_err(|e| NetError::Quic(format!("idle timeout: {e}")))?;
    transport.max_idle_timeout(Some(idle));
    transport.keep_alive_interval(Some(KEEP_ALIVE_INTERVAL));
    Ok(Arc::new(transport))
}

pub(crate) fn build_raw_tls_server_config(
    identity: &QuicIdentity,
    expect: ExpectPeer,
    alpn: &[u8],
) -> Result<rustls::ServerConfig, NetError> {
    let provider = Arc::new(default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Crypto(e.to_string()))?
        .with_client_cert_verifier(Arc::new(PeerVerifier::new(expect, &provider)))
        .with_cert_resolver(Arc::new(RawKeyResolver(identity.certified.clone())));
    tls.alpn_protocols = vec![alpn.to_vec()];
    Ok(tls)
}

pub(crate) fn build_raw_tls_client_config(
    identity: &QuicIdentity,
    expected_server: PublicKey,
    alpn: &[u8],
) -> Result<rustls::ClientConfig, NetError> {
    let provider = Arc::new(default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Crypto(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PeerVerifier::new(
            ExpectPeer::Exactly(expected_server),
            &provider,
        )))
        .with_client_cert_resolver(Arc::new(RawKeyResolver(identity.certified.clone())));
    tls.alpn_protocols = vec![alpn.to_vec()];
    Ok(tls)
}

fn build_server_config(
    identity: &QuicIdentity,
    expect: ExpectPeer,
) -> Result<quinn::ServerConfig, NetError> {
    let tls = build_raw_tls_server_config(identity, expect, ALPN)?;
    let quic_crypto = QuicServerConfig::try_from(tls)
        .map_err(|e| NetError::Crypto(format!("quic server crypto: {e}")))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    cfg.transport_config(transport_config()?);
    Ok(cfg)
}

fn build_client_config(
    identity: &QuicIdentity,
    expected_server: PublicKey,
) -> Result<quinn::ClientConfig, NetError> {
    let tls = build_raw_tls_client_config(identity, expected_server, ALPN)?;
    let quic_crypto = QuicClientConfig::try_from(tls)
        .map_err(|e| NetError::Crypto(format!("quic client crypto: {e}")))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    cfg.transport_config(transport_config()?);
    Ok(cfg)
}

/// 绑定 UDP 套接字并直接持有；IPv6 通配地址显式关闭 `IPV6_V6ONLY` 以兼容 Windows 双栈。
pub fn bind_udp_socket(addr: SocketAddr) -> Result<UdpSocket, NetError> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let _ = socket.set_only_v6(false);
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

/// 统一的 QUIC 端点：同一端点既可监听来电，也可拨号到其他设备。
#[derive(Clone)]
pub struct QuicEndpoint {
    endpoint: quinn::Endpoint,
    identity: QuicIdentity,
}

impl fmt::Debug for QuicEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicEndpoint")
            .field("local_addr", &self.endpoint.local_addr().ok())
            .field("identity", &self.identity)
            .finish()
    }
}

impl QuicEndpoint {
    /// 绑定并启动一个可同时收发的 QUIC 端点。
    pub fn bind(
        addr: SocketAddr,
        device_key: &DeviceKey,
        expect: ExpectPeer,
    ) -> Result<Self, NetError> {
        let identity = QuicIdentity::from_device_key(device_key)?;
        let server_cfg = build_server_config(&identity, expect)?;
        let udp = bind_udp_socket(addr)?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| NetError::Quic("no async runtime available for quinn".to_string()))?;
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            udp,
            runtime,
        )
        .map_err(|e| NetError::Quic(e.to_string()))?;
        Ok(Self { endpoint, identity })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, NetError> {
        Ok(self.endpoint.local_addr()?)
    }

    pub fn public_key(&self) -> PublicKey {
        self.identity.public_key()
    }

    /// 等待下一条来电 QUIC 连接。端点关闭时返回 `None`。
    pub async fn accept(&self) -> Option<Result<quinn::Connection, NetError>> {
        let incoming = self.endpoint.accept().await?;
        Some(
            incoming
                .await
                .map_err(|e| NetError::Quic(format!("accept handshake: {e}"))),
        )
    }

    /// 拨号到目标地址，并在 TLS 1.3 握手时强制校验对端设备公钥等于 `expected_peer`。
    pub async fn dial(
        &self,
        addr: SocketAddr,
        expected_peer: PublicKey,
    ) -> Result<quinn::Connection, NetError> {
        let client_cfg = build_client_config(&self.identity, expected_peer)?;
        let connecting = self
            .endpoint
            .connect_with(client_cfg, addr, "aa4c")
            .map_err(|e| NetError::Quic(format!("connect init: {e}")))?;
        connecting
            .await
            .map_err(|e| NetError::Quic(format!("connect handshake: {e}")))
    }

    /// 优雅关停：通知所有活跃连接并限时等待后台驱动退出，避免对端黑洞/断网时卡死 60 秒空闲超时。
    pub async fn shutdown(&self) {
        self.endpoint.close(0u32.into(), b"shutdown");
        let _ = tokio::time::timeout(Duration::from_millis(500), self.endpoint.wait_idle()).await;
    }
}

/// 握手完成后从 QUIC 连接中取出经 TLS 认证的对端 Ed25519 公钥。
pub fn peer_public_key(connection: &quinn::Connection) -> Option<PublicKey> {
    let identity = connection.peer_identity()?;
    let chain = identity.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    public_key_from_spki(chain.first()?.as_ref())
}
