//! 连接握手、证书链验签、关系判定与帧收发会话（wire.md）。

use std::collections::BTreeMap;
use std::fmt;

use aa4c_id::{DeviceCert, PrimaryEpoch, PublicKey, Revocation, VerifiedDevice, verify_device};
use aa4c_state::ReceiveMode;
use aa4c_wire::{
    FRAME_HEADER_LEN, Hello, PROTO_VERSION, WireMessage, decode_frame_body, decode_frame_header,
    encode_frame, negotiate_hello,
};
use quinn::{Connection, RecvStream, SendStream};

use crate::error::NetError;
use crate::quic::peer_public_key;

/// 本机节点在握手时出示与验证对端所需的只读上下文。
#[derive(Debug, Clone)]
pub struct LocalHandshakeContext {
    pub person: PublicKey,
    pub epoch_chain: Vec<PrimaryEpoch>,
    pub device_cert: DeviceCert,
    /// 本机已知吊销列表（按 Person 分组，用于拦截已吊销设备）。
    pub revocations: BTreeMap<PublicKey, Vec<Revocation>>,
    /// 已添加的联系人：`person -> remark`。
    pub contacts: BTreeMap<PublicKey, String>,
    /// 同空间成员（即使不是直接联系人）：`person -> 共同空间 ID 列表`。
    pub space_members: BTreeMap<PublicKey, Vec<String>>,
    /// 本机当前接收模式（决定是否允许陌生人连接）。
    pub receive_mode: ReceiveMode,
    /// 本机是否存在未过期邀请链接、一次性发送链接或开启了中转站链接担保：
    /// 若为 true，允许未知来电先通过 Hello 标记为 Stranger，再在业务流层严格校验一次性口令或担保许可。
    pub allow_stranger_with_token: bool,
    /// 本机支持的特性名列表。
    pub features: Vec<String>,
}

impl LocalHandshakeContext {
    pub fn build_hello(&self) -> Result<Hello, NetError> {
        let mut epoch_chain = Vec::with_capacity(self.epoch_chain.len());
        for ep in &self.epoch_chain {
            epoch_chain.push(
                serde_json::to_value(ep).map_err(|e| {
                    NetError::Wire(aa4c_wire::WireError::InvalidJson(e.to_string()))
                })?,
            );
        }
        let device_cert = serde_json::to_value(&self.device_cert)
            .map_err(|e| NetError::Wire(aa4c_wire::WireError::InvalidJson(e.to_string())))?;
        Ok(Hello {
            proto: PROTO_VERSION,
            features: self.features.clone(),
            epoch_chain,
            device_cert,
            revocations_digest: None,
        })
    }
}

/// 显式关系判定结果：绝不在代码里隐含假设对端是已知设备。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerRelation {
    /// 我的其他未被吊销的设备。
    MyDevice(VerifiedDevice),
    /// 已添加联系人的有效设备。
    Contact {
        verified: VerifiedDevice,
        remark: String,
    },
    /// 同空间成员的有效设备（即使彼此未直接加为联系人）。
    SpaceMember {
        verified: VerifiedDevice,
        space_ids: Vec<String>,
    },
    /// 附近的人（陌生人），只在「所有人」模式允许接入。
    Stranger {
        device: PublicKey,
        verified: Option<VerifiedDevice>,
    },
}

/// 已完成 QUIC 原始公钥认证 + `Hello` 证书链验签 + 关系判定的对端连接。
#[derive(Clone)]
pub struct PeerConnection {
    connection: Connection,
    peer_device: PublicKey,
    relation: PeerRelation,
    shared_features: Vec<String>,
}

impl fmt::Debug for PeerConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerConnection")
            .field("peer_device", &self.peer_device)
            .field("relation", &self.relation)
            .field("shared_features", &self.shared_features)
            .finish()
    }
}

impl PeerConnection {
    pub fn peer_device(&self) -> PublicKey {
        self.peer_device
    }

    pub fn relation(&self) -> &PeerRelation {
        &self.relation
    }

    pub fn shared_features(&self) -> &[String] {
        &self.shared_features
    }

    pub fn quic(&self) -> &Connection {
        &self.connection
    }

    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        self.connection
            .open_bi()
            .await
            .map_err(|e| NetError::Quic(format!("open_bi: {e}")))
    }

    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), NetError> {
        self.connection
            .accept_bi()
            .await
            .map_err(|e| NetError::Quic(format!("accept_bi: {e}")))
    }

    pub fn close(&self, reason: &[u8]) {
        self.connection.close(0u32.into(), reason);
    }
}

/// 拨号端执行 `Hello` 握手与关系判定（主动打开首条双向流）。
pub async fn handshake_outbound(
    connection: Connection,
    local: &LocalHandshakeContext,
) -> Result<PeerConnection, NetError> {
    let peer_device =
        peer_public_key(&connection).ok_or(NetError::UnexpectedHandshake("missing peer key"))?;
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|e| NetError::Quic(format!("open hello stream: {e}")))?;

    let my_hello = WireMessage::Hello(local.build_hello()?);
    write_frame(&mut send, &my_hello).await?;
    let peer_msg = read_frame(&mut recv).await?;
    finish_gracefully(&mut send, &mut recv).await;

    complete_handshake(connection, peer_device, peer_msg, local, false)
}

/// 监听端执行 `Hello` 握手与关系判定（接受首条双向流）。
pub async fn handshake_inbound(
    connection: Connection,
    local: &LocalHandshakeContext,
) -> Result<PeerConnection, NetError> {
    let peer_device =
        peer_public_key(&connection).ok_or(NetError::UnexpectedHandshake("missing peer key"))?;
    let (mut send, mut recv) = connection
        .accept_bi()
        .await
        .map_err(|e| NetError::Quic(format!("accept hello stream: {e}")))?;

    let peer_msg = read_frame(&mut recv).await?;
    let my_hello = WireMessage::Hello(local.build_hello()?);
    write_frame(&mut send, &my_hello).await?;
    finish_gracefully(&mut send, &mut recv).await;

    complete_handshake(connection, peer_device, peer_msg, local, true)
}

fn complete_handshake(
    connection: Connection,
    peer_device: PublicKey,
    peer_msg: WireMessage,
    local: &LocalHandshakeContext,
    is_inbound: bool,
) -> Result<PeerConnection, NetError> {
    let WireMessage::Hello(peer_hello) = peer_msg else {
        connection.close(1u32.into(), b"expected hello");
        return Err(NetError::UnexpectedHandshake("first message was not hello"));
    };

    let local_refs: Vec<&str> = local.features.iter().map(String::as_str).collect();
    let negotiated = match negotiate_hello(PROTO_VERSION, &local_refs, &peer_hello) {
        Ok(n) => n,
        Err(err) => {
            connection.close(1u32.into(), b"proto mismatch");
            return Err(NetError::Wire(err));
        }
    };

    let relation = match verify_peer_relation(peer_device, &peer_hello, local, is_inbound) {
        Ok(rel) => rel,
        Err(err) => {
            connection.close(1u32.into(), b"auth rejected");
            return Err(err);
        }
    };

    Ok(PeerConnection {
        connection,
        peer_device,
        relation,
        shared_features: negotiated.shared_features,
    })
}

fn verify_peer_relation(
    peer_quic_device: PublicKey,
    hello: &Hello,
    local: &LocalHandshakeContext,
    is_inbound: bool,
) -> Result<PeerRelation, NetError> {
    let cert: DeviceCert = serde_json::from_value(hello.device_cert.clone())
        .map_err(|_| NetError::UnexpectedHandshake("malformed device_cert"))?;
    let mut chain = Vec::with_capacity(hello.epoch_chain.len());
    for item in &hello.epoch_chain {
        let epoch: PrimaryEpoch = serde_json::from_value(item.clone())
            .map_err(|_| NetError::UnexpectedHandshake("malformed primary epoch"))?;
        chain.push(epoch);
    }

    // 关键安全不变量：证书声明的设备公钥必须与 QUIC TLS 握手的原始公钥完全一致。
    if cert.device != peer_quic_device {
        return Err(NetError::IdentityMismatch);
    }

    let known_revs = local
        .revocations
        .get(&cert.person)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    if cert.person == local.person {
        let verified = verify_device(&local.person, &chain, &cert, known_revs).map_err(|e| {
            if e == aa4c_id::IdError::DeviceRevoked {
                NetError::PeerRevoked
            } else {
                NetError::Identity(e)
            }
        })?;
        return Ok(PeerRelation::MyDevice(verified));
    }

    if let Some(remark) = local.contacts.get(&cert.person) {
        let verified = verify_device(&cert.person, &chain, &cert, known_revs).map_err(|e| {
            if e == aa4c_id::IdError::DeviceRevoked {
                NetError::PeerRevoked
            } else {
                NetError::Identity(e)
            }
        })?;
        return Ok(PeerRelation::Contact {
            verified,
            remark: remark.clone(),
        });
    }

    if let Some(space_ids) = local.space_members.get(&cert.person)
        && !space_ids.is_empty()
    {
        let verified = verify_device(&cert.person, &chain, &cert, known_revs).map_err(|e| {
            if e == aa4c_id::IdError::DeviceRevoked {
                NetError::PeerRevoked
            } else {
                NetError::Identity(e)
            }
        })?;
        return Ok(PeerRelation::SpaceMember {
            verified,
            space_ids: space_ids.clone(),
        });
    }

    // 未知 Person：入站来电只在「所有人」模式，或本机持有活跃一次性口令/中转担保时允许接入；
    // 业务层必须对非 Everyone 模式的 Stranger 仅放行有效口令/担保流。
    if is_inbound && local.receive_mode != ReceiveMode::Everyone && !local.allow_stranger_with_token
    {
        return Err(NetError::StrangerRejected);
    }
    let verified = verify_device(&cert.person, &chain, &cert, known_revs).ok();
    Ok(PeerRelation::Stranger {
        device: peer_quic_device,
        verified,
    })
}

fn format_write_err(stage: &str, err: quinn::WriteError) -> NetError {
    match err {
        quinn::WriteError::ConnectionLost(conn_err) => {
            NetError::Quic(format!("{stage}: connection lost ({conn_err})"))
        }
        other => NetError::Quic(format!("{stage}: {other}")),
    }
}

fn format_read_exact_err(stage: &str, err: quinn::ReadExactError) -> NetError {
    match err {
        quinn::ReadExactError::ReadError(quinn::ReadError::ConnectionLost(conn_err)) => {
            NetError::Quic(format!("{stage}: connection lost ({conn_err})"))
        }
        other => NetError::Quic(format!("{stage}: {other}")),
    }
}

/// 往 QUIC 发送流写入一条带长度前缀的 `aa4c-wire` 帧。
pub async fn write_frame(send: &mut SendStream, msg: &WireMessage) -> Result<(), NetError> {
    let bytes = encode_frame(msg)?;
    send.write_all(&bytes)
        .await
        .map_err(|e| format_write_err("write frame", e))?;
    Ok(())
}

/// 从 QUIC 接收流读取并严格校验一条 `aa4c-wire` 帧（先校验 4 字节头再按上限分配）。
pub async fn read_frame(recv: &mut RecvStream) -> Result<WireMessage, NetError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    recv.read_exact(&mut header)
        .await
        .map_err(|e| format_read_exact_err("read frame header", e))?;
    let body_len = decode_frame_header(header)?;
    let mut body = vec![0u8; body_len];
    recv.read_exact(&mut body)
        .await
        .map_err(|e| format_read_exact_err("read frame body", e))?;
    Ok(decode_frame_body(&body)?)
}

/// 半关闭写端并等待对端确认收尾，防止写完最后一条消息即丢弃连接导致末尾丢包。
pub async fn finish_gracefully(send: &mut SendStream, recv: &mut RecvStream) {
    let _ = send.finish();
    let _ = send.stopped().await;
    let mut drain = [0u8; 64];
    let _ = recv.read(&mut drain).await;
}
