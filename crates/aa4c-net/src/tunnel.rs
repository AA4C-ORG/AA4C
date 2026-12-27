//! 远程访问双向裸字节转发原语（ADR 0017 / book/src/network/remote-access.md）。
//!
//! - 一端关闭写端时半关闭另一端，不提前丢弃在途数据；
//! - 支持取消信号（设备被吊销、服务下线或关闭转发时立即强断）。

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::error::NetError;
use crate::{RecvStream, SendStream};

const RELAY_BUF_BYTES: usize = 32 * 1024;

/// 转发结束时的上下行字节统计。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TunnelStats {
    pub quic_to_local_bytes: u64,
    pub local_to_quic_bytes: u64,
}

/// 将一条 QUIC 双向流与一条本机 TCP 流做全双工裸字节桥接，支持半关闭传播与取消中断。
pub async fn bridge_quic_and_tcp(
    quic_send: SendStream,
    quic_recv: RecvStream,
    tcp: TcpStream,
    cancel: watch::Receiver<bool>,
) -> Result<TunnelStats, NetError> {
    let (tcp_read, tcp_write) = tcp.into_split();
    bridge_quic_and_io(quic_send, quic_recv, tcp_read, tcp_write, cancel).await
}

/// 通用异步流桥接（既支持 `TcpStream`，也支持 `stdin`/`stdout` 给 `aa4c connect` 作 SSH `ProxyCommand`）。
pub async fn bridge_quic_and_io<R, W>(
    mut quic_send: SendStream,
    mut quic_recv: RecvStream,
    mut local_read: R,
    mut local_write: W,
    cancel: watch::Receiver<bool>,
) -> Result<TunnelStats, NetError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut cancel_a = cancel.clone();
    let mut cancel_b = cancel;

    let local_to_quic = async {
        let mut buf = vec![0u8; RELAY_BUF_BYTES];
        let mut total: u64 = 0;
        loop {
            tokio::select! {
                _ = wait_cancelled(&mut cancel_a) => {
                    let _ = quic_send.reset(0u32.into());
                    break;
                }
                read_res = local_read.read(&mut buf) => {
                    match read_res {
                        Ok(0) => {
                            // 本端读完 EOF：半关闭 QUIC 写端，并等待对端确认收完在途数据（防 lessons.md 末尾丢包）。
                            let _ = quic_send.finish();
                            tokio::select! {
                                _ = wait_cancelled(&mut cancel_a) => {
                                    let _ = quic_send.reset(0u32.into());
                                }
                                _ = quic_send.stopped() => {}
                            }
                            break;
                        }
                        Ok(n) => {
                            if let Some(chunk) = buf.get(..n) {
                                if quic_send.write_all(chunk).await.is_err() {
                                    break;
                                }
                                total = total.saturating_add(n as u64);
                            }
                        }
                        Err(_) => {
                            let _ = quic_send.finish();
                            break;
                        }
                    }
                }
            }
        }
        total
    };

    let quic_to_local = async {
        let mut buf = vec![0u8; RELAY_BUF_BYTES];
        let mut total: u64 = 0;
        loop {
            tokio::select! {
                _ = wait_cancelled(&mut cancel_b) => {
                    let _ = local_write.shutdown().await;
                    break;
                }
                read_res = quic_recv.read(&mut buf) => {
                    match read_res {
                        Ok(Some(0)) | Ok(None) => {
                            // 对端半关闭写端：同步半关闭本机写端。
                            let _ = local_write.shutdown().await;
                            break;
                        }
                        Ok(Some(n)) => {
                            if let Some(chunk) = buf.get(..n) {
                                if local_write.write_all(chunk).await.is_err() {
                                    break;
                                }
                                total = total.saturating_add(n as u64);
                            }
                        }
                        Err(_) => {
                            let _ = local_write.shutdown().await;
                            break;
                        }
                    }
                }
            }
        }
        total
    };

    let (local_to_quic_bytes, quic_to_local_bytes) = tokio::join!(local_to_quic, quic_to_local);
    Ok(TunnelStats {
        quic_to_local_bytes,
        local_to_quic_bytes,
    })
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}
