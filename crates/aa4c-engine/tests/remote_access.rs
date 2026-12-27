//! S9 远程访问端到端测试（ADR 0017 / book/src/network/remote-access.md）：
//! - TCP 服务发布与 127.0.0.1 端口转发全双工收发 + 半关闭收尾 + 审计记录；
//! - 并发上限拦截；
//! - 下线服务（unpublish）与吊销设备（devices.revoke）瞬间断开活跃转发；
//! - 联系人越权、伪造服务名、非法目标地址、MCP 未授 --allow-tunnel 全部被拒。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use aa4c_engine::{CallerContext, Engine, EngineOptions, MyDeviceSummary};
use aa4c_id::{DeviceCert, DeviceKey, DeviceRole, PrimaryEpoch, PublicKey};
use aa4c_state::{ContactRecord, DiscoverySecret};
use aa4c_types::ErrorCode;
use serde_json::json;

/// 启动一个在 127.0.0.1 上运行的真实 TCP 回显服务（模拟 sshd / SubnetDesk）。
fn spawn_local_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else {
                break;
            };
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = stream.shutdown(Shutdown::Write);
            });
        }
    });
    addr
}

#[test]
fn remote_access_tcp_forwarding_audit_limits_unpublish_and_revocation_disconnect() {
    let echo_addr = spawn_local_echo_server();

    let nas_dir = tempfile::tempdir().unwrap();
    let laptop_dir = tempfile::tempdir().unwrap();
    let contact_dir = tempfile::tempdir().unwrap();

    // NAS 作为主设备启动，签发电脑作为我的普通设备，并另启一台联系人设备。
    let nas =
        Engine::start(EngineOptions::new(nas_dir.path()).with_device_name("Home-NAS")).unwrap();
    let laptop_key = DeviceKey::generate().unwrap();
    let join_pkg = nas
        .run(
            &CallerContext::ui(true),
            "devices.join.accept",
            json!({
                "device_pubkey": laptop_key.public_key().to_hex(),
                "name": "Office-Laptop",
                "platform": "macos"
            }),
        )
        .unwrap();
    let person: PublicKey = serde_json::from_value(join_pkg["person"].clone()).unwrap();
    let epoch_chain: Vec<PrimaryEpoch> =
        serde_json::from_value(join_pkg["epoch_chain"].clone()).unwrap();
    let laptop_cert: DeviceCert = serde_json::from_value(join_pkg["device_cert"].clone()).unwrap();

    let laptop = Engine::start_joined(
        EngineOptions::new(laptop_dir.path()).with_device_name("Office-Laptop"),
        person,
        epoch_chain,
        laptop_cert,
        laptop_key,
    )
    .unwrap();
    let contact =
        Engine::start(EngineOptions::new(contact_dir.path()).with_device_name("Friend")).unwrap();

    let nas_id = nas.local_identity().unwrap();
    let nas_addr = nas.local_addr().unwrap();
    let laptop_id = laptop.local_identity().unwrap();
    let contact_id = contact.local_identity().unwrap();

    // 电脑登记 NAS 地址；NAS 与 Friend 互加联系人（验证联系人绝不能用我的远程访问服务）。
    laptop
        .register_my_device(MyDeviceSummary {
            device_hex: nas_id.device.to_hex(),
            device_fingerprint: nas_id.device.fingerprint().short_hex(),
            name: "Home-NAS".into(),
            platform: "linux".into(),
            role: DeviceRole::Primary,
            addr: Some(nas_addr),
            is_self: false,
            revoked: false,
        })
        .unwrap();
    let secret = DiscoverySecret::from_bytes([0x33; 32]);
    nas.add_contact(
        &ContactRecord {
            person: contact_id.person,
            remark: "Friend".into(),
            auto_accept: true,
            allow_social_relay: false,
            added_at: 100,
        },
        &secret,
    )
    .unwrap();
    contact
        .add_contact(
            &ContactRecord {
                person: nas_id.person,
                remark: "NAS-Owner".into(),
                auto_accept: true,
                allow_social_relay: false,
                added_at: 100,
            },
            &secret,
        )
        .unwrap();

    // 1. 发布策略安全校验：拒绝 0.0.0.0、拒绝 CIDR、拒绝未声明 allow_lan_ip 的局域网地址、拒绝 MCP。
    assert_eq!(
        nas.run(
            &CallerContext::mcp(),
            "services.publish",
            json!({"name": "ssh", "target_addr": echo_addr.to_string()})
        )
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        nas.run(
            &CallerContext::ui(true),
            "services.publish",
            json!({"name": "bad1", "target_addr": "0.0.0.0:22"})
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidParams
    );
    assert_eq!(
        nas.run(
            &CallerContext::ui(true),
            "services.publish",
            json!({"name": "bad2", "target_addr": "192.168.1.0/24"})
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidParams
    );
    assert_eq!(
        nas.run(
            &CallerContext::ui(true),
            "services.publish",
            json!({"name": "bad3", "target_addr": "192.168.1.1:80"})
        )
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );

    // 正常发布回环服务（限制最大并发 = 1，便于测试超限）。
    nas.run(
        &CallerContext::ui(true),
        "services.publish",
        json!({
            "name": "ssh",
            "target_addr": echo_addr.to_string(),
            "max_connections": 1
        }),
    )
    .unwrap();

    // 2. MCP 默认禁止 tunnel.open，需显式 --allow-tunnel。
    assert_eq!(
        laptop
            .run(
                &CallerContext::mcp(),
                "tunnel.open",
                json!({"device": "Home-NAS", "service": "ssh"})
            )
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // 授予 --allow-tunnel 后打开本机端口转发（严格监听 127.0.0.1）。
    let tun = laptop
        .run(
            &CallerContext::mcp().with_allow_tunnel(true),
            "tunnel.open",
            json!({"device": "Home-NAS", "service": "ssh"}),
        )
        .unwrap();
    let tun_id = tun["id"].as_str().unwrap().to_string();
    let local_addr: SocketAddr = tun["local_addr"].as_str().unwrap().parse().unwrap();
    assert!(local_addr.ip().is_loopback());

    // 3. 标准 TCP 客户端经 127.0.0.1 转发完成双向通信与半关闭收尾！
    {
        let mut client = TcpStream::connect(local_addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.write_all(b"SSH-2.0-AA4C-TEST\n").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).unwrap();
        assert_eq!(echoed, b"SSH-2.0-AA4C-TEST\n");
    }

    // 核对 NAS 侧审计日志已记录本次转发。
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let listed = nas
            .run(&CallerContext::cli(), "services.list", json!({}))
            .unwrap();
        let audits = listed["audits"].as_array().unwrap();
        if !audits.is_empty() {
            assert_eq!(audits[0]["service"], "ssh");
            assert_eq!(
                audits[0]["peer_device"],
                laptop_id.device.fingerprint().short_hex()
            );
            assert_eq!(audits[0]["bytes_in"], 18);
            assert_eq!(audits[0]["bytes_out"], 18);
            break;
        }
        assert!(Instant::now() < deadline, "expected audit log on NAS");
        thread::sleep(Duration::from_millis(20));
    }

    // 4. 并发上限 = 1 测试：保持第 1 条转发活跃，第 2 条应被拒断连。
    {
        let mut first = TcpStream::connect(local_addr).unwrap();
        first
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        first.write_all(b"ping1").unwrap();
        let mut buf = [0u8; 5];
        first.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping1");

        let mut second = TcpStream::connect(local_addr).unwrap();
        second
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = second.write_all(b"ping2");
        let mut second_resp = Vec::new();
        let _ = second.read_to_end(&mut second_resp);
        assert!(
            second_resp.is_empty(),
            "second connection beyond max_connections=1 must be rejected"
        );
    }

    // 5. 未开放/伪造服务名 & 联系人越权连接均被拒。
    let fake_tun = laptop
        .run(
            &CallerContext::cli(),
            "tunnel.open",
            json!({"device": "Home-NAS", "service": "no-such-svc"}),
        )
        .unwrap();
    let fake_addr: SocketAddr = fake_tun["local_addr"].as_str().unwrap().parse().unwrap();
    {
        let mut c = TcpStream::connect(fake_addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = c.write_all(b"probe");
        let mut resp = Vec::new();
        let _ = c.read_to_end(&mut resp);
        assert!(resp.is_empty(), "unpublished service must fail");
    }

    // 联系人（Friend）试图直连 NAS 的 ssh 服务 -> 被拒！
    let direct_nas = format!("{}@{}", nas_id.device.to_hex(), nas_addr);
    let friend_tun = contact
        .run(
            &CallerContext::cli(),
            "tunnel.open",
            json!({"device": direct_nas, "service": "ssh"}),
        )
        .unwrap();
    let friend_addr: SocketAddr = friend_tun["local_addr"].as_str().unwrap().parse().unwrap();
    {
        let mut c = TcpStream::connect(friend_addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = c.write_all(b"intrude");
        let mut resp = Vec::new();
        let _ = c.read_to_end(&mut resp);
        assert!(resp.is_empty(), "contact must not access my services");
    }

    // 6. 吊销发起设备后，正在活跃的转发瞬间断开！
    {
        let mut active = TcpStream::connect(local_addr).unwrap();
        active
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        active.write_all(b"alive").unwrap();
        let mut buf = [0u8; 5];
        active.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"alive");

        // NAS 吊销 Office-Laptop：正在活跃的 TCP 转发应立刻收到 EOF 断开。
        nas.run(
            &CallerContext::ui(true),
            "devices.revoke",
            json!({"device": laptop_id.device.to_hex(), "reason": "lost laptop"}),
        )
        .unwrap();

        let mut tail = [0u8; 16];
        let read_after_revoke = active.read(&mut tail);
        assert!(
            matches!(read_after_revoke, Ok(0) | Err(_)),
            "active tunnel must disconnect immediately after device revocation"
        );
    }

    // 被吊销后新建转发连接也全部被拒。
    {
        let mut after = TcpStream::connect(local_addr).unwrap();
        after
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = after.write_all(b"again");
        let mut resp = Vec::new();
        let _ = after.read_to_end(&mut resp);
        assert!(resp.is_empty(), "revoked device must not reopen tunnel");
    }

    // 7. 关闭本机 tunnel 并下线服务。
    laptop
        .run(
            &CallerContext::cli(),
            "tunnel.close",
            json!({"tunnel": tun_id}),
        )
        .unwrap();
    let unpub = nas
        .run(
            &CallerContext::ui(true),
            "services.unpublish",
            json!({"name": "ssh"}),
        )
        .unwrap();
    assert_eq!(unpub["unpublished"], true);

    laptop.shutdown();
    nas.shutdown();
    contact.shutdown();
}
