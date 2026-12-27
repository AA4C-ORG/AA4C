//! S12 引擎命令级端到端测试：封 UDP 网络下自动降级经自建中转站 TLS 1.3 over TCP 回退
//! 完成跨网文件传输（`send.files`）与 S9 远程访问端口转发（`tunnel.open`），并在 `devices.list`
//! 中如实标注 `relayed_tcp`（经中转站（TCP 回退，较慢））。
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use aa4c_engine::{CallerContext, Engine, EngineOptions, MyDeviceSummary};
use aa4c_id::{DeviceCert, DeviceKey, DeviceRole, PrimaryEpoch, PublicKey};
use serde_json::json;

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

fn join_standard_device(
    primary: &Engine,
    dir: &std::path::Path,
    name: &str,
) -> (Engine, PublicKey) {
    let key = DeviceKey::generate().unwrap();
    let pubkey = key.public_key();
    let pkg = primary
        .run(
            &CallerContext::ui(true),
            "devices.join.accept",
            json!({
                "device_pubkey": pubkey.to_hex(),
                "name": name,
                "platform": "linux",
            }),
        )
        .unwrap();
    let person = PublicKey::from_hex(pkg["person"].as_str().unwrap()).unwrap();
    let epoch_chain: Vec<PrimaryEpoch> =
        serde_json::from_value(pkg["epoch_chain"].clone()).unwrap();
    let cert: DeviceCert = serde_json::from_value(pkg["device_cert"].clone()).unwrap();
    let dev = Engine::start_joined(
        EngineOptions::new(dir).with_device_name(name),
        person,
        epoch_chain,
        cert,
        key,
    )
    .unwrap();
    (dev, pubkey)
}

fn wait_until<F>(timeout: Duration, mut cond: F)
where
    F: FnMut() -> bool,
{
    let start = Instant::now();
    while start.elapsed() < timeout {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(30));
    }
    panic!("condition not satisfied within {timeout:?}");
}

#[test]
fn udp_blocked_network_completes_file_transfer_and_ssh_tunnel_over_relay_tcp_fallback() {
    let echo_addr = spawn_local_echo_server();

    let nas_dir = tempfile::tempdir().unwrap();
    let office_dir = tempfile::tempdir().unwrap();
    let home_dir = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();

    // 1. 家里 NAS 开启中转站，获取其 TLS/TCP 回退端口。
    let nas =
        Engine::start(EngineOptions::new(nas_dir.path()).with_device_name("Relay-NAS")).unwrap();
    let relay_status = nas
        .run(&CallerContext::ui(true), "relay.enable", json!({}))
        .unwrap();
    let nas_dev_hex = nas.local_identity().unwrap().device.to_hex();
    let tcp_fallback_addr = relay_status["tcp_fallback_addr"]
        .as_str()
        .expect("tcp_fallback_addr exposed by relay.status")
        .to_string();

    // 绑定一个只占端口不收包的 UDP 黑洞地址，模拟防火墙彻底封死对中转站的 UDP 流量。
    let blackhole_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_udp_ctrl = blackhole_udp.local_addr().unwrap().to_string();

    let (office, office_key) = join_standard_device(&nas, office_dir.path(), "Office-PC");
    let (home, home_key) = join_standard_device(&nas, home_dir.path(), "Home-Workstation");

    office
        .register_my_device(MyDeviceSummary {
            device_hex: home_key.to_hex(),
            device_fingerprint: home_key.fingerprint().short_hex(),
            name: "Home-Workstation".to_string(),
            platform: "linux".to_string(),
            role: DeviceRole::Standard,
            addr: None,
            is_self: false,
            revoked: false,
        })
        .unwrap();
    home.register_my_device(MyDeviceSummary {
        device_hex: office_key.to_hex(),
        device_fingerprint: office_key.fingerprint().short_hex(),
        name: "Office-PC".to_string(),
        platform: "linux".to_string(),
        role: DeviceRole::Standard,
        addr: None,
        is_self: false,
        revoked: false,
    })
    .unwrap();

    // 2. 两台设备向中转站登记：UDP 不可达 -> 自动回退通过 TLS 1.3 over TCP 登记成功！
    for dev in [&office, &home] {
        let reg = dev
            .run(
                &CallerContext::cli(),
                "relay.use",
                json!({
                    "device": nas_dev_hex,
                    "control_addr": dead_udp_ctrl,
                    "tcp_fallback_addr": tcp_fallback_addr,
                }),
            )
            .unwrap();
        assert_eq!(reg["registered"], json!(true));
        assert_eq!(reg["transport"], json!("tcp_fallback"));
    }

    // 3. 封 UDP 下经 TLS/TCP 回退完成端到端 QUIC 文件传输！
    let file_bytes = vec![0x3Cu8; 96 * 1024];
    let src_file = src_dir.path().join("quarterly.bin");
    fs::write(&src_file, &file_bytes).unwrap();

    let sent = office
        .run(
            &CallerContext::cli(),
            "send.files",
            json!({
                "to": "my:Home-Workstation",
                "paths": [src_file.to_string_lossy()],
            }),
        )
        .unwrap();
    let tx_id = sent["transfer"].as_str().unwrap().to_string();

    wait_until(Duration::from_secs(12), || {
        let res = office
            .run(
                &CallerContext::cli(),
                "transfers.show",
                json!({ "transfer": tx_id }),
            )
            .unwrap();
        res["status"] == json!("done")
    });
    assert_eq!(
        fs::read(home.save_dir().unwrap().join("quarterly.bin")).unwrap(),
        file_bytes
    );

    // 验证 devices.list 如实标注为 relayed_tcp（「经中转站（TCP 回退，较慢）」）。
    let devs = office
        .run(&CallerContext::cli(), "devices.list", json!({}))
        .unwrap();
    let home_item = devs["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == json!("Home-Workstation"))
        .unwrap();
    assert_eq!(home_item["connection_tier"], json!("relayed_tcp"));
    assert_eq!(
        home_item["connection_tier_label"],
        json!("经中转站（TCP 回退，较慢）")
    );

    // 4. 封 UDP 下经 TLS/TCP 回退跑通 S9 SSH/TCP 服务转发！
    home.run(
        &CallerContext::ui(true),
        "services.publish",
        json!({
            "name": "ssh",
            "target_addr": echo_addr.to_string(),
        }),
    )
    .unwrap();

    let tun = office
        .run(
            &CallerContext::cli(),
            "tunnel.open",
            json!({
                "device": "my:Home-Workstation",
                "service": "ssh",
                "local_port": 0,
            }),
        )
        .unwrap();
    let local_tunnel_addr: SocketAddr = tun["local_addr"].as_str().unwrap().parse().unwrap();

    let mut tcp = TcpStream::connect(local_tunnel_addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.write_all(b"ssh-over-tcp-relay-fallback").unwrap();
    tcp.shutdown(Shutdown::Write).unwrap();
    let mut echoed = Vec::new();
    tcp.read_to_end(&mut echoed).unwrap();
    assert_eq!(echoed, b"ssh-over-tcp-relay-fallback");

    office.shutdown();
    home.shutdown();
    nas.shutdown();
}
