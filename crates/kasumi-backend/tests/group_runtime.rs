use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use kasumi_backend::group_control::{CoreGroupClient, GroupControl, SingboxClient, XrayClient};
use kasumi_core::enums::CoreEngine;
use kasumi_core::group_compile::{MaterializedGroup, MaterializedMember};
use kasumi_core::proxy_group::ProxyGroupMode;

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn binaries_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("src-tauri")
        .join("binaries")
}

fn is_candidate_binary(path: &Path, prefix: &str) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !name.starts_with(prefix) {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = path.metadata() {
            return meta.permissions().mode() & 0o111 != 0;
        }
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
    #[cfg(unix)]
    false
}

fn find_core(name: &str, env_var: &str) -> Option<PathBuf> {
    if let Ok(p) = std::env::var(env_var) {
        let path = PathBuf::from(&p);
        if path.is_file() {
            return Some(path);
        }
    }
    let dir = binaries_dir();
    let entries = std::fs::read_dir(&dir).ok()?;
    let mut candidates = Vec::new();
    for e in entries.flatten() {
        let path = e.path();
        if is_candidate_binary(&path, name) {
            candidates.push(path);
        }
    }
    let arch = std::env::consts::ARCH;
    if let Some(matching) = candidates.iter().find(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.contains(arch))
            .unwrap_or(false)
    }) {
        return Some(matching.clone());
    }
    candidates.into_iter().next()
}

/// Minimal mock SOCKS5 relay to observe which member receives proxy traffic.
struct MockSocksRelay {
    pub port: u16,
    pub requests_served: Arc<AtomicUsize>,
    running: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockSocksRelay {
    pub fn start(initial_healthy: bool) -> Self {
        Self::start_with_delay(initial_healthy, 0)
    }

    pub fn start_with_delay(initial_healthy: bool, delay_ms: u64) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock relay port");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).expect("set nonblocking");

        let healthy = Arc::new(AtomicBool::new(initial_healthy));
        let running = Arc::new(AtomicBool::new(true));
        let requests_served = Arc::new(AtomicUsize::new(0));
        let delay = Duration::from_millis(delay_ms);

        let h_clone = healthy.clone();
        let r_clone = running.clone();
        let cnt_clone = requests_served.clone();
        let delay_clone = delay;

        let handle = thread::spawn(move || {
            while r_clone.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let is_healthy = h_clone.load(Ordering::SeqCst);
                        let counter = cnt_clone.clone();
                        let delay = delay_clone;
                        thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            let mut buf = [0u8; 2];
                            if stream.read_exact(&mut buf).is_err() || buf[0] != 0x05 {
                                return;
                            }
                            let mut methods = vec![0u8; buf[1] as usize];
                            let _ = stream.read_exact(&mut methods);

                            if !is_healthy {
                                let _ = stream.write_all(&[0x05, 0xff]);
                                let _ = stream.flush();
                                return;
                            }

                            if stream.write_all(&[0x05, 0x00]).is_err() {
                                return;
                            }
                            let _ = stream.flush();

                            let mut req = [0u8; 4];
                            if stream.read_exact(&mut req).is_err() || req[0] != 0x05 {
                                return;
                            }
                            // Drain address
                            match req[3] {
                                0x01 => {
                                    let mut ip = [0u8; 4];
                                    let _ = stream.read_exact(&mut ip);
                                }
                                0x03 => {
                                    let mut len = [0u8; 1];
                                    let _ = stream.read_exact(&mut len);
                                    let mut domain = vec![0u8; len[0] as usize];
                                    let _ = stream.read_exact(&mut domain);
                                }
                                0x04 => {
                                    let mut ip = [0u8; 16];
                                    let _ = stream.read_exact(&mut ip);
                                }
                                _ => return,
                            }
                            let mut port_bytes = [0u8; 2];
                            let _ = stream.read_exact(&mut port_bytes);

                            counter.fetch_add(1, Ordering::SeqCst);

                            if !delay.is_zero() {
                                thread::sleep(delay);
                            }

                            // Reply success (BND.ADDR = 127.0.0.1:0)
                            let _ = stream.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
                            let _ = stream.flush();
                            let mut drain = [0u8; 128];
                            let _ = stream.read(&mut drain);
                            let _ =
                                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
                            let _ = stream.flush();
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            port,
            requests_served,
            running,
            handle: Some(handle),
        }
    }
}

impl Drop for MockSocksRelay {
    fn drop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn send_socks5_client_request(inbound_port: u16) -> bool {
    let Ok(mut stream) = TcpStream::connect(format!("127.0.0.1:{inbound_port}")) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    // SOCKS5 handshake (no auth)
    if stream.write_all(&[0x05, 0x01, 0x00]).is_err() {
        return false;
    }
    let mut resp = [0u8; 2];
    if stream.read_exact(&mut resp).is_err() || resp != [0x05, 0x00] {
        return false;
    }

    // Connect to 1.1.1.1:80
    if stream
        .write_all(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0, 80])
        .is_err()
    {
        return false;
    }
    let mut connect_resp = [0u8; 10];
    if stream.read_exact(&mut connect_resp).is_err() || connect_resp[1] != 0x00 {
        return false;
    }

    // Send dummy payload
    let _ = stream.write_all(b"PING");
    let _ = stream.flush();
    let mut buf = [0u8; 64];
    let _ = stream.read(&mut buf);
    true
}

#[tokio::test]
async fn test_real_xray_manual_group_runtime_selection() {
    let Some(xray_bin) = find_core("xray", "KASUMI_XRAY_BIN") else {
        eprintln!("no staged xray binary found: skipping real-core test");
        return;
    };

    let server1 = MockSocksRelay::start(true);
    let server2 = MockSocksRelay::start(true);

    let ctrl_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ctrl_port = ctrl_listener.local_addr().unwrap().port();
    drop(ctrl_listener);

    let in_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let in_port = in_listener.local_addr().unwrap().port();
    drop(in_listener);

    let group_tag = "ks-group:xray-grp:";
    let member1_tag = "ks-grp-node:node-1:";
    let member2_tag = "ks-grp-node:node-2:";

    let config = serde_json::json!({
        "log": { "loglevel": "warning" },
        "api": {
            "tag": "ks-api",
            "listen": format!("127.0.0.1:{ctrl_port}"),
            "services": ["RoutingService"]
        },
        "inbounds": [{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": in_port,
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": false }
        }],
        "outbounds": [
            {
                "tag": member1_tag,
                "protocol": "socks",
                "settings": {
                    "servers": [{ "address": "127.0.0.1", "port": server1.port }]
                }
            },
            {
                "tag": member2_tag,
                "protocol": "socks",
                "settings": {
                    "servers": [{ "address": "127.0.0.1", "port": server2.port }]
                }
            }
        ],
        "routing": {
            "balancers": [{
                "tag": group_tag,
                "selector": [member1_tag], // narrowed initial member launch
                "strategy": { "type": "roundRobin" }
            }],
            "rules": [{
                "type": "field",
                "inboundTag": ["socks-in"],
                "balancerTag": group_tag
            }]
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("xray.json");
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&config).unwrap()).unwrap();

    let child = Command::new(&xray_bin)
        .arg("run")
        .arg("-config")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn xray");
    let mut _guard = ChildGuard(Some(child));

    let client = XrayClient::new(ctrl_port);
    client
        .wait_ready(Duration::from_secs(5))
        .await
        .expect("xray control api ready");

    // Initial egress before override: must hit server1 (due to narrowed selector)
    assert!(send_socks5_client_request(in_port));
    assert_eq!(server1.requests_served.load(Ordering::SeqCst), 1);
    assert_eq!(server2.requests_served.load(Ordering::SeqCst), 0);

    // Switch member to member2 via gRPC control client
    client
        .select_member(group_tag, member2_tag)
        .await
        .expect("select member 2");

    // Readback verification
    let state = client
        .read_group_state(group_tag)
        .await
        .expect("read group state");
    assert_eq!(state.effective_member_tag.as_deref(), Some(member2_tag));

    // Next request must hit server2 without core restart!
    assert!(send_socks5_client_request(in_port));
    assert_eq!(server1.requests_served.load(Ordering::SeqCst), 1);
    assert_eq!(server2.requests_served.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn test_real_xray_auto_effective_member_comes_from_native_principle_target() {
    let Some(xray_bin) = find_core("xray", "KASUMI_XRAY_BIN") else {
        eprintln!("no staged xray binary found: skipping real-core test");
        return;
    };

    let server1 = MockSocksRelay::start_with_delay(true, 50);
    let server2 = MockSocksRelay::start_with_delay(true, 50);
    let ctrl_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ctrl_port = ctrl_listener.local_addr().unwrap().port();
    drop(ctrl_listener);
    let in_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let in_port = in_listener.local_addr().unwrap().port();
    drop(in_listener);

    let group_tag = "ks-group:xray-auto:";
    // Sequential observation sorts tags, so the native status order is member 2
    // before member 1 even though the balancer lists member 1 first.
    let member1_tag = "ks-grp-node:auto-z:";
    let member2_tag = "ks-grp-node:auto-a:";
    let config = serde_json::json!({
        "log": { "loglevel": "warning" },
        "api": {
            "tag": "ks-api",
            "listen": format!("127.0.0.1:{ctrl_port}"),
            "services": ["RoutingService", "ObservatoryService"]
        },
        "inbounds": [{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": in_port,
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": false }
        }],
        "outbounds": [
            {
                "tag": member1_tag,
                "protocol": "socks",
                "settings": {
                    "servers": [{ "address": "127.0.0.1", "port": server1.port }]
                }
            },
            {
                "tag": member2_tag,
                "protocol": "socks",
                "settings": {
                    "servers": [{ "address": "127.0.0.1", "port": server2.port }]
                }
            }
        ],
        "observatory": {
            "subjectSelector": [member1_tag, member2_tag],
            "probeURL": "http://1.1.1.1/generate_204",
            "probeInterval": "200ms",
            "enableConcurrency": false
        },
        "routing": {
            "balancers": [{
                "tag": group_tag,
                "selector": [member1_tag, member2_tag],
                "strategy": { "type": "leastPing" },
                "fallbackTag": member1_tag
            }],
            "rules": [{
                "type": "field",
                "inboundTag": ["socks-in"],
                "balancerTag": group_tag
            }]
        }
    });
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("xray-auto.json");
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&config).unwrap()).unwrap();
    let child = Command::new(&xray_bin)
        .arg("run")
        .arg("-config")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn xray");
    let mut _guard = ChildGuard(Some(child));

    let client = XrayClient::new(ctrl_port);
    client
        .wait_ready(Duration::from_secs(5))
        .await
        .expect("xray control api ready");
    let group = MaterializedGroup {
        id: "xray-auto".into(),
        engine: CoreEngine::Xray,
        mode: ProxyGroupMode::AutoLatency,
        tag: group_tag.into(),
        is_root: true,
        members: vec![
            MaterializedMember {
                key: "auto-1".into(),
                profile_id: "p1".into(),
                tag: member1_tag.into(),
            },
            MaterializedMember {
                key: "auto-2".into(),
                profile_id: "p2".into(),
                tag: member2_tag.into(),
            },
        ],
        selected_member_key: None,
    };
    let client = CoreGroupClient::Xray(client);
    let start = Instant::now();
    loop {
        let health = client.read_health().await.unwrap();
        let effective = client
            .read_effective_member_key(&group, Some(&health))
            .await
            .unwrap();
        let both_alive = [member1_tag, member2_tag].iter().all(|tag| {
            health
                .get(*tag)
                .and_then(|member| member.alive)
                .unwrap_or(false)
        });
        let delay1 = health.get(member1_tag).and_then(|member| member.delay_ms);
        let delay2 = health.get(member2_tag).and_then(|member| member.delay_ms);
        if both_alive && let (Some(d1), Some(d2)) = (delay1, delay2) {
            let expected = if d1 < d2 { "auto-1" } else { "auto-2" };
            if effective.as_deref() == Some(expected) {
                // Verified: Xray's effective member follows native principle target.
                break;
            }
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "xray observatory did not produce an equal-latency native tie"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let state = client.read_group_state(group_tag).await.unwrap();
    assert!(
        state.effective_member_tag.as_deref() == Some(member1_tag)
            || state.effective_member_tag.as_deref() == Some(member2_tag)
    );
}

#[tokio::test]
async fn test_real_singbox_manual_group_runtime_selection() {
    let Some(singbox_bin) = find_core("sing-box", "KASUMI_SINGBOX_BIN") else {
        eprintln!("no staged sing-box binary found: skipping real-core test");
        return;
    };

    let server1 = MockSocksRelay::start(true);
    let server2 = MockSocksRelay::start(true);

    let ctrl_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ctrl_port = ctrl_listener.local_addr().unwrap().port();
    drop(ctrl_listener);

    let in_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let in_port = in_listener.local_addr().unwrap().port();
    drop(in_listener);

    let group_tag = "ks-group:sb-grp:";
    let member1_tag = "ks-grp-node:node-1:";
    let member2_tag = "ks-grp-node:node-2:";
    let secret = "test-token-singbox-secret";

    let config = serde_json::json!({
        "log": { "level": "warn" },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{ctrl_port}"),
                "secret": secret
            }
        },
        "inbounds": [{
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": in_port
        }],
        "outbounds": [
            {
                "type": "selector",
                "tag": group_tag,
                "outbounds": [member1_tag, member2_tag]
            },
            {
                "type": "socks",
                "tag": member1_tag,
                "server": "127.0.0.1",
                "server_port": server1.port
            },
            {
                "type": "socks",
                "tag": member2_tag,
                "server": "127.0.0.1",
                "server_port": server2.port
            }
        ],
        "route": {
            "final": group_tag
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("singbox.json");
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&config).unwrap()).unwrap();

    let child = Command::new(&singbox_bin)
        .arg("run")
        .arg("-c")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sing-box");
    let mut _guard = ChildGuard(Some(child));

    let client = SingboxClient::new(ctrl_port, secret.to_string());
    client
        .wait_ready(Duration::from_secs(5))
        .await
        .expect("sing-box clash api ready");

    // First member is initial default: traffic hits server1
    assert!(send_socks5_client_request(in_port));
    assert_eq!(server1.requests_served.load(Ordering::SeqCst), 1);
    assert_eq!(server2.requests_served.load(Ordering::SeqCst), 0);

    // Switch member to member2 via Clash API client
    client
        .select_member(group_tag, member2_tag)
        .await
        .expect("select member 2");

    // Readback verification
    let state = client
        .read_group_state(group_tag)
        .await
        .expect("read group state");
    assert_eq!(state.effective_member_tag.as_deref(), Some(member2_tag));

    // Next request must hit server2 without core restart!
    assert!(send_socks5_client_request(in_port));
    assert_eq!(server1.requests_served.load(Ordering::SeqCst), 1);
    assert_eq!(server2.requests_served.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn test_real_singbox_auto_urltest_picks_reachable_member() {
    let Some(singbox_bin) = find_core("sing-box", "KASUMI_SINGBOX_BIN") else {
        eprintln!("no staged sing-box binary found: skipping real-core test");
        return;
    };

    // Server 1 is unhealthy (rejects connections / fails socks)
    let server1 = MockSocksRelay::start(false);
    // Server 2 is healthy
    let server2 = MockSocksRelay::start(true);

    let ctrl_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ctrl_port = ctrl_listener.local_addr().unwrap().port();
    drop(ctrl_listener);

    let in_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let in_port = in_listener.local_addr().unwrap().port();
    drop(in_listener);

    let group_tag = "ks-group:sb-auto:";
    let member1_tag = "ks-grp-node:node-1:";
    let member2_tag = "ks-grp-node:node-2:";
    let secret = "test-token-singbox-secret";

    let config = serde_json::json!({
        "log": { "level": "warn" },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{ctrl_port}"),
                "secret": secret
            }
        },
        "inbounds": [{
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": in_port
        }],
        "outbounds": [
            {
                "type": "urltest",
                "tag": group_tag,
                "outbounds": [member1_tag, member2_tag],
                "url": "http://1.1.1.1/generate_204",
                "interval": "1s"
            },
            {
                "type": "socks",
                "tag": member1_tag,
                "server": "127.0.0.1",
                "server_port": server1.port
            },
            {
                "type": "socks",
                "tag": member2_tag,
                "server": "127.0.0.1",
                "server_port": server2.port
            }
        ],
        "route": {
            "final": group_tag
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("singbox_auto.json");
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&config).unwrap()).unwrap();

    let child = Command::new(&singbox_bin)
        .arg("run")
        .arg("-c")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sing-box");
    let mut _guard = ChildGuard(Some(child));

    let client = SingboxClient::new(ctrl_port, secret.to_string());
    client
        .wait_ready(Duration::from_secs(5))
        .await
        .expect("sing-box clash api ready");

    // Send traffic: urltest should select the healthy member2
    // Poll until urltest probes or send traffic
    let start = Instant::now();
    let mut reached = false;
    while start.elapsed() < Duration::from_secs(5) {
        if send_socks5_client_request(in_port) && server2.requests_served.load(Ordering::SeqCst) > 0
        {
            reached = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert!(reached, "traffic must reach healthy member 2");
    assert_eq!(server1.requests_served.load(Ordering::SeqCst), 0);
    assert!(server2.requests_served.load(Ordering::SeqCst) >= 1);

    // Verify readback reflects member2
    let state = client.read_group_state(group_tag).await.unwrap();
    assert_eq!(state.effective_member_tag.as_deref(), Some(member2_tag));
}
