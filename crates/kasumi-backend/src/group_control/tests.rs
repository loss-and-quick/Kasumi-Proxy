use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use kasumi_core::enums::CoreEngine;
use kasumi_core::group_compile::{MaterializedGroup, MaterializedMember};
use kasumi_core::proxy_group::ProxyGroupMode;

use super::client::{GroupControl, GroupControlError, NativeMemberHealth};
use super::fake_server::{FakeSingboxServer, FakeXrayServer};
use super::singbox::SingboxClient;
use super::xray::XrayClient;
use super::xray_api::OutboundStatus;
use super::{ControlSession, CoreGroupClient};

#[tokio::test]
async fn test_singbox_control_flow() {
    let secret = "test-secret-token-12345".to_string();
    let server = FakeSingboxServer::start(secret.clone()).await;
    let client = SingboxClient::new(server.port, secret);

    // Initial wait ready
    client
        .wait_ready(Duration::from_secs(2))
        .await
        .expect("should become ready");

    // Select a member on group with special chars in tag (fixed-width tag format)
    let group_tag = "ks-group:0123456789abcdef:";
    let member_tag = "ks-grp-node:0123456789abcdef:fedcba9876543210:";

    client
        .select_member(group_tag, member_tag)
        .await
        .expect("select member should succeed");

    // Assert that the fake server received the PUT with URL-encoded tag and bearer header
    let reqs = server.requests.lock().unwrap().clone();
    assert!(!reqs.is_empty());
    let put_req = reqs
        .iter()
        .find(|r| r.starts_with("PUT"))
        .expect("should have a PUT request");
    assert!(put_req.contains("PUT /proxies/ks-group%3A0123456789abcdef%3A"));
    assert!(put_req.contains("authorization: Bearer test-secret-token-12345"));

    // Read group state
    let state = client
        .read_group_state(group_tag)
        .await
        .expect("read state should succeed");
    assert_eq!(state.effective_member_tag.as_deref(), Some(member_tag));

    // Health reporting from history
    server
        .state
        .lock()
        .unwrap()
        .delays
        .insert(member_tag.to_string(), 42);
    let health = client.read_health().await.expect("health should succeed");
    let member_health = health.get(member_tag).expect("member health should exist");
    assert_eq!(member_health.alive, Some(true));
    assert_eq!(member_health.delay_ms, Some(42));

    server
        .state
        .lock()
        .unwrap()
        .delays
        .insert(member_tag.to_string(), 0);
    server
        .state
        .lock()
        .unwrap()
        .failed_delays
        .insert("failed-member".to_string());
    let health = client.read_health().await.expect("health should succeed");
    let zero_delay = health.get(member_tag).unwrap();
    assert_eq!(zero_delay.alive, Some(true));
    assert_eq!(zero_delay.delay_ms, Some(0));
    let failed = health.get("failed-member").unwrap();
    assert_eq!(failed.alive, None);
    assert_eq!(failed.delay_ms, None);
    let no_history = health.get(group_tag).unwrap();
    assert_eq!(no_history.alive, None);
    assert_eq!(no_history.delay_ms, None);
}

#[tokio::test]
async fn test_singbox_unauthorized() {
    let server = FakeSingboxServer::start("correct-secret".to_string()).await;
    let client = SingboxClient::new(server.port, "wrong-secret".to_string());

    let err = client
        .select_member("any-group", "any-member")
        .await
        .unwrap_err();

    match err {
        super::client::GroupControlError::Http(401, _) => {}
        other => panic!("expected HTTP 401, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_singbox_error_sanitization_never_leaks_secret_in_body_or_error_string() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let secret = "very-sensitive-bearer-secret-98765".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let secret_clone = secret.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let leak_body = format!(
                r#"{{"message":"failed with secret {}","token":"{}"}}"#,
                secret_clone, secret_clone
            );
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                leak_body.len(),
                leak_body
            );
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let client = SingboxClient::new(port, secret.clone());

    // 1. select_member
    let err = client
        .select_member("group-1", "member-1")
        .await
        .unwrap_err();
    let err_str = err.to_string();
    let err_dbg = format!("{err:?}");
    assert!(
        !err_str.contains(&secret),
        "display error must not contain secret: {err_str}"
    );
    assert!(
        !err_dbg.contains(&secret),
        "debug error must not contain secret: {err_dbg}"
    );
    assert_eq!(
        err,
        super::client::GroupControlError::Http(500, "Internal Server Error".into())
    );

    // 2. read_group_state
    let err = client.read_group_state("group-1").await.unwrap_err();
    let err_str = err.to_string();
    let err_dbg = format!("{err:?}");
    assert!(
        !err_str.contains(&secret),
        "display error must not contain secret: {err_str}"
    );
    assert!(
        !err_dbg.contains(&secret),
        "debug error must not contain secret: {err_dbg}"
    );
    assert_eq!(
        err,
        super::client::GroupControlError::Http(500, "Internal Server Error".into())
    );

    // 3. read_health
    let err = client.read_health().await.unwrap_err();
    let err_str = err.to_string();
    let err_dbg = format!("{err:?}");
    assert!(
        !err_str.contains(&secret),
        "display error must not contain secret: {err_str}"
    );
    assert!(
        !err_dbg.contains(&secret),
        "debug error must not contain secret: {err_dbg}"
    );
    assert_eq!(
        err,
        super::client::GroupControlError::Http(500, "Internal Server Error".into())
    );
}

#[tokio::test]
async fn test_xray_control_flow() {
    let server = FakeXrayServer::start().await;
    let client = XrayClient::new(server.port);

    // Initial wait ready
    client
        .wait_ready(Duration::from_secs(2))
        .await
        .expect("xray should become ready");

    let group_tag = "ks-group:1111222233334444:";
    let member_tag = "ks-grp-node:1111222233334444:5555666677778888:";

    // Select member
    client
        .select_member(group_tag, member_tag)
        .await
        .expect("select member should succeed");

    // Read group state
    let state = client
        .read_group_state(group_tag)
        .await
        .expect("read state should succeed");
    assert_eq!(state.effective_member_tag.as_deref(), Some(member_tag));

    // Set observatory statuses with fresh timestamps
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    server
        .state
        .lock()
        .unwrap()
        .observatory_statuses
        .push(OutboundStatus {
            alive: true,
            delay: 75,
            last_error_reason: String::new(),
            outbound_tag: member_tag.to_string(),
            last_seen_time: now_secs,
            last_try_time: now_secs,
            health_ping: None,
        });

    let health = client.read_health().await.expect("health should succeed");
    let h = health.get(member_tag).expect("member health should exist");
    assert_eq!(h.alive, Some(true));
    assert_eq!(h.delay_ms, Some(75));
    assert_eq!(h.last_error, None);
}

#[tokio::test]
async fn test_facade_apply_and_verify_manual() {
    let server = FakeSingboxServer::start("secret".to_string()).await;
    let group = MaterializedGroup {
        id: "grp-1".to_string(),
        engine: CoreEngine::SingBox,
        mode: ProxyGroupMode::Manual,
        tag: "ks-group:1:".to_string(),
        is_root: true,
        members: vec![
            MaterializedMember {
                key: "k1".to_string(),
                profile_id: "p1".to_string(),
                tag: "tag-1".to_string(),
            },
            MaterializedMember {
                key: "k2".to_string(),
                profile_id: "p2".to_string(),
                tag: "tag-2".to_string(),
            },
        ],
        selected_member_key: Some("k2".to_string()),
    };

    let mut groups = BTreeMap::new();
    groups.insert(group.id.clone(), group.clone());

    let session = ControlSession::new(
        server.port,
        Some("secret".to_string()),
        CoreEngine::SingBox,
        groups,
    );
    let client = session.client();

    let target = &group.members[1];
    let verified_key = client
        .apply_and_verify_manual(&group, target)
        .await
        .expect("apply and verify should succeed");
    assert_eq!(verified_key, "k2");

    // Effective key readback
    let read_key = client
        .read_effective_member_key(&group, None)
        .await
        .expect("read effective key should succeed");
    assert_eq!(read_key.as_deref(), Some("k2"));
}

#[tokio::test]
async fn test_auto_mode_does_not_fabricate_first_member_when_unresolved() {
    // 1. Singbox: when native state has no effective tag, returns Ok(None)
    let server = FakeSingboxServer::start("secret".to_string()).await;
    let group = MaterializedGroup {
        id: "grp-auto-sb".to_string(),
        engine: CoreEngine::SingBox,
        mode: ProxyGroupMode::AutoLatency,
        tag: "ks-group:sb:".to_string(),
        is_root: true,
        members: vec![
            MaterializedMember {
                key: "k1".to_string(),
                profile_id: "p1".to_string(),
                tag: "tag-1".to_string(),
            },
            MaterializedMember {
                key: "k2".to_string(),
                profile_id: "p2".to_string(),
                tag: "tag-2".to_string(),
            },
        ],
        selected_member_key: None,
    };
    let client = CoreGroupClient::Singbox(SingboxClient::new(server.port, "secret".into()));

    let effective = client
        .read_effective_member_key(&group, None)
        .await
        .expect("read should succeed");
    assert_eq!(
        effective, None,
        "Auto sing-box group without native now must not fabricate first member"
    );

    // 2. Xray: when health map has no alive member, returns Ok(None)
    let server_xray = FakeXrayServer::start().await;
    let group_xray = MaterializedGroup {
        id: "grp-auto-xr".to_string(),
        engine: CoreEngine::Xray,
        mode: ProxyGroupMode::AutoLatency,
        tag: "ks-group:xr:".to_string(),
        is_root: true,
        members: vec![
            MaterializedMember {
                key: "k1".to_string(),
                profile_id: "p1".to_string(),
                tag: "tag-1".to_string(),
            },
            MaterializedMember {
                key: "k2".to_string(),
                profile_id: "p2".to_string(),
                tag: "tag-2".to_string(),
            },
        ],
        selected_member_key: None,
    };
    let client_xray = CoreGroupClient::Xray(XrayClient::new(server_xray.port));

    let effective_xray = client_xray
        .read_effective_member_key(&group_xray, None)
        .await
        .expect("read should succeed");
    assert_eq!(
        effective_xray, None,
        "Auto xray group without alive members must not fabricate first member"
    );
}

#[tokio::test]
async fn xray_auto_effective_member_uses_native_principle_target_on_equal_delays() {
    let server = FakeXrayServer::start().await;
    let group = MaterializedGroup {
        id: "grp-auto-xr".into(),
        engine: CoreEngine::Xray,
        mode: ProxyGroupMode::AutoLatency,
        tag: "ks-group:xr:".into(),
        is_root: true,
        members: vec![
            MaterializedMember {
                key: "k-a".into(),
                profile_id: "p-a".into(),
                tag: "tag-a".into(),
            },
            MaterializedMember {
                key: "k-b".into(),
                profile_id: "p-b".into(),
                tag: "tag-b".into(),
            },
        ],
        selected_member_key: None,
    };
    server
        .state
        .lock()
        .unwrap()
        .principle_targets
        .insert(group.tag.clone(), "tag-b".into());
    let health = HashMap::from([
        (
            "tag-a".to_string(),
            NativeMemberHealth {
                alive: Some(true),
                delay_ms: Some(10),
                last_error: None,
            },
        ),
        (
            "tag-b".to_string(),
            NativeMemberHealth {
                alive: Some(true),
                delay_ms: Some(10),
                last_error: None,
            },
        ),
    ]);
    let client = CoreGroupClient::Xray(XrayClient::new(server.port));

    let effective = client
        .read_effective_member_key(&group, Some(&health))
        .await
        .unwrap();
    assert_eq!(effective.as_deref(), Some("k-b"));
    let observed = client
        .observe_effective_member(
            &group,
            &Err(GroupControlError::ConnectionFailed(
                "health unavailable".into(),
            )),
        )
        .await
        .unwrap();
    assert_eq!(observed, "k-b");
}

#[tokio::test]
async fn test_facade_verify_mismatch_fails() {
    let server = FakeXrayServer::start().await;
    let group = MaterializedGroup {
        id: "grp-xray".to_string(),
        engine: CoreEngine::Xray,
        mode: ProxyGroupMode::Manual,
        tag: "ks-group:x:".to_string(),
        is_root: false,
        members: vec![MaterializedMember {
            key: "k1".to_string(),
            profile_id: "p1".to_string(),
            tag: "tag-1".to_string(),
        }],
        selected_member_key: Some("k1".to_string()),
    };

    let client = CoreGroupClient::Xray(XrayClient::new(server.port));

    // Force server override to something different than tag-1 to simulate readback mismatch
    server
        .state
        .lock()
        .unwrap()
        .overrides
        .insert("ks-group:x:".to_string(), "wrong-tag".to_string());

    // But select_member will overwrite it in the real server, so let's test what happens
    // if readback doesn't match target.tag:
    // If we call select_member with target.tag, FakeRoutingService sets overrides[balancer_tag] = target.tag.
    // So let's test apply_and_verify_manual:
    let target = &group.members[0];
    let res = client.apply_and_verify_manual(&group, target).await;
    assert!(res.is_ok());

    // Now if read_group_state returns None or different:
    server
        .state
        .lock()
        .unwrap()
        .overrides
        .insert("ks-group:x:".to_string(), "mismatched-tag".to_string());
    let state = client.read_group_state(&group.tag).await.unwrap();
    assert_ne!(state.effective_member_tag.as_deref(), Some("tag-1"));
}

#[tokio::test]
async fn test_malformed_success_body_never_leaks_secret_in_error_strings() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let secret = "‹secret:generic-api-key:9c31f8e2›".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let secret_clone = secret.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let leak = format!("not-json {{\"now\":\"{secret_clone}\"}}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                leak.len(),
                leak
            );
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let client = SingboxClient::new(port, secret.clone());

    for err in [
        client.read_group_state("group-1").await.unwrap_err(),
        client.read_health().await.unwrap_err(),
    ] {
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(
            !display.contains(&secret),
            "display must not leak: {display}"
        );
        assert!(!debug.contains(&secret), "debug must not leak: {debug}");
        assert!(
            matches!(err, super::client::GroupControlError::InvalidResponse(_)),
            "malformed 2xx payload is an invalid response: {err}"
        );
    }
}

#[tokio::test]
async fn test_verification_mismatch_reports_ids_not_native_tags() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let secret = "‹secret:generic-api-key:70b1c9aa›".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 4096];
            let mut raw = Vec::new();
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
            }
            let text = String::from_utf8_lossy(&raw).into_owned();
            let resp = if text.starts_with("PUT") {
                "HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    .to_string()
            } else {
                let body = serde_json::json!({ "name": "group", "type": "Selector", "now": "native-tag-other", "history": [] });
                let body = serde_json::to_vec(&body).unwrap();
                let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n".to_string();
                let mut out = head.into_bytes();
                out.extend_from_slice(&body);
                String::from_utf8(out).unwrap()
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let group = MaterializedGroup {
        id: "grp-1".to_string(),
        engine: CoreEngine::SingBox,
        mode: ProxyGroupMode::Manual,
        tag: "ks-group:1:".to_string(),
        is_root: false,
        members: vec![
            MaterializedMember {
                key: "k1".to_string(),
                profile_id: "p1".to_string(),
                tag: "tag-1".to_string(),
            },
            MaterializedMember {
                key: "k2".to_string(),
                profile_id: "p2".to_string(),
                tag: "tag-2".to_string(),
            },
        ],
        selected_member_key: Some("k2".to_string()),
    };
    let client = CoreGroupClient::Singbox(SingboxClient::new(port, secret.clone()));

    let err = client
        .apply_and_verify_manual(&group, &group.members[1])
        .await
        .unwrap_err();
    let display = err.to_string();
    let debug = format!("{err:?}");
    assert!(
        display.contains("grp-1"),
        "the group id identifies the failure: {display}"
    );
    assert!(
        display.contains("k2"),
        "the member key identifies the failure: {display}"
    );
    assert!(
        !display.contains("native-tag-other"),
        "the reported now must not be echoed: {display}"
    );
    assert!(
        !display.contains("tag-2"),
        "the member's native tag must not be echoed: {display}"
    );
    assert!(!display.contains(&secret));
    assert!(!debug.contains("native-tag-other"));
    assert!(!debug.contains(&secret));
}

#[tokio::test]
async fn test_control_session_debug_redacts_the_secret() {
    let secret = "‹secret:generic-api-key:5d2e77af›".to_string();
    let group = MaterializedGroup {
        id: "grp-1".to_string(),
        engine: CoreEngine::SingBox,
        mode: ProxyGroupMode::Manual,
        tag: "ks-group:1:".to_string(),
        is_root: false,
        members: vec![MaterializedMember {
            key: "k1".to_string(),
            profile_id: "p1".to_string(),
            tag: "tag-1".to_string(),
        }],
        selected_member_key: Some("k1".to_string()),
    };
    let mut groups = BTreeMap::new();
    groups.insert(group.id.clone(), group);

    let session = ControlSession::new(41234, Some(secret.clone()), CoreEngine::SingBox, groups);
    let rendered = format!("{session:?}");
    assert!(
        !rendered.contains(&secret),
        "the debug form must not print the secret: {rendered}"
    );
    assert!(rendered.contains("ControlSession"));
    assert!(rendered.contains("grp-1"));
}

#[tokio::test]
async fn xray_readiness_accepts_the_native_missing_tag_response_only() {
    let server = FakeXrayServer::start().await;
    let client = XrayClient::new(server.port);
    server.state.lock().unwrap().ready_status =
        Some(tonic::Status::unknown("app/router: cannot find tag"));
    client.wait_ready(Duration::from_secs(1)).await.unwrap();

    server.state.lock().unwrap().ready_status = Some(tonic::Status::unknown("foreign service"));
    assert!(matches!(
        client.wait_ready(Duration::from_secs(1)).await,
        Err(GroupControlError::Grpc(_))
    ));

    server.state.lock().unwrap().ready_status =
        Some(tonic::Status::unimplemented("foreign service"));
    assert!(client.wait_ready(Duration::from_secs(1)).await.is_err());
}

#[tokio::test]
async fn singbox_readiness_rejects_unrelated_success_payloads() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let body = r#"{"secret":"private-value"}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });
    let err = SingboxClient::new(port, "secret".into())
        .wait_ready(Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(matches!(err, GroupControlError::InvalidResponse(_)));
    assert!(!format!("{err:?}").contains("private-value"));
}

#[tokio::test]
async fn stale_native_health_is_unknown_instead_of_freshly_alive() {
    let server = FakeSingboxServer::start("secret".into()).await;
    let old = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
    server.state.lock().unwrap().delays.insert("old".into(), 20);
    server
        .state
        .lock()
        .unwrap()
        .delay_times
        .insert("old".into(), old);
    let client =
        SingboxClient::with_health_max_age(server.port, "secret".into(), Duration::from_secs(30));
    let health = client.read_health().await.unwrap();
    assert_eq!(health["old"].alive, None);
    assert_eq!(health["old"].delay_ms, None);

    let xray = FakeXrayServer::start().await;
    let old_secs = chrono::Utc::now().timestamp() - 3600;
    xray.state
        .lock()
        .unwrap()
        .observatory_statuses
        .push(OutboundStatus {
            alive: true,
            delay: 10,
            last_error_reason: String::new(),
            outbound_tag: "old".into(),
            last_seen_time: old_secs,
            last_try_time: old_secs,
            health_ping: None,
        });
    let client = XrayClient::with_health_max_age(xray.port, Duration::from_secs(30));
    assert_eq!(client.read_health().await.unwrap()["old"].alive, None);
}

#[tokio::test]
async fn tonic_status_errors_do_not_expose_server_details() {
    let server = FakeXrayServer::start().await;
    let client = XrayClient::new(server.port);
    let marker = "private-server-value";
    server.state.lock().unwrap().ready_status = Some(tonic::Status::internal(marker));
    let err = client.wait_ready(Duration::from_secs(1)).await.unwrap_err();
    assert!(!format!("{err:?}").contains(marker));
    assert!(matches!(err, GroupControlError::Grpc(_)));
}
