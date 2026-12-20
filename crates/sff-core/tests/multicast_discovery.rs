use sff_core::device_cert::DeviceIdentity;
use sff_core::integrity::{ConflictPolicy, hash_file_sha256};
use sff_core::localsend::model::discovery::ProtocolType;
use sff_core::localsend::multicast::DEFAULT_MULTICAST_GROUP;
use sff_core::localsend::socket2::{Domain, Protocol, Socket, Type};
use sff_core::peers::PeerStore;
use sff_core::protocol::{
    DEFAULT_APPROVAL_TIMEOUT, ReceiveServerOptions, SendOptions, discover_peers_v2, send_files_v2,
    start_receive_server, start_receive_server_full,
};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

/// Resolve the host's IPv4 loopback interface name (e.g. `lo` on Linux) so multicast tests
/// stay strictly on loopback and are isolated from host LAN firewalls (`ufw`, `firewalld`).
fn loopback_ipv4_interface_name() -> String {
    if_addrs::get_if_addrs()
        .expect("enumerate interfaces")
        .into_iter()
        .find(|i| i.is_loopback() && i.ip().is_ipv4())
        .map(|i| i.name)
        .expect("IPv4 loopback interface must exist")
}

/// Allocate an unused ephemeral UDP port so parallel or repeated test runs never collide.
fn alloc_ephemeral_udp_port() -> u16 {
    std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind ephemeral UDP port")
        .local_addr()
        .unwrap()
        .port()
}

fn bind_loopback_mcast_v4(port: u16) -> UdpSocket {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    sock.set_reuse_address(true).unwrap();
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    sock.bind(&SocketAddr::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)).into())
        .unwrap();
    sock.join_multicast_v4(&DEFAULT_MULTICAST_GROUP, &Ipv4Addr::LOCALHOST)
        .unwrap();
    sock.set_multicast_if_v4(&Ipv4Addr::LOCALHOST).unwrap();
    sock.set_multicast_loop_v4(true).unwrap();
    sock.set_multicast_ttl_v4(1).unwrap();
    sock.set_nonblocking(true).unwrap();
    UdpSocket::from_std(sock.into()).unwrap()
}

#[tokio::test]
async fn bidirectional_multicast_discovery_finds_receive_server_on_custom_port() {
    let lo_name = loopback_ipv4_interface_name();
    let base = std::env::temp_dir().join(format!("sff-mcast-bidir-{}", uuid::Uuid::new_v4()));
    let srv_id = Arc::new(DeviceIdentity::load_or_create(&base.join("srv-id"), false).unwrap());
    let cli_id = Arc::new(DeviceIdentity::load_or_create(&base.join("cli-id"), false).unwrap());
    let srv_store = Arc::new(Mutex::new(PeerStore::load(&base.join("srv-data")).unwrap()));

    let mcast_port = alloc_ephemeral_udp_port();
    let srv = start_receive_server_full(
        srv_id.clone(),
        ReceiveServerOptions {
            port: 0, // Ephemeral HTTP port != multicast port (verifies port separation)
            protocol: ProtocolType::Https,
            pin_interface: Some(lo_name.clone()),
            save_dir: base.join("rx"),
            pin: None,
            enable_multicast: true,
            auto_accept: false,
            conflict_policy: ConflictPolicy::AutoRename,
        },
        mcast_port,
        Some(srv_store.clone()),
        None,
        None,
        DEFAULT_APPROVAL_TIMEOUT,
    )
    .await
    .unwrap();
    assert!(
        srv.multicast.is_some(),
        "multicast must bind deterministically on loopback interface {lo_name}"
    );
    assert_ne!(srv.port, mcast_port);

    let mut cli_store = PeerStore::load(&base.join("cli-data")).unwrap();
    let discovered = discover_peers_v2(
        &cli_id,
        mcast_port,
        ProtocolType::Https,
        Some(lo_name.as_str()),
        false,
        Duration::from_millis(1800),
        &mut cli_store,
    )
    .await
    .unwrap();

    let found_srv = discovered
        .iter()
        .find(|p| p.fingerprint.as_deref() == Some(srv_id.fingerprint.as_str()))
        .expect(
            "discover_peers_v2 must discover the receive server over loopback multicast/register",
        );
    assert_eq!(found_srv.port, srv.port);
    assert_eq!(found_srv.protocol, ProtocolType::Https);
    assert_eq!(found_srv.alias, srv_id.alias);

    // The receive server should also have registered the discoverer in its PeerStore.
    let srv_saw_cli = srv_store
        .lock()
        .await
        .peers
        .iter()
        .any(|p| p.fingerprint.as_deref() == Some(cli_id.fingerprint.as_str()));
    assert!(
        srv_saw_cli,
        "receive server should learn about the announcing peer during discovery"
    );

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&base).await;
}

#[tokio::test]
async fn receive_server_sends_announce_false_udp_fallback_without_looping() {
    let lo_name = loopback_ipv4_interface_name();
    let base = std::env::temp_dir().join(format!("sff-mcast-udp-fb-{}", uuid::Uuid::new_v4()));
    let srv_id = Arc::new(DeviceIdentity::load_or_create(&base.join("srv-id"), false).unwrap());
    let mcast_port = alloc_ephemeral_udp_port();

    let raw_sock = bind_loopback_mcast_v4(mcast_port);
    let srv = start_receive_server_full(
        srv_id.clone(),
        ReceiveServerOptions {
            port: 0,
            protocol: ProtocolType::Https,
            pin_interface: Some(lo_name),
            save_dir: base.join("rx"),
            pin: None,
            enable_multicast: true,
            auto_accept: false,
            conflict_policy: ConflictPolicy::AutoRename,
        },
        mcast_port,
        None,
        None,
        None,
        DEFAULT_APPROVAL_TIMEOUT,
    )
    .await
    .unwrap();
    assert!(srv.multicast.is_some());

    // 1. Verify startup announcement arrives with `"announce": true` and the server's HTTP port.
    let mut saw_startup_announce = false;
    let mut buf = vec![0u8; 8192];
    let startup_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < startup_deadline {
        match tokio::time::timeout(Duration::from_millis(400), raw_sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&buf[..n])
                    && val.get("fingerprint").and_then(|v| v.as_str())
                        == Some(srv_id.fingerprint.as_str())
                    && val.get("announce").and_then(|v| v.as_bool()) == Some(true)
                    && val.get("port").and_then(|v| v.as_u64()) == Some(srv.port as u64)
                {
                    saw_startup_announce = true;
                    break;
                }
            }
            _ => break,
        }
    }
    assert!(
        saw_startup_announce,
        "receive server should announce itself over UDP multicast on startup"
    );

    // 2. Send a LocalSend v2.2 announcement with an unreachable TCP port (1) so HTTP /register
    //    fails immediately; verify the server falls back to a one-shot `"announce": false` UDP reply.
    let probe_msg = serde_json::json!({
        "alias": "UdpOnlyPeer",
        "version": "2.2",
        "fingerprint": "11112222333344445555666677778888",
        "port": 1,
        "protocol": "https",
        "download": false,
        "announce": true
    });
    let target = SocketAddr::from(SocketAddrV4::new(DEFAULT_MULTICAST_GROUP, mcast_port));
    raw_sock
        .send_to(probe_msg.to_string().as_bytes(), target)
        .await
        .unwrap();

    let mut saw_udp_response = false;
    let resp_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < resp_deadline {
        match tokio::time::timeout(Duration::from_millis(500), raw_sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&buf[..n])
                    && val.get("fingerprint").and_then(|v| v.as_str())
                        == Some(srv_id.fingerprint.as_str())
                    && val.get("announce").and_then(|v| v.as_bool()) == Some(false)
                    && val.get("port").and_then(|v| v.as_u64()) == Some(srv.port as u64)
                {
                    saw_udp_response = true;
                    break;
                }
            }
            _ => continue,
        }
    }
    assert!(
        saw_udp_response,
        "receive server should reply with announce=false over UDP when HTTP register fails"
    );

    // 3. Sending an `announce: false` packet must NOT trigger another `announce: false` reply.
    let non_announce = serde_json::json!({
        "alias": "NonAnnouncePeer",
        "version": "2.2",
        "fingerprint": "99998888777766665555444433332222",
        "port": 2,
        "protocol": "https",
        "download": false,
        "announce": false
    });
    raw_sock
        .send_to(non_announce.to_string().as_bytes(), target)
        .await
        .unwrap();

    let mut saw_unexpected_bounce = false;
    let quiet_deadline = tokio::time::Instant::now() + Duration::from_millis(350);
    while tokio::time::Instant::now() < quiet_deadline {
        match tokio::time::timeout(Duration::from_millis(100), raw_sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&buf[..n])
                    && val.get("fingerprint").and_then(|v| v.as_str())
                        == Some(srv_id.fingerprint.as_str())
                    && val.get("announce").and_then(|v| v.as_bool()) == Some(false)
                {
                    saw_unexpected_bounce = true;
                    break;
                }
            }
            _ => continue,
        }
    }
    assert!(
        !saw_unexpected_bounce,
        "announce=false packets must never trigger a UDP bounce response"
    );

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&base).await;
}

#[tokio::test]
async fn multicast_probe_flood_is_bounded_and_deduplicated() {
    let lo_name = loopback_ipv4_interface_name();
    let base = std::env::temp_dir().join(format!("sff-mcast-flood-{}", uuid::Uuid::new_v4()));
    let srv_id = Arc::new(DeviceIdentity::load_or_create(&base.join("srv-id"), false).unwrap());
    let cli_id = Arc::new(DeviceIdentity::load_or_create(&base.join("cli-id"), false).unwrap());
    let mcast_port = alloc_ephemeral_udp_port();

    let raw_sock = bind_loopback_mcast_v4(mcast_port);
    let srv = start_receive_server_full(
        srv_id.clone(),
        ReceiveServerOptions {
            port: 0,
            protocol: ProtocolType::Https,
            pin_interface: Some(lo_name.clone()),
            save_dir: base.join("rx"),
            pin: None,
            enable_multicast: true,
            auto_accept: false,
            conflict_policy: ConflictPolicy::AutoRename,
        },
        mcast_port,
        None,
        None,
        None,
        DEFAULT_APPROVAL_TIMEOUT,
    )
    .await
    .unwrap();

    // Flood 40 announcements (20 duplicates to the same port + 20 distinct unreachable ports).
    let target = SocketAddr::from(SocketAddrV4::new(DEFAULT_MULTICAST_GROUP, mcast_port));
    for i in 0u16..40 {
        let port = if i < 20 { 1 } else { 10 + (i - 20) };
        let msg = serde_json::json!({
            "alias": format!("FloodPeer-{i}"),
            "version": "2.2",
            "fingerprint": format!("{i:032X}"),
            "port": port,
            "protocol": "https",
            "download": false,
            "announce": true
        });
        raw_sock
            .send_to(msg.to_string().as_bytes(), target)
            .await
            .unwrap();
    }

    // Legitimate peer discovery must still succeed immediately after the flood.
    let mut cli_store = PeerStore::load(&base.join("cli-data")).unwrap();
    let discovered = discover_peers_v2(
        &cli_id,
        mcast_port,
        ProtocolType::Https,
        Some(lo_name.as_str()),
        false,
        Duration::from_millis(1800),
        &mut cli_store,
    )
    .await
    .unwrap();
    assert!(
        discovered
            .iter()
            .any(|p| p.fingerprint.as_deref() == Some(srv_id.fingerprint.as_str())),
        "server must remain responsive to legitimate discovery after a multicast flood"
    );

    // Server shutdown must abort any remaining probe tasks promptly.
    tokio::time::timeout(Duration::from_secs(3), srv.stop())
        .await
        .expect("receive server stop must complete promptly after flood");
    let _ = tokio::fs::remove_dir_all(&base).await;
}

#[tokio::test]
async fn manual_ip_fallback_transfers_and_verifies_sha256_without_multicast() {
    let base = std::env::temp_dir().join(format!("sff-manual-ip-{}", uuid::Uuid::new_v4()));
    let srv_id = Arc::new(DeviceIdentity::load_or_create(&base.join("srv-id"), false).unwrap());
    let cli_id = Arc::new(DeviceIdentity::load_or_create(&base.join("cli-id"), false).unwrap());
    let rx_dir = base.join("rx");

    let srv = start_receive_server(
        srv_id.clone(),
        ReceiveServerOptions {
            port: 0,
            protocol: ProtocolType::Https,
            pin_interface: None,
            save_dir: rx_dir.clone(),
            pin: None,
            enable_multicast: false,
            auto_accept: true,
            conflict_policy: ConflictPolicy::AutoRename,
        },
        None,
        None,
    )
    .await
    .unwrap();

    let mut store = PeerStore::load(&base.join("cli-data")).unwrap();
    let pinned = store
        .pin(
            &format!("127.0.0.1:{}", srv.port),
            53317,
            Some("ManualPeer".into()),
            ProtocolType::Https,
            Some(srv_id.fingerprint.clone()),
        )
        .unwrap();
    assert_eq!(pinned.ip, "127.0.0.1");
    assert_eq!(pinned.port, srv.port);

    let src = base.join("manual.bin");
    tokio::fs::write(&src, vec![0x7Cu8; 16 * 1024])
        .await
        .unwrap();
    let src_sha = hash_file_sha256(&src).await.unwrap();

    let outcome = send_files_v2(
        &cli_id,
        SendOptions {
            ip: pinned.ip,
            port: pinned.port,
            protocol: pinned.protocol,
            http_fallback: false,
            expected_fingerprint: pinned.fingerprint,
            pin: None,
            local_port: 53317,
            interface: None,
        },
        std::slice::from_ref(&src),
        |_, _, _, _| {},
    )
    .await
    .unwrap();
    assert_eq!(outcome.files_sent, 1);

    let dst = rx_dir.join("manual.bin");
    let dst_sha = hash_file_sha256(&dst).await.unwrap();
    assert_eq!(src_sha, dst_sha);

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&base).await;
}
