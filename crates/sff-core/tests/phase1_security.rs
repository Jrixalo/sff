use sff_core::device_cert::DeviceIdentity;
use sff_core::fast_mode::{FastAck, FastEvent, FastHeader, send_text_fast, start_fast_server};
use sff_core::integrity::ConflictPolicy;
use sff_core::localsend::model::discovery::ProtocolType;
use sff_core::peers::{PeerRecord, PeerStore, now_unix};
use sff_core::protocol::{
    ReceiveServerOptions, SendOptions, send_files_v2, start_receive_server,
    start_receive_server_with_approval,
};
use sff_core::resume::{ResumeStore, send_file_resumable, start_resume_server};
use sff_core::sidecar_tls::{SidecarAuthConfig, connect_sidecar_tls};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc};

#[tokio::test]
async fn issue_3_pinned_https_never_downgrades_to_http_on_plaintext_or_cert_mismatch() {
    let dir = std::env::temp_dir().join(format!("sff-sec-3-{}", uuid::Uuid::new_v4()));
    let src_dir = dir.join("src");
    let dst_dir = dir.join("dst");
    tokio::fs::create_dir_all(&src_dir).await.unwrap();
    let src_file = src_dir.join("secret.txt");
    tokio::fs::write(&src_file, b"confidential payload")
        .await
        .unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxHttp").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxPinned").unwrap();

    // Case A: Server is plain HTTP, but sender has a pinned fingerprint AND http_fallback=true.
    let http_srv = start_receive_server(
        rx_id.clone(),
        ReceiveServerOptions {
            port: 0,
            protocol: ProtocolType::Http,
            pin_interface: None,
            save_dir: dst_dir.clone(),
            pin: None,
            enable_multicast: false,
            auto_accept: true,
            conflict_policy: ConflictPolicy::Overwrite,
        },
        None,
        None,
    )
    .await
    .unwrap();

    let err = send_files_v2(
        &tx_id,
        SendOptions {
            ip: "127.0.0.1".into(),
            port: http_srv.port,
            protocol: ProtocolType::Https,
            http_fallback: true,
            expected_fingerprint: Some(rx_id.fingerprint.clone()),
            pin: Some("123456".into()),
            local_port: 53317,
            interface: None,
        },
        std::slice::from_ref(&src_file),
        |_, _, _, _| {},
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("could not connect"),
        "expected pinned HTTPS failure, got: {err}"
    );
    assert!(!dst_dir.join("secret.txt").exists());

    // Unpinned HTTP fallback clears peer_fingerprint so callers never treat HTTP as verified.
    let unpinned_ok = send_files_v2(
        &tx_id,
        SendOptions {
            ip: "127.0.0.1".into(),
            port: http_srv.port,
            protocol: ProtocolType::Https,
            http_fallback: true,
            expected_fingerprint: None,
            pin: None,
            local_port: 53317,
            interface: None,
        },
        std::slice::from_ref(&src_file),
        |_, _, _, _| {},
    )
    .await
    .unwrap();
    assert_eq!(unpinned_ok.protocol_used, ProtocolType::Http);
    assert_eq!(unpinned_ok.peer_fingerprint, None);

    http_srv.stop().await;

    // Case B: HTTPS server with rogue cert vs pinned fingerprint must fail without fallback.
    let rogue_id = Arc::new(DeviceIdentity::generate_ephemeral("Rogue").unwrap());
    let https_srv = start_receive_server(
        rogue_id.clone(),
        ReceiveServerOptions {
            port: 0,
            protocol: ProtocolType::Https,
            pin_interface: None,
            save_dir: dst_dir.clone(),
            pin: None,
            enable_multicast: false,
            auto_accept: true,
            conflict_policy: ConflictPolicy::Overwrite,
        },
        None,
        None,
    )
    .await
    .unwrap();

    let mismatch_err = send_files_v2(
        &tx_id,
        SendOptions {
            ip: "127.0.0.1".into(),
            port: https_srv.port,
            protocol: ProtocolType::Https,
            http_fallback: true,
            expected_fingerprint: Some(rx_id.fingerprint.clone()),
            pin: None,
            local_port: 53317,
            interface: None,
        },
        &[src_file],
        |_, _, _, _| {},
    )
    .await
    .unwrap_err();
    assert!(
        mismatch_err.to_string().contains("TLS fingerprint mismatch"),
        "expected pin mismatch error, got: {mismatch_err}"
    );

    https_srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn issue_4_spoofed_fingerprint_on_plain_http_cannot_bypass_auto_accept_or_hijack_peer() {
    let dir = std::env::temp_dir().join(format!("sff-sec-4-{}", uuid::Uuid::new_v4()));
    let src_dir = dir.join("src");
    let default_dir = dir.join("default");
    let trusted_dir = dir.join("trusted-only");
    tokio::fs::create_dir_all(&src_dir).await.unwrap();
    let src_file = src_dir.join("spoof.txt");
    tokio::fs::write(&src_file, b"spoofed attempt")
        .await
        .unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxPlain").unwrap());
    let trusted_id = DeviceIdentity::generate_ephemeral("TrustedPhone").unwrap();

    let mut store = PeerStore::load(&dir.join("state")).unwrap();
    store.upsert(PeerRecord {
        alias: "TrustedPhone".into(),
        fingerprint: Some(trusted_id.fingerprint.clone()),
        ip: "192.168.0.77".into(),
        port: 53317,
        protocol: ProtocolType::Https,
        device_model: None,
        pinned: true,
        trusted: true,
        auto_accept: true,
        save_dir: Some(trusted_dir.clone()),
        last_seen_unix: now_unix(),
    });
    let shared_store = Arc::new(Mutex::new(store));

    // Plain HTTP receiver with global auto_accept = false.
    let srv = start_receive_server(
        rx_id,
        ReceiveServerOptions {
            port: 0,
            protocol: ProtocolType::Http,
            pin_interface: None,
            save_dir: default_dir.clone(),
            pin: None,
            enable_multicast: false,
            auto_accept: false,
            conflict_policy: ConflictPolicy::Overwrite,
        },
        Some(shared_store.clone()),
        None,
    )
    .await
    .unwrap();

    // Attacker claims trusted_id's exact fingerprint over plain HTTP.
    let err = send_files_v2(
        &trusted_id,
        SendOptions {
            ip: "127.0.0.1".into(),
            port: srv.port,
            protocol: ProtocolType::Http,
            http_fallback: false,
            expected_fingerprint: None,
            pin: None,
            local_port: 53317,
            interface: None,
        },
        &[src_file],
        |_, _, _, _| {},
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("403") || err.to_string().contains("prepare-upload failed"),
        "expected decline on unverified HTTP spoof, got: {err}"
    );
    assert!(!trusted_dir.join("spoof.txt").exists());
    assert!(!default_dir.join("spoof.txt").exists());

    // Trusted peer record in PeerStore must not have been hijacked or downgraded to Http.
    let guard = shared_store.lock().await;
    let rec = guard.resolve("TrustedPhone").unwrap();
    assert_eq!(rec.ip, "192.168.0.77");
    assert_eq!(rec.protocol, ProtocolType::Https);
    drop(guard);

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn issue_7_interactive_approval_channel_accepts_and_declines_untrusted_senders() {
    let dir = std::env::temp_dir().join(format!("sff-sec-7-{}", uuid::Uuid::new_v4()));
    let src_dir = dir.join("src");
    let dst_dir = dir.join("dst");
    tokio::fs::create_dir_all(&src_dir).await.unwrap();
    let src_file = src_dir.join("prompted.txt");
    tokio::fs::write(&src_file, b"interactive approval check")
        .await
        .unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxGui").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("StrangerGui").unwrap();

    let (recv_tx, mut recv_rx) = mpsc::channel(4);
    let (approval_tx, mut approval_rx) = mpsc::channel(4);

    let srv = start_receive_server_with_approval(
        rx_id.clone(),
        ReceiveServerOptions {
            port: 0,
            protocol: ProtocolType::Https,
            pin_interface: None,
            save_dir: dst_dir.clone(),
            pin: None,
            enable_multicast: false,
            auto_accept: false,
            conflict_policy: ConflictPolicy::Overwrite,
        },
        None,
        Some(recv_tx),
        Some(approval_tx),
    )
    .await
    .unwrap();

    let opts = SendOptions {
        ip: "127.0.0.1".into(),
        port: srv.port,
        protocol: ProtocolType::Https,
        http_fallback: false,
        expected_fingerprint: Some(rx_id.fingerprint.clone()),
        pin: None,
        local_port: 53317,
        interface: None,
    };

    // 1. User declines via interactive prompt.
    let decline_handler = tokio::spawn(async move {
        let prompt = tokio::time::timeout(Duration::from_secs(5), approval_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(prompt.sender_verified);
        assert_eq!(prompt.file_names, vec!["prompted.txt".to_string()]);
        let _ = prompt.respond_tx.send(false);
        approval_rx
    });
    let decl_err = send_files_v2(
        &tx_id,
        opts.clone(),
        std::slice::from_ref(&src_file),
        |_, _, _, _| {},
    )
    .await
    .unwrap_err();
    assert!(
        decl_err.to_string().contains("403") || decl_err.to_string().contains("prepare-upload")
    );
    let mut approval_rx = decline_handler.await.unwrap();

    // 2. User accepts via interactive prompt.
    let accept_handler = tokio::spawn(async move {
        let prompt = tokio::time::timeout(Duration::from_secs(5), approval_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let _ = prompt.respond_tx.send(true);
    });
    let ok = send_files_v2(&tx_id, opts, &[src_file], |_, _, _, _| {})
        .await
        .unwrap();
    assert_eq!(ok.files_sent, 1);
    accept_handler.await.unwrap();

    let saved = tokio::time::timeout(Duration::from_secs(5), recv_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        tokio::fs::read(&saved.path).await.unwrap(),
        b"interactive approval check"
    );

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn issue_5_sidecars_enforce_mtls_pin_trust_and_ipv6() {
    let dir = std::env::temp_dir().join(format!("sff-sec-5-{}", uuid::Uuid::new_v4()));
    let src_dir = dir.join("src");
    let default_dir = dir.join("default");
    let custom_dir = dir.join("trusted-sidecar-dir");
    let state_dir = dir.join("state");
    tokio::fs::create_dir_all(&src_dir).await.unwrap();
    tokio::fs::create_dir_all(&state_dir).await.unwrap();
    let src_file = src_dir.join("resume_v6.bin");
    let payload = b"mtls sidecar payload over ipv6".repeat(64);
    tokio::fs::write(&src_file, &payload).await.unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxSidecar").unwrap());
    let trusted_id = DeviceIdentity::generate_ephemeral("TrustedSidecar").unwrap();
    let stranger_id = DeviceIdentity::generate_ephemeral("StrangerSidecar").unwrap();

    let mut store = PeerStore::load(&state_dir).unwrap();
    store.upsert(PeerRecord {
        alias: "TrustedSidecar".into(),
        fingerprint: Some(trusted_id.fingerprint.clone()),
        ip: "::1".into(),
        port: 53317,
        protocol: ProtocolType::Https,
        device_model: None,
        pinned: true,
        trusted: true,
        auto_accept: true,
        save_dir: Some(custom_dir.clone()),
        last_seen_unix: now_unix(),
    });
    let shared_store = Arc::new(Mutex::new(store));

    let auth = SidecarAuthConfig {
        identity: rx_id.clone(),
        pin: Some("4242".into()),
        auto_accept: false,
        peer_store: Some(shared_store),
    };

    let (fast_tx, mut fast_rx) = mpsc::channel(8);
    let fast_srv = start_fast_server(
        0,
        default_dir.clone(),
        ConflictPolicy::Overwrite,
        auth.clone(),
        fast_tx,
    )
    .await
    .unwrap();
    let fast_addr_v6 = format!("[::1]:{}", fast_srv.port);

    // 1. Plaintext TCP injection must fail (mTLS required).
    let mut raw = TcpStream::connect(&fast_addr_v6).await.unwrap();
    let fake_hdr = serde_json::to_string(&FastHeader::Text {
        sender_alias: "PlaintextAttacker".into(),
        body: "injected".into(),
        pin: Some("4242".into()),
    })
    .unwrap();
    let _ = raw.write_all(format!("{fake_hdr}\n").as_bytes()).await;
    let _ = raw.flush().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(fast_rx.try_recv().is_err());

    // 2. Wrong server fingerprint pin rejected at TLS handshake.
    assert!(
        send_text_fast(
            &trusted_id,
            &fast_addr_v6,
            Some(&"0".repeat(64)),
            Some("4242"),
            "Trusted",
            "hi",
        )
        .await
        .is_err()
    );

    // 3. Wrong PIN rejected even for trusted peer.
    let wrong_pin = send_text_fast(
        &trusted_id,
        &fast_addr_v6,
        Some(&rx_id.fingerprint),
        Some("9999"),
        "Trusted",
        "hi",
    )
    .await
    .unwrap_err();
    assert!(wrong_pin.to_string().contains("invalid_pin"));

    // 4. Untrusted stranger rejected even with correct PIN.
    let unauth = send_text_fast(
        &stranger_id,
        &fast_addr_v6,
        Some(&rx_id.fingerprint),
        Some("4242"),
        "Stranger",
        "hi",
    )
    .await
    .unwrap_err();
    assert!(unauth.to_string().contains("unauthorized"));

    // 5. Trusted peer + valid PIN succeeds over IPv6 mTLS.
    send_text_fast(
        &trusted_id,
        &fast_addr_v6,
        Some(&rx_id.fingerprint),
        Some("4242"),
        "Trusted",
        "verified ipv6 hello",
    )
    .await
    .unwrap();
    let evt = tokio::time::timeout(Duration::from_secs(5), fast_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(evt, FastEvent::Text { body, .. } if body == "verified ipv6 hello"));

    // 6. Resume sidecar: enforces mTLS, PIN, trust, IPv6, and per-device save_dir.
    let resume_store = Arc::new(Mutex::new(ResumeStore::load(&state_dir).unwrap()));
    let (res_tx, mut res_rx) = mpsc::channel(4);
    let resume_srv = start_resume_server(
        0,
        default_dir.clone(),
        ConflictPolicy::Overwrite,
        auth,
        resume_store,
        res_tx,
    )
    .await
    .unwrap();
    let res_addr_v6 = format!("[::1]:{}", resume_srv.port);

    // Untrusted stranger rejected on resume sidecar.
    assert!(
        send_file_resumable(
            &stranger_id,
            &res_addr_v6,
            Some(&rx_id.fingerprint),
            Some("4242"),
            &src_file,
            None,
            None,
            |_, _, _, _, _| {},
        )
        .await
        .is_err()
    );

    // Trusted peer succeeds over IPv6 and lands in custom_dir.
    let r = send_file_resumable(
        &trusted_id,
        &res_addr_v6,
        Some(&rx_id.fingerprint),
        Some("4242"),
        &src_file,
        None,
        None,
        |_, _, _, _, _| {},
    )
    .await
    .unwrap();
    assert_eq!(r.total_bytes, payload.len() as u64);
    let saved = tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.path, custom_dir.join("resume_v6.bin"));
    assert_eq!(tokio::fs::read(&saved.path).await.unwrap(), payload);

    resume_srv.stop().await;
    fast_srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn issue_8_parallel_chunk_rejects_u64_overflow_and_overlapping_chunks() {
    let dir = std::env::temp_dir().join(format!("sff-sec-8-{}", uuid::Uuid::new_v4()));
    let dst_dir = dir.join("dst");
    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxChunk").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxChunk").unwrap();

    let (fast_tx, mut fast_rx) = mpsc::channel(8);
    let fast_srv = start_fast_server(
        0,
        dst_dir.clone(),
        ConflictPolicy::Overwrite,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        fast_tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", fast_srv.port);

    let payload = [0x5Au8; 64];
    let expected_blake3 = blake3::hash(&payload).to_hex().to_string();
    let session_id = uuid::Uuid::new_v4().to_string();

    async fn send_header_and_read_ack(
        tx_id: &DeviceIdentity,
        addr: &str,
        rx_fp: &str,
        header: &FastHeader,
        body: &[u8],
    ) -> FastAck {
        let stream = connect_sidecar_tls(addr, tx_id, Some(rx_fp)).await.unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut reader = BufReader::new(r);
        let line = serde_json::to_string(header).unwrap();
        w.write_all(format!("{line}\n").as_bytes()).await.unwrap();
        if !body.is_empty() {
            w.write_all(body).await.unwrap();
        }
        w.flush().await.unwrap();
        let mut resp = String::new();
        reader.read_line(&mut resp).await.unwrap();
        serde_json::from_str(resp.trim()).unwrap()
    }

    // 1. Init session for 64 bytes.
    let init_ack = send_header_and_read_ack(
        &tx_id,
        &addr,
        &rx_id.fingerprint,
        &FastHeader::ParallelInit {
            session_id: session_id.clone(),
            file_name: "chunks.bin".into(),
            total_bytes: 64,
            blake3_expected: expected_blake3.clone(),
            pin: None,
        },
        &[],
    )
    .await;
    assert!(init_ack.ok);

    // 2. u64 overflow in offset + len must be rejected cleanly without panicking.
    let overflow_ack = send_header_and_read_ack(
        &tx_id,
        &addr,
        &rx_id.fingerprint,
        &FastHeader::ParallelChunk {
            session_id: session_id.clone(),
            offset: u64::MAX - 4,
            len: 16,
        },
        &[],
    )
    .await;
    assert!(!overflow_ack.ok);
    assert_eq!(overflow_ack.status, "out_of_bounds");

    // 3. First half [0, 32) succeeds.
    let c1 = send_header_and_read_ack(
        &tx_id,
        &addr,
        &rx_id.fingerprint,
        &FastHeader::ParallelChunk {
            session_id: session_id.clone(),
            offset: 0,
            len: 32,
        },
        &payload[0..32],
    )
    .await;
    assert!(c1.ok);

    // 4. Duplicate/overlapping chunk [0, 32) must be rejected and NOT finalize prematurely.
    let dup = send_header_and_read_ack(
        &tx_id,
        &addr,
        &rx_id.fingerprint,
        &FastHeader::ParallelChunk {
            session_id: session_id.clone(),
            offset: 0,
            len: 32,
        },
        &[],
    )
    .await;
    assert!(!dup.ok);
    assert_eq!(dup.status, "overlapping_chunk");
    assert!(fast_rx.try_recv().is_err());

    // 5. Second half [32, 64) completes [0, 64) and finalizes cleanly.
    let c2 = send_header_and_read_ack(
        &tx_id,
        &addr,
        &rx_id.fingerprint,
        &FastHeader::ParallelChunk {
            session_id,
            offset: 32,
            len: 32,
        },
        &payload[32..64],
    )
    .await;
    assert!(c2.ok);

    let saved = tokio::time::timeout(Duration::from_secs(5), fast_rx.recv())
        .await
        .unwrap()
        .unwrap();
    match saved {
        FastEvent::FileSaved {
            path,
            bytes,
            blake3_hex,
            ..
        } => {
            assert_eq!(bytes, 64);
            assert_eq!(blake3_hex, expected_blake3);
            assert_eq!(tokio::fs::read(&path).await.unwrap(), payload);
        }
        other => panic!("expected FileSaved, got {other:?}"),
    }

    fast_srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn issue_8_duplicate_parallel_init_and_path_collision_do_not_corrupt_active_session() {
    let dir = std::env::temp_dir().join(format!("sff-sec-8-dup-{}", uuid::Uuid::new_v4()));
    let dst_dir = dir.join("dst");
    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxDup").unwrap());
    let owner_id = DeviceIdentity::generate_ephemeral("Owner").unwrap();
    let other_id = DeviceIdentity::generate_ephemeral("OtherPeer").unwrap();

    let (fast_tx, mut fast_rx) = mpsc::channel(8);
    let fast_srv = start_fast_server(
        0,
        dst_dir.clone(),
        ConflictPolicy::Overwrite,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        fast_tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", fast_srv.port);

    let payload = [0xA5u8; 64];
    let expected_blake3 = blake3::hash(&payload).to_hex().to_string();
    let s1 = uuid::Uuid::new_v4().to_string();
    let s2 = uuid::Uuid::new_v4().to_string();

    async fn send_header_and_read_ack(
        tx_id: &DeviceIdentity,
        addr: &str,
        rx_fp: &str,
        header: &FastHeader,
        body: &[u8],
    ) -> FastAck {
        let stream = connect_sidecar_tls(addr, tx_id, Some(rx_fp)).await.unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut reader = BufReader::new(r);
        let line = serde_json::to_string(header).unwrap();
        w.write_all(format!("{line}\n").as_bytes()).await.unwrap();
        if !body.is_empty() {
            w.write_all(body).await.unwrap();
        }
        w.flush().await.unwrap();
        let mut resp = String::new();
        reader.read_line(&mut resp).await.unwrap();
        serde_json::from_str(resp.trim()).unwrap()
    }

    // 1. Owner initializes session S1 and uploads first half [0, 32).
    let init1 = send_header_and_read_ack(
        &owner_id,
        &addr,
        &rx_id.fingerprint,
        &FastHeader::ParallelInit {
            session_id: s1.clone(),
            file_name: "protected.bin".into(),
            total_bytes: 64,
            blake3_expected: expected_blake3.clone(),
            pin: None,
        },
        &[],
    )
    .await;
    assert!(init1.ok);

    let chunk1 = send_header_and_read_ack(
        &owner_id,
        &addr,
        &rx_id.fingerprint,
        &FastHeader::ParallelChunk {
            session_id: s1.clone(),
            offset: 0,
            len: 32,
        },
        &payload[0..32],
    )
    .await;
    assert!(chunk1.ok);

    // 2. Duplicate ParallelInit with the same session_id must be rejected BEFORE any FS mutation.
    let dup_same = send_header_and_read_ack(
        &other_id,
        &addr,
        &rx_id.fingerprint,
        &FastHeader::ParallelInit {
            session_id: s1.clone(),
            file_name: "protected.bin".into(),
            total_bytes: 16,
            blake3_expected: expected_blake3.clone(),
            pin: None,
        },
        &[],
    )
    .await;
    assert!(!dup_same.ok);
    assert_eq!(dup_same.status, "duplicate_session");

    // 3. Different session_id targeting the same active part_path under Overwrite must be rejected
    //    with `path_in_use` and must NOT truncate or remove S1's `.sff.part`.
    let path_collision = send_header_and_read_ack(
        &other_id,
        &addr,
        &rx_id.fingerprint,
        &FastHeader::ParallelInit {
            session_id: s2,
            file_name: "protected.bin".into(),
            total_bytes: 16,
            blake3_expected: expected_blake3.clone(),
            pin: None,
        },
        &[],
    )
    .await;
    assert!(!path_collision.ok);
    assert_eq!(path_collision.status, "path_in_use");

    // 4. Another peer cannot inject chunks into S1.
    let foreign_chunk = send_header_and_read_ack(
        &other_id,
        &addr,
        &rx_id.fingerprint,
        &FastHeader::ParallelChunk {
            session_id: s1.clone(),
            offset: 32,
            len: 32,
        },
        &[],
    )
    .await;
    assert!(!foreign_chunk.ok);
    assert_eq!(foreign_chunk.status, "unauthorized");

    // 5. Original owner completes [32, 64) and gets intact file matching BLAKE3.
    let chunk2 = send_header_and_read_ack(
        &owner_id,
        &addr,
        &rx_id.fingerprint,
        &FastHeader::ParallelChunk {
            session_id: s1,
            offset: 32,
            len: 32,
        },
        &payload[32..64],
    )
    .await;
    assert!(chunk2.ok);

    let saved = tokio::time::timeout(Duration::from_secs(5), fast_rx.recv())
        .await
        .unwrap()
        .unwrap();
    match saved {
        FastEvent::FileSaved {
            path,
            bytes,
            blake3_hex,
            ..
        } => {
            assert_eq!(bytes, 64);
            assert_eq!(blake3_hex, expected_blake3);
            assert_eq!(tokio::fs::read(&path).await.unwrap(), payload);
        }
        other => panic!("expected FileSaved, got {other:?}"),
    }

    fast_srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}
