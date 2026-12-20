use sff_core::device_cert::DeviceIdentity;
use sff_core::integrity::ConflictPolicy;
use sff_core::localsend::model::discovery::ProtocolType;
use sff_core::peers::{PeerRecord, PeerStore, now_unix};
use sff_core::protocol::{
    ReceiveServerOptions, SendOptions, send_files_v2, start_receive_server,
};
use sff_core::resume::{ResumeStore, send_file_resumable, start_resume_server};
use sff_core::sidecar_tls::SidecarAuthConfig;
use std::sync::Arc;
use tokio::sync::{Mutex, mpsc};

#[tokio::test]
async fn resumable_transfer_picks_up_from_saved_offset_after_drop() {
    let dir = std::env::temp_dir().join(format!("sff-m2-resume-{}", uuid::Uuid::new_v4()));
    let src_dir = dir.join("src");
    let dst_dir = dir.join("dst");
    let state_dir = dir.join("state");
    tokio::fs::create_dir_all(&src_dir).await.unwrap();
    tokio::fs::create_dir_all(&state_dir).await.unwrap();

    // 2.5 MiB deterministic payload so checkpointing & partial offset are meaningful.
    let mut payload = Vec::with_capacity(2_621_440);
    for i in 0..2_621_440u32 {
        payload.push((i.wrapping_mul(31).wrapping_add(7) & 0xFF) as u8);
    }
    let src_file = src_dir.join("large.bin");
    tokio::fs::write(&src_file, &payload).await.unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxResume").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxResume").unwrap();

    let resume_store = Arc::new(Mutex::new(ResumeStore::load(&state_dir).unwrap()));
    let (rx_tx, mut rx_rx) = mpsc::channel(4);
    let srv = start_resume_server(
        0,
        dst_dir.clone(),
        ConflictPolicy::AutoRename,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        resume_store.clone(),
        rx_tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    // Attempt 1: simulate Wi-Fi drop after 1 MiB.
    let first_cap = 1_048_576u64;
    let r1 = send_file_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        None,
        &src_file,
        Some("wlp194s0".into()),
        Some(first_cap),
        |_, _, _, _, _| {},
    )
    .await
    .unwrap();
    assert_eq!(r1.resumed_from, 0);
    assert_eq!(r1.bytes_sent_this_attempt, first_cap);

    // Give the server a moment to persist the drop offset.
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    {
        let guard = resume_store.lock().await;
        assert_eq!(guard.entries.len(), 1);
        assert_eq!(guard.entries[0].bytes_received, first_cap);
        assert_eq!(
            guard.entries[0].peer_fingerprint.as_deref(),
            Some(tx_id.fingerprint.as_str())
        );
        assert!(guard.entries[0].part_path.exists());
    }

    // Attempt 2: retry — must resume from exact saved offset 1 MiB!
    let r2 = send_file_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        None,
        &src_file,
        Some("wlp194s0".into()),
        None,
        |_, _, _, _, _| {},
    )
    .await
    .unwrap();
    assert_eq!(r2.resumed_from, first_cap);
    assert_eq!(r2.bytes_sent_this_attempt, payload.len() as u64 - first_cap);

    let saved = tokio::time::timeout(std::time::Duration::from_secs(5), rx_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.resumed_from, first_cap);
    assert_eq!(saved.bytes, payload.len() as u64);
    assert_eq!(saved.blake3_hex, blake3::hash(&payload).to_hex().as_str());
    assert_eq!(tokio::fs::read(&saved.path).await.unwrap(), payload);
    assert!(resume_store.lock().await.entries.is_empty());

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn skip_identical_avoids_retransfer_over_protocol_v2() {
    let dir = std::env::temp_dir().join(format!("sff-m2-skip-{}", uuid::Uuid::new_v4()));
    let src_dir = dir.join("src");
    let dst_dir = dir.join("dst");
    tokio::fs::create_dir_all(&src_dir).await.unwrap();
    let payload = b"duplicate prevention check!".repeat(64);
    let src_file = src_dir.join("dup.txt");
    tokio::fs::write(&src_file, &payload).await.unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("Rx").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("Tx").unwrap();
    let (recv_tx, mut recv_rx) = mpsc::channel(4);

    let server = start_receive_server(
        rx_id.clone(),
        ReceiveServerOptions {
            port: 0,
            protocol: ProtocolType::Https,
            pin_interface: None,
            save_dir: dst_dir.clone(),
            pin: None,
            enable_multicast: false,
            auto_accept: true,
            conflict_policy: ConflictPolicy::SkipIdentical,
        },
        None,
        Some(recv_tx),
    )
    .await
    .unwrap();

    let opts = SendOptions {
        ip: "127.0.0.1".into(),
        port: server.port,
        protocol: ProtocolType::Https,
        http_fallback: false,
        expected_fingerprint: Some(rx_id.fingerprint.clone()),
        pin: None,
        local_port: 53317,
        interface: Some("lo".into()),
    };

    // First send transfers the file.
    let first = send_files_v2(&tx_id, opts.clone(), std::slice::from_ref(&src_file), |_, _, _, _| {})
        .await
        .unwrap();
    assert_eq!(first.files_sent, 1);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), recv_rx.recv())
        .await
        .unwrap()
        .unwrap();

    // Second identical send is skipped at prepare-upload (HTTP 204, 0 bytes sent).
    let second = send_files_v2(&tx_id, opts, &[src_file], |_, _, _, _| {})
        .await
        .unwrap();
    assert_eq!(second.files_sent, 0);
    assert_eq!(second.total_bytes, 0);

    server.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn trusted_peer_auto_accepts_into_custom_save_dir_while_untrusted_is_declined() {
    let dir = std::env::temp_dir().join(format!("sff-m2-trust-{}", uuid::Uuid::new_v4()));
    let src_dir = dir.join("src");
    let default_dir = dir.join("default");
    let custom_dir = dir.join("from-trusted-phone");
    tokio::fs::create_dir_all(&src_dir).await.unwrap();
    let payload = b"trusted auto-accept payload".repeat(32);
    let src_file = src_dir.join("note.txt");
    tokio::fs::write(&src_file, &payload).await.unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("Rx").unwrap());
    let trusted_id = DeviceIdentity::generate_ephemeral("TrustedPhone").unwrap();
    let stranger_id = DeviceIdentity::generate_ephemeral("Stranger").unwrap();

    let mut peer_store = PeerStore::load(&dir.join("state")).unwrap();
    peer_store.upsert(PeerRecord {
        alias: "TrustedPhone".into(),
        fingerprint: Some(trusted_id.fingerprint.clone()),
        ip: "127.0.0.1".into(),
        port: 53317,
        protocol: ProtocolType::Https,
        device_model: None,
        pinned: true,
        trusted: true,
        auto_accept: true,
        save_dir: Some(custom_dir.clone()),
        last_seen_unix: now_unix(),
    });
    let shared_store = Arc::new(Mutex::new(peer_store));
    let (recv_tx, mut recv_rx) = mpsc::channel(4);

    // Server runs with global auto_accept = FALSE.
    let server = start_receive_server(
        rx_id.clone(),
        ReceiveServerOptions {
            port: 0,
            protocol: ProtocolType::Https,
            pin_interface: None,
            save_dir: default_dir.clone(),
            pin: None,
            enable_multicast: false,
            auto_accept: false,
            conflict_policy: ConflictPolicy::Overwrite,
        },
        Some(shared_store),
        Some(recv_tx),
    )
    .await
    .unwrap();

    let opts = SendOptions {
        ip: "127.0.0.1".into(),
        port: server.port,
        protocol: ProtocolType::Https,
        http_fallback: false,
        expected_fingerprint: Some(rx_id.fingerprint.clone()),
        pin: None,
        local_port: 53317,
        interface: None,
    };

    // Trusted peer is auto-accepted and lands in custom_dir.
    let ok_res = send_files_v2(&trusted_id, opts.clone(), std::slice::from_ref(&src_file), |_, _, _, _| {})
        .await
        .unwrap();
    assert_eq!(ok_res.files_sent, 1);
    let saved = tokio::time::timeout(std::time::Duration::from_secs(5), recv_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.path, custom_dir.join("note.txt"));

    // Untrusted stranger is declined (HTTP 403).
    let err = send_files_v2(&stranger_id, opts, &[src_file], |_, _, _, _| {})
        .await
        .unwrap_err();
    assert!(err.to_string().contains("403") || err.to_string().contains("prepare-upload failed"));

    server.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}
