use sff_core::device_cert::DeviceIdentity;
use sff_core::fast_mode::{send_text_fast, start_fast_server_on};
use sff_core::integrity::ConflictPolicy;
use sff_core::localsend::model::discovery::ProtocolType;
use sff_core::protocol::{ReceiveServerOptions, SendOptions, send_files_v2, start_receive_server};
use sff_core::resume::{ResumeStore, send_file_resumable, start_resume_server_on};
use sff_core::sidecar_tls::{SidecarAuthConfig, SidecarLimits};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use tokio::sync::{Mutex, mpsc};

#[tokio::test]
async fn isolated_loopback_sidecar_bind_and_clear_mismatch_and_rejection_errors() {
    let base = std::env::temp_dir().join(format!("sff-polish-sidecar-{}", uuid::Uuid::new_v4()));
    let rx_id = Arc::new(DeviceIdentity::load_or_create(&base.join("rx-id"), false).unwrap());
    let tx_id = Arc::new(DeviceIdentity::load_or_create(&base.join("tx-id"), false).unwrap());
    let wrong_id = Arc::new(DeviceIdentity::load_or_create(&base.join("wrong-id"), false).unwrap());

    let loopback = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let auth = SidecarAuthConfig {
        identity: rx_id.clone(),
        pin: Some("4242".to_string()),
        auto_accept: true,
        peer_store: None,
    };

    let (fast_tx, _fast_rx) = mpsc::channel(8);
    let fast_srv = start_fast_server_on(
        loopback,
        0,
        base.join("fast-rx"),
        ConflictPolicy::AutoRename,
        auth.clone(),
        SidecarLimits::default(),
        fast_tx,
    )
    .await
    .unwrap();
    assert_eq!(fast_srv.local_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

    let (res_tx, _res_rx) = mpsc::channel(8);
    let resume_store = Arc::new(Mutex::new(
        ResumeStore::load(&base.join("resume-data")).unwrap(),
    ));
    let resume_srv = start_resume_server_on(
        loopback,
        0,
        base.join("resume-rx"),
        ConflictPolicy::AutoRename,
        auth,
        SidecarLimits::default(),
        resume_store,
        res_tx,
    )
    .await
    .unwrap();
    assert_eq!(resume_srv.local_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

    let fast_addr = format!("127.0.0.1:{}", fast_srv.port);
    let resume_addr = format!("127.0.0.1:{}", resume_srv.port);

    // 1. Pinned fingerprint mismatch yields a clear, actionable TLS fingerprint mismatch error.
    let fp_err = send_text_fast(
        &tx_id,
        &fast_addr,
        Some(&wrong_id.fingerprint),
        Some("4242"),
        "Sender",
        "hello",
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        fp_err.contains("TLS fingerprint mismatch"),
        "expected clear TLS fingerprint mismatch error, got: {fp_err}"
    );

    // 2. Wrong PIN yields a clear receiver rejection explanation preserving `invalid_pin`.
    let pin_err = send_text_fast(
        &tx_id,
        &fast_addr,
        Some(&rx_id.fingerprint),
        Some("0000"),
        "Sender",
        "hello",
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(pin_err.contains("invalid_pin"), "got: {pin_err}");
    assert!(
        pin_err.contains("PIN required or incorrect"),
        "got: {pin_err}"
    );

    // 3. Successful resumable send over loopback reports both upload-only and end-to-end bps
    //    and triggers a guaranteed final progress update at done == total.
    let src_file = base.join("payload.bin");
    tokio::fs::create_dir_all(&base).await.unwrap();
    let payload = vec![0x5Au8; 64 * 1024];
    tokio::fs::write(&src_file, &payload).await.unwrap();
    let final_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let final_seen_cb = final_seen.clone();
    let res = send_file_resumable(
        &tx_id,
        &resume_addr,
        Some(&rx_id.fingerprint),
        Some("4242"),
        &src_file,
        None,
        None,
        move |done, total, _, _, _| {
            if done == total && total > 0 {
                final_seen_cb.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        },
    )
    .await
    .unwrap();
    assert!(final_seen.load(std::sync::atomic::Ordering::SeqCst));
    assert!(res.average_bps > 0.0);
    assert!(res.end_to_end_bps > 0.0);

    fast_srv.stop().await;
    resume_srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&base).await;
}

#[tokio::test]
async fn v2_transfer_reports_upload_and_end_to_end_throughput_and_clear_errors() {
    let base = std::env::temp_dir().join(format!("sff-polish-v2-{}", uuid::Uuid::new_v4()));
    let rx_id = Arc::new(DeviceIdentity::load_or_create(&base.join("rx-id"), false).unwrap());
    let tx_id = Arc::new(DeviceIdentity::load_or_create(&base.join("tx-id"), false).unwrap());
    let wrong_id = Arc::new(DeviceIdentity::load_or_create(&base.join("wrong-id"), false).unwrap());

    let src_file = base.join("doc.bin");
    tokio::fs::create_dir_all(&base).await.unwrap();
    tokio::fs::write(&src_file, vec![0xABu8; 32 * 1024])
        .await
        .unwrap();

    // 1. Declining server (auto_accept = false, no approval channel) -> clear HTTP 403 error.
    let decline_srv = start_receive_server(
        rx_id.clone(),
        ReceiveServerOptions {
            port: 0,
            protocol: ProtocolType::Https,
            pin_interface: None,
            save_dir: base.join("rx-decline"),
            pin: None,
            enable_multicast: false,
            auto_accept: false,
            conflict_policy: ConflictPolicy::AutoRename,
        },
        None,
        None,
    )
    .await
    .unwrap();

    // Wrong pinned fingerprint -> clear TLS fingerprint mismatch message.
    let fp_err = send_files_v2(
        &tx_id,
        SendOptions {
            ip: "127.0.0.1".into(),
            port: decline_srv.port,
            protocol: ProtocolType::Https,
            http_fallback: false,
            expected_fingerprint: Some(wrong_id.fingerprint.clone()),
            pin: None,
            local_port: 53317,
            interface: None,
        },
        std::slice::from_ref(&src_file),
        |_, _, _, _| {},
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        fp_err.contains("TLS fingerprint mismatch"),
        "expected TLS fingerprint mismatch error, got: {fp_err}"
    );

    // Matching fingerprint against declining server -> clear HTTP 403 rejection message.
    let reject_err = send_files_v2(
        &tx_id,
        SendOptions {
            ip: "127.0.0.1".into(),
            port: decline_srv.port,
            protocol: ProtocolType::Https,
            http_fallback: false,
            expected_fingerprint: Some(rx_id.fingerprint.clone()),
            pin: None,
            local_port: 53317,
            interface: None,
        },
        std::slice::from_ref(&src_file),
        |_, _, _, _| {},
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        reject_err.contains("declined or rejected") && reject_err.contains("HTTP 403"),
        "expected clear HTTP 403 decline error, got: {reject_err}"
    );
    decline_srv.stop().await;

    // 2. Accepting server -> reports both upload-only and end-to-end throughput (> 0).
    let accept_srv = start_receive_server(
        rx_id.clone(),
        ReceiveServerOptions {
            port: 0,
            protocol: ProtocolType::Https,
            pin_interface: None,
            save_dir: base.join("rx-accept"),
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

    let outcome = send_files_v2(
        &tx_id,
        SendOptions {
            ip: "127.0.0.1".into(),
            port: accept_srv.port,
            protocol: ProtocolType::Https,
            http_fallback: false,
            expected_fingerprint: Some(rx_id.fingerprint.clone()),
            pin: None,
            local_port: 53317,
            interface: None,
        },
        std::slice::from_ref(&src_file),
        |_, _, _, _| {},
    )
    .await
    .unwrap();
    assert_eq!(outcome.files_sent, 1);
    assert!(outcome.average_bps > 0.0);
    assert!(outcome.end_to_end_bps > 0.0);

    accept_srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&base).await;
}
