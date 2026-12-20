use sff_core::device_cert::DeviceIdentity;
use sff_core::integrity::ConflictPolicy;
use sff_core::localsend::http::server::v2::{PrepareUploadDecisionV2, ServerEventV2};
use sff_core::localsend::http::server::web::WebConfig;
use sff_core::localsend::http::server::{ServerConfigV2, TlsConfig, start_with_port};
use sff_core::localsend::model::discovery::ProtocolType;
use sff_core::localsend::reqwest;
use sff_core::protocol::{
    ReceiveServerOptions, SendOptions, send_files_v2, start_receive_server, start_share_server,
};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

#[tokio::test]
async fn https_transfer_to_upstream_localsend_core_server_with_pinning() {
    let dir = std::env::temp_dir().join(format!("sff-e2e-https-{}", uuid::Uuid::new_v4()));
    let src_dir = dir.join("src");
    let dst_dir = dir.join("dst");
    tokio::fs::create_dir_all(&src_dir).await.unwrap();
    tokio::fs::create_dir_all(&dst_dir).await.unwrap();

    let payload = b"protocol v2.2 mTLS pinned transfer payload!".repeat(256);
    let src_file = src_dir.join("hello.bin");
    tokio::fs::write(&src_file, &payload).await.unwrap();

    let receiver_id = DeviceIdentity::generate_ephemeral("UpstreamPeer").unwrap();
    let sender_id = DeviceIdentity::generate_ephemeral("SFFSender").unwrap();

    let (evt_tx, mut evt_rx) = mpsc::channel(16);
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = start_with_port(
        0,
        Some(TlsConfig {
            cert: receiver_id.certificate_pem.clone(),
            private_key: receiver_id.private_key_pem.clone(),
        }),
        receiver_id.to_client_info(),
        None,
        Some(ServerConfigV2 {
            pin: None,
            verify_checksums: true,
            event_tx: evt_tx,
        }),
        WebConfig::default(),
        stop_rx,
    )
    .await
    .unwrap();
    let port = server.port();

    let dst_file = dst_dir.join("received.bin");
    let dst_file_task = dst_file.clone();
    let accept_task = tokio::spawn(async move {
        while let Some(evt) = evt_rx.recv().await {
            match evt {
                ServerEventV2::PrepareUpload {
                    files, decision_tx, ..
                } => {
                    let ids: HashSet<String> = files.keys().cloned().collect();
                    let _ = decision_tx.send(PrepareUploadDecisionV2::Accept(ids));
                }
                ServerEventV2::FileUpload { target_tx, .. } => {
                    let (res_tx, _res_rx) = oneshot::channel();
                    let _ = target_tx.send(
                        sff_core::localsend::http::server::common::save::FileUploadTarget::Path {
                            path: dst_file_task.clone(),
                            result_tx: res_tx,
                            progress_tx: None,
                        },
                    );
                }
                ServerEventV2::SessionEnd { .. } => break,
                _ => {}
            }
        }
    });

    let outcome = send_files_v2(
        &sender_id,
        SendOptions {
            ip: "127.0.0.1".into(),
            port,
            protocol: ProtocolType::Https,
            http_fallback: false,
            expected_fingerprint: Some(receiver_id.fingerprint.clone()),
            pin: None,
            local_port: 53317,
            interface: None,
        },
        &[src_file],
        |_, _, _, _| {},
    )
    .await
    .unwrap();

    assert_eq!(outcome.protocol_used, ProtocolType::Https);
    assert_eq!(
        outcome.peer_fingerprint.as_deref(),
        Some(receiver_id.fingerprint.as_str())
    );
    assert_eq!(outcome.files_sent, 1);
    assert_eq!(outcome.total_bytes, payload.len() as u64);

    let _ = accept_task.await;
    let received = tokio::fs::read(&dst_file).await.unwrap();
    assert_eq!(received, payload);

    let _ = stop_tx.send(());
    server.wait_stopped().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn ipv6_receive_server_and_http_fallback_work() {
    let dir = std::env::temp_dir().join(format!("sff-e2e-v6-{}", uuid::Uuid::new_v4()));
    let src_dir = dir.join("src");
    let dst_dir = dir.join("dst");
    tokio::fs::create_dir_all(&src_dir).await.unwrap();
    let payload = b"dual-stack ipv6 + http fallback test".repeat(64);
    let src_file = src_dir.join("v6.txt");
    tokio::fs::write(&src_file, &payload).await.unwrap();

    let receiver_id = Arc::new(DeviceIdentity::generate_ephemeral("SFFReceiver").unwrap());
    let sender_id = DeviceIdentity::generate_ephemeral("SFFSender").unwrap();
    let (recv_tx, mut recv_rx) = mpsc::channel(4);

    let server = start_receive_server(
        receiver_id,
        ReceiveServerOptions {
            port: 0,
            protocol: ProtocolType::Http,
            pin_interface: None,
            save_dir: dst_dir.clone(),
            pin: None,
            enable_multicast: false,
            auto_accept: true,
            conflict_policy: ConflictPolicy::AutoRename,
        },
        None,
        Some(recv_tx),
    )
    .await
    .unwrap();

    // Intentionally start with HTTPS + http_fallback=true against an HTTP-only server.
    let outcome = send_files_v2(
        &sender_id,
        SendOptions {
            ip: "::1".into(),
            port: server.port,
            protocol: ProtocolType::Https,
            http_fallback: true,
            expected_fingerprint: None,
            pin: None,
            local_port: 53317,
            interface: None,
        },
        &[src_file],
        |_, _, _, _| {},
    )
    .await
    .unwrap();

    assert_eq!(outcome.protocol_used, ProtocolType::Http);
    assert_eq!(outcome.files_sent, 1);

    let saved = tokio::time::timeout(std::time::Duration::from_secs(5), recv_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let bytes = tokio::fs::read(&saved.path).await.unwrap();
    assert_eq!(bytes, payload);
    assert_eq!(saved.blake3_hex, blake3::hash(&payload).to_hex().as_str());

    server.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn browser_reverse_transfer_download_url_serves_exact_file() {
    let dir = std::env::temp_dir().join(format!("sff-e2e-web-{}", uuid::Uuid::new_v4()));
    tokio::fs::create_dir_all(&dir).await.unwrap();
    let payload = b"browser reverse-transfer download check!".repeat(128);
    let src_file = dir.join("shared.txt");
    tokio::fs::write(&src_file, &payload).await.unwrap();

    let id = Arc::new(DeviceIdentity::generate_ephemeral("SFFShare").unwrap());
    let share = start_share_server(
        id,
        &[src_file],
        0,
        ProtocolType::Http,
        None,
        None,
    )
    .await
    .unwrap();
    let base = format!("http://127.0.0.1:{}", share.port);
    let client = reqwest::Client::new();

    // 1. Browser landing page
    let html = client.get(format!("{base}/")).send().await.unwrap();
    assert!(html.status().is_success());
    let body_text = html.text().await.unwrap();
    assert!(body_text.to_lowercase().contains("html"));

    // 2. Prepare-download API
    let prep = client
        .post(format!("{base}/api/localsend/v2/prepare-download"))
        .send()
        .await
        .unwrap();
    assert!(prep.status().is_success());
    let prep_json: serde_json::Value = prep.json().await.unwrap();
    let session_id = prep_json["sessionId"].as_str().unwrap();
    let file_id = prep_json["files"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();

    // 3. Download API returns exact bytes
    let dl = client
        .get(format!(
            "{base}/api/localsend/v2/download?sessionId={session_id}&fileId={file_id}"
        ))
        .send()
        .await
        .unwrap();
    assert!(dl.status().is_success());
    let downloaded = dl.bytes().await.unwrap();
    assert_eq!(downloaded.as_ref(), payload.as_slice());

    share.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}
