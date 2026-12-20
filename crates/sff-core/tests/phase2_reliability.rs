use sff_core::device_cert::DeviceIdentity;
use sff_core::fast_mode::{
    FastAck, FastEvent, FastHeader, collect_entries, send_batch_fast, send_file_parallel,
    send_text_fast, start_fast_server_with_limits,
};
use sff_core::integrity::ConflictPolicy;
use sff_core::localsend::http::client::{LsHttpClient, LsHttpClientV2};
use sff_core::localsend::http::dto_v2::PrepareUploadRequestDtoV2;
use sff_core::localsend::model::discovery::ProtocolType;
use sff_core::localsend::model::transfer::{FileContent, FileDto};
use sff_core::peers::{PeerRecord, PeerStore, now_unix};
use sff_core::protocol::{
    ReceiveServerOptions, SendOptions, probe_peer, send_files_v2, start_receive_server,
    start_receive_server_with_approval_and_timeout,
};
use sff_core::resume::{
    ResumeAck, ResumeEntry, ResumeFinalAck, ResumeRequest, ResumeStore, send_file_resumable,
    start_resume_server_with_limits,
};
use sff_core::sidecar_tls::{SidecarAuthConfig, SidecarLimits, connect_sidecar_tls};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn issue_14_resume_sends_final_ack_and_rejects_corrupt_upload() {
    let dir = std::env::temp_dir().join(format!("sff-p2-14-{}", uuid::Uuid::new_v4()));
    let dst_dir = dir.join("dst");
    let state_dir = dir.join("state");
    tokio::fs::create_dir_all(&state_dir).await.unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("Rx14").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("Tx14").unwrap();
    let resume_store = Arc::new(Mutex::new(ResumeStore::load(&state_dir).unwrap()));
    let (res_tx, _res_rx) = mpsc::channel(4);

    let srv = start_resume_server_with_limits(
        0,
        dst_dir.clone(),
        ConflictPolicy::Overwrite,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        SidecarLimits::default(),
        resume_store,
        res_tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    // Send bytes whose SHA-256 does NOT match sha256_expected; server must send ok=false final ack.
    let stream = connect_sidecar_tls(&addr, &tx_id, Some(&rx_id.fingerprint))
        .await
        .unwrap();
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);

    let bad_req = ResumeRequest {
        transfer_id: "corrupt-1".into(),
        peer_fingerprint: None,
        file_name: "corrupt.bin".into(),
        total_bytes: 16,
        sha256_expected: Some("a".repeat(64)),
        pin: None,
    };
    let line = serde_json::to_string(&bad_req).unwrap();
    w.write_all(format!("{line}\n").as_bytes()).await.unwrap();
    w.flush().await.unwrap();

    let mut ack_line = String::new();
    reader.read_line(&mut ack_line).await.unwrap();
    let ack: ResumeAck = serde_json::from_str(ack_line.trim()).unwrap();
    assert_eq!(ack.status, "fresh");
    assert_eq!(ack.offset, 0);

    // Stream 16 corrupt bytes and wait for final verification ack.
    w.write_all(&[0x42u8; 16]).await.unwrap();
    w.flush().await.unwrap();

    let mut final_line = String::new();
    reader.read_line(&mut final_line).await.unwrap();
    let final_ack: ResumeFinalAck = serde_json::from_str(final_line.trim()).unwrap();
    assert!(!final_ack.ok);
    assert_eq!(final_ack.status, "sha256_mismatch");
    assert!(!dst_dir.join("corrupt.bin").exists());
    assert!(!dst_dir.join("corrupt.bin.sff.part").exists());

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn issue_15_resume_store_keys_by_part_and_peer_and_locks_concurrent_resume() {
    let dir = std::env::temp_dir().join(format!("sff-p2-15-{}", uuid::Uuid::new_v4()));
    let dst_dir = dir.join("dst");
    let state_dir = dir.join("state");
    tokio::fs::create_dir_all(&dst_dir).await.unwrap();
    tokio::fs::create_dir_all(&state_dir).await.unwrap();

    // 1. Two peers with the same transfer_id but distinct part_paths must not clobber each other.
    let mut store = ResumeStore::load(&state_dir).unwrap();
    store.upsert(ResumeEntry {
        transfer_id: "same-hash-same.bin-100".into(),
        peer_fingerprint: Some("AAAA".into()),
        file_name: "same.bin".into(),
        total_bytes: 100,
        sha256_expected: Some("1".repeat(64)),
        part_path: dst_dir.join("same.bin.sff.part"),
        final_path: dst_dir.join("same.bin"),
        bytes_received: 50,
        updated_unix: 10,
    });
    store.upsert(ResumeEntry {
        transfer_id: "same-hash-same.bin-100".into(),
        peer_fingerprint: Some("BBBB".into()),
        file_name: "same.bin".into(),
        total_bytes: 100,
        sha256_expected: Some("1".repeat(64)),
        part_path: dst_dir.join("same (1).bin.sff.part"),
        final_path: dst_dir.join("same (1).bin"),
        bytes_received: 25,
        updated_unix: 11,
    });
    assert_eq!(store.entries.len(), 2);

    // 2. Concurrent resume on the same active `.sff.part` must be rejected with transfer_in_progress.
    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("Rx15").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("Tx15").unwrap();
    let payload = b"0123456789abcdef".repeat(4);
    let src_file = dir.join("concurrent.bin");
    tokio::fs::write(&src_file, &payload).await.unwrap();
    let expected_sha = sff_core::integrity::hash_file_sha256(&src_file)
        .await
        .unwrap();

    let part_file = dst_dir.join("concurrent.bin.sff.part");
    tokio::fs::write(&part_file, &payload[..16]).await.unwrap();
    let mut rstore = ResumeStore::load(&state_dir).unwrap();
    rstore.upsert(ResumeEntry {
        transfer_id: "conc-1".into(),
        peer_fingerprint: Some(tx_id.fingerprint.clone()),
        file_name: "concurrent.bin".into(),
        total_bytes: payload.len() as u64,
        sha256_expected: Some(expected_sha.clone()),
        part_path: part_file.clone(),
        final_path: dst_dir.join("concurrent.bin"),
        bytes_received: 16,
        updated_unix: now_unix(),
    });
    rstore.save().unwrap();

    let shared_rstore = Arc::new(Mutex::new(rstore));
    let (res_tx, mut res_rx) = mpsc::channel(4);
    let srv = start_resume_server_with_limits(
        0,
        dst_dir.clone(),
        ConflictPolicy::AutoRename,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        SidecarLimits::default(),
        shared_rstore,
        res_tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    // Connection 1 starts resuming and holds the lock mid-stream.
    let s1 = connect_sidecar_tls(&addr, &tx_id, Some(&rx_id.fingerprint))
        .await
        .unwrap();
    let (r1, mut w1) = tokio::io::split(s1);
    let mut rd1 = BufReader::new(r1);
    let req = ResumeRequest {
        transfer_id: "conc-1".into(),
        peer_fingerprint: None,
        file_name: "concurrent.bin".into(),
        total_bytes: payload.len() as u64,
        sha256_expected: Some(expected_sha),
        pin: None,
    };
    let req_line = format!("{}\n", serde_json::to_string(&req).unwrap());
    w1.write_all(req_line.as_bytes()).await.unwrap();
    w1.flush().await.unwrap();
    let mut ack1_line = String::new();
    rd1.read_line(&mut ack1_line).await.unwrap();
    let ack1: ResumeAck = serde_json::from_str(ack1_line.trim()).unwrap();
    assert_eq!(ack1.status, "resume");
    assert_eq!(ack1.offset, 16);

    // Connection 2 tries to resume the exact same `.sff.part` while Connection 1 is active.
    let s2 = connect_sidecar_tls(&addr, &tx_id, Some(&rx_id.fingerprint))
        .await
        .unwrap();
    let (r2, mut w2) = tokio::io::split(s2);
    let mut rd2 = BufReader::new(r2);
    w2.write_all(req_line.as_bytes()).await.unwrap();
    w2.flush().await.unwrap();
    let mut ack2_line = String::new();
    rd2.read_line(&mut ack2_line).await.unwrap();
    let ack2: ResumeAck = serde_json::from_str(ack2_line.trim()).unwrap();
    assert_eq!(ack2.status, "transfer_in_progress");

    // Connection 1 finishes cleanly.
    w1.write_all(&payload[16..]).await.unwrap();
    w1.flush().await.unwrap();
    let mut final_line = String::new();
    rd1.read_line(&mut final_line).await.unwrap();
    let final_ack: ResumeFinalAck = serde_json::from_str(final_line.trim()).unwrap();
    assert!(final_ack.ok);
    let saved = tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tokio::fs::read(&saved.path).await.unwrap(), payload);

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn issue_15_v2_batch_reserves_colliding_filenames_distinctly() {
    let dir = std::env::temp_dir().join(format!("sff-p2-15-v2-{}", uuid::Uuid::new_v4()));
    let src_dir = dir.join("src");
    let dst_dir = dir.join("dst");
    tokio::fs::create_dir_all(&src_dir).await.unwrap();

    // Two distinct directories containing files with the exact same basename `report.txt`.
    let sub1 = src_dir.join("a");
    let sub2 = src_dir.join("b");
    tokio::fs::create_dir_all(&sub1).await.unwrap();
    tokio::fs::create_dir_all(&sub2).await.unwrap();
    let f1 = sub1.join("report.txt");
    let f2 = sub2.join("report.txt");
    tokio::fs::write(&f1, b"first report body").await.unwrap();
    tokio::fs::write(&f2, b"second report body").await.unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxBatchV2").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxBatchV2").unwrap();
    let (recv_tx, mut recv_rx) = mpsc::channel(8);

    let srv = start_receive_server(
        rx_id.clone(),
        ReceiveServerOptions {
            port: 0,
            protocol: ProtocolType::Https,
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

    let outcome = send_files_v2(
        &tx_id,
        SendOptions {
            ip: "127.0.0.1".into(),
            port: srv.port,
            protocol: ProtocolType::Https,
            http_fallback: false,
            expected_fingerprint: Some(rx_id.fingerprint.clone()),
            pin: None,
            local_port: 53317,
            interface: None,
        },
        &[f1, f2],
        |_, _, _, _| {},
    )
    .await
    .unwrap();
    assert_eq!(outcome.files_sent, 2);

    let r1 = tokio::time::timeout(Duration::from_secs(5), recv_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let r2 = tokio::time::timeout(Duration::from_secs(5), recv_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_ne!(r1.path, r2.path);
    let mut contents = vec![
        tokio::fs::read(&r1.path).await.unwrap(),
        tokio::fs::read(&r2.path).await.unwrap(),
    ];
    contents.sort();
    assert_eq!(
        contents,
        vec![
            b"first report body".to_vec(),
            b"second report body".to_vec()
        ]
    );

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn issue_16_fast_mode_zero_byte_skip_identical_limits_rate_limit_and_expiry() {
    let dir = std::env::temp_dir().join(format!("sff-p2-16-{}", uuid::Uuid::new_v4()));
    let src_dir = dir.join("src");
    let dst_dir = dir.join("dst");
    tokio::fs::create_dir_all(&src_dir).await.unwrap();

    let empty_file = src_dir.join("empty.bin");
    tokio::fs::write(&empty_file, b"").await.unwrap();
    let normal_file = src_dir.join("skipme.txt");
    tokio::fs::write(&normal_file, b"identical-content-12345")
        .await
        .unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("Rx16").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("Tx16").unwrap();

    let limits = SidecarLimits {
        handshake_timeout: Duration::from_secs(5),
        header_read_timeout: Duration::from_secs(5),
        body_idle_timeout: Duration::from_secs(5),
        max_concurrent_connections: 8,
        session_ttl: Duration::from_millis(180),
        max_file_bytes: 1024,
        max_batch_files: 2,
        max_text_bytes: 64,
        max_pin_failures: 2,
        pin_lockout_window: Duration::from_secs(30),
        ..SidecarLimits::default()
    };

    let (fast_tx, mut fast_rx) = mpsc::channel(16);
    let srv = start_fast_server_with_limits(
        0,
        dst_dir.clone(),
        ConflictPolicy::SkipIdentical,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: Some("7777".into()),
            auto_accept: true,
            peer_store: None,
        },
        limits,
        fast_tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    // 1. 0-byte parallel send succeeds without hanging.
    let (z_bytes, z_streams) = send_file_parallel(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        Some("7777"),
        &empty_file,
        4,
    )
    .await
    .unwrap();
    assert_eq!(z_bytes, 0);
    assert_eq!(z_streams, 0);
    let z_evt = tokio::time::timeout(Duration::from_secs(5), fast_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(z_evt, FastEvent::FileSaved { bytes: 0, .. }));
    assert!(dst_dir.join("empty.bin").exists());

    // 2. SkipIdentical works on both parallel and batch sends (0 bytes on second transfer).
    let (b1, _) = send_file_parallel(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        Some("7777"),
        &normal_file,
        2,
    )
    .await
    .unwrap();
    assert_eq!(b1, 23);
    let _ = tokio::time::timeout(Duration::from_secs(5), fast_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let (b2, _) = send_file_parallel(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        Some("7777"),
        &normal_file,
        2,
    )
    .await
    .unwrap();
    assert_eq!(
        b2, 0,
        "second parallel transfer of identical file must skip"
    );

    let entries = collect_entries(std::slice::from_ref(&normal_file)).unwrap();
    let (batch_count, batch_bytes) = send_batch_fast(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        Some("7777"),
        "Tx16",
        &entries,
    )
    .await
    .unwrap();
    assert_eq!(batch_count, 0);
    assert_eq!(batch_bytes, 0);

    // 3. Resource caps reject oversized text and oversized file.
    let too_big_text = "x".repeat(100);
    let text_err = send_text_fast(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        Some("7777"),
        "Tx16",
        &too_big_text,
    )
    .await
    .unwrap_err();
    assert!(text_err.to_string().contains("text_too_large"));

    let big_file = src_dir.join("too_big.bin");
    tokio::fs::write(&big_file, vec![0x11u8; 2048])
        .await
        .unwrap();
    let file_err = send_file_parallel(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        Some("7777"),
        &big_file,
        2,
    )
    .await
    .unwrap_err();
    assert!(file_err.to_string().contains("file_too_large"));

    // 4. Abandoned ParallelInit session expires after session_ttl and removes `.sff.part`.
    let stream = connect_sidecar_tls(&addr, &tx_id, Some(&rx_id.fingerprint))
        .await
        .unwrap();
    let (r, mut w) = tokio::io::split(stream);
    let mut rd = BufReader::new(r);
    let abandoned_hdr = FastHeader::ParallelInit {
        session_id: "abandoned-1".into(),
        file_name: "abandoned.bin".into(),
        total_bytes: 128,
        blake3_expected: "0".repeat(64),
        pin: Some("7777".into()),
    };
    w.write_all(format!("{}\n", serde_json::to_string(&abandoned_hdr).unwrap()).as_bytes())
        .await
        .unwrap();
    w.flush().await.unwrap();
    let mut ack_l = String::new();
    rd.read_line(&mut ack_l).await.unwrap();
    let ack: FastAck = serde_json::from_str(ack_l.trim()).unwrap();
    assert!(ack.ok);
    assert!(dst_dir.join("abandoned.bin.sff.part").exists());

    tokio::time::sleep(Duration::from_millis(380)).await;
    assert!(
        !dst_dir.join("abandoned.bin.sff.part").exists(),
        "abandoned ParallelInit .sff.part must be cleaned up after session_ttl"
    );

    // 5. Per-IP PIN brute-force rate limit locks out after 2 wrong guesses.
    let e1 = send_text_fast(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        Some("0000"),
        "Tx16",
        "bad1",
    )
    .await
    .unwrap_err();
    assert!(e1.to_string().contains("invalid_pin"));
    let e2 = send_text_fast(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        Some("0001"),
        "Tx16",
        "bad2",
    )
    .await
    .unwrap_err();
    assert!(e2.to_string().contains("pin_rate_limited"));
    // Even the correct PIN is now rate-limited for this IP.
    let e3 = send_text_fast(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        Some("7777"),
        "Tx16",
        "good-while-locked",
    )
    .await
    .unwrap_err();
    assert!(e3.to_string().contains("pin_rate_limited"));

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn issue_9_upload_retry_preserves_trusted_save_dir_and_cleans_planned_dests() {
    let dir = std::env::temp_dir().join(format!("sff-p2-9-{}", uuid::Uuid::new_v4()));
    let default_dir = dir.join("default");
    let custom_dir = dir.join("trusted-dir");
    tokio::fs::create_dir_all(&default_dir).await.unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("Rx9").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("Tx9").unwrap();

    let mut store = PeerStore::load(&dir.join("state")).unwrap();
    store.upsert(PeerRecord {
        alias: "Tx9".into(),
        fingerprint: Some(tx_id.fingerprint.clone()),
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
    let shared_store = Arc::new(Mutex::new(store));
    let (recv_tx, mut recv_rx) = mpsc::channel(4);

    let srv = start_receive_server(
        rx_id.clone(),
        ReceiveServerOptions {
            port: 0,
            protocol: ProtocolType::Https,
            pin_interface: None,
            save_dir: default_dir.clone(),
            pin: None,
            enable_multicast: false,
            auto_accept: false,
            conflict_policy: ConflictPolicy::AutoRename,
        },
        Some(shared_store),
        Some(recv_tx),
    )
    .await
    .unwrap();

    let good_bytes = b"verified retry payload".to_vec();
    let good_file = dir.join("good.txt");
    let bad_file = dir.join("bad.txt");
    tokio::fs::write(&good_file, &good_bytes).await.unwrap();
    tokio::fs::write(&bad_file, b"WRONG BYTES SAME LEN!!")
        .await
        .unwrap();
    let expected_sha = sff_core::integrity::hash_file_sha256(&good_file)
        .await
        .unwrap();

    let client = LsHttpClientV2::try_new(
        &tx_id.private_key_pem,
        &tx_id.certificate_pem,
        Some(rx_id.fingerprint.clone()),
        Some(Duration::from_secs(10)),
    )
    .unwrap();

    let mut files = HashMap::new();
    files.insert(
        "f1".to_string(),
        FileDto {
            id: "f1".into(),
            file_name: "retry.txt".into(),
            size: good_bytes.len() as u64,
            file_type: "text/plain".into(),
            sha256: Some(expected_sha),
            preview: None,
            metadata: None,
        },
    );
    let cancel = CancellationToken::new();
    let prep = client
        .prepare_upload(
            ProtocolType::Https,
            "127.0.0.1",
            srv.port,
            None,
            PrepareUploadRequestDtoV2 {
                info: tx_id.to_register_dto_v2(53317, ProtocolType::Https, false),
                files,
            },
            None,
            cancel.clone(),
        )
        .await
        .unwrap();
    let resp = prep.response.unwrap();
    let token = resp.files.get("f1").unwrap().clone();

    let ls_client = LsHttpClient::V2(client);
    // Attempt 1: bad bytes -> server rejects checksum mismatch (HTTP 422/500).
    let attempt1 = ls_client
        .upload(
            ProtocolType::Https,
            "127.0.0.1",
            srv.port,
            None,
            &resp.session_id,
            "f1",
            &token,
            FileContent::Path(bad_file),
            |_| {},
            cancel.clone(),
        )
        .await;
    assert!(attempt1.is_err());

    // Attempt 2: retry with valid bytes -> MUST still save into trusted peer's `custom_dir`!
    ls_client
        .upload(
            ProtocolType::Https,
            "127.0.0.1",
            srv.port,
            None,
            &resp.session_id,
            "f1",
            &token,
            FileContent::Path(good_file),
            |_| {},
            cancel,
        )
        .await
        .unwrap();

    let saved = tokio::time::timeout(Duration::from_secs(5), recv_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        saved.path,
        custom_dir.join("retry.txt"),
        "retry must preserve trusted peer custom_dir instead of falling back to default_dir"
    );
    assert!(!default_dir.join("retry.txt").exists());

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn issue_17_plain_http_probe_honors_timeout_on_unresponsive_peer() {
    // Tarpit socket that accepts TCP connections and never replies.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tarpit = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        std::future::pending::<()>().await;
    });

    let id = DeviceIdentity::generate_ephemeral("ProbeTimeout").unwrap();
    let started = std::time::Instant::now();
    let res = probe_peer(
        &id,
        "127.0.0.1",
        port,
        ProtocolType::Http,
        false,
        Duration::from_millis(250),
        53317,
    )
    .await;
    tarpit.abort();

    assert!(res.is_err(), "tarpitted HTTP probe must fail with timeout");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "HTTP probe hung past configured timeout: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn approval_prompt_timeout_auto_declines_cancels_dialog_and_frees_session_slot() {
    let dir = std::env::temp_dir().join(format!("sff-p2-timeout-{}", uuid::Uuid::new_v4()));
    let src_dir = dir.join("src");
    let dst_dir = dir.join("dst");
    tokio::fs::create_dir_all(&src_dir).await.unwrap();
    let src_file = src_dir.join("timed.txt");
    tokio::fs::write(&src_file, b"approval timeout test")
        .await
        .unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxTimeout").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxTimeout").unwrap();

    let (recv_tx, mut recv_rx) = mpsc::channel(4);
    let (approval_tx, mut approval_rx) = mpsc::channel(4);

    let srv = start_receive_server_with_approval_and_timeout(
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
        Duration::from_millis(200),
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

    // 1. Hold prompt without answering: must time out, cancel prompt token, and decline sender.
    let hold_prompt = tokio::spawn(async move {
        let prompt = tokio::time::timeout(Duration::from_secs(5), approval_rx.recv())
            .await
            .unwrap()
            .unwrap();
        // Wait for timeout cancellation (GUI uses this to auto-dismiss dialog).
        tokio::time::timeout(Duration::from_secs(3), prompt.cancel.cancelled())
            .await
            .expect("prompt.cancel must fire on timeout");
        assert!(prompt.cancel.is_cancelled());
        drop(prompt);
        approval_rx
    });
    let err = send_files_v2(
        &tx_id,
        opts.clone(),
        std::slice::from_ref(&src_file),
        |_, _, _, _| {},
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("403") || err.to_string().contains("prepare-upload"));
    let mut approval_rx = hold_prompt.await.unwrap();

    // 2. Session slot must be free now: next transfer prompted and accepted succeeds cleanly.
    let accept_next = tokio::spawn(async move {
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
    accept_next.await.unwrap();
    let saved = tokio::time::timeout(Duration::from_secs(5), recv_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        tokio::fs::read(&saved.path).await.unwrap(),
        b"approval timeout test"
    );

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn issue_14_send_file_resumable_succeeds_after_committed_final_ack() {
    let dir = std::env::temp_dir().join(format!("sff-p2-14-ok-{}", uuid::Uuid::new_v4()));
    let dst_dir = dir.join("dst");
    let state_dir = dir.join("state");
    tokio::fs::create_dir_all(&state_dir).await.unwrap();
    let src_file: PathBuf = dir.join("clean.bin");
    let payload = b"verified final ack payload".repeat(32);
    tokio::fs::write(&src_file, &payload).await.unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("Rx14Ok").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("Tx14Ok").unwrap();
    let rstore = Arc::new(Mutex::new(ResumeStore::load(&state_dir).unwrap()));
    let (res_tx, mut res_rx) = mpsc::channel(4);

    let srv = start_resume_server_with_limits(
        0,
        dst_dir.clone(),
        ConflictPolicy::Overwrite,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        SidecarLimits::default(),
        rstore,
        res_tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    let res = send_file_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        None,
        &src_file,
        None,
        None,
        |_, _, _, _, _| {},
    )
    .await
    .unwrap();
    assert_eq!(res.total_bytes, payload.len() as u64);
    let saved = tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tokio::fs::read(&saved.path).await.unwrap(), payload);

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}
