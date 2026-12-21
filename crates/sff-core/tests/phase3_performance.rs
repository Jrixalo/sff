use sff_core::device_cert::DeviceIdentity;
use sff_core::dir_transfer::{
    DirCapabilities, DirCommand, DirFileFinalAck, DirFileStartAck, DirSegmentAck, DirSessionAck,
    DirSmallBatchAccept, DirSmallBatchCommit, DirTransferOptions, ManifestEntry, ManifestEntryKind,
    RetryPolicy, SMALL_FILE_BATCH_MAX_COUNT, SMALL_FILE_BATCH_MAX_FILE_BYTES, SafeDirFd,
    SmallBatchFileOffer, send_directory_resumable,
};
use sff_core::fast_mode::{FastAck, FastHeader, start_fast_server_with_state};
use sff_core::integrity::{ConflictPolicy, hash_file_blake3, hash_file_sha256};
use sff_core::sidecar_tls::{
    SidecarAuthConfig, SidecarLimits, accept_sidecar_tls_with_timeout, bind_sidecar_tcp,
    build_sidecar_tls_acceptor, connect_sidecar_tls, extract_verified_client_fingerprint,
};
use sff_core::stats::{TransferEngineKind, TransferPhase};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, mpsc};

fn test_limits() -> SidecarLimits {
    SidecarLimits {
        handshake_timeout: Duration::from_secs(5),
        header_read_timeout: Duration::from_secs(10),
        body_idle_timeout: Duration::from_secs(10),
        min_free_space_reserve_bytes: 0,
        ..SidecarLimits::default()
    }
}

async fn read_line_json<R, T>(reader: &mut R) -> T
where
    R: tokio::io::AsyncBufRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .expect("timed out reading response")
        .expect("read error");
    assert!(n > 0, "unexpected EOF");
    serde_json::from_str(line.trim()).expect("invalid JSON response")
}

#[tokio::test]
async fn small_file_batching_preserves_integrity_skips_identical_and_rejects_corrupt_payload() {
    let dir = std::env::temp_dir().join(format!("sff-p3-batch-{}", uuid::Uuid::new_v4()));
    let src_root = dir.join("src/small_pack");
    let dst_dir = dir.join("dst");
    let rx_state = dir.join("rx_state");
    tokio::fs::create_dir_all(&src_root).await.unwrap();

    // 150 small files -> 3 batches (64 + 64 + 22).
    for i in 0..150usize {
        let payload = format!("small-file-payload-{i:04}-{}", "x".repeat(i % 257));
        tokio::fs::write(src_root.join(format!("f_{i:03}.txt")), payload.as_bytes())
            .await
            .unwrap();
    }

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxP3Batch").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxP3Batch").unwrap();
    let (evt_tx, mut evt_rx) = mpsc::channel(256);
    let drain = tokio::spawn(async move { while evt_rx.recv().await.is_some() {} });

    let srv = start_fast_server_with_state(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        0,
        dst_dir.clone(),
        rx_state,
        ConflictPolicy::SkipIdentical,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        test_limits(),
        evt_tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    // 1. Fresh batched transfer commits all 150 files across 3 batches.
    let out1 = send_directory_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            transfer_id: Some("p3-batch-1".into()),
            enable_small_file_batching: true,
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(out1.files_sent, 150);
    assert_eq!(out1.files_skipped, 0);
    assert_eq!(out1.batches_sent, 3);
    assert!(out1.bytes_transferred > 0);

    for i in [0usize, 63, 64, 127, 149] {
        let expected = format!("small-file-payload-{i:04}-{}", "x".repeat(i % 257));
        assert_eq!(
            tokio::fs::read(dst_dir.join(format!("small_pack/f_{i:03}.txt")))
                .await
                .unwrap(),
            expected.as_bytes()
        );
    }

    // 2. Second transfer with brand-new transfer_id skips all 150 identical files with 0 payload bytes sent!
    let out2 = send_directory_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            transfer_id: Some("p3-batch-2".into()),
            enable_small_file_batching: true,
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(out2.files_sent, 0);
    assert_eq!(out2.files_skipped, 150);
    assert_eq!(out2.bytes_transferred, 0);

    // 3. Raw corrupt small-batch body must be rejected BEFORE touching disk!
    {
        let stream = connect_sidecar_tls(&addr, &tx_id, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut rd = BufReader::new(r);

        let init = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: "p3-batch-corrupt".into(),
            sender_alias: "Tx".into(),
            estimated_total_bytes: 0,
            pin: None,
        })
        .unwrap();
        w.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let ack: DirSessionAck = read_line_json(&mut rd).await;
        assert!(ack.ok);

        let offer = serde_json::to_string(&DirCommand::SmallBatchOffer {
            segment_index: 0,
            files: vec![SmallBatchFileOffer {
                rel_path: "corrupt_batch/bad.txt".into(),
                size: 8,
                blake3_expected: blake3::hash(b"goodgood").to_hex().to_string(),
            }],
        })
        .unwrap();
        w.write_all(format!("{offer}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let acc: DirSmallBatchAccept = read_line_json(&mut rd).await;
        assert!(acc.ok);
        assert_eq!(acc.needed_indices, vec![0]);

        w.write_all(b"corrupt!").await.unwrap();
        w.flush().await.unwrap();
        let commit: DirSmallBatchCommit = read_line_json(&mut rd).await;
        assert!(!commit.ok);
        assert_eq!(commit.status, "blake3_mismatch");
        assert!(!dst_dir.join("corrupt_batch/bad.txt").exists());
        assert!(!dst_dir.join("corrupt_batch/bad.txt.sff.part").exists());
    }

    srv.stop().await;
    drain.abort();
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn small_file_batching_enforces_security_caps_symlink_defense_and_space_preflight() {
    let dir = std::env::temp_dir().join(format!("sff-p3-sec-{}", uuid::Uuid::new_v4()));
    let dst_dir = dir.join("dst");
    let outside_dir = dir.join("outside");
    let rx_state = dir.join("rx_state");
    tokio::fs::create_dir_all(&dst_dir).await.unwrap();
    tokio::fs::create_dir_all(&outside_dir).await.unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxP3Sec").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxP3Sec").unwrap();
    let (evt_tx, _evt_rx) = mpsc::channel(16);

    let mut limits = test_limits();
    limits.free_space_override_bytes = Some(4096); // 4 KiB available
    let srv = start_fast_server_with_state(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        0,
        dst_dir.clone(),
        rx_state,
        ConflictPolicy::AutoRename,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        limits,
        evt_tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    let dummy_hash = blake3::hash(b"abcd").to_hex().to_string();

    // 1. Path traversal rejected.
    // 2. Oversized batch (> 64 files) rejected.
    // 3. Oversized individual file (> 64 KiB) rejected.
    // 4. Insufficient free space (8 KiB needed > 4 KiB available) rejected.
    let too_many: Vec<SmallBatchFileOffer> = (0..=SMALL_FILE_BATCH_MAX_COUNT)
        .map(|i| SmallBatchFileOffer {
            rel_path: format!("d/f_{i}.txt"),
            size: 4,
            blake3_expected: dummy_hash.clone(),
        })
        .collect();

    for (tid, files, expected_status) in [
        (
            "sb-trav",
            vec![SmallBatchFileOffer {
                rel_path: "a/../../evil.txt".into(),
                size: 4,
                blake3_expected: dummy_hash.clone(),
            }],
            "path_traversal",
        ),
        ("sb-count", too_many, "manifest_invalid"),
        (
            "sb-bigfile",
            vec![SmallBatchFileOffer {
                rel_path: "d/huge.bin".into(),
                size: SMALL_FILE_BATCH_MAX_FILE_BYTES + 1,
                blake3_expected: dummy_hash.clone(),
            }],
            "file_too_large",
        ),
        (
            "sb-space",
            vec![SmallBatchFileOffer {
                rel_path: "d/need8k.bin".into(),
                size: 8192,
                blake3_expected: dummy_hash.clone(),
            }],
            "insufficient_space",
        ),
    ] {
        let stream = connect_sidecar_tls(&addr, &tx_id, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut rd = BufReader::new(r);
        let init = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: tid.into(),
            sender_alias: "Tx".into(),
            estimated_total_bytes: 0,
            pin: None,
        })
        .unwrap();
        w.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let ack: DirSessionAck = read_line_json(&mut rd).await;
        assert!(ack.ok);

        let offer = serde_json::to_string(&DirCommand::SmallBatchOffer {
            segment_index: 0,
            files,
        })
        .unwrap();
        w.write_all(format!("{offer}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let acc: DirSmallBatchAccept = read_line_json(&mut rd).await;
        assert!(!acc.ok, "case {tid} should fail");
        assert_eq!(acc.status, expected_status, "case {tid}");
    }

    // 5. Symlink escape in small batch rejected without touching outside_dir.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside_dir, dst_dir.join("sym_sub")).unwrap();

        let stream = connect_sidecar_tls(&addr, &tx_id, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut rd = BufReader::new(r);
        let init = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: "sb-sym".into(),
            sender_alias: "Tx".into(),
            estimated_total_bytes: 0,
            pin: None,
        })
        .unwrap();
        w.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let ack: DirSessionAck = read_line_json(&mut rd).await;
        assert!(ack.ok);

        let offer = serde_json::to_string(&DirCommand::SmallBatchOffer {
            segment_index: 0,
            files: vec![SmallBatchFileOffer {
                rel_path: "sym_sub/pwn.txt".into(),
                size: 4,
                blake3_expected: dummy_hash,
            }],
        })
        .unwrap();
        w.write_all(format!("{offer}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let acc: DirSmallBatchAccept = read_line_json(&mut rd).await;
        assert!(!acc.ok);
        assert_eq!(acc.status, "symlink_escape");
        assert!(!outside_dir.join("pwn.txt").exists());
    }

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn adaptive_multi_worker_transfer_verifies_integrity_telemetry_and_blocks_stranger_worker() {
    let dir = std::env::temp_dir().join(format!("sff-p3-workers-{}", uuid::Uuid::new_v4()));
    let src_root = dir.join("src/multi_large");
    let dst_dir = dir.join("dst");
    let rx_state = dir.join("rx_state");
    tokio::fs::create_dir_all(&src_root).await.unwrap();

    // 6 large files (1.5 MiB each) + 12 small files to exercise both adaptive workers and batching.
    let mut expected_digests = Vec::new();
    for i in 0..6u8 {
        let payload: Vec<u8> = (0..(1536 * 1024usize))
            .map(|k| ((k as u32).wrapping_mul(13 + i as u32) & 0xFF) as u8)
            .collect();
        let name = format!("large_{i}.pak");
        expected_digests.push((name.clone(), blake3::hash(&payload).to_hex().to_string()));
        tokio::fs::write(src_root.join(&name), &payload)
            .await
            .unwrap();
    }
    for i in 0..12u8 {
        tokio::fs::write(
            src_root.join(format!("cfg_{i:02}.json")),
            format!("{{\"id\":{i}}}").as_bytes(),
        )
        .await
        .unwrap();
    }

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxP3W").unwrap());
    let peer_a = DeviceIdentity::generate_ephemeral("PeerAW").unwrap();
    let peer_b = DeviceIdentity::generate_ephemeral("PeerBW").unwrap();
    let (evt_tx, mut evt_rx) = mpsc::channel(64);
    let drain = tokio::spawn(async move { while evt_rx.recv().await.is_some() {} });

    let srv = start_fast_server_with_state(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        0,
        dst_dir.clone(),
        rx_state,
        ConflictPolicy::Overwrite,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        test_limits(),
        evt_tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    // 1. Transfer with adaptive max_workers=4 and capture structured telemetry snapshots.
    let snapshots = Arc::new(StdMutex::new(Vec::new()));
    let snap_cb = snapshots.clone();
    let outcome = send_directory_resumable(
        &peer_a,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            transfer_id: Some("p3-adaptive-1".into()),
            max_workers: 4,
            enable_small_file_batching: true,
            ..DirTransferOptions::default()
        },
        move |p| {
            let tel = p.to_telemetry(Some("lo".into()), 0, p.average_bps);
            snap_cb.lock().unwrap().push(tel);
        },
    )
    .await
    .unwrap();

    assert_eq!(outcome.files_sent, 18);
    assert!(outcome.peak_workers >= 2);
    assert_eq!(outcome.batches_sent, 1);

    for (name, expected_hex) in expected_digests {
        let got = hash_file_blake3(&dst_dir.join("multi_large").join(&name))
            .await
            .unwrap();
        assert_eq!(got.blake3_hex, expected_hex, "digest mismatch for {name}");
    }

    {
        let captured = snapshots.lock().unwrap();
        assert!(!captured.is_empty());
        let last = captured.last().unwrap();
        assert_eq!(last.engine, TransferEngineKind::DirectoryResumable);
        assert_eq!(last.phase, TransferPhase::Completed);
        assert_eq!(last.files_done, 18);
        assert_eq!(last.batches_sent, 1);
        assert!((last.progress_fraction() - 1.0).abs() < 1e-9);
        assert!(last.summary_line().contains("lo"));
    }

    // 2. Peer B attempting DirWorker against Peer A's active session must be rejected with unauthorized!
    let s_a = connect_sidecar_tls(&addr, &peer_a, Some(&rx_id.fingerprint))
        .await
        .unwrap();
    let (r_a, mut w_a) = tokio::io::split(s_a);
    let mut rd_a = BufReader::new(r_a);
    let init_a = serde_json::to_string(&FastHeader::DirSession {
        transfer_id: "p3-owner-session".into(),
        sender_alias: "PeerA".into(),
        estimated_total_bytes: 0,
        pin: None,
    })
    .unwrap();
    w_a.write_all(format!("{init_a}\n").as_bytes())
        .await
        .unwrap();
    w_a.flush().await.unwrap();
    let ack_a: DirSessionAck = read_line_json(&mut rd_a).await;
    assert!(ack_a.ok);

    // Stranger Peer B tries to attach DirWorker to Peer A's session.
    {
        let s_b = connect_sidecar_tls(&addr, &peer_b, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r_b, mut w_b) = tokio::io::split(s_b);
        let mut rd_b = BufReader::new(r_b);
        let w_hdr = serde_json::to_string(&FastHeader::DirWorker {
            transfer_id: "p3-owner-session".into(),
            pin: None,
        })
        .unwrap();
        w_b.write_all(format!("{w_hdr}\n").as_bytes())
            .await
            .unwrap();
        w_b.flush().await.unwrap();
        let ack_b: FastAck = read_line_json(&mut rd_b).await;
        assert!(!ack_b.ok);
        assert_eq!(ack_b.status, "unauthorized");
    }

    // DirWorker for nonexistent session returns transfer_not_found.
    {
        let s_b = connect_sidecar_tls(&addr, &peer_a, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r_b, mut w_b) = tokio::io::split(s_b);
        let mut rd_b = BufReader::new(r_b);
        let w_hdr = serde_json::to_string(&FastHeader::DirWorker {
            transfer_id: "does-not-exist".into(),
            pin: None,
        })
        .unwrap();
        w_b.write_all(format!("{w_hdr}\n").as_bytes())
            .await
            .unwrap();
        w_b.flush().await.unwrap();
        let ack_b: FastAck = read_line_json(&mut rd_b).await;
        assert!(!ack_b.ok);
        assert_eq!(ack_b.status, "transfer_not_found");
    }

    drop(w_a);
    drop(rd_a);
    srv.stop().await;
    drain.abort();
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn optimized_streaming_sha256_and_blake3_match_reference_digests() {
    let dir = std::env::temp_dir().join(format!("sff-p3-hash-{}", uuid::Uuid::new_v4()));
    tokio::fs::create_dir_all(&dir).await.unwrap();

    for (idx, len) in [0usize, 1, 7, 65_537, 2_500_123].into_iter().enumerate() {
        let data: Vec<u8> = (0..len)
            .map(|i| ((i as u32).wrapping_mul(37).wrapping_add(idx as u32) & 0xFF) as u8)
            .collect();
        let p = dir.join(format!("sample_{idx}.bin"));
        tokio::fs::write(&p, &data).await.unwrap();

        let expected_b3 = blake3::hash(&data).to_hex().to_string();
        let got_b3 = hash_file_blake3(&p).await.unwrap();
        assert_eq!(got_b3.bytes, len as u64);
        assert_eq!(got_b3.blake3_hex, expected_b3);

        let mut sha = Sha256::new();
        sha.update(&data);
        let digest = sha.finalize();
        let expected_sha: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let got_sha = hash_file_sha256(&p).await.unwrap();
        assert_eq!(got_sha, expected_sha);
    }

    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[test]
fn dir_session_ack_missing_capabilities_defaults_to_unsupported() {
    // Exact Phase 2 (f4fb127) DirSessionAck wire payload without capabilities field.
    let phase2_json = r#"{"ok":true,"status":"fresh","next_expected_segment":0,"files_committed":0,"bytes_committed":0}"#;
    let ack: DirSessionAck = serde_json::from_str(phase2_json).unwrap();
    assert!(ack.ok);
    assert_eq!(ack.status, "fresh");
    assert!(!ack.capabilities.small_batch);
    assert!(!ack.capabilities.dir_worker);
}

/// Minimal authentic Phase 2 (f4fb127) mTLS receiver emulator:
/// - Omits `capabilities` in `DirSessionAck`
/// - Rejects `SmallBatchOffer` and `DirWorker` with `manifest_invalid` (matching f4fb127)
/// - Persists partial `.sff.part` offsets and verifies BLAKE3 on `FileStart`.
async fn spawn_phase2_receiver_emulator(
    rx_id: Arc<DeviceIdentity>,
    dst_dir: PathBuf,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = bind_sidecar_tcp(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), 0)
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = build_sidecar_tls_acceptor(&rx_id).unwrap();
    type PartialsMap = HashMap<(String, String), (PathBuf, PathBuf, u64)>;
    let partials: Arc<Mutex<PartialsMap>> = Arc::new(Mutex::new(HashMap::new()));

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor_c = acceptor.clone();
            let dst_c = dst_dir.clone();
            let partials_c = partials.clone();
            tokio::spawn(async move {
                let Ok(tls) =
                    accept_sidecar_tls_with_timeout(&acceptor_c, stream, Duration::from_secs(5))
                        .await
                else {
                    return;
                };
                let Ok(_fp) = extract_verified_client_fingerprint(&tls) else {
                    return;
                };
                let (r, mut w) = tokio::io::split(tls);
                let mut rd = BufReader::new(r);
                let mut hdr_line = String::new();
                if rd.read_line(&mut hdr_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let Ok(val) = serde_json::from_str::<serde_json::Value>(hdr_line.trim()) else {
                    return;
                };
                if val.get("kind").and_then(|v| v.as_str()) != Some("dir_session") {
                    // Phase 2 does NOT know `dir_worker` -> rejects!
                    let _ = w
                        .write_all(b"{\"ok\":false,\"status\":\"manifest_invalid\"}\n")
                        .await;
                    let _ = w.flush().await;
                    return;
                }
                let tid = val
                    .get("transfer_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                // Exact Phase 2 DirSessionAck (NO capabilities field!).
                let ack = r#"{"ok":true,"status":"fresh","next_expected_segment":0,"files_committed":0,"bytes_committed":0}"#;
                let _ = w.write_all(format!("{ack}\n").as_bytes()).await;
                let _ = w.flush().await;

                let mut cmd_line = String::new();
                loop {
                    cmd_line.clear();
                    if rd.read_line(&mut cmd_line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let Ok(cval) = serde_json::from_str::<serde_json::Value>(cmd_line.trim())
                    else {
                        let _ = w
                            .write_all(b"{\"ok\":false,\"status\":\"manifest_invalid\"}\n")
                            .await;
                        let _ = w.flush().await;
                        break;
                    };
                    match cval.get("cmd").and_then(|v| v.as_str()) {
                        Some("segment") => {
                            let mut dirs = 0u64;
                            if let Some(entries) = cval.get("entries").and_then(|v| v.as_array()) {
                                for e in entries {
                                    if e.get("kind").and_then(|v| v.as_str()) == Some("directory")
                                        && let Some(rp) = e.get("rel_path").and_then(|v| v.as_str())
                                    {
                                        let _ = tokio::fs::create_dir_all(dst_c.join(rp)).await;
                                        dirs += 1;
                                    }
                                }
                            }
                            let _ = w
                                .write_all(
                                    format!(
                                        "{{\"ok\":true,\"status\":\"ok\",\"directories_created\":{dirs}}}\n"
                                    )
                                    .as_bytes(),
                                )
                                .await;
                            let _ = w.flush().await;
                        }
                        Some("file_start") => {
                            let rel = cval["rel_path"].as_str().unwrap().to_string();
                            let total = cval["total_bytes"].as_u64().unwrap();
                            let b3_exp = cval["blake3_expected"].as_str().unwrap().to_string();
                            let final_path = dst_c.join(&rel);
                            if let Some(p) = final_path.parent() {
                                let _ = tokio::fs::create_dir_all(p).await;
                            }
                            let part_path =
                                PathBuf::from(format!("{}.sff.part", final_path.display()));
                            let existing_off = {
                                let g = partials_c.lock().await;
                                g.get(&(tid.clone(), rel.clone())).map(|t| t.2).unwrap_or(0)
                            };
                            let (status, off) = if existing_off > 0 && part_path.exists() {
                                ("resume", existing_off)
                            } else {
                                ("fresh", 0)
                            };
                            let mut f = if off > 0 {
                                tokio::fs::OpenOptions::new()
                                    .read(true)
                                    .write(true)
                                    .open(&part_path)
                                    .await
                                    .unwrap()
                            } else {
                                tokio::fs::OpenOptions::new()
                                    .create(true)
                                    .truncate(true)
                                    .write(true)
                                    .read(true)
                                    .open(&part_path)
                                    .await
                                    .unwrap()
                            };
                            use tokio::io::AsyncSeekExt;
                            f.set_len(off).await.unwrap();
                            f.seek(std::io::SeekFrom::Start(off)).await.unwrap();
                            let _ = w
                                .write_all(
                                    format!(
                                        "{{\"ok\":true,\"status\":\"{status}\",\"offset\":{off}}}\n"
                                    )
                                    .as_bytes(),
                                )
                                .await;
                            let _ = w.flush().await;

                            let mut got = off;
                            let mut buf = vec![0u8; 64 * 1024];
                            let mut broken = false;
                            while got < total {
                                let want = (total - got).min(buf.len() as u64) as usize;
                                match rd.read(&mut buf[..want]).await {
                                    Ok(0) | Err(_) => {
                                        broken = true;
                                        break;
                                    }
                                    Ok(n) => {
                                        f.write_all(&buf[..n]).await.unwrap();
                                        got += n as u64;
                                    }
                                }
                            }
                            let _ = f.flush().await;
                            drop(f);
                            if broken {
                                partials_c
                                    .lock()
                                    .await
                                    .insert((tid.clone(), rel), (part_path, final_path, got));
                                break;
                            }
                            let actual = hash_file_blake3(&part_path).await.unwrap().blake3_hex;
                            if actual != b3_exp {
                                let _ = tokio::fs::remove_file(&part_path).await;
                                let _ = w
                                    .write_all(b"{\"ok\":false,\"status\":\"blake3_mismatch\"}\n")
                                    .await;
                                let _ = w.flush().await;
                                break;
                            }
                            tokio::fs::rename(&part_path, &final_path).await.unwrap();
                            partials_c.lock().await.remove(&(tid.clone(), rel));
                            let _ = w
                                .write_all(
                                    format!(
                                        "{{\"ok\":true,\"status\":\"committed\",\"blake3_hex\":\"{actual}\"}}\n"
                                    )
                                    .as_bytes(),
                                )
                                .await;
                            let _ = w.flush().await;
                        }
                        Some("segment_complete") => {
                            let _ = w
                                .write_all(b"{\"ok\":true,\"status\":\"segment_committed\"}\n")
                                .await;
                            let _ = w.flush().await;
                        }
                        Some("finish") => {
                            let _ = w
                                .write_all(b"{\"ok\":true,\"status\":\"completed\"}\n")
                                .await;
                            let _ = w.flush().await;
                            break;
                        }
                        _ => {
                            // Phase 2 does NOT recognize `small_batch_offer` -> rejects!
                            let _ = w
                                .write_all(b"{\"ok\":false,\"status\":\"manifest_invalid\"}\n")
                                .await;
                            let _ = w.flush().await;
                            break;
                        }
                    }
                }
            });
        }
    });
    (port, handle)
}

#[tokio::test]
async fn new_to_old_compatibility_small_large_mixed_and_interrupted_recovery() {
    let dir = std::env::temp_dir().join(format!("sff-p3-new2old-{}", uuid::Uuid::new_v4()));
    let dst_dir = dir.join("dst");
    let src_small = dir.join("src_small");
    let src_mixed = dir.join("src_mixed");
    tokio::fs::create_dir_all(src_small.join("empty_dir"))
        .await
        .unwrap();
    for i in 0..40usize {
        tokio::fs::write(
            src_small.join(format!("s_{i:02}.txt")),
            format!("small-{i}").as_bytes(),
        )
        .await
        .unwrap();
    }
    tokio::fs::create_dir_all(&src_mixed).await.unwrap();
    let big_a: Vec<u8> = (0..1_500_000usize)
        .map(|i| ((i as u32).wrapping_mul(17) & 0xFF) as u8)
        .collect();
    let big_b: Vec<u8> = (0..1_200_000usize)
        .map(|i| ((i as u32).wrapping_mul(23) & 0xFF) as u8)
        .collect();
    tokio::fs::write(src_mixed.join("big_a.bin"), &big_a)
        .await
        .unwrap();
    tokio::fs::write(src_mixed.join("big_b.bin"), &big_b)
        .await
        .unwrap();
    for i in 0..10usize {
        tokio::fs::write(
            src_mixed.join(format!("tiny_{i}.txt")),
            format!("tiny-{i}").as_bytes(),
        )
        .await
        .unwrap();
    }

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxP2Old").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxP3New").unwrap();
    let (port, srv_handle) = spawn_phase2_receiver_emulator(rx_id.clone(), dst_dir.clone()).await;
    let addr = format!("127.0.0.1:{port}");

    // 1. Small directory (with empty dir) against Phase 2 receiver: MUST auto-disable SmallBatchOffer!
    let out_small = send_directory_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_small),
        DirTransferOptions {
            transfer_id: Some("new2old-small".into()),
            enable_small_file_batching: true,
            max_workers: 4,
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(out_small.files_sent, 40);
    assert_eq!(out_small.batches_sent, 0);
    assert_eq!(out_small.peak_workers, 1);
    assert!(dst_dir.join("src_small/empty_dir").is_dir());
    assert_eq!(
        tokio::fs::read(dst_dir.join("src_small/s_39.txt"))
            .await
            .unwrap(),
        b"small-39"
    );

    // 2. Mixed directory (2 large + 10 small) with max_workers=4: MUST auto-disable DirWorker & SmallBatchOffer!
    let out_mixed = send_directory_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_mixed),
        DirTransferOptions {
            transfer_id: Some("new2old-mixed".into()),
            enable_small_file_batching: true,
            max_workers: 4,
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(out_mixed.files_sent, 12);
    assert_eq!(out_mixed.batches_sent, 0);
    assert_eq!(out_mixed.peak_workers, 1);
    assert_eq!(
        tokio::fs::read(dst_dir.join("src_mixed/big_a.bin"))
            .await
            .unwrap(),
        big_a
    );

    // 3. Interrupted mid-file drop recovery against Phase 2 receiver!
    let out_drop = send_directory_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_mixed),
        DirTransferOptions {
            transfer_id: Some("new2old-drop".into()),
            retry_policy: RetryPolicy {
                max_retries_per_file: 6,
                max_total_reconnects: 20,
                initial_backoff: Duration::from_millis(15),
                max_backoff: Duration::from_millis(80),
            },
            fault_inject_drop_after_bytes: Some(700_000),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(out_drop.files_sent, 12);
    assert!(out_drop.reconnects >= 3);
    assert!(out_drop.bytes_resumed >= 700_000);
    assert_eq!(
        tokio::fs::read(dst_dir.join("src_mixed/big_b.bin"))
            .await
            .unwrap(),
        big_b
    );

    srv_handle.abort();
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn old_to_new_compatibility_and_interrupted_recovery() {
    let dir = std::env::temp_dir().join(format!("sff-p3-old2new-{}", uuid::Uuid::new_v4()));
    let dst_dir = dir.join("dst");
    let rx_state = dir.join("rx_state");

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxP3New").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxP2Old").unwrap();
    let (evt_tx, mut evt_rx) = mpsc::channel(64);
    let drain = tokio::spawn(async move { while evt_rx.recv().await.is_some() {} });

    let srv = start_fast_server_with_state(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        0,
        dst_dir.clone(),
        rx_state,
        ConflictPolicy::Overwrite,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        test_limits(),
        evt_tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    // Phase 2 client struct (NO capabilities field — verifies serde ignores unknown fields cleanly!).
    #[derive(serde::Deserialize)]
    struct Phase2Ack {
        ok: bool,
        status: String,
        #[allow(dead_code)]
        next_expected_segment: u32,
    }

    let payload: Vec<u8> = (0..1_500_000usize)
        .map(|i| ((i as u32).wrapping_mul(31) & 0xFF) as u8)
        .collect();
    let b3 = blake3::hash(&payload).to_hex().to_string();

    // Attempt 1: old Phase 2 sender sends segment + half of big file, then disconnects.
    {
        let s = connect_sidecar_tls(&addr, &tx_id, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(s);
        let mut rd = BufReader::new(r);
        let init = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: "old2new-resume".into(),
            sender_alias: "OldTx".into(),
            estimated_total_bytes: 0,
            pin: None,
        })
        .unwrap();
        w.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let ack: Phase2Ack = read_line_json(&mut rd).await;
        assert!(ack.ok);
        assert_eq!(ack.status, "fresh");

        let seg = serde_json::to_string(&DirCommand::Segment {
            segment_index: 0,
            is_final: true,
            entries: vec![
                ManifestEntry {
                    rel_path: "legacy/empty".into(),
                    kind: ManifestEntryKind::Directory,
                    size: 0,
                    mtime_unix: None,
                },
                ManifestEntry {
                    rel_path: "legacy/big.bin".into(),
                    kind: ManifestEntryKind::File,
                    size: payload.len() as u64,
                    mtime_unix: None,
                },
            ],
        })
        .unwrap();
        w.write_all(format!("{seg}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let seg_ack: DirSegmentAck = read_line_json(&mut rd).await;
        assert!(seg_ack.ok);

        let fstart = serde_json::to_string(&DirCommand::FileStart {
            segment_index: 0,
            rel_path: "legacy/big.bin".into(),
            total_bytes: payload.len() as u64,
            blake3_expected: b3.clone(),
        })
        .unwrap();
        w.write_all(format!("{fstart}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let fack: DirFileStartAck = read_line_json(&mut rd).await;
        assert!(fack.ok);
        assert_eq!(fack.offset, 0);

        w.write_all(&payload[..500_000]).await.unwrap();
        w.flush().await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Attempt 2: old Phase 2 sender reconnects, resumes from exact offset 500,000, and finishes.
    {
        let s = connect_sidecar_tls(&addr, &tx_id, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(s);
        let mut rd = BufReader::new(r);
        let init = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: "old2new-resume".into(),
            sender_alias: "OldTx".into(),
            estimated_total_bytes: 0,
            pin: None,
        })
        .unwrap();
        w.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let ack: Phase2Ack = read_line_json(&mut rd).await;
        assert!(ack.ok);
        assert_eq!(ack.status, "resume");

        let fstart = serde_json::to_string(&DirCommand::FileStart {
            segment_index: 0,
            rel_path: "legacy/big.bin".into(),
            total_bytes: payload.len() as u64,
            blake3_expected: b3.clone(),
        })
        .unwrap();
        w.write_all(format!("{fstart}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let fack: DirFileStartAck = read_line_json(&mut rd).await;
        assert!(fack.ok);
        assert_eq!(fack.status, "resume");
        assert_eq!(fack.offset, 500_000);

        w.write_all(&payload[500_000..]).await.unwrap();
        w.flush().await.unwrap();
        let fin_f: DirFileFinalAck = read_line_json(&mut rd).await;
        assert!(fin_f.ok);
        assert_eq!(fin_f.status, "committed");

        let sc = serde_json::to_string(&DirCommand::SegmentComplete { segment_index: 0 }).unwrap();
        w.write_all(format!("{sc}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let sc_ack: FastAck = read_line_json(&mut rd).await;
        assert!(sc_ack.ok);

        let fin = serde_json::to_string(&DirCommand::Finish).unwrap();
        w.write_all(format!("{fin}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let fin_ack: FastAck = read_line_json(&mut rd).await;
        assert!(fin_ack.ok);
    }

    assert!(dst_dir.join("legacy/empty").is_dir());
    assert_eq!(
        tokio::fs::read(dst_dir.join("legacy/big.bin"))
            .await
            .unwrap(),
        payload
    );

    srv.stop().await;
    drain.abort();
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn sender_does_not_downgrade_on_manifest_or_security_rejection() {
    let dir = std::env::temp_dir().join(format!("sff-p3-nodown-{}", uuid::Uuid::new_v4()));
    let src_root = dir.join("src");
    tokio::fs::create_dir_all(&src_root).await.unwrap();
    tokio::fs::write(src_root.join("a.txt"), b"hello")
        .await
        .unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxNoDown").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxNoDown").unwrap();

    let listener = bind_sidecar_tcp(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), 0)
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = build_sidecar_tls_acceptor(&rx_id).unwrap();
    let file_starts_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fs_seen_c = file_starts_seen.clone();

    let srv_task = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let tls = accept_sidecar_tls_with_timeout(&acceptor, stream, Duration::from_secs(5))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(tls);
        let mut rd = BufReader::new(r);
        let mut line = String::new();
        let _ = rd.read_line(&mut line).await;
        // Advertise full Phase 3 capabilities!
        let ack = serde_json::to_string(&DirSessionAck {
            ok: true,
            status: "fresh".into(),
            next_expected_segment: 0,
            files_committed: 0,
            bytes_committed: 0,
            capabilities: DirCapabilities::phase3_full(),
        })
        .unwrap();
        w.write_all(format!("{ack}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();

        loop {
            line.clear();
            if rd.read_line(&mut line).await.unwrap_or(0) == 0 {
                break;
            }
            let val: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
            match val.get("cmd").and_then(|v| v.as_str()) {
                Some("segment") => {
                    w.write_all(b"{\"ok\":true,\"status\":\"ok\",\"directories_created\":1}\n")
                        .await
                        .unwrap();
                    w.flush().await.unwrap();
                }
                Some("small_batch_offer") => {
                    // Reject with manifest_invalid — sender MUST fail fatally, NEVER downgrade to file_start!
                    w.write_all(
                        b"{\"ok\":false,\"status\":\"manifest_invalid\",\"needed_indices\":[],\"skipped_count\":0}\n",
                    )
                    .await
                    .unwrap();
                    w.flush().await.unwrap();
                }
                Some("file_start") => {
                    fs_seen_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    break;
                }
                _ => break,
            }
        }
    });

    let err = send_directory_resumable(
        &tx_id,
        &format!("127.0.0.1:{port}"),
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            transfer_id: Some("no-downgrade".into()),
            enable_small_file_batching: true,
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("manifest_invalid"));
    assert_eq!(
        file_starts_seen.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "sender must never silently downgrade to FileStart after a rejection error"
    );

    srv_task.abort();
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[cfg(unix)]
#[tokio::test]
async fn ancestor_symlink_substitution_blocked_after_prior_writes_across_all_paths() {
    use std::os::unix::fs::symlink;

    let dir = std::env::temp_dir().join(format!("sff-p3-ancsym-{}", uuid::Uuid::new_v4()));
    let dst_dir = dir.join("dst");
    let outside_dir = dir.join("outside");
    let rx_state = dir.join("rx_state");
    tokio::fs::create_dir_all(&dst_dir).await.unwrap();
    tokio::fs::create_dir_all(outside_dir.join("b/c"))
        .await
        .unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxAncSym").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxAncSym").unwrap();
    let (evt_tx, mut evt_rx) = mpsc::channel(64);
    let drain = tokio::spawn(async move { while evt_rx.recv().await.is_some() {} });

    let srv = start_fast_server_with_state(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        0,
        dst_dir.clone(),
        rx_state,
        ConflictPolicy::Overwrite,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        test_limits(),
        evt_tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    // Helper: open an authenticated session, populate `a/b/c/first.txt`, then substitute ancestor `dst/a`
    // with a symlink `dst/a -> outside_dir` (where `outside_dir/b/c` is a real non-symlink dir!).
    let s1 = connect_sidecar_tls(&addr, &tx_id, Some(&rx_id.fingerprint))
        .await
        .unwrap();
    let (r1, mut w1) = tokio::io::split(s1);
    let mut rd1 = BufReader::new(r1);
    let init = serde_json::to_string(&FastHeader::DirSession {
        transfer_id: "anc-swap-1".into(),
        sender_alias: "Tx".into(),
        estimated_total_bytes: 0,
        pin: None,
    })
    .unwrap();
    w1.write_all(format!("{init}\n").as_bytes()).await.unwrap();
    w1.flush().await.unwrap();
    let ack: DirSessionAck = read_line_json(&mut rd1).await;
    assert!(ack.ok);
    assert!(ack.capabilities.small_batch);
    assert!(ack.capabilities.dir_worker);

    // 1. Legitimate initial segment + file creates `dst/a/b/c/first.txt`.
    let seg0 = serde_json::to_string(&DirCommand::Segment {
        segment_index: 0,
        is_final: false,
        entries: vec![ManifestEntry {
            rel_path: "a/b/c".into(),
            kind: ManifestEntryKind::Directory,
            size: 0,
            mtime_unix: None,
        }],
    })
    .unwrap();
    w1.write_all(format!("{seg0}\n").as_bytes()).await.unwrap();
    w1.flush().await.unwrap();
    let seg0_ack: DirSegmentAck = read_line_json(&mut rd1).await;
    assert!(seg0_ack.ok);

    let first_data = b"legit-first";
    let f1 = serde_json::to_string(&DirCommand::FileStart {
        segment_index: 0,
        rel_path: "a/b/c/first.txt".into(),
        total_bytes: first_data.len() as u64,
        blake3_expected: blake3::hash(first_data).to_hex().to_string(),
    })
    .unwrap();
    w1.write_all(format!("{f1}\n").as_bytes()).await.unwrap();
    w1.flush().await.unwrap();
    let f1_ack: DirFileStartAck = read_line_json(&mut rd1).await;
    assert!(f1_ack.ok);
    w1.write_all(first_data).await.unwrap();
    w1.flush().await.unwrap();
    let f1_fin: DirFileFinalAck = read_line_json(&mut rd1).await;
    assert!(f1_fin.ok);
    assert!(dst_dir.join("a/b/c/first.txt").is_file());

    let sc0 = serde_json::to_string(&DirCommand::SegmentComplete { segment_index: 0 }).unwrap();
    w1.write_all(format!("{sc0}\n").as_bytes()).await.unwrap();
    w1.flush().await.unwrap();
    let sc0_ack: FastAck = read_line_json(&mut rd1).await;
    assert!(sc0_ack.ok);

    // 2. Substitute ancestor `dst/a` -> `outside_dir` (leaf `b/c` is a real directory inside outside_dir!).
    tokio::fs::rename(dst_dir.join("a"), dst_dir.join("a_real"))
        .await
        .unwrap();
    symlink(&outside_dir, dst_dir.join("a")).unwrap();

    // 2A. Empty-directory manifest entry `a/b/c/empty_escape` MUST be rejected with `symlink_escape`!
    let seg1 = serde_json::to_string(&DirCommand::Segment {
        segment_index: 1,
        is_final: true,
        entries: vec![ManifestEntry {
            rel_path: "a/b/c/empty_escape".into(),
            kind: ManifestEntryKind::Directory,
            size: 0,
            mtime_unix: None,
        }],
    })
    .unwrap();
    w1.write_all(format!("{seg1}\n").as_bytes()).await.unwrap();
    w1.flush().await.unwrap();
    let seg1_ack: DirSegmentAck = read_line_json(&mut rd1).await;
    assert!(!seg1_ack.ok);
    assert_eq!(seg1_ack.status, "symlink_escape");
    assert!(!outside_dir.join("b/c/empty_escape").exists());
    drop(w1);
    drop(rd1);
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 2B. FileStart targeting `a/b/c/second.txt` on resumed session MUST be rejected with `symlink_escape`!
    {
        let s2 = connect_sidecar_tls(&addr, &tx_id, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r2, mut w2) = tokio::io::split(s2);
        let mut rd2 = BufReader::new(r2);
        w2.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w2.flush().await.unwrap();
        let ack2: DirSessionAck = read_line_json(&mut rd2).await;
        assert!(ack2.ok);

        let f2 = serde_json::to_string(&DirCommand::FileStart {
            segment_index: 1,
            rel_path: "a/b/c/second.txt".into(),
            total_bytes: 4,
            blake3_expected: blake3::hash(b"evil").to_hex().to_string(),
        })
        .unwrap();
        w2.write_all(format!("{f2}\n").as_bytes()).await.unwrap();
        w2.flush().await.unwrap();
        let f2_ack: DirFileStartAck = read_line_json(&mut rd2).await;
        assert!(!f2_ack.ok);
        assert_eq!(f2_ack.status, "symlink_escape");
        assert!(!outside_dir.join("b/c/second.txt").exists());
    }
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 2C. SmallBatchOffer targeting `a/b/c/batched.txt` MUST be rejected with `symlink_escape`!
    {
        let s3 = connect_sidecar_tls(&addr, &tx_id, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r3, mut w3) = tokio::io::split(s3);
        let mut rd3 = BufReader::new(r3);
        w3.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w3.flush().await.unwrap();
        let ack3: DirSessionAck = read_line_json(&mut rd3).await;
        assert!(ack3.ok);

        let offer = serde_json::to_string(&DirCommand::SmallBatchOffer {
            segment_index: 1,
            files: vec![SmallBatchFileOffer {
                rel_path: "a/b/c/batched.txt".into(),
                size: 4,
                blake3_expected: blake3::hash(b"evil").to_hex().to_string(),
            }],
        })
        .unwrap();
        w3.write_all(format!("{offer}\n").as_bytes()).await.unwrap();
        w3.flush().await.unwrap();
        let acc3: DirSmallBatchAccept = read_line_json(&mut rd3).await;
        assert!(!acc3.ok);
        assert_eq!(acc3.status, "symlink_escape");
        assert!(!outside_dir.join("b/c/batched.txt").exists());
    }

    // 2D. Direct SafeDirFd unit verification: open_subdir immediately rejects substituted ancestor!
    let root_fd = SafeDirFd::open_root(&dst_dir).unwrap();
    assert_eq!(
        root_fd
            .open_subdir(std::path::Path::new("a/b/c"), true)
            .unwrap_err(),
        "symlink_escape"
    );

    srv.stop().await;
    drain.abort();
    let _ = tokio::fs::remove_dir_all(&dir).await;
}
