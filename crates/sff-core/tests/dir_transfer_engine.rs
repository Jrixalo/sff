use sff_core::device_cert::DeviceIdentity;
use sff_core::dir_transfer::{
    ActivePartialFile, CHECKPOINT_SCHEMA_VERSION, CancellationToken, DirCommand, DirFileFinalAck,
    DirFileStartAck, DirSegmentAck, DirSessionAck, DirTransferOptions, DirTransferStore,
    ManifestEntry, ManifestEntryKind, ReceiverTransferCheckpoint, RetryPolicy, SymlinkPolicy,
    TransferLifecycleState, cancel_remote_directory_transfer, send_directory_resumable,
};
use sff_core::fast_mode::{FastAck, FastEvent, FastHeader, start_fast_server_with_state};
use sff_core::integrity::{ConflictPolicy, available_space_bytes};
use sff_core::peers::now_unix;
use sff_core::sidecar_tls::{
    DEFAULT_MANIFEST_SEGMENT_ENTRIES, ONE_TIB, SidecarAuthConfig, SidecarLimits,
    connect_sidecar_tls,
};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

fn test_limits() -> SidecarLimits {
    SidecarLimits {
        handshake_timeout: Duration::from_secs(5),
        header_read_timeout: Duration::from_secs(10),
        body_idle_timeout: Duration::from_secs(10),
        min_free_space_reserve_bytes: 0,
        ..SidecarLimits::default()
    }
}

fn fast_retry_policy() -> RetryPolicy {
    RetryPolicy {
        max_retries_per_file: 6,
        max_total_reconnects: 20,
        initial_backoff: Duration::from_millis(20),
        max_backoff: Duration::from_millis(100),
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
        .expect("timed out reading test response")
        .expect("read error");
    assert!(n > 0, "unexpected EOF waiting for JSON response");
    serde_json::from_str(line.trim()).expect("invalid JSON response")
}

#[tokio::test]
async fn preserves_nested_hierarchy_empty_dirs_zero_byte_files_and_skips_symlinks() {
    let dir = std::env::temp_dir().join(format!("sff-p2-hier-{}", uuid::Uuid::new_v4()));
    let src_root = dir.join("src/game_pack");
    let dst_dir = dir.join("dst");
    let rx_state = dir.join("rx_state");
    let tx_state = dir.join("tx_state");

    tokio::fs::create_dir_all(src_root.join("empty_top"))
        .await
        .unwrap();
    tokio::fs::create_dir_all(src_root.join("deep/a/b/empty_leaf"))
        .await
        .unwrap();
    tokio::fs::create_dir_all(src_root.join("assets/textures"))
        .await
        .unwrap();
    tokio::fs::write(src_root.join("manifest.txt"), b"root-file")
        .await
        .unwrap();
    tokio::fs::write(src_root.join("zero.bin"), b"")
        .await
        .unwrap();
    let bin_payload: Vec<u8> = (0..131_072u32)
        .map(|i| (i.wrapping_mul(29).wrapping_add(5) & 0xFF) as u8)
        .collect();
    tokio::fs::write(src_root.join("assets/textures/hero.dds"), &bin_payload)
        .await
        .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("/etc/passwd", src_root.join("assets/escape_link")).unwrap();
    }

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxHier").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxHier").unwrap();
    let (evt_tx, mut evt_rx) = mpsc::channel(32);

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
        test_limits(),
        evt_tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    let outcome = send_directory_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            state_dir: Some(tx_state),
            symlink_policy: SymlinkPolicy::Skip,
            retry_policy: fast_retry_policy(),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap();

    assert_eq!(outcome.files_sent, 3);
    assert_eq!(outcome.files_skipped, 0);
    assert_eq!(outcome.segments_sent, 1);
    assert!(outcome.directories_created >= 6);
    #[cfg(unix)]
    assert_eq!(outcome.symlinks_skipped, 1);

    assert!(dst_dir.join("game_pack/empty_top").is_dir());
    assert!(dst_dir.join("game_pack/deep/a/b/empty_leaf").is_dir());
    assert_eq!(
        tokio::fs::read(dst_dir.join("game_pack/manifest.txt"))
            .await
            .unwrap(),
        b"root-file"
    );
    assert_eq!(
        tokio::fs::read(dst_dir.join("game_pack/zero.bin"))
            .await
            .unwrap(),
        b""
    );
    assert_eq!(
        tokio::fs::read(dst_dir.join("game_pack/assets/textures/hero.dds"))
            .await
            .unwrap(),
        bin_payload
    );
    assert!(!dst_dir.join("game_pack/assets/escape_link").exists());

    // Confirm DirTransferCompleted event was emitted.
    let mut saw_completed = false;
    while let Ok(Some(evt)) = tokio::time::timeout(Duration::from_secs(2), evt_rx.recv()).await {
        if let FastEvent::DirTransferCompleted {
            transfer_id,
            files_committed,
            ..
        } = evt
        {
            assert_eq!(transfer_id, outcome.transfer_id);
            assert_eq!(files_committed, 3);
            saw_completed = true;
            break;
        }
    }
    assert!(saw_completed, "expected DirTransferCompleted event");

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn automatic_manifest_segmentation_beyond_10000_files() {
    let dir = std::env::temp_dir().join(format!("sff-p2-seg10k-{}", uuid::Uuid::new_v4()));
    let src_root = dir.join("src/many_files");
    let dst_dir = dir.join("dst");
    let rx_state = dir.join("rx_state");
    let tx_state = dir.join("tx_state");

    // Generate 10,250 synthetic files across 25 subdirectories (> DEFAULT_MANIFEST_SEGMENT_ENTRIES = 10,000).
    let subdirs = 25usize;
    let per_subdir = 410usize; // 25 * 410 = 10,250 files + 26 dirs = 10,276 entries -> 2 segments!
    let total_files = (subdirs * per_subdir) as u64;
    let src_clone = src_root.clone();
    tokio::task::spawn_blocking(move || {
        for d in 0..subdirs {
            let sub = src_clone.join(format!("b{d:02}"));
            std::fs::create_dir_all(&sub).unwrap();
            for f in 0..per_subdir {
                let content = format!("d{d:02}-f{f:03}");
                std::fs::write(sub.join(format!("item_{f:03}.txt")), content.as_bytes()).unwrap();
            }
        }
    })
    .await
    .unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("Rx10k").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("Tx10k").unwrap();
    // Large event buffer so 10,250 FileSaved events never stall the test receiver.
    let (evt_tx, mut evt_rx) = mpsc::channel(128);
    let drain = tokio::spawn(async move {
        let mut completed = false;
        while let Some(evt) = evt_rx.recv().await {
            if matches!(evt, FastEvent::DirTransferCompleted { .. }) {
                completed = true;
            }
        }
        completed
    });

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

    let outcome = send_directory_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            state_dir: Some(tx_state),
            segment_max_entries: DEFAULT_MANIFEST_SEGMENT_ENTRIES,
            retry_policy: fast_retry_policy(),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap();

    assert_eq!(outcome.files_sent, total_files);
    assert!(
        outcome.segments_sent >= 2,
        "expected automatic segmentation beyond 10,000 entries, got {} segment(s)",
        outcome.segments_sent
    );

    // Spot-check files from segment 0 (first dir) and segment 1 (last dir).
    assert_eq!(
        tokio::fs::read(dst_dir.join("many_files/b00/item_000.txt"))
            .await
            .unwrap(),
        b"d00-f000"
    );
    assert_eq!(
        tokio::fs::read(dst_dir.join("many_files/b24/item_409.txt"))
            .await
            .unwrap(),
        b"d24-f409"
    );

    srv.stop().await;
    assert!(drain.await.unwrap());
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn mid_file_drop_auto_reconnect_and_offset_resume() {
    let dir = std::env::temp_dir().join(format!("sff-p2-drop-{}", uuid::Uuid::new_v4()));
    let src_root = dir.join("src/resumable_dir");
    let dst_dir = dir.join("dst");
    let rx_state = dir.join("rx_state");
    let tx_state = dir.join("tx_state");

    tokio::fs::create_dir_all(&src_root).await.unwrap();
    let big_len = 3 * 1024 * 1024 + 123_456; // ~3.12 MiB
    let big_payload: Vec<u8> = (0..big_len)
        .map(|i| ((i as u32).wrapping_mul(41).wrapping_add(11) & 0xFF) as u8)
        .collect();
    tokio::fs::write(src_root.join("01_small.txt"), b"alpha-small")
        .await
        .unwrap();
    tokio::fs::write(src_root.join("02_large.pak"), &big_payload)
        .await
        .unwrap();
    tokio::fs::write(src_root.join("03_tail.txt"), b"omega-tail")
        .await
        .unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxDrop").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxDrop").unwrap();
    let (evt_tx, _evt_rx) = mpsc::channel(32);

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
        test_limits(),
        evt_tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    // Inject connection drops every 1 MiB to verify bounded auto-reconnect and offset resume.
    let outcome = send_directory_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            state_dir: Some(tx_state),
            retry_policy: fast_retry_policy(),
            fault_inject_drop_after_bytes: Some(1_048_576),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap();

    assert_eq!(outcome.files_sent, 3);
    assert!(
        outcome.reconnects >= 3,
        "expected >= 3 automatic reconnects, got {}",
        outcome.reconnects
    );
    assert!(
        outcome.bytes_resumed >= 2 * 1024 * 1024,
        "expected >= 2 MiB resumed from persisted .sff.part, got {}",
        outcome.bytes_resumed
    );
    assert_eq!(
        tokio::fs::read(dst_dir.join("resumable_dir/02_large.pak"))
            .await
            .unwrap(),
        big_payload
    );
    assert!(!dst_dir.join("resumable_dir/02_large.pak.sff.part").exists());

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn full_sender_and_receiver_restart_resumes_partial_and_skips_verified_files() {
    let dir = std::env::temp_dir().join(format!("sff-p2-restart-{}", uuid::Uuid::new_v4()));
    let src_root = dir.join("src/game_dir");
    let dst_dir = dir.join("dst");
    let rx_state = dir.join("rx_state");
    let tx_state = dir.join("tx_state");

    tokio::fs::create_dir_all(&src_root).await.unwrap();
    let f1_data = vec![0xA5u8; 256 * 1024]; // 256 KiB (completes before abort)
    let f2_data: Vec<u8> = (0..2_500_000usize)
        .map(|i| ((i as u32).wrapping_mul(19).wrapping_add(3) & 0xFF) as u8)
        .collect();
    let f3_data = b"final-file-after-restart".to_vec();

    tokio::fs::write(src_root.join("01_done.bin"), &f1_data)
        .await
        .unwrap();
    tokio::fs::write(src_root.join("02_partial.bin"), &f2_data)
        .await
        .unwrap();
    tokio::fs::write(src_root.join("03_after.bin"), &f3_data)
        .await
        .unwrap();

    // Persistent identities across restart.
    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxRestart").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxRestart").unwrap();

    // --- Run 1: abort sender after 1.25 MiB (f1 done, f2 ~1 MiB partial) ---
    let (evt_tx1, _evt_rx1) = mpsc::channel(32);
    let srv1 = start_fast_server_with_state(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        0,
        dst_dir.clone(),
        rx_state.clone(),
        ConflictPolicy::AutoRename,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        test_limits(),
        evt_tx1,
    )
    .await
    .unwrap();
    let addr1 = format!("127.0.0.1:{}", srv1.port);

    let abort_err = send_directory_resumable(
        &tx_id,
        &addr1,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            state_dir: Some(tx_state.clone()),
            retry_policy: fast_retry_policy(),
            fault_inject_abort_after_bytes: Some(1_250_000),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap_err();
    assert!(abort_err.to_string().contains("injected sender abort"));

    // Give server a brief moment to flush the EOF checkpoint, then fully stop server #1.
    tokio::time::sleep(Duration::from_millis(120)).await;
    srv1.stop().await;

    // Verify receiver persisted checkpoint & `.sff.part` survive full server shutdown.
    let rx_store = DirTransferStore::new(&rx_state);
    let saved_cps = rx_store.list_transfers();
    assert_eq!(saved_cps.len(), 1);
    assert_eq!(saved_cps[0].state, TransferLifecycleState::Active);
    assert_eq!(saved_cps[0].files_committed, 1);
    let active_part = saved_cps[0].active_file.as_ref().expect("active partial");
    assert_eq!(active_part.rel_path, "game_dir/02_partial.bin");
    assert!(active_part.bytes_received > 0);
    assert!(active_part.part_path.exists());
    let persisted_tid = saved_cps[0].transfer_id.clone();

    // --- Run 2: brand new receiver server on a NEW port + brand new sender call (no explicit transfer_id!) ---
    let (evt_tx2, _evt_rx2) = mpsc::channel(32);
    let srv2 = start_fast_server_with_state(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        0,
        dst_dir.clone(),
        rx_state.clone(),
        ConflictPolicy::AutoRename,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        test_limits(),
        evt_tx2,
    )
    .await
    .unwrap();
    let addr2 = format!("127.0.0.1:{}", srv2.port);

    let outcome = send_directory_resumable(
        &tx_id,
        &addr2,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            state_dir: Some(tx_state),
            retry_policy: fast_retry_policy(),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap();

    assert_eq!(outcome.transfer_id, persisted_tid);
    assert_eq!(outcome.files_skipped, 1, "01_done.bin must be skipped");
    assert_eq!(outcome.files_sent, 2, "only 02_partial and 03_after sent");
    assert!(
        outcome.bytes_resumed > 0,
        "02_partial.bin must resume from persisted offset"
    );
    assert_eq!(
        tokio::fs::read(dst_dir.join("game_dir/01_done.bin"))
            .await
            .unwrap(),
        f1_data
    );
    assert_eq!(
        tokio::fs::read(dst_dir.join("game_dir/02_partial.bin"))
            .await
            .unwrap(),
        f2_data
    );
    assert_eq!(
        tokio::fs::read(dst_dir.join("game_dir/03_after.bin"))
            .await
            .unwrap(),
        f3_data
    );
    // Ensure AutoRename did NOT create a duplicate copy of 01_done or 02_partial!
    assert!(!dst_dir.join("game_dir/01_done (1).bin").exists());
    assert!(!dst_dir.join("game_dir/02_partial (1).bin").exists());

    srv2.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn skip_identical_and_collision_handling() {
    let dir = std::env::temp_dir().join(format!("sff-p2-skip-{}", uuid::Uuid::new_v4()));
    let src_root = dir.join("src/bundle");
    let dst_dir = dir.join("dst");
    let rx_state = dir.join("rx_state");

    tokio::fs::create_dir_all(&src_root).await.unwrap();
    tokio::fs::write(src_root.join("same.txt"), b"unchanged-content")
        .await
        .unwrap();
    tokio::fs::write(src_root.join("changing.txt"), b"version-one")
        .await
        .unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxSkip").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxSkip").unwrap();
    let (evt_tx, _evt_rx) = mpsc::channel(16);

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

    let first = send_directory_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            transfer_id: Some("bundle-run-1".into()),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(first.files_sent, 2);
    assert_eq!(first.files_skipped, 0);

    // Modify one file and send under a brand new transfer_id: same.txt skips, changing.txt renames safely.
    tokio::fs::write(src_root.join("changing.txt"), b"version-two-modified")
        .await
        .unwrap();
    let second = send_directory_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            transfer_id: Some("bundle-run-2".into()),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(second.files_skipped, 1);
    assert_eq!(second.files_sent, 1);
    assert_eq!(
        tokio::fs::read(dst_dir.join("bundle/changing.txt"))
            .await
            .unwrap(),
        b"version-one"
    );
    assert_eq!(
        tokio::fs::read(dst_dir.join("bundle/changing (1).txt"))
            .await
            .unwrap(),
        b"version-two-modified"
    );

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn configurable_one_tib_file_limit_and_integer_overflow_protection() {
    let def = SidecarLimits::default();
    assert!(
        def.max_file_bytes >= ONE_TIB,
        "default max_file_bytes must support at least 1 TiB"
    );

    let dir = std::env::temp_dir().join(format!("sff-p2-1tib-{}", uuid::Uuid::new_v4()));
    let dst_dir = dir.join("dst");
    let rx_state = dir.join("rx_state");

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("Rx1TiB").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("Tx1TiB").unwrap();
    let (evt_tx, _evt_rx) = mpsc::channel(16);

    // 1. Default 1 TiB cap rejects 1 TiB + 1 byte manifest entry cleanly without allocating.
    let srv = start_fast_server_with_state(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        0,
        dst_dir.clone(),
        rx_state.clone(),
        ConflictPolicy::AutoRename,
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

    {
        let stream = connect_sidecar_tls(&addr, &tx_id, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut rd = BufReader::new(r);
        let init = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: "over-1tib".into(),
            sender_alias: "Tx".into(),
            estimated_total_bytes: 0,
            pin: None,
        })
        .unwrap();
        w.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let ack: DirSessionAck = read_line_json(&mut rd).await;
        assert!(ack.ok);

        let seg = serde_json::to_string(&DirCommand::Segment {
            segment_index: 0,
            is_final: true,
            entries: vec![ManifestEntry {
                rel_path: "huge/over.iso".into(),
                kind: ManifestEntryKind::File,
                size: ONE_TIB + 1,
                mtime_unix: None,
            }],
        })
        .unwrap();
        w.write_all(format!("{seg}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let seg_ack: DirSegmentAck = read_line_json(&mut rd).await;
        assert!(!seg_ack.ok);
        assert_eq!(seg_ack.status, "file_too_large");
    }
    srv.stop().await;

    // 2. Configurable >1 TiB limit (2 TiB) + integer overflow protection (two u64::MAX/2 + 10 entries).
    let (evt_tx2, _evt_rx2) = mpsc::channel(16);
    let mut custom_limits = test_limits();
    custom_limits.max_file_bytes = u64::MAX;
    custom_limits.max_transfer_bytes = u64::MAX;
    let srv2 = start_fast_server_with_state(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        0,
        dst_dir,
        rx_state,
        ConflictPolicy::AutoRename,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        custom_limits,
        evt_tx2,
    )
    .await
    .unwrap();
    let addr2 = format!("127.0.0.1:{}", srv2.port);

    {
        let stream = connect_sidecar_tls(&addr2, &tx_id, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut rd = BufReader::new(r);
        let init = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: "overflow-test".into(),
            sender_alias: "Tx".into(),
            estimated_total_bytes: 0,
            pin: None,
        })
        .unwrap();
        w.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let ack: DirSessionAck = read_line_json(&mut rd).await;
        assert!(ack.ok);

        let half_plus = (u64::MAX / 2) + 10;
        let seg = serde_json::to_string(&DirCommand::Segment {
            segment_index: 0,
            is_final: true,
            entries: vec![
                ManifestEntry {
                    rel_path: "ov/a.bin".into(),
                    kind: ManifestEntryKind::File,
                    size: half_plus,
                    mtime_unix: None,
                },
                ManifestEntry {
                    rel_path: "ov/b.bin".into(),
                    kind: ManifestEntryKind::File,
                    size: half_plus,
                    mtime_unix: None,
                },
            ],
        })
        .unwrap();
        w.write_all(format!("{seg}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let seg_ack: DirSegmentAck = read_line_json(&mut rd).await;
        assert!(!seg_ack.ok);
        assert_eq!(seg_ack.status, "transfer_too_large");
    }

    srv2.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn free_space_preflight_rejects_insufficient_destination_space() {
    let dir = std::env::temp_dir().join(format!("sff-p2-space-{}", uuid::Uuid::new_v4()));
    let src_root = dir.join("src/pack");
    let dst_dir = dir.join("dst");
    let rx_state = dir.join("rx_state");
    tokio::fs::create_dir_all(&src_root).await.unwrap();
    tokio::fs::write(src_root.join("payload.bin"), vec![0x77u8; 4096])
        .await
        .unwrap();

    // Real OS statvfs query works cleanly on existing temp directory.
    assert!(available_space_bytes(&dir).unwrap() > 0);

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxSpace").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxSpace").unwrap();
    let (evt_tx, _evt_rx) = mpsc::channel(16);

    let mut limits = test_limits();
    limits.min_free_space_reserve_bytes = 512;
    limits.free_space_override_bytes = Some(1024); // Only 1 KiB "available"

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

    let err = send_directory_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            retry_policy: fast_retry_policy(),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("insufficient_space"),
        "expected insufficient_space rejection, got: {err:#}"
    );
    assert!(!dst_dir.join("pack/payload.bin").exists());

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn security_blocks_traversal_symlink_escape_malformed_manifest_and_unauthorized_reuse() {
    let dir = std::env::temp_dir().join(format!("sff-p2-sec-{}", uuid::Uuid::new_v4()));
    let dst_dir = dir.join("dst");
    let outside_dir = dir.join("outside");
    let rx_state = dir.join("rx_state");
    tokio::fs::create_dir_all(&dst_dir).await.unwrap();
    tokio::fs::create_dir_all(&outside_dir).await.unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxSec").unwrap());
    let peer_a = DeviceIdentity::generate_ephemeral("PeerA").unwrap();
    let peer_b = DeviceIdentity::generate_ephemeral("PeerB").unwrap();
    let (evt_tx, _evt_rx) = mpsc::channel(16);

    let srv = start_fast_server_with_state(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        0,
        dst_dir.clone(),
        rx_state.clone(),
        ConflictPolicy::AutoRename,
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

    // 1. Peer A creates checkpoint "peer-a-checkpoint".
    {
        let stream = connect_sidecar_tls(&addr, &peer_a, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut rd = BufReader::new(r);
        let init = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: "peer-a-checkpoint".into(),
            sender_alias: "PeerA".into(),
            estimated_total_bytes: 0,
            pin: None,
        })
        .unwrap();
        w.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let ack: DirSessionAck = read_line_json(&mut rd).await;
        assert!(ack.ok);
        assert_eq!(ack.status, "fresh");
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 2. Peer B attempts unauthorized checkpoint reuse (resume AND remote cancel) -> rejected!
    {
        let stream = connect_sidecar_tls(&addr, &peer_b, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut rd = BufReader::new(r);
        let init = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: "peer-a-checkpoint".into(),
            sender_alias: "PeerB".into(),
            estimated_total_bytes: 0,
            pin: None,
        })
        .unwrap();
        w.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let ack: DirSessionAck = read_line_json(&mut rd).await;
        assert!(!ack.ok);
        assert_eq!(ack.status, "unauthorized");
    }
    let cancel_err = cancel_remote_directory_transfer(
        &peer_b,
        &addr,
        Some(&rx_id.fingerprint),
        None,
        "peer-a-checkpoint",
        true,
    )
    .await
    .unwrap_err();
    assert!(cancel_err.to_string().contains("unauthorized"));

    // 3. Invalid transfer_id (path traversal in transfer_id) -> rejected!
    {
        let stream = connect_sidecar_tls(&addr, &peer_a, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut rd = BufReader::new(r);
        let init = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: "../../etc/evil".into(),
            sender_alias: "PeerA".into(),
            estimated_total_bytes: 0,
            pin: None,
        })
        .unwrap();
        w.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let ack: DirSessionAck = read_line_json(&mut rd).await;
        assert!(!ack.ok);
        assert_eq!(ack.status, "invalid_transfer_id");
    }

    // 4. Path traversal, duplicate paths, non-zero dir size, out-of-order segments -> all rejected!
    for (tid, cmd, expected_code) in [
        (
            "bad-traversal",
            DirCommand::Segment {
                segment_index: 0,
                is_final: true,
                entries: vec![ManifestEntry {
                    rel_path: "ok/../../escape.txt".into(),
                    kind: ManifestEntryKind::File,
                    size: 4,
                    mtime_unix: None,
                }],
            },
            "path_traversal",
        ),
        (
            "bad-dup",
            DirCommand::Segment {
                segment_index: 0,
                is_final: true,
                entries: vec![
                    ManifestEntry {
                        rel_path: "dup/a.txt".into(),
                        kind: ManifestEntryKind::File,
                        size: 4,
                        mtime_unix: None,
                    },
                    ManifestEntry {
                        rel_path: "dup/a.txt".into(),
                        kind: ManifestEntryKind::File,
                        size: 4,
                        mtime_unix: None,
                    },
                ],
            },
            "manifest_invalid",
        ),
        (
            "bad-dir-size",
            DirCommand::Segment {
                segment_index: 0,
                is_final: true,
                entries: vec![ManifestEntry {
                    rel_path: "bad_dir".into(),
                    kind: ManifestEntryKind::Directory,
                    size: 99,
                    mtime_unix: None,
                }],
            },
            "manifest_invalid",
        ),
        (
            "bad-order",
            DirCommand::Segment {
                segment_index: 5,
                is_final: true,
                entries: vec![],
            },
            "segment_out_of_order",
        ),
    ] {
        let stream = connect_sidecar_tls(&addr, &peer_a, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut rd = BufReader::new(r);
        let init = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: tid.into(),
            sender_alias: "PeerA".into(),
            estimated_total_bytes: 0,
            pin: None,
        })
        .unwrap();
        w.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let ack: DirSessionAck = read_line_json(&mut rd).await;
        assert!(ack.ok);

        let line = serde_json::to_string(&cmd).unwrap();
        w.write_all(format!("{line}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let seg_ack: DirSegmentAck = read_line_json(&mut rd).await;
        assert!(!seg_ack.ok);
        assert_eq!(seg_ack.status, expected_code, "case {tid}");
    }

    // 5. Symlink escape on receiver destination -> rejected without touching outside_dir!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside_dir, dst_dir.join("escape_sub")).unwrap();

        let stream = connect_sidecar_tls(&addr, &peer_a, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut rd = BufReader::new(r);
        let init = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: "symlink-escape-test".into(),
            sender_alias: "PeerA".into(),
            estimated_total_bytes: 0,
            pin: None,
        })
        .unwrap();
        w.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let ack: DirSessionAck = read_line_json(&mut rd).await;
        assert!(ack.ok);

        let file_cmd = serde_json::to_string(&DirCommand::FileStart {
            segment_index: 0,
            rel_path: "escape_sub/pwn.txt".into(),
            total_bytes: 4,
            blake3_expected: blake3::hash(b"evil").to_hex().to_string(),
        })
        .unwrap();
        w.write_all(format!("{file_cmd}\n").as_bytes())
            .await
            .unwrap();
        w.flush().await.unwrap();
        let file_ack: DirFileStartAck = read_line_json(&mut rd).await;
        assert!(!file_ack.ok);
        assert_eq!(file_ack.status, "symlink_escape");
        assert!(!outside_dir.join("pwn.txt").exists());
    }

    // 6. Corrupt checkpoint JSON -> cleanly rejected with checkpoint_corrupt.
    let corrupt_dir = rx_state.join("dir-transfers/corrupt-cp");
    tokio::fs::create_dir_all(&corrupt_dir).await.unwrap();
    tokio::fs::write(corrupt_dir.join("meta.json"), b"{not valid json")
        .await
        .unwrap();
    {
        let stream = connect_sidecar_tls(&addr, &peer_a, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut rd = BufReader::new(r);
        let init = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: "corrupt-cp".into(),
            sender_alias: "PeerA".into(),
            estimated_total_bytes: 0,
            pin: None,
        })
        .unwrap();
        w.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let ack: DirSessionAck = read_line_json(&mut rd).await;
        assert!(!ack.ok);
        assert_eq!(ack.status, "checkpoint_corrupt");
    }

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn cancellation_expiration_cleanup_and_corrupt_body_rejection() {
    let dir = std::env::temp_dir().join(format!("sff-p2-life-{}", uuid::Uuid::new_v4()));
    let src_root = dir.join("src/pack");
    let dst_dir = dir.join("dst");
    let rx_state = dir.join("rx_state");
    tokio::fs::create_dir_all(&src_root).await.unwrap();
    tokio::fs::create_dir_all(&dst_dir).await.unwrap();
    let payload = vec![0x33u8; 512 * 1024];
    tokio::fs::write(src_root.join("big.bin"), &payload)
        .await
        .unwrap();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxLife").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxLife").unwrap();
    let (evt_tx, _evt_rx) = mpsc::channel(16);

    let srv = start_fast_server_with_state(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        0,
        dst_dir.clone(),
        rx_state.clone(),
        ConflictPolicy::AutoRename,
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

    // 1. Pre-cancelled sender token aborts immediately without transferring.
    let cancel = CancellationToken::new();
    cancel.cancel();
    let cancel_err = send_directory_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            transfer_id: Some("pre-cancelled".into()),
            cancel,
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap_err();
    assert!(cancel_err.to_string().contains("cancelled"));

    // 2. Abort mid-file, then cancel remotely with delete_partials=true -> .sff.part deleted & resume blocked.
    let _ = send_directory_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            transfer_id: Some("to-cancel".into()),
            fault_inject_abort_after_bytes: Some(64 * 1024),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap_err();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(dst_dir.join("pack/big.bin.sff.part").exists());

    cancel_remote_directory_transfer(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        None,
        "to-cancel",
        true,
    )
    .await
    .unwrap();
    assert!(!dst_dir.join("pack/big.bin.sff.part").exists());

    let resume_cancelled_err = send_directory_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            transfer_id: Some("to-cancel".into()),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap_err();
    assert!(
        resume_cancelled_err
            .to_string()
            .contains("transfer_cancelled")
    );

    // 3. Expired checkpoint rejects resume and removes stale .sff.part; clean() removes it.
    let rx_store = DirTransferStore::new(&rx_state);
    let canon_dst = tokio::fs::canonicalize(&dst_dir).await.unwrap();
    let stale_part = canon_dst.join("expired.bin.sff.part");
    tokio::fs::write(&stale_part, b"stale").await.unwrap();
    rx_store
        .save_meta_sync(&ReceiverTransferCheckpoint {
            version: CHECKPOINT_SCHEMA_VERSION,
            transfer_id: "expired-tx".into(),
            peer_fingerprint: tx_id.fingerprint.clone(),
            sender_alias: "TxLife".into(),
            save_root: canon_dst.clone(),
            conflict_policy: ConflictPolicy::AutoRename,
            state: TransferLifecycleState::Active,
            created_unix: now_unix().saturating_sub(3600),
            updated_unix: now_unix().saturating_sub(3600),
            expires_unix: now_unix().saturating_sub(60),
            estimated_total_bytes: 0,
            bytes_committed: 0,
            files_committed: 0,
            files_skipped: 0,
            directories_created: 0,
            entries_accepted: 0,
            next_expected_segment: 0,
            highest_segment_received: None,
            final_segment_received: false,
            active_file: Some(ActivePartialFile {
                rel_path: "expired.bin".into(),
                segment_index: 0,
                total_bytes: 100,
                blake3_expected: blake3::hash(b"x").to_hex().to_string(),
                part_path: stale_part.clone(),
                final_path: canon_dst.join("expired.bin"),
                bytes_received: 5,
            }),
            active_files: Vec::new(),
        })
        .unwrap();

    let exp_err = send_directory_resumable(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&src_root),
        DirTransferOptions {
            transfer_id: Some("expired-tx".into()),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap_err();
    assert!(exp_err.to_string().contains("transfer_expired"));
    assert!(!stale_part.exists());
    assert!(rx_store.clean(false, true) >= 1);

    // 4. Corrupt body rejected by mandatory final BLAKE3 verification before commit.
    {
        let stream = connect_sidecar_tls(&addr, &tx_id, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut rd = BufReader::new(r);
        let init = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: "corrupt-body".into(),
            sender_alias: "TxLife".into(),
            estimated_total_bytes: 0,
            pin: None,
        })
        .unwrap();
        w.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let ack: DirSessionAck = read_line_json(&mut rd).await;
        assert!(ack.ok);

        let fstart = serde_json::to_string(&DirCommand::FileStart {
            segment_index: 0,
            rel_path: "check/corrupt.txt".into(),
            total_bytes: 8,
            blake3_expected: blake3::hash(b"gooddata").to_hex().to_string(),
        })
        .unwrap();
        w.write_all(format!("{fstart}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let sack: DirFileStartAck = read_line_json(&mut rd).await;
        assert!(sack.ok);
        assert_eq!(sack.status, "fresh");

        // Write corrupt bytes instead of "gooddata".
        w.write_all(b"baddata!").await.unwrap();
        w.flush().await.unwrap();
        let fack: DirFileFinalAck = read_line_json(&mut rd).await;
        assert!(!fack.ok);
        assert_eq!(fack.status, "blake3_mismatch");
        assert!(!dst_dir.join("check/corrupt.txt").exists());
        assert!(!dst_dir.join("check/corrupt.txt.sff.part").exists());
    }

    // Keep FastAck import exercised via inline Cancel command test too.
    {
        let stream = connect_sidecar_tls(&addr, &tx_id, Some(&rx_id.fingerprint))
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut rd = BufReader::new(r);
        let init = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: "inline-cancel".into(),
            sender_alias: "TxLife".into(),
            estimated_total_bytes: 0,
            pin: None,
        })
        .unwrap();
        w.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let ack: DirSessionAck = read_line_json(&mut rd).await;
        assert!(ack.ok);

        let cmd = serde_json::to_string(&DirCommand::Cancel {
            delete_partials: true,
        })
        .unwrap();
        w.write_all(format!("{cmd}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
        let cack: FastAck = read_line_json(&mut rd).await;
        assert!(cack.ok);
        assert_eq!(cack.status, "cancelled");
    }

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[test]
fn canonical_root_collision_in_walker_produces_unique_roots() {
    let dir = std::env::temp_dir().join(format!("sff-p2-roots-{}", uuid::Uuid::new_v4()));
    let a = dir.join("a/data");
    let b = dir.join("b/data");
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    std::fs::write(a.join("x.txt"), b"1").unwrap();
    std::fs::write(b.join("y.txt"), b"2").unwrap();

    let mut walker = sff_core::dir_transfer::StreamingManifestWalker::new(
        &[PathBuf::from(&a), PathBuf::from(&b)],
        SymlinkPolicy::Skip,
    )
    .unwrap();
    let seg = walker
        .next_segment(100, sff_core::dir_transfer::MAX_MANIFEST_SEGMENT_BYTES)
        .unwrap()
        .unwrap();
    let rels: Vec<_> = seg
        .items
        .iter()
        .map(|i| i.entry.rel_path.as_str())
        .collect();
    assert!(rels.contains(&"data/x.txt"));
    assert!(rels.contains(&"data (1)/y.txt"));

    let _ = std::fs::remove_dir_all(&dir);
}
