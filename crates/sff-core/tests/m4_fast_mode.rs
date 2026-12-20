use sff_core::device_cert::DeviceIdentity;
use sff_core::fast_mode::{
    FastEvent, collect_entries, send_batch_fast, send_file_parallel, send_text_fast,
    start_fast_server,
};
use sff_core::integrity::ConflictPolicy;
use sff_core::sidecar_tls::SidecarAuthConfig;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

#[tokio::test]
async fn parallel_four_stream_transfer_matches_blake3() {
    let dir = std::env::temp_dir().join(format!("sff-m4-par-{}", uuid::Uuid::new_v4()));
    let src_dir = dir.join("src");
    let dst_dir = dir.join("dst");
    tokio::fs::create_dir_all(&src_dir).await.unwrap();

    // 4 MiB deterministic payload
    let mut payload = Vec::with_capacity(4 * 1024 * 1024);
    for i in 0..(4 * 1024 * 1024u32) {
        payload.push((i.wrapping_mul(17).wrapping_add(13) & 0xFF) as u8);
    }
    let src_file = src_dir.join("big.bin");
    tokio::fs::write(&src_file, &payload).await.unwrap();
    let expected = blake3::hash(&payload).to_hex().to_string();

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxFast").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxFast").unwrap();
    let (tx, mut rx) = mpsc::channel(16);
    let srv = start_fast_server(
        0,
        dst_dir.clone(),
        ConflictPolicy::Overwrite,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    let (bytes, streams) =
        send_file_parallel(&tx_id, &addr, Some(&rx_id.fingerprint), None, &src_file, 4)
            .await
            .unwrap();
    assert_eq!(bytes, payload.len() as u64);
    assert_eq!(streams, 4);

    let evt = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    match evt {
        FastEvent::FileSaved {
            path,
            bytes,
            blake3_hex,
            streams,
            ..
        } => {
            assert_eq!(bytes, payload.len() as u64);
            assert_eq!(streams, 4);
            assert_eq!(blake3_hex, expected);
            assert_eq!(tokio::fs::read(&path).await.unwrap(), payload);
        }
        other => panic!("expected FileSaved, got {other:?}"),
    }

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn batch_directory_transfer_preserves_nested_paths() {
    let dir = std::env::temp_dir().join(format!("sff-m4-batch-{}", uuid::Uuid::new_v4()));
    let folder = dir.join("pack");
    let nested = folder.join("sub/deep");
    let dst_dir = dir.join("dst");
    tokio::fs::create_dir_all(&nested).await.unwrap();
    tokio::fs::write(folder.join("a.txt"), b"alpha").await.unwrap();
    tokio::fs::write(folder.join("sub/b.txt"), b"beta").await.unwrap();
    tokio::fs::write(nested.join("c.bin"), b"gamma-delta").await.unwrap();

    let entries = collect_entries(&[folder]).unwrap();
    assert_eq!(entries.len(), 3);

    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxBatch").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxBatch").unwrap();
    let (tx, mut rx) = mpsc::channel(16);
    let srv = start_fast_server(
        0,
        dst_dir.clone(),
        ConflictPolicy::Overwrite,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    let (count, total) = send_batch_fast(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        None,
        "Tester",
        &entries,
    )
    .await
    .unwrap();
    assert_eq!(count, 3);
    assert_eq!(total, 5 + 4 + 11);

    let mut received = 0;
    while received < 3 {
        let evt = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        if matches!(evt, FastEvent::FileSaved { .. }) {
            received += 1;
        }
    }
    assert_eq!(
        tokio::fs::read(dst_dir.join("pack/a.txt")).await.unwrap(),
        b"alpha"
    );
    assert_eq!(
        tokio::fs::read(dst_dir.join("pack/sub/b.txt")).await.unwrap(),
        b"beta"
    );
    assert_eq!(
        tokio::fs::read(dst_dir.join("pack/sub/deep/c.bin"))
            .await
            .unwrap(),
        b"gamma-delta"
    );

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn instant_text_message_delivers_cleanly() {
    let dir = std::env::temp_dir().join(format!("sff-m4-txt-{}", uuid::Uuid::new_v4()));
    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("RxText").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("TxText").unwrap();
    let (tx, mut rx) = mpsc::channel(4);
    let srv = start_fast_server(
        0,
        dir.clone(),
        ConflictPolicy::AutoRename,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        tx,
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    send_text_fast(
        &tx_id,
        &addr,
        Some(&rx_id.fingerprint),
        None,
        "Phone",
        "hello from sff-v1",
    )
    .await
    .unwrap();
    let evt = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    match evt {
        FastEvent::Text { sender_alias, body } => {
            assert_eq!(sender_alias, "Phone");
            assert_eq!(body, "hello from sff-v1");
        }
        other => panic!("expected Text, got {other:?}"),
    }

    srv.stop().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
}
