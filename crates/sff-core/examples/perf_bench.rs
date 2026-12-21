//! Reproducible Phase 3 performance benchmark across SFF's transfer engines:
//! 1. Streaming file hashing (BLAKE3 & SHA-256)
//! 2. Standard LocalSend Protocol v2.2 (single large file + multi small files)
//! 3. `sff-v1` parallel transfer (1-stream & multi-stream large file)
//! 4. Persistent streaming directory transfer engine:
//!    - Large-file directory (4 x 64 MiB = 256 MiB)
//!    - Small-file directory (2,000 x 8 KiB = 16 MiB)
//!    - Mixed game-like directory (2 x 64 MiB + 1,000 x 16 KiB = ~144 MiB)
//!    - Segmented directory (>10,000 files: 10,250 x 1 KiB)
//!
//! Run in release mode:
//!   cargo run --release --locked -p sff-core --example perf_bench

use sff_core::device_cert::DeviceIdentity;
use sff_core::dir_transfer::{DirTransferOptions, send_directory_resumable};
use sff_core::fast_mode::{send_file_parallel, start_fast_server_with_state};
use sff_core::integrity::{ConflictPolicy, hash_file_blake3, hash_file_sha256};
use sff_core::localsend::model::discovery::ProtocolType;
use sff_core::protocol::{ReceiveServerOptions, SendOptions, send_files_v2, start_receive_server};
use sff_core::sidecar_tls::{SidecarAuthConfig, SidecarLimits};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

fn make_deterministic_chunk(len: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut x = seed as u32 + 1;
    for b in &mut out {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        *b = (x >> 24) as u8;
    }
    out
}

fn write_sized_file(path: &Path, total_bytes: usize, seed: u8) {
    use std::io::Write;
    let block = make_deterministic_chunk(1024 * 1024, seed);
    let mut f = std::fs::File::create(path).unwrap();
    let mut rem = total_bytes;
    while rem > 0 {
        let n = rem.min(block.len());
        f.write_all(&block[..n]).unwrap();
        rem -= n;
    }
}

fn mib_s(bytes: u64, d: Duration) -> f64 {
    let secs = d.as_secs_f64().max(1e-9);
    (bytes as f64 / (1024.0 * 1024.0)) / secs
}

fn read_rss_mib() -> f64 {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:")
                && let Some(kb_str) = rest.split_whitespace().next()
                && let Ok(kb) = kb_str.parse::<f64>()
            {
                return kb / 1024.0;
            }
        }
    }
    0.0
}

#[tokio::main]
async fn main() {
    let root = std::env::temp_dir().join(format!("sff-perf-bench-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    let rx_id = Arc::new(DeviceIdentity::generate_ephemeral("BenchRx").unwrap());
    let tx_id = DeviceIdentity::generate_ephemeral("BenchTx").unwrap();

    println!("=== SFF Phase 3 Performance Benchmark (loopback mTLS, release) ===");

    // 1. Hashing benchmark (256 MiB file)
    let hash_file = root.join("hash_256m.bin");
    let hash_size = 256 * 1024 * 1024usize;
    write_sized_file(&hash_file, hash_size, 1);

    let t0 = Instant::now();
    let b3 = hash_file_blake3(&hash_file).await.unwrap();
    let b3_dt = t0.elapsed();
    println!(
        "[hash] blake3 256 MiB: {:.3} s | {:.1} MiB/s (digest {}..)",
        b3_dt.as_secs_f64(),
        mib_s(b3.bytes, b3_dt),
        &b3.blake3_hex[..12]
    );

    let t0 = Instant::now();
    let sha = hash_file_sha256(&hash_file).await.unwrap();
    let sha_dt = t0.elapsed();
    println!(
        "[hash] sha256 256 MiB: {:.3} s | {:.1} MiB/s (digest {}..)",
        sha_dt.as_secs_f64(),
        mib_s(hash_size as u64, sha_dt),
        &sha[..12]
    );

    // 2. Standard Protocol v2.2 benchmark (128 MiB single file + 200 x 16 KiB small files)
    let v2_big = root.join("v2_128m.bin");
    let v2_big_bytes = 128 * 1024 * 1024usize;
    write_sized_file(&v2_big, v2_big_bytes, 2);

    let v2_dst = root.join("v2_dst");
    let (v2_tx, mut v2_rx) = mpsc::channel(256);
    let v2_drain = tokio::spawn(async move { while v2_rx.recv().await.is_some() {} });
    let v2_srv = start_receive_server(
        rx_id.clone(),
        ReceiveServerOptions {
            port: 0,
            protocol: ProtocolType::Https,
            pin_interface: None,
            save_dir: v2_dst.clone(),
            pin: None,
            enable_multicast: false,
            auto_accept: true,
            conflict_policy: ConflictPolicy::Overwrite,
        },
        None,
        Some(v2_tx),
    )
    .await
    .unwrap();

    let t0 = Instant::now();
    let v2_out = send_files_v2(
        &tx_id,
        SendOptions {
            ip: "127.0.0.1".into(),
            port: v2_srv.port,
            protocol: ProtocolType::Https,
            http_fallback: false,
            expected_fingerprint: Some(rx_id.fingerprint.clone()),
            pin: None,
            local_port: 53317,
            interface: None,
        },
        std::slice::from_ref(&v2_big),
        |_, _, _, _| {},
    )
    .await
    .unwrap();
    let v2_dt = t0.elapsed();
    println!(
        "[v2.2] 128 MiB single: {:.3} s | upload {:.1} MiB/s | e2e {:.1} MiB/s",
        v2_dt.as_secs_f64(),
        v2_out.average_bps / (1024.0 * 1024.0),
        mib_s(v2_out.total_bytes, v2_dt)
    );

    let v2_small_dir = root.join("v2_small");
    std::fs::create_dir_all(&v2_small_dir).unwrap();
    let small_16k = make_deterministic_chunk(16 * 1024, 3);
    let mut v2_small_paths: Vec<PathBuf> = Vec::with_capacity(200);
    for i in 0..200 {
        let p = v2_small_dir.join(format!("s_{i:04}.bin"));
        std::fs::write(&p, &small_16k).unwrap();
        v2_small_paths.push(p);
    }
    let t0 = Instant::now();
    let v2_s_out = send_files_v2(
        &tx_id,
        SendOptions {
            ip: "127.0.0.1".into(),
            port: v2_srv.port,
            protocol: ProtocolType::Https,
            http_fallback: false,
            expected_fingerprint: Some(rx_id.fingerprint.clone()),
            pin: None,
            local_port: 53317,
            interface: None,
        },
        &v2_small_paths,
        |_, _, _, _| {},
    )
    .await
    .unwrap();
    let v2_s_dt = t0.elapsed();
    println!(
        "[v2.2] 200x16 KiB small: {:.3} s | {:.0} files/s | e2e {:.1} MiB/s",
        v2_s_dt.as_secs_f64(),
        v2_s_out.files_sent as f64 / v2_s_dt.as_secs_f64().max(1e-9),
        mib_s(v2_s_out.total_bytes, v2_s_dt)
    );
    v2_srv.stop().await;
    v2_drain.abort();

    // Start fast/dir server for workloads 3 and 4
    let fast_dst = root.join("fast_dst");
    let fast_state = root.join("fast_state");
    let (evt_tx, mut evt_rx) = mpsc::channel(512);
    let evt_drain = tokio::spawn(async move { while evt_rx.recv().await.is_some() {} });
    let fast_srv = start_fast_server_with_state(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        0,
        fast_dst.clone(),
        fast_state,
        ConflictPolicy::Overwrite,
        SidecarAuthConfig {
            identity: rx_id.clone(),
            pin: None,
            auto_accept: true,
            peer_store: None,
        },
        SidecarLimits {
            min_free_space_reserve_bytes: 0,
            ..SidecarLimits::default()
        },
        evt_tx,
    )
    .await
    .unwrap();
    let fast_addr = format!("127.0.0.1:{}", fast_srv.port);

    // 3. Parallel sff-v1 benchmark (256 MiB file: 1 stream vs 4 streams)
    for streams in [1usize, 4usize] {
        let t0 = Instant::now();
        let (bytes, used) = send_file_parallel(
            &tx_id,
            &fast_addr,
            Some(&rx_id.fingerprint),
            None,
            &hash_file,
            streams,
        )
        .await
        .unwrap();
        let dt = t0.elapsed();
        println!(
            "[parallel {used}x] 256 MiB single: {:.3} s | e2e {:.1} MiB/s",
            dt.as_secs_f64(),
            mib_s(bytes, dt)
        );
    }

    // 4A. Persistent dir engine — Large-file directory (4 x 64 MiB = 256 MiB)
    let dir_large = root.join("src_large");
    std::fs::create_dir_all(&dir_large).unwrap();
    for i in 0..4u8 {
        write_sized_file(
            &dir_large.join(format!("pak_{i}.bin")),
            64 * 1024 * 1024,
            10 + i,
        );
    }
    let t0 = Instant::now();
    let out = send_directory_resumable(
        &tx_id,
        &fast_addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&dir_large),
        DirTransferOptions {
            transfer_id: Some("bench-large".into()),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap();
    let dt = t0.elapsed();
    println!(
        "[dir-large] 4x64 MiB (256 MiB): {:.3} s | upload {:.1} MiB/s | e2e {:.1} MiB/s",
        dt.as_secs_f64(),
        out.upload_bps / (1024.0 * 1024.0),
        mib_s(out.bytes_transferred, dt)
    );

    // 4B. Persistent dir engine — Small-file directory (2,000 x 8 KiB = 16 MiB)
    let dir_small = root.join("src_small");
    let small_8k = make_deterministic_chunk(8 * 1024, 21);
    for d in 0..20 {
        let sub = dir_small.join(format!("sub_{d:02}"));
        std::fs::create_dir_all(&sub).unwrap();
        for f in 0..100 {
            std::fs::write(sub.join(format!("f_{f:03}.dat")), &small_8k).unwrap();
        }
    }
    let t0 = Instant::now();
    let out = send_directory_resumable(
        &tx_id,
        &fast_addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&dir_small),
        DirTransferOptions {
            transfer_id: Some("bench-small".into()),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap();
    let dt = t0.elapsed();
    println!(
        "[dir-small] 2,000x8 KiB (16 MiB): {:.3} s | {:.0} files/s | e2e {:.1} MiB/s",
        dt.as_secs_f64(),
        out.files_sent as f64 / dt.as_secs_f64().max(1e-9),
        mib_s(out.bytes_transferred, dt)
    );

    // 4C. Persistent dir engine — Mixed game-like directory (2 x 64 MiB + 1,000 x 16 KiB)
    let dir_mixed = root.join("src_mixed");
    std::fs::create_dir_all(dir_mixed.join("paks")).unwrap();
    write_sized_file(&dir_mixed.join("paks/world0.pak"), 64 * 1024 * 1024, 31);
    write_sized_file(&dir_mixed.join("paks/world1.pak"), 64 * 1024 * 1024, 32);
    for d in 0..10 {
        let sub = dir_mixed.join(format!("assets/g_{d:02}"));
        std::fs::create_dir_all(&sub).unwrap();
        for f in 0..100 {
            std::fs::write(sub.join(format!("tex_{f:03}.dds")), &small_16k).unwrap();
        }
    }
    let t0 = Instant::now();
    let out = send_directory_resumable(
        &tx_id,
        &fast_addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&dir_mixed),
        DirTransferOptions {
            transfer_id: Some("bench-mixed".into()),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap();
    let dt = t0.elapsed();
    println!(
        "[dir-mixed] 2x64M + 1000x16K (~144 MiB): {:.3} s | {:.0} files/s | e2e {:.1} MiB/s",
        dt.as_secs_f64(),
        out.files_sent as f64 / dt.as_secs_f64().max(1e-9),
        mib_s(out.bytes_transferred, dt)
    );

    // 4D. Persistent dir engine — Segmented >10,000 files (10,250 x 1 KiB)
    let dir_10k = root.join("src_10k");
    let small_1k = make_deterministic_chunk(1024, 41);
    for d in 0..25 {
        let sub = dir_10k.join(format!("b_{d:02}"));
        std::fs::create_dir_all(&sub).unwrap();
        for f in 0..410 {
            std::fs::write(sub.join(format!("item_{f:03}.bin")), &small_1k).unwrap();
        }
    }
    let t0 = Instant::now();
    let out = send_directory_resumable(
        &tx_id,
        &fast_addr,
        Some(&rx_id.fingerprint),
        std::slice::from_ref(&dir_10k),
        DirTransferOptions {
            transfer_id: Some("bench-10k".into()),
            ..DirTransferOptions::default()
        },
        |_| {},
    )
    .await
    .unwrap();
    let dt = t0.elapsed();
    println!(
        "[dir-10k] 10,250x1 KiB ({} segs): {:.3} s | {:.0} files/s | e2e {:.1} MiB/s",
        out.segments_sent,
        dt.as_secs_f64(),
        out.files_sent as f64 / dt.as_secs_f64().max(1e-9),
        mib_s(out.bytes_transferred, dt)
    );

    println!("[memory] Peak RSS (VmHWM): {:.1} MiB", read_rss_mib());

    fast_srv.stop().await;
    evt_drain.abort();
    let _ = std::fs::remove_dir_all(&root);
}
