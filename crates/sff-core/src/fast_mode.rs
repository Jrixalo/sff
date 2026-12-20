//! `sff-v1` optional fast transport mode for SFF-to-SFF transfers.
//!
//! Keeps upstream LocalSend Protocol v2.2 untouched while adding:
//! - Parallel chunked TCP streams for large files (default 4 streams)
//! - Batched recursive folder transfer with safe relative paths
//! - Instant UTF-8 text / clipboard messages

use crate::integrity::{ConflictPolicy, DestinationDecision, finalize_part, hash_file_blake3, part_path_for, resolve_destination};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::SeekFrom;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc, oneshot};

pub const DEFAULT_FAST_PORT: u16 = 53319;
pub const DEFAULT_STREAMS: usize = 4;
const BUF_SIZE: usize = 512 * 1024;
const PARALLEL_THRESHOLD_BYTES: u64 = 1024 * 1024; // 1 MiB

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FastHeader {
    Text {
        sender_alias: String,
        body: String,
    },
    ParallelInit {
        session_id: String,
        file_name: String,
        total_bytes: u64,
        blake3_expected: String,
    },
    ParallelChunk {
        session_id: String,
        offset: u64,
        len: u64,
    },
    Batch {
        sender_alias: String,
        file_count: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchFileEntry {
    /// Sanitized slash-separated relative path (no leading `/`, no `..`).
    pub rel_path: String,
    pub size: u64,
    pub blake3_expected: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FastAck {
    pub ok: bool,
    pub status: String,
}

#[derive(Debug, Clone)]
pub enum FastEvent {
    Text {
        sender_alias: String,
        body: String,
    },
    FileSaved {
        rel_path: String,
        path: PathBuf,
        bytes: u64,
        blake3_hex: String,
        streams: usize,
    },
}

struct ParallelSession {
    part_path: PathBuf,
    final_path: PathBuf,
    total_bytes: u64,
    blake3_expected: String,
    received_bytes: u64,
    streams_seen: usize,
}

/// Sanitize a relative path received from a peer, rejecting traversal (`..`) and root prefixes.
pub fn sanitize_rel_path(raw: &str) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_string_lossy();
                let safe = localsend::util::filename::sanitize(
                    &s,
                    localsend::util::filename::Rules::Windows,
                );
                clean.push(safe);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                anyhow::bail!("unsafe relative path rejected: {raw:?}");
            }
        }
    }
    if clean.as_os_str().is_empty() {
        anyhow::bail!("empty relative path");
    }
    Ok(clean)
}

/// Recursively collect `(absolute_path, relative_path_string)` entries for files or directories.
pub fn collect_entries(inputs: &[PathBuf]) -> Result<Vec<(PathBuf, String)>> {
    let mut out = Vec::new();
    for input in inputs {
        let meta = std::fs::metadata(input)
            .with_context(|| format!("failed to stat {}", input.display()))?;
        if meta.is_file() {
            let name = input
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .context("file has no name")?;
            out.push((input.clone(), name));
        } else if meta.is_dir() {
            let root_name = input
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "folder".to_string());
            walk_dir(input, &PathBuf::from(root_name), &mut out)?;
        }
    }
    Ok(out)
}

fn walk_dir(abs: &Path, rel: &Path, out: &mut Vec<(PathBuf, String)>) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(abs)?.collect::<std::io::Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        let next_rel = rel.join(entry.file_name());
        let ft = entry.file_type()?;
        if ft.is_file() {
            out.push((p, next_rel.to_string_lossy().replace('\\', "/")));
        } else if ft.is_dir() {
            walk_dir(&p, &next_rel, out)?;
        }
    }
    Ok(())
}

pub struct RunningFastServer {
    pub port: u16,
    stop_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl RunningFastServer {
    pub async fn stop(mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

pub async fn start_fast_server(
    port: u16,
    save_dir: PathBuf,
    conflict_policy: ConflictPolicy,
    events_tx: mpsc::Sender<FastEvent>,
) -> Result<RunningFastServer> {
    tokio::fs::create_dir_all(&save_dir).await?;
    let listener = TcpListener::bind(("0.0.0.0", port)).await?;
    let bound_port = listener.local_addr()?.port();
    let (stop_tx, mut stop_rx) = oneshot::channel();
    let sessions: Arc<Mutex<HashMap<String, ParallelSession>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let save_dir = save_dir.clone();
                    let sessions = sessions.clone();
                    let tx = events_tx.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle_fast_conn(stream, &save_dir, conflict_policy, sessions, tx).await {
                            tracing::warn!("sff-v1 connection error: {err:#}");
                        }
                    });
                }
            }
        }
    });

    Ok(RunningFastServer {
        port: bound_port,
        stop_tx: Some(stop_tx),
        task: Some(task),
    })
}

async fn write_ack(w: &mut tokio::net::tcp::OwnedWriteHalf, ok: bool, status: &str) -> Result<()> {
    let line = serde_json::to_string(&FastAck {
        ok,
        status: status.to_string(),
    })?;
    w.write_all(format!("{line}\n").as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

async fn handle_fast_conn(
    stream: TcpStream,
    save_dir: &Path,
    conflict_policy: ConflictPolicy,
    sessions: Arc<Mutex<HashMap<String, ParallelSession>>>,
    events_tx: mpsc::Sender<FastEvent>,
) -> Result<()> {
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        return Ok(());
    }
    let header: FastHeader = serde_json::from_str(line.trim()).context("invalid sff-v1 header")?;

    match header {
        FastHeader::Text { sender_alias, body } => {
            let _ = events_tx
                .send(FastEvent::Text { sender_alias, body })
                .await;
            write_ack(&mut w, true, "ok").await?;
        }
        FastHeader::ParallelInit {
            session_id,
            file_name,
            total_bytes,
            blake3_expected,
        } => {
            let rel = sanitize_rel_path(&file_name)?;
            let candidate = save_dir.join(&rel);
            if let Some(parent) = candidate.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            let final_path = match resolve_destination(
                &candidate,
                None,
                Some(total_bytes),
                conflict_policy,
            )
            .await?
            {
                DestinationDecision::WriteTo(p) => p,
                DestinationDecision::SkipIdentical { existing, .. } => existing,
            };
            let part_path = part_path_for(&final_path);
            let f = tokio::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&part_path)
                .await?;
            f.set_len(total_bytes).await?;
            drop(f);

            sessions.lock().await.insert(
                session_id,
                ParallelSession {
                    part_path,
                    final_path,
                    total_bytes,
                    blake3_expected,
                    received_bytes: 0,
                    streams_seen: 0,
                },
            );
            write_ack(&mut w, true, "ready").await?;
        }
        FastHeader::ParallelChunk {
            session_id,
            offset,
            len,
        } => {
            let part_path = {
                let guard = sessions.lock().await;
                let Some(s) = guard.get(&session_id) else {
                    write_ack(&mut w, false, "unknown_session").await?;
                    anyhow::bail!("unknown sff-v1 session {session_id}");
                };
                if offset + len > s.total_bytes {
                    write_ack(&mut w, false, "out_of_bounds").await?;
                    anyhow::bail!("chunk exceeds file size");
                }
                s.part_path.clone()
            };

            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .open(&part_path)
                .await?;
            file.seek(SeekFrom::Start(offset)).await?;

            let mut remaining = len;
            let mut buf = vec![0u8; BUF_SIZE];
            while remaining > 0 {
                let want = remaining.min(buf.len() as u64) as usize;
                let n = reader.read(&mut buf[..want]).await?;
                if n == 0 {
                    anyhow::bail!("unexpected EOF in sff-v1 chunk");
                }
                file.write_all(&buf[..n]).await?;
                remaining -= n as u64;
            }
            file.flush().await?;
            drop(file);

            let finished = {
                let mut guard = sessions.lock().await;
                if let Some(s) = guard.get_mut(&session_id) {
                    s.received_bytes += len;
                    s.streams_seen += 1;
                    if s.received_bytes >= s.total_bytes {
                        guard.remove(&session_id)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };

            if let Some(sess) = finished {
                let digest = hash_file_blake3(&sess.part_path).await?;
                if !digest.blake3_hex.eq_ignore_ascii_case(&sess.blake3_expected) {
                    let _ = tokio::fs::remove_file(&sess.part_path).await;
                    write_ack(&mut w, false, "blake3_mismatch").await?;
                    anyhow::bail!("BLAKE3 mismatch on parallel transfer");
                }
                finalize_part(&sess.part_path, &sess.final_path).await?;
                let rel_path = sess
                    .final_path
                    .strip_prefix(save_dir)
                    .unwrap_or(&sess.final_path)
                    .to_string_lossy()
                    .to_string();
                let _ = events_tx
                    .send(FastEvent::FileSaved {
                        rel_path,
                        path: sess.final_path,
                        bytes: sess.total_bytes,
                        blake3_hex: digest.blake3_hex,
                        streams: sess.streams_seen,
                    })
                    .await;
            }

            write_ack(&mut w, true, "ok").await?;
        }
        FastHeader::Batch { file_count, .. } => {
            for _ in 0..file_count {
                let mut meta_line = String::new();
                if reader.read_line(&mut meta_line).await? == 0 {
                    anyhow::bail!("unexpected EOF reading batch metadata");
                }
                let entry: BatchFileEntry = serde_json::from_str(meta_line.trim())
                    .context("invalid batch entry JSON")?;
                let rel = sanitize_rel_path(&entry.rel_path)?;
                let candidate = save_dir.join(&rel);
                if let Some(parent) = candidate.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                let final_path = match resolve_destination(
                    &candidate,
                    None,
                    Some(entry.size),
                    conflict_policy,
                )
                .await?
                {
                    DestinationDecision::WriteTo(p) => p,
                    DestinationDecision::SkipIdentical { existing, .. } => existing,
                };
                let part_path = part_path_for(&final_path);
                let mut file = tokio::fs::File::create(&part_path).await?;
                let mut remaining = entry.size;
                let mut buf = vec![0u8; BUF_SIZE];
                while remaining > 0 {
                    let want = remaining.min(buf.len() as u64) as usize;
                    let n = reader.read(&mut buf[..want]).await?;
                    if n == 0 {
                        let _ = tokio::fs::remove_file(&part_path).await;
                        anyhow::bail!("unexpected EOF reading batch file {}", entry.rel_path);
                    }
                    file.write_all(&buf[..n]).await?;
                    remaining -= n as u64;
                }
                file.flush().await?;
                drop(file);

                let digest = hash_file_blake3(&part_path).await?;
                if !digest.blake3_hex.eq_ignore_ascii_case(&entry.blake3_expected) {
                    let _ = tokio::fs::remove_file(&part_path).await;
                    write_ack(&mut w, false, "blake3_mismatch").await?;
                    anyhow::bail!("BLAKE3 mismatch on batch file {}", entry.rel_path);
                }
                finalize_part(&part_path, &final_path).await?;
                let _ = events_tx
                    .send(FastEvent::FileSaved {
                        rel_path: entry.rel_path,
                        path: final_path,
                        bytes: entry.size,
                        blake3_hex: digest.blake3_hex,
                        streams: 1,
                    })
                    .await;
            }
            write_ack(&mut w, true, "ok").await?;
        }
    }

    Ok(())
}

async fn read_ack(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> Result<FastAck> {
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        anyhow::bail!("server closed without ack");
    }
    Ok(serde_json::from_str(line.trim()).context("invalid fast ack")?)
}

/// Send an instant UTF-8 text or clipboard message over `sff-v1`.
pub async fn send_text_fast(addr: &str, sender_alias: &str, body: &str) -> Result<()> {
    let stream = TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let hdr = serde_json::to_string(&FastHeader::Text {
        sender_alias: sender_alias.to_string(),
        body: body.to_string(),
    })?;
    w.write_all(format!("{hdr}\n").as_bytes()).await?;
    w.flush().await?;
    let ack = read_ack(&mut reader).await?;
    if !ack.ok {
        anyhow::bail!("text send rejected: {}", ack.status);
    }
    Ok(())
}

/// Send a single large file over `streams` parallel TCP connections (falling back to 1 for small files).
pub async fn send_file_parallel(
    addr: &str,
    path: &Path,
    streams: usize,
) -> Result<(u64, usize)> {
    let digest = hash_file_blake3(path).await?;
    let total_bytes = digest.bytes;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .context("file has no name")?;
    let stream_count = if total_bytes >= PARALLEL_THRESHOLD_BYTES {
        streams.clamp(1, 16)
    } else {
        1
    };
    let session_id = uuid::Uuid::new_v4().to_string();

    // Init session
    {
        let conn = TcpStream::connect(addr).await?;
        let _ = conn.set_nodelay(true);
        let (r, mut w) = conn.into_split();
        let mut reader = BufReader::new(r);
        let hdr = serde_json::to_string(&FastHeader::ParallelInit {
            session_id: session_id.clone(),
            file_name,
            total_bytes,
            blake3_expected: digest.blake3_hex,
        })?;
        w.write_all(format!("{hdr}\n").as_bytes()).await?;
        w.flush().await?;
        let ack = read_ack(&mut reader).await?;
        if !ack.ok {
            anyhow::bail!("parallel init failed: {}", ack.status);
        }
    }

    let chunk_span = total_bytes.div_ceil(stream_count as u64);
    let mut handles = Vec::new();
    let mut actual_streams = 0usize;
    for idx in 0..stream_count {
        let offset = idx as u64 * chunk_span;
        if offset >= total_bytes {
            break;
        }
        let len = (total_bytes - offset).min(chunk_span);
        actual_streams += 1;
        let addr_s = addr.to_string();
        let path_b = path.to_path_buf();
        let sid = session_id.clone();

        handles.push(tokio::spawn(async move {
            let conn = TcpStream::connect(&addr_s).await?;
            let _ = conn.set_nodelay(true);
            let (r, mut w) = conn.into_split();
            let mut reader = BufReader::new(r);
            let hdr = serde_json::to_string(&FastHeader::ParallelChunk {
                session_id: sid,
                offset,
                len,
            })?;
            w.write_all(format!("{hdr}\n").as_bytes()).await?;

            let mut file = tokio::fs::File::open(&path_b).await?;
            file.seek(SeekFrom::Start(offset)).await?;
            let mut remaining = len;
            let mut buf = vec![0u8; BUF_SIZE];
            while remaining > 0 {
                let want = remaining.min(buf.len() as u64) as usize;
                let n = file.read(&mut buf[..want]).await?;
                if n == 0 {
                    anyhow::bail!("unexpected EOF reading source file");
                }
                w.write_all(&buf[..n]).await?;
                remaining -= n as u64;
            }
            w.flush().await?;
            let ack = read_ack(&mut reader).await?;
            if !ack.ok {
                anyhow::bail!("chunk failed: {}", ack.status);
            }
            Ok::<(), anyhow::Error>(())
        }));
    }

    for h in handles {
        h.await??;
    }
    Ok((total_bytes, actual_streams))
}

/// Send one or more files/directories batched over a single `sff-v1` TCP stream.
pub async fn send_batch_fast(
    addr: &str,
    sender_alias: &str,
    entries: &[(PathBuf, String)],
) -> Result<(usize, u64)> {
    let conn = TcpStream::connect(addr).await?;
    let _ = conn.set_nodelay(true);
    let (r, mut w) = conn.into_split();
    let mut reader = BufReader::new(r);

    let hdr = serde_json::to_string(&FastHeader::Batch {
        sender_alias: sender_alias.to_string(),
        file_count: entries.len(),
    })?;
    w.write_all(format!("{hdr}\n").as_bytes()).await?;

    let mut total_bytes = 0u64;
    let mut buf = vec![0u8; BUF_SIZE];
    for (abs, rel) in entries {
        let digest = hash_file_blake3(abs).await?;
        let meta = serde_json::to_string(&BatchFileEntry {
            rel_path: rel.clone(),
            size: digest.bytes,
            blake3_expected: digest.blake3_hex,
        })?;
        w.write_all(format!("{meta}\n").as_bytes()).await?;

        let mut file = tokio::fs::File::open(abs).await?;
        loop {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            w.write_all(&buf[..n]).await?;
        }
        total_bytes += digest.bytes;
    }
    w.flush().await?;

    let ack = read_ack(&mut reader).await?;
    if !ack.ok {
        anyhow::bail!("batch transfer failed: {}", ack.status);
    }
    Ok((entries.len(), total_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal_in_batch_paths() {
        assert!(sanitize_rel_path("../etc/passwd").is_err());
        assert!(sanitize_rel_path("/etc/passwd").is_err());
        assert!(sanitize_rel_path("folder/../../secret").is_err());
        assert_eq!(
            sanitize_rel_path("photos/day1/pic.jpg").unwrap(),
            PathBuf::from("photos/day1/pic.jpg")
        );
    }
}
