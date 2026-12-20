//! `sff-v1` optional fast transport mode for SFF-to-SFF transfers.
//!
//! Keeps upstream LocalSend Protocol v2.2 untouched while adding:
//! - Parallel chunked TCP streams for large files (default 4 streams)
//! - Batched recursive folder transfer with safe relative paths
//! - Instant UTF-8 text / clipboard messages

use crate::device_cert::DeviceIdentity;
use crate::integrity::{
    ConflictPolicy, DestinationDecision, finalize_part, hash_file_blake3, part_path_for,
    resolve_destination,
};
use crate::sidecar_tls::{
    SidecarAuthConfig, authorize_sidecar_peer, bind_dual_stack_tcp, build_sidecar_tls_acceptor,
    connect_sidecar_tls, extract_verified_client_fingerprint,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::SeekFrom;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::sync::{Mutex, mpsc, oneshot};

pub const DEFAULT_FAST_PORT: u16 = 53319;
pub const DEFAULT_STREAMS: usize = 4;
const BUF_SIZE: usize = 512 * 1024;
const PARALLEL_THRESHOLD_BYTES: u64 = 1024 * 1024; // 1 MiB
const MAX_HEADER_LINE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FastHeader {
    Text {
        sender_alias: String,
        body: String,
        #[serde(default)]
        pin: Option<String>,
    },
    ParallelInit {
        session_id: String,
        file_name: String,
        total_bytes: u64,
        blake3_expected: String,
        #[serde(default)]
        pin: Option<String>,
    },
    ParallelChunk {
        session_id: String,
        offset: u64,
        len: u64,
    },
    Batch {
        sender_alias: String,
        file_count: usize,
        #[serde(default)]
        pin: Option<String>,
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

#[derive(Debug, Default)]
struct IntervalTracker {
    received: Vec<(u64, u64)>,
    in_flight: Vec<(u64, u64)>,
}

impl IntervalTracker {
    fn overlaps(a: (u64, u64), b: (u64, u64)) -> bool {
        a.0 < b.1 && b.0 < a.1
    }

    fn try_begin(
        &mut self,
        offset: u64,
        len: u64,
        total_bytes: u64,
    ) -> std::result::Result<(), &'static str> {
        let Some(end) = offset.checked_add(len) else {
            return Err("out_of_bounds");
        };
        if end > total_bytes {
            return Err("out_of_bounds");
        }
        if len == 0 {
            return Err("empty_chunk");
        }
        let range = (offset, end);
        if self.received.iter().any(|&r| Self::overlaps(r, range))
            || self.in_flight.iter().any(|&r| Self::overlaps(r, range))
        {
            return Err("overlapping_chunk");
        }
        self.in_flight.push(range);
        Ok(())
    }

    fn abort(&mut self, offset: u64, len: u64) {
        if let Some(end) = offset.checked_add(len)
            && let Some(pos) = self.in_flight.iter().position(|&r| r == (offset, end))
        {
            self.in_flight.swap_remove(pos);
        }
    }

    fn finish(&mut self, offset: u64, len: u64) {
        let Some(end) = offset.checked_add(len) else {
            return;
        };
        if let Some(pos) = self.in_flight.iter().position(|&r| r == (offset, end)) {
            self.in_flight.swap_remove(pos);
        }
        self.received.push((offset, end));
        self.received.sort_unstable_by_key(|r| r.0);
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.received.len());
        for (start, stop) in self.received.drain(..) {
            if let Some(last) = merged.last_mut()
                && last.1 == start
            {
                last.1 = stop;
                continue;
            }
            merged.push((start, stop));
        }
        self.received = merged;
    }

    fn is_complete(&self, total_bytes: u64) -> bool {
        if !self.in_flight.is_empty() {
            return false;
        }
        if total_bytes == 0 {
            return true;
        }
        self.received.len() == 1 && self.received[0] == (0, total_bytes)
    }
}

enum ParallelSessionSlot {
    Reserving {
        owner_fingerprint: String,
        part_path: Option<PathBuf>,
        final_path: Option<PathBuf>,
    },
    Active(ParallelSession),
}

impl ParallelSessionSlot {
    fn claims_path(&self, part: &Path, final_path: &Path) -> bool {
        match self {
            ParallelSessionSlot::Reserving {
                part_path,
                final_path: fp,
                ..
            } => part_path.as_deref() == Some(part) || fp.as_deref() == Some(final_path),
            ParallelSessionSlot::Active(s) => s.part_path == part || s.final_path == final_path,
        }
    }
}

struct ParallelSession {
    owner_fingerprint: String,
    save_dir: PathBuf,
    part_path: PathBuf,
    final_path: PathBuf,
    total_bytes: u64,
    blake3_expected: String,
    tracker: IntervalTracker,
    streams_seen: usize,
    finalizing: bool,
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
    auth: SidecarAuthConfig,
    events_tx: mpsc::Sender<FastEvent>,
) -> Result<RunningFastServer> {
    tokio::fs::create_dir_all(&save_dir).await?;
    let listener = bind_dual_stack_tcp(port).await?;
    let bound_port = listener.local_addr()?.port();
    let acceptor = build_sidecar_tls_acceptor(&auth.identity)?;
    let (stop_tx, mut stop_rx) = oneshot::channel();
    let sessions: Arc<Mutex<HashMap<String, ParallelSessionSlot>>> =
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
                    let acceptor = acceptor.clone();
                    let save_dir = save_dir.clone();
                    let auth = auth.clone();
                    let sessions = sessions.clone();
                    let tx = events_tx.clone();
                    tokio::spawn(async move {
                        let tls_stream = match acceptor.accept(stream).await {
                            Ok(s) => s,
                            Err(err) => {
                                tracing::warn!("sff-v1 mTLS handshake rejected: {err:#}");
                                return;
                            }
                        };
                        if let Err(err) = handle_fast_conn(
                            tls_stream,
                            &save_dir,
                            conflict_policy,
                            &auth,
                            sessions,
                            tx,
                        )
                        .await
                        {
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

async fn write_ack<W: AsyncWrite + Unpin>(w: &mut W, ok: bool, status: &str) -> Result<()> {
    let line = serde_json::to_string(&FastAck {
        ok,
        status: status.to_string(),
    })?;
    w.write_all(format!("{line}\n").as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>> {
    let mut buf = Vec::new();
    let mut limited = reader.take((max_bytes + 1) as u64);
    let n = limited.read_until(b'\n', &mut buf).await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        anyhow::bail!("sff-v1 header exceeds {max_bytes} byte limit");
    }
    let s = String::from_utf8(buf).context("sff-v1 header is not valid UTF-8")?;
    Ok(Some(s))
}

async fn handle_fast_conn(
    stream: localsend::tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    save_dir: &Path,
    conflict_policy: ConflictPolicy,
    auth: &SidecarAuthConfig,
    sessions: Arc<Mutex<HashMap<String, ParallelSessionSlot>>>,
    events_tx: mpsc::Sender<FastEvent>,
) -> Result<()> {
    let verified_fp = extract_verified_client_fingerprint(&stream)?;
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    let Some(line) = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES).await? else {
        return Ok(());
    };
    let header: FastHeader = serde_json::from_str(line.trim()).context("invalid sff-v1 header")?;

    match header {
        FastHeader::Text {
            sender_alias,
            body,
            pin,
        } => {
            if let Err(code) =
                authorize_sidecar_peer(auth, &verified_fp, pin.as_deref(), save_dir).await
            {
                write_ack(&mut w, false, code).await?;
                anyhow::bail!("sff-v1 text rejected: {code}");
            }
            let _ = events_tx.send(FastEvent::Text { sender_alias, body }).await;
            write_ack(&mut w, true, "ok").await?;
        }
        FastHeader::ParallelInit {
            session_id,
            file_name,
            total_bytes,
            blake3_expected,
            pin,
        } => {
            let dest_root =
                match authorize_sidecar_peer(auth, &verified_fp, pin.as_deref(), save_dir).await {
                    Ok(dir) => dir,
                    Err(code) => {
                        write_ack(&mut w, false, code).await?;
                        anyhow::bail!("sff-v1 parallel init rejected: {code}");
                    }
                };
            if session_id.trim().is_empty() {
                write_ack(&mut w, false, "invalid_session").await?;
                anyhow::bail!("empty sff-v1 session_id");
            }
            let rel = sanitize_rel_path(&file_name)?;

            // Atomically reserve session_id BEFORE any filesystem inspection or modification.
            {
                let mut guard = sessions.lock().await;
                if guard.contains_key(&session_id) {
                    write_ack(&mut w, false, "duplicate_session").await?;
                    anyhow::bail!("duplicate sff-v1 session_id {session_id}");
                }
                guard.insert(
                    session_id.clone(),
                    ParallelSessionSlot::Reserving {
                        owner_fingerprint: verified_fp.clone(),
                        part_path: None,
                        final_path: None,
                    },
                );
            }

            let init_res: Result<(PathBuf, PathBuf)> = async {
                let candidate = dest_root.join(&rel);
                let final_path =
                    match resolve_destination(&candidate, None, Some(total_bytes), conflict_policy)
                        .await?
                    {
                        DestinationDecision::WriteTo(p) => p,
                        DestinationDecision::SkipIdentical { existing, .. } => existing,
                    };
                let part_path = part_path_for(&final_path);

                // Atomically reserve part_path/final_path before touching the filesystem.
                {
                    let mut guard = sessions.lock().await;
                    let collision = guard.iter().any(|(sid, slot)| {
                        sid != &session_id && slot.claims_path(&part_path, &final_path)
                    });
                    if collision {
                        return Err(anyhow::anyhow!("path_in_use"));
                    }
                    if let Some(ParallelSessionSlot::Reserving {
                        part_path: slot_part,
                        final_path: slot_final,
                        ..
                    }) = guard.get_mut(&session_id)
                    {
                        *slot_part = Some(part_path.clone());
                        *slot_final = Some(final_path.clone());
                    } else {
                        return Err(anyhow::anyhow!("session_reservation_lost"));
                    }
                }

                if let Some(parent) = final_path.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                let f = tokio::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&part_path)
                    .await?;
                if let Err(err) = f.set_len(total_bytes).await {
                    drop(f);
                    let _ = tokio::fs::remove_file(&part_path).await;
                    return Err(err.into());
                }
                drop(f);
                Ok((part_path, final_path))
            }
            .await;

            let (part_path, final_path) = match init_res {
                Ok(paths) => paths,
                Err(err) => {
                    sessions.lock().await.remove(&session_id);
                    let code = if err.to_string() == "path_in_use" {
                        "path_in_use"
                    } else {
                        "init_failed"
                    };
                    let _ = write_ack(&mut w, false, code).await;
                    return Err(err);
                }
            };

            if total_bytes == 0 {
                let digest = match hash_file_blake3(&part_path).await {
                    Ok(d) => d,
                    Err(err) => {
                        let _ = tokio::fs::remove_file(&part_path).await;
                        sessions.lock().await.remove(&session_id);
                        return Err(err.into());
                    }
                };
                if !digest.blake3_hex.eq_ignore_ascii_case(&blake3_expected) {
                    let _ = tokio::fs::remove_file(&part_path).await;
                    sessions.lock().await.remove(&session_id);
                    write_ack(&mut w, false, "blake3_mismatch").await?;
                    anyhow::bail!("BLAKE3 mismatch on 0-byte parallel transfer");
                }
                if let Err(err) = finalize_part(&part_path, &final_path).await {
                    let _ = tokio::fs::remove_file(&part_path).await;
                    sessions.lock().await.remove(&session_id);
                    return Err(err.into());
                }
                sessions.lock().await.remove(&session_id);
                let rel_path = final_path
                    .strip_prefix(&dest_root)
                    .unwrap_or(&final_path)
                    .to_string_lossy()
                    .to_string();
                let _ = events_tx
                    .send(FastEvent::FileSaved {
                        rel_path,
                        path: final_path,
                        bytes: 0,
                        blake3_hex: digest.blake3_hex,
                        streams: 0,
                    })
                    .await;
                write_ack(&mut w, true, "done").await?;
                return Ok(());
            }

            {
                let mut guard = sessions.lock().await;
                guard.insert(
                    session_id,
                    ParallelSessionSlot::Active(ParallelSession {
                        owner_fingerprint: verified_fp,
                        save_dir: dest_root,
                        part_path,
                        final_path,
                        total_bytes,
                        blake3_expected,
                        tracker: IntervalTracker::default(),
                        streams_seen: 0,
                        finalizing: false,
                    }),
                );
            }
            write_ack(&mut w, true, "ready").await?;
        }
        FastHeader::ParallelChunk {
            session_id,
            offset,
            len,
        } => {
            let part_path = {
                let mut guard = sessions.lock().await;
                let Some(slot) = guard.get_mut(&session_id) else {
                    write_ack(&mut w, false, "unknown_session").await?;
                    anyhow::bail!("unknown sff-v1 session {session_id}");
                };
                let s = match slot {
                    ParallelSessionSlot::Reserving {
                        owner_fingerprint, ..
                    } => {
                        let code = if owner_fingerprint.eq_ignore_ascii_case(&verified_fp) {
                            "session_not_ready"
                        } else {
                            "unauthorized"
                        };
                        write_ack(&mut w, false, code).await?;
                        anyhow::bail!("sff-v1 session {session_id} rejected ({code})");
                    }
                    ParallelSessionSlot::Active(s) => s,
                };
                if !s.owner_fingerprint.eq_ignore_ascii_case(&verified_fp) {
                    write_ack(&mut w, false, "unauthorized").await?;
                    anyhow::bail!("chunk sender does not own sff-v1 session {session_id}");
                }
                if s.finalizing {
                    write_ack(&mut w, false, "session_finalizing").await?;
                    anyhow::bail!("sff-v1 session {session_id} is already finalizing");
                }
                if let Err(code) = s.tracker.try_begin(offset, len, s.total_bytes) {
                    write_ack(&mut w, false, code).await?;
                    anyhow::bail!("chunk rejected ({code}) for session {session_id}");
                }
                s.part_path.clone()
            };

            let write_result: Result<()> = async {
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
                Ok(())
            }
            .await;

            if let Err(err) = write_result {
                let mut guard = sessions.lock().await;
                if let Some(ParallelSessionSlot::Active(s)) = guard.get_mut(&session_id) {
                    s.tracker.abort(offset, len);
                }
                return Err(err);
            }

            let finished = {
                let mut guard = sessions.lock().await;
                let done = if let Some(ParallelSessionSlot::Active(s)) = guard.get_mut(&session_id)
                {
                    s.tracker.finish(offset, len);
                    s.streams_seen += 1;
                    if s.tracker.is_complete(s.total_bytes) {
                        s.finalizing = true;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if done {
                    match guard.remove(&session_id) {
                        Some(ParallelSessionSlot::Active(sess)) => Some(sess),
                        _ => None,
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
                    .strip_prefix(&sess.save_dir)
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
        FastHeader::Batch {
            file_count, pin, ..
        } => {
            let dest_root =
                match authorize_sidecar_peer(auth, &verified_fp, pin.as_deref(), save_dir).await {
                    Ok(dir) => dir,
                    Err(code) => {
                        write_ack(&mut w, false, code).await?;
                        anyhow::bail!("sff-v1 batch rejected: {code}");
                    }
                };
            for _ in 0..file_count {
                let Some(meta_line) = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES).await?
                else {
                    anyhow::bail!("unexpected EOF reading batch metadata");
                };
                let entry: BatchFileEntry =
                    serde_json::from_str(meta_line.trim()).context("invalid batch entry JSON")?;
                let rel = sanitize_rel_path(&entry.rel_path)?;
                let candidate = dest_root.join(&rel);
                if let Some(parent) = candidate.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                let final_path =
                    match resolve_destination(&candidate, None, Some(entry.size), conflict_policy)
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

async fn read_ack<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<FastAck> {
    let Some(line) = read_bounded_line(reader, MAX_HEADER_LINE_BYTES).await? else {
        anyhow::bail!("server closed without ack");
    };
    serde_json::from_str(line.trim()).context("invalid fast ack")
}

/// Send an instant UTF-8 text or clipboard message over mTLS `sff-v1`.
pub async fn send_text_fast(
    identity: &DeviceIdentity,
    addr: &str,
    expected_fingerprint: Option<&str>,
    pin: Option<&str>,
    sender_alias: &str,
    body: &str,
) -> Result<()> {
    let stream = connect_sidecar_tls(addr, identity, expected_fingerprint).await?;
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    let hdr = serde_json::to_string(&FastHeader::Text {
        sender_alias: sender_alias.to_string(),
        body: body.to_string(),
        pin: pin.map(str::to_string),
    })?;
    w.write_all(format!("{hdr}\n").as_bytes()).await?;
    w.flush().await?;
    let ack = read_ack(&mut reader).await?;
    if !ack.ok {
        anyhow::bail!("text send rejected: {}", ack.status);
    }
    Ok(())
}

/// Send a single large file over `streams` parallel mTLS TCP connections (falling back to 1 for small files).
pub async fn send_file_parallel(
    identity: &DeviceIdentity,
    addr: &str,
    expected_fingerprint: Option<&str>,
    pin: Option<&str>,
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
        let conn = connect_sidecar_tls(addr, identity, expected_fingerprint).await?;
        let (r, mut w) = tokio::io::split(conn);
        let mut reader = BufReader::new(r);
        let hdr = serde_json::to_string(&FastHeader::ParallelInit {
            session_id: session_id.clone(),
            file_name,
            total_bytes,
            blake3_expected: digest.blake3_hex,
            pin: pin.map(str::to_string),
        })?;
        w.write_all(format!("{hdr}\n").as_bytes()).await?;
        w.flush().await?;
        let ack = read_ack(&mut reader).await?;
        if !ack.ok {
            anyhow::bail!("parallel init failed: {}", ack.status);
        }
        if ack.status == "done" {
            return Ok((0, 0));
        }
    }

    let chunk_span = total_bytes.div_ceil(stream_count as u64);
    let mut handles = Vec::new();
    let mut actual_streams = 0usize;
    let id_shared = Arc::new(identity.clone());
    let fp_owned = expected_fingerprint.map(str::to_string);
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
        let id_c = id_shared.clone();
        let fp_c = fp_owned.clone();

        handles.push(tokio::spawn(async move {
            let conn = connect_sidecar_tls(&addr_s, &id_c, fp_c.as_deref()).await?;
            let (r, mut w) = tokio::io::split(conn);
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

/// Send one or more files/directories batched over a single mTLS `sff-v1` TCP stream.
pub async fn send_batch_fast(
    identity: &DeviceIdentity,
    addr: &str,
    expected_fingerprint: Option<&str>,
    pin: Option<&str>,
    sender_alias: &str,
    entries: &[(PathBuf, String)],
) -> Result<(usize, u64)> {
    let conn = connect_sidecar_tls(addr, identity, expected_fingerprint).await?;
    let (r, mut w) = tokio::io::split(conn);
    let mut reader = BufReader::new(r);

    let hdr = serde_json::to_string(&FastHeader::Batch {
        sender_alias: sender_alias.to_string(),
        file_count: entries.len(),
        pin: pin.map(str::to_string),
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

    #[test]
    fn interval_tracker_blocks_overflow_overlaps_and_premature_completion() {
        let mut t = IntervalTracker::default();
        // u64 overflow in offset + len must be rejected cleanly.
        assert_eq!(t.try_begin(u64::MAX - 4, 16, 100), Err("out_of_bounds"));
        assert_eq!(t.try_begin(90, 20, 100), Err("out_of_bounds"));
        assert_eq!(t.try_begin(0, 0, 100), Err("empty_chunk"));

        // Start [0, 50) and [50, 100) concurrently.
        assert!(t.try_begin(0, 50, 100).is_ok());
        // Overlapping in-flight range rejected immediately.
        assert_eq!(t.try_begin(25, 25, 100), Err("overlapping_chunk"));
        assert!(t.try_begin(50, 50, 100).is_ok());

        // Finishing first chunk while second is in flight is not complete.
        t.finish(0, 50);
        assert!(!t.is_complete(100));
        // Duplicate of already-received chunk rejected.
        assert_eq!(t.try_begin(0, 50, 100), Err("overlapping_chunk"));

        // Aborting and re-trying second chunk succeeds and completes [0, 100).
        t.abort(50, 50);
        assert!(!t.is_complete(100));
        assert!(t.try_begin(50, 50, 100).is_ok());
        t.finish(50, 50);
        assert!(t.is_complete(100));
    }
}
