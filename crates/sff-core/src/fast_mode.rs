//! `sff-v1` optional fast transport mode for SFF-to-SFF transfers.
//!
//! Keeps upstream LocalSend Protocol v2.2 untouched while adding:
//! - Parallel chunked TCP streams for large files (default 4 streams)
//! - Batched recursive folder transfer with safe relative paths
//! - Instant UTF-8 text / clipboard messages

use crate::device_cert::DeviceIdentity;
use crate::dir_transfer::{
    ActivePartialFile, CHECKPOINT_SCHEMA_VERSION, CompletedFileRecord,
    DIR_CHECKPOINT_INTERVAL_BYTES, DirCommand, DirFileFinalAck, DirFileStartAck, DirSegmentAck,
    DirSessionAck, DirTransferStore, MAX_MANIFEST_SEGMENT_BYTES, ManifestEntryKind,
    ReceiverTransferCheckpoint, TransferLifecycleState, create_safe_dir_all,
    ensure_no_symlink_escape, is_valid_blake3_hex, sanitize_manifest_rel_path,
    validate_transfer_id,
};
use crate::integrity::{
    ConflictPolicy, DestinationDecision, check_free_space, finalize_part, hash_file_blake3,
    part_path_for, resolve_destination_blake3_with_reserved,
};
use crate::peers::now_unix;
use crate::sidecar_tls::{
    PinRateLimiter, SidecarAuthConfig, SidecarLimits, accept_sidecar_tls_with_timeout,
    authorize_sidecar_peer_with_rate_limit, bind_sidecar_tcp, build_sidecar_tls_acceptor,
    connect_sidecar_tls, describe_sidecar_rejection, extract_verified_client_fingerprint,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::SeekFrom;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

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
    DirSession {
        transfer_id: String,
        sender_alias: String,
        #[serde(default)]
        estimated_total_bytes: u64,
        #[serde(default)]
        pin: Option<String>,
    },
    DirCancel {
        transfer_id: String,
        #[serde(default)]
        delete_partials: bool,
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
    DirTransferCompleted {
        transfer_id: String,
        files_committed: u64,
        files_skipped: u64,
        directories_created: u64,
        bytes_committed: u64,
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

    fn has_in_flight(&self) -> bool {
        !self.in_flight.is_empty()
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
        created_at: Instant,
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

    fn collect_claimed_paths(&self, out: &mut HashSet<PathBuf>) {
        match self {
            ParallelSessionSlot::Reserving {
                part_path,
                final_path,
                ..
            } => {
                if let Some(p) = part_path {
                    out.insert(p.clone());
                }
                if let Some(f) = final_path {
                    out.insert(f.clone());
                }
            }
            ParallelSessionSlot::Active(s) => {
                out.insert(s.part_path.clone());
                out.insert(s.final_path.clone());
            }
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
    last_activity: Instant,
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
    pub local_addr: SocketAddr,
    cancel: CancellationToken,
    stop_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl RunningFastServer {
    pub async fn stop(mut self) {
        self.cancel.cancel();
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

async fn sweep_expired_sessions(
    sessions: &Arc<Mutex<HashMap<String, ParallelSessionSlot>>>,
    ttl: Duration,
    force_all: bool,
) {
    let now = Instant::now();
    let expired_parts: Vec<PathBuf> = {
        let mut guard = sessions.lock().await;
        let mut to_remove = Vec::new();
        let mut parts = Vec::new();
        for (sid, slot) in guard.iter() {
            match slot {
                ParallelSessionSlot::Active(s) => {
                    if force_all
                        || (!s.finalizing
                            && !s.tracker.has_in_flight()
                            && now.duration_since(s.last_activity) >= ttl)
                    {
                        to_remove.push(sid.clone());
                        parts.push(s.part_path.clone());
                    }
                }
                ParallelSessionSlot::Reserving {
                    part_path,
                    created_at,
                    ..
                } => {
                    if force_all || now.duration_since(*created_at) >= ttl {
                        to_remove.push(sid.clone());
                        if let Some(p) = part_path {
                            parts.push(p.clone());
                        }
                    }
                }
            }
        }
        for sid in to_remove {
            guard.remove(&sid);
        }
        parts
    };
    for part in expired_parts {
        let _ = tokio::fs::remove_file(&part).await;
    }
}

pub async fn start_fast_server(
    port: u16,
    save_dir: PathBuf,
    conflict_policy: ConflictPolicy,
    auth: SidecarAuthConfig,
    events_tx: mpsc::Sender<FastEvent>,
) -> Result<RunningFastServer> {
    start_fast_server_with_limits(
        port,
        save_dir,
        conflict_policy,
        auth,
        SidecarLimits::default(),
        events_tx,
    )
    .await
}

pub async fn start_fast_server_with_limits(
    port: u16,
    save_dir: PathBuf,
    conflict_policy: ConflictPolicy,
    auth: SidecarAuthConfig,
    limits: SidecarLimits,
    events_tx: mpsc::Sender<FastEvent>,
) -> Result<RunningFastServer> {
    start_fast_server_on(None, port, save_dir, conflict_policy, auth, limits, events_tx).await
}

/// Like [`start_fast_server_with_limits`] with an optional explicit `bind_addr` (e.g.
/// `Some(IpAddr::V4(Ipv4Addr::LOCALHOST))` for isolated loopback-only runtime testing).
#[allow(clippy::too_many_arguments)]
pub async fn start_fast_server_on(
    bind_addr: Option<IpAddr>,
    port: u16,
    save_dir: PathBuf,
    conflict_policy: ConflictPolicy,
    auth: SidecarAuthConfig,
    limits: SidecarLimits,
    events_tx: mpsc::Sender<FastEvent>,
) -> Result<RunningFastServer> {
    let fallback_state = save_dir
        .parent()
        .unwrap_or(&save_dir)
        .join(format!(".sff-dir-state-{}", uuid::Uuid::new_v4().simple()));
    start_fast_server_with_state(
        bind_addr,
        port,
        save_dir,
        fallback_state,
        conflict_policy,
        auth,
        limits,
        events_tx,
    )
    .await
}

/// Start an mTLS `sff-v1` listener with an explicit persistent `state_dir` for resumable
/// directory transfer checkpoints (surviving server restarts).
#[allow(clippy::too_many_arguments)]
pub async fn start_fast_server_with_state(
    bind_addr: Option<IpAddr>,
    port: u16,
    save_dir: PathBuf,
    state_dir: PathBuf,
    conflict_policy: ConflictPolicy,
    auth: SidecarAuthConfig,
    limits: SidecarLimits,
    events_tx: mpsc::Sender<FastEvent>,
) -> Result<RunningFastServer> {
    tokio::fs::create_dir_all(&save_dir).await?;
    let listener = bind_sidecar_tcp(bind_addr, port).await?;
    let local_addr = listener.local_addr()?;
    let bound_port = local_addr.port();
    let acceptor = build_sidecar_tls_acceptor(&auth.identity)?;
    let (stop_tx, mut stop_rx) = oneshot::channel();
    let cancel = CancellationToken::new();
    let sessions: Arc<Mutex<HashMap<String, ParallelSessionSlot>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let active_dir_transfers: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let active_dir_paths: Arc<Mutex<HashSet<PathBuf>>> = Arc::new(Mutex::new(HashSet::new()));
    let dir_store = Arc::new(DirTransferStore::new(&state_dir));
    let conn_limit = Arc::new(Semaphore::new(limits.max_concurrent_connections.max(1)));
    let pin_limiter = Arc::new(PinRateLimiter::new(
        limits.max_pin_failures,
        limits.pin_lockout_window,
    ));
    let limits = Arc::new(limits);

    let cancel_loop = cancel.clone();
    let task = tokio::spawn(async move {
        let mut child_tasks = tokio::task::JoinSet::new();
        let sweep_period = (limits.session_ttl / 2)
            .max(Duration::from_millis(50))
            .min(Duration::from_secs(30));
        let mut sweep_interval = tokio::time::interval(sweep_period);
        sweep_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                _ = cancel_loop.cancelled() => break,
                _ = sweep_interval.tick() => {
                    sweep_expired_sessions(&sessions, limits.session_ttl, false).await;
                    let _ = dir_store.sweep_expired(now_unix()).await;
                }
                _ = child_tasks.join_next(), if !child_tasks.is_empty() => {}
                accepted = listener.accept() => {
                    let Ok((stream, peer_addr)) = accepted else {
                        continue;
                    };
                    let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                        tracing::warn!("sff-v1 connection limit reached; rejecting {}", peer_addr.ip());
                        drop(stream);
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let save_dir = save_dir.clone();
                    let auth = auth.clone();
                    let limits = limits.clone();
                    let pin_limiter = pin_limiter.clone();
                    let sessions = sessions.clone();
                    let active_dir_transfers = active_dir_transfers.clone();
                    let active_dir_paths = active_dir_paths.clone();
                    let dir_store = dir_store.clone();
                    let tx = events_tx.clone();
                    let peer_ip = peer_addr.ip();
                    child_tasks.spawn(async move {
                        let _permit = permit;
                        let tls_stream = match accept_sidecar_tls_with_timeout(
                            &acceptor,
                            stream,
                            limits.handshake_timeout,
                        )
                        .await
                        {
                            Ok(s) => s,
                            Err(err) => {
                                tracing::warn!("sff-v1 mTLS handshake rejected: {err:#}");
                                return;
                            }
                        };
                        if let Err(err) = handle_fast_conn(
                            tls_stream,
                            peer_ip,
                            &save_dir,
                            conflict_policy,
                            &auth,
                            &limits,
                            &pin_limiter,
                            sessions,
                            active_dir_transfers,
                            active_dir_paths,
                            dir_store,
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
        child_tasks.abort_all();
        while child_tasks.join_next().await.is_some() {}
        sweep_expired_sessions(&sessions, limits.session_ttl, true).await;
    });

    Ok(RunningFastServer {
        port: bound_port,
        local_addr,
        cancel,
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
    timeout: Duration,
) -> Result<Option<String>> {
    let mut buf = Vec::new();
    let n = tokio::time::timeout(
        timeout,
        reader.take((max_bytes + 1) as u64).read_until(b'\n', &mut buf),
    )
    .await
    .with_context(|| format!("sff-v1 header read timed out after {timeout:?}"))??;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        anyhow::bail!("sff-v1 header exceeds {max_bytes} byte limit");
    }
    let s = String::from_utf8(buf).context("sff-v1 header is not valid UTF-8")?;
    Ok(Some(s))
}

#[allow(clippy::too_many_arguments)]
async fn handle_fast_conn(
    stream: localsend::tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    peer_ip: IpAddr,
    save_dir: &Path,
    conflict_policy: ConflictPolicy,
    auth: &SidecarAuthConfig,
    limits: &SidecarLimits,
    pin_limiter: &PinRateLimiter,
    sessions: Arc<Mutex<HashMap<String, ParallelSessionSlot>>>,
    active_dir_transfers: Arc<Mutex<HashSet<String>>>,
    active_dir_paths: Arc<Mutex<HashSet<PathBuf>>>,
    dir_store: Arc<DirTransferStore>,
    events_tx: mpsc::Sender<FastEvent>,
) -> Result<()> {
    let verified_fp = extract_verified_client_fingerprint(&stream)?;
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    let max_hdr = MAX_HEADER_LINE_BYTES.max(limits.max_text_bytes.saturating_add(4096));
    let Some(line) = read_bounded_line(&mut reader, max_hdr, limits.header_read_timeout).await?
    else {
        return Ok(());
    };
    let header: FastHeader = serde_json::from_str(line.trim()).context("invalid sff-v1 header")?;

    match header {
        FastHeader::Text {
            sender_alias,
            body,
            pin,
        } => {
            if let Err(code) = authorize_sidecar_peer_with_rate_limit(
                auth,
                pin_limiter,
                peer_ip,
                &verified_fp,
                pin.as_deref(),
                save_dir,
            )
            .await
            {
                write_ack(&mut w, false, code).await?;
                anyhow::bail!("sff-v1 text rejected: {code}");
            }
            if body.len() > limits.max_text_bytes {
                write_ack(&mut w, false, "text_too_large").await?;
                anyhow::bail!(
                    "sff-v1 text payload {} bytes exceeds limit {}",
                    body.len(),
                    limits.max_text_bytes
                );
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
            let dest_root = match authorize_sidecar_peer_with_rate_limit(
                auth,
                pin_limiter,
                peer_ip,
                &verified_fp,
                pin.as_deref(),
                save_dir,
            )
            .await
            {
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
            if total_bytes > limits.max_file_bytes {
                write_ack(&mut w, false, "file_too_large").await?;
                anyhow::bail!(
                    "sff-v1 parallel file size {} exceeds limit {}",
                    total_bytes,
                    limits.max_file_bytes
                );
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
                        created_at: Instant::now(),
                    },
                );
            }

            enum InitOutcome {
                SkipIdentical,
                Ready {
                    part_path: PathBuf,
                    final_path: PathBuf,
                },
            }

            let init_res: Result<InitOutcome> = async {
                let candidate = dest_root.join(&rel);
                let mut reserved = HashSet::new();
                {
                    let guard = sessions.lock().await;
                    for (sid, slot) in guard.iter() {
                        if sid != &session_id {
                            slot.collect_claimed_paths(&mut reserved);
                        }
                    }
                }
                let final_path = match resolve_destination_blake3_with_reserved(
                    &candidate,
                    Some(&blake3_expected),
                    Some(total_bytes),
                    conflict_policy,
                    &reserved,
                )
                .await?
                {
                    DestinationDecision::SkipIdentical { .. } => {
                        return Ok(InitOutcome::SkipIdentical);
                    }
                    DestinationDecision::WriteTo(p) => p,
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
                Ok(InitOutcome::Ready {
                    part_path,
                    final_path,
                })
            }
            .await;

            let (part_path, final_path) = match init_res {
                Ok(InitOutcome::SkipIdentical) => {
                    sessions.lock().await.remove(&session_id);
                    write_ack(&mut w, true, "skip_identical").await?;
                    return Ok(());
                }
                Ok(InitOutcome::Ready {
                    part_path,
                    final_path,
                }) => (part_path, final_path),
                Err(err) => {
                    sessions.lock().await.remove(&session_id);
                    let code = if err.to_string() == "path_in_use"
                        || err
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists)
                    {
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
                        last_activity: Instant::now(),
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
                s.last_activity = Instant::now();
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
                    let n = tokio::time::timeout(
                        limits.body_idle_timeout,
                        reader.read(&mut buf[..want]),
                    )
                    .await
                    .context("sff-v1 chunk read timed out")??;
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
                    s.last_activity = Instant::now();
                }
                return Err(err);
            }

            let finished = {
                let mut guard = sessions.lock().await;
                let done = if let Some(ParallelSessionSlot::Active(s)) = guard.get_mut(&session_id)
                {
                    s.tracker.finish(offset, len);
                    s.streams_seen += 1;
                    s.last_activity = Instant::now();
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
            let dest_root = match authorize_sidecar_peer_with_rate_limit(
                auth,
                pin_limiter,
                peer_ip,
                &verified_fp,
                pin.as_deref(),
                save_dir,
            )
            .await
            {
                Ok(dir) => dir,
                Err(code) => {
                    write_ack(&mut w, false, code).await?;
                    anyhow::bail!("sff-v1 batch rejected: {code}");
                }
            };
            if file_count > limits.max_batch_files {
                write_ack(&mut w, false, "batch_too_large").await?;
                anyhow::bail!(
                    "sff-v1 batch file_count {} exceeds limit {}",
                    file_count,
                    limits.max_batch_files
                );
            }
            write_ack(&mut w, true, "ready").await?;

            for _ in 0..file_count {
                let Some(meta_line) = read_bounded_line(
                    &mut reader,
                    MAX_HEADER_LINE_BYTES,
                    limits.header_read_timeout,
                )
                .await?
                else {
                    anyhow::bail!("unexpected EOF reading batch metadata");
                };
                let entry: BatchFileEntry =
                    serde_json::from_str(meta_line.trim()).context("invalid batch entry JSON")?;
                if entry.size > limits.max_file_bytes {
                    write_ack(&mut w, false, "file_too_large").await?;
                    anyhow::bail!(
                        "batch file size {} exceeds limit {}",
                        entry.size,
                        limits.max_file_bytes
                    );
                }
                let rel = sanitize_rel_path(&entry.rel_path)?;
                let candidate = dest_root.join(&rel);
                let mut reserved = HashSet::new();
                {
                    let guard = sessions.lock().await;
                    for slot in guard.values() {
                        slot.collect_claimed_paths(&mut reserved);
                    }
                }
                let final_path = match resolve_destination_blake3_with_reserved(
                    &candidate,
                    Some(&entry.blake3_expected),
                    Some(entry.size),
                    conflict_policy,
                    &reserved,
                )
                .await
                {
                    Ok(DestinationDecision::SkipIdentical { .. }) => {
                        write_ack(&mut w, true, "skip_identical").await?;
                        continue;
                    }
                    Ok(DestinationDecision::WriteTo(p)) => p,
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        write_ack(&mut w, false, "path_in_use").await?;
                        anyhow::bail!("batch destination currently in use: {err}");
                    }
                    Err(err) => return Err(err.into()),
                };
                if let Some(parent) = final_path.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                let part_path = part_path_for(&final_path);
                let mut file = tokio::fs::File::create(&part_path).await?;
                write_ack(&mut w, true, "ready").await?;

                let mut remaining = entry.size;
                let mut buf = vec![0u8; BUF_SIZE];
                while remaining > 0 {
                    let want = remaining.min(buf.len() as u64) as usize;
                    let n = tokio::time::timeout(
                        limits.body_idle_timeout,
                        reader.read(&mut buf[..want]),
                    )
                    .await
                    .context("sff-v1 batch file read timed out")??;
                    if n == 0 {
                        let _ = tokio::fs::remove_file(&part_path).await;
                        anyhow::bail!("unexpected EOF reading batch file");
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
                    anyhow::bail!("BLAKE3 mismatch on batch file");
                }
                finalize_part(&part_path, &final_path).await?;
                let sanitized_rel = final_path
                    .strip_prefix(&dest_root)
                    .unwrap_or(&final_path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let _ = events_tx
                    .send(FastEvent::FileSaved {
                        rel_path: sanitized_rel,
                        path: final_path,
                        bytes: entry.size,
                        blake3_hex: digest.blake3_hex,
                        streams: 1,
                    })
                    .await;
                write_ack(&mut w, true, "ok").await?;
            }
            write_ack(&mut w, true, "ok").await?;
        }
        FastHeader::DirCancel {
            transfer_id,
            delete_partials,
            pin,
        } => {
            if let Err(code) = authorize_sidecar_peer_with_rate_limit(
                auth,
                pin_limiter,
                peer_ip,
                &verified_fp,
                pin.as_deref(),
                save_dir,
            )
            .await
            {
                write_ack(&mut w, false, code).await?;
                anyhow::bail!("sff-v1 dir cancel rejected: {code}");
            }
            if let Err(code) = validate_transfer_id(&transfer_id) {
                write_ack(&mut w, false, code).await?;
                anyhow::bail!("sff-v1 dir cancel rejected: {code}");
            }
            {
                let active = active_dir_transfers.lock().await;
                if active.contains(&transfer_id) {
                    write_ack(&mut w, false, "transfer_in_progress").await?;
                    anyhow::bail!("cannot cancel active transfer {transfer_id}");
                }
            }
            match dir_store
                .cancel_transfer(&transfer_id, Some(&verified_fp), delete_partials)
                .await
            {
                Ok(_) => write_ack(&mut w, true, "cancelled").await?,
                Err(code) => {
                    write_ack(&mut w, false, code).await?;
                    anyhow::bail!("sff-v1 dir cancel failed: {code}");
                }
            }
        }
        FastHeader::DirSession {
            transfer_id,
            sender_alias,
            estimated_total_bytes,
            pin,
        } => {
            handle_dir_session(
                &mut reader,
                &mut w,
                peer_ip,
                &verified_fp,
                transfer_id,
                sender_alias,
                estimated_total_bytes,
                pin,
                save_dir,
                conflict_policy,
                auth,
                limits,
                pin_limiter,
                sessions,
                active_dir_transfers,
                active_dir_paths,
                dir_store,
                events_tx,
            )
            .await?;
        }
    }

    Ok(())
}

async fn write_json_line<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, msg: &T) -> Result<()> {
    let line = serde_json::to_string(msg)?;
    w.write_all(format!("{line}\n").as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

async fn release_dir_paths(
    active_dir_paths: &Arc<Mutex<HashSet<PathBuf>>>,
    part_path: &Path,
    final_path: &Path,
) {
    let mut guard = active_dir_paths.lock().await;
    guard.remove(part_path);
    guard.remove(final_path);
}

#[allow(clippy::too_many_arguments)]
async fn handle_dir_session<R, W>(
    reader: &mut R,
    w: &mut W,
    peer_ip: IpAddr,
    verified_fp: &str,
    transfer_id: String,
    sender_alias: String,
    estimated_total_bytes: u64,
    pin: Option<String>,
    save_dir: &Path,
    conflict_policy: ConflictPolicy,
    auth: &SidecarAuthConfig,
    limits: &SidecarLimits,
    pin_limiter: &PinRateLimiter,
    sessions: Arc<Mutex<HashMap<String, ParallelSessionSlot>>>,
    active_dir_transfers: Arc<Mutex<HashSet<String>>>,
    active_dir_paths: Arc<Mutex<HashSet<PathBuf>>>,
    dir_store: Arc<DirTransferStore>,
    events_tx: mpsc::Sender<FastEvent>,
) -> Result<()>
where
    R: AsyncBufRead + AsyncReadExt + Unpin,
    W: AsyncWrite + Unpin,
{
    let dest_root = match authorize_sidecar_peer_with_rate_limit(
        auth,
        pin_limiter,
        peer_ip,
        verified_fp,
        pin.as_deref(),
        save_dir,
    )
    .await
    {
        Ok(dir) => dir,
        Err(code) => {
            write_json_line(
                w,
                &DirSessionAck {
                    ok: false,
                    status: code.to_string(),
                    next_expected_segment: 0,
                    files_committed: 0,
                    bytes_committed: 0,
                },
            )
            .await?;
            anyhow::bail!("dir session rejected: {code}");
        }
    };

    if let Err(code) = validate_transfer_id(&transfer_id) {
        write_json_line(
            w,
            &DirSessionAck {
                ok: false,
                status: code.to_string(),
                next_expected_segment: 0,
                files_committed: 0,
                bytes_committed: 0,
            },
        )
        .await?;
        anyhow::bail!("dir session rejected: {code}");
    }

    // Lock transfer_id to prevent concurrent writers on the same transfer checkpoint.
    {
        let mut active = active_dir_transfers.lock().await;
        if active.contains(&transfer_id) {
            write_json_line(
                w,
                &DirSessionAck {
                    ok: false,
                    status: "transfer_in_progress".to_string(),
                    next_expected_segment: 0,
                    files_committed: 0,
                    bytes_committed: 0,
                },
            )
            .await?;
            anyhow::bail!("dir transfer {transfer_id} is already active");
        }
        active.insert(transfer_id.clone());
    }

    let session_result: Result<()> = async {
        tokio::fs::create_dir_all(&dest_root).await?;
        let canon_dest_root = tokio::fs::canonicalize(&dest_root).await?;
        let now = now_unix();
        let ttl_secs = limits.transfer_checkpoint_ttl.as_secs().max(1);

        let (mut meta, init_status) = match dir_store.load_meta(&transfer_id) {
            Err(code) => {
                write_json_line(
                    w,
                    &DirSessionAck {
                        ok: false,
                        status: code.to_string(),
                        next_expected_segment: 0,
                        files_committed: 0,
                        bytes_committed: 0,
                    },
                )
                .await?;
                anyhow::bail!("dir checkpoint load failed: {code}");
            }
            Ok(Some(mut existing)) => {
                if !existing.peer_fingerprint.eq_ignore_ascii_case(verified_fp) {
                    write_json_line(
                        w,
                        &DirSessionAck {
                            ok: false,
                            status: "unauthorized".to_string(),
                            next_expected_segment: 0,
                            files_committed: 0,
                            bytes_committed: 0,
                        },
                    )
                    .await?;
                    anyhow::bail!(
                        "peer attempted unauthorized reuse of transfer checkpoint {transfer_id}"
                    );
                }
                match existing.state {
                    TransferLifecycleState::Cancelled => {
                        write_json_line(
                            w,
                            &DirSessionAck {
                                ok: false,
                                status: "transfer_cancelled".to_string(),
                                next_expected_segment: 0,
                                files_committed: 0,
                                bytes_committed: 0,
                            },
                        )
                        .await?;
                        anyhow::bail!("dir transfer {transfer_id} was cancelled");
                    }
                    TransferLifecycleState::Expired => {
                        write_json_line(
                            w,
                            &DirSessionAck {
                                ok: false,
                                status: "transfer_expired".to_string(),
                                next_expected_segment: 0,
                                files_committed: 0,
                                bytes_committed: 0,
                            },
                        )
                        .await?;
                        anyhow::bail!("dir transfer {transfer_id} has expired");
                    }
                    TransferLifecycleState::Completed => {
                        write_json_line(
                            w,
                            &DirSessionAck {
                                ok: false,
                                status: "transfer_completed".to_string(),
                                next_expected_segment: existing.next_expected_segment,
                                files_committed: existing.files_committed,
                                bytes_committed: existing.bytes_committed,
                            },
                        )
                        .await?;
                        anyhow::bail!("dir transfer {transfer_id} is already completed");
                    }
                    TransferLifecycleState::Failed => {
                        write_json_line(
                            w,
                            &DirSessionAck {
                                ok: false,
                                status: "checkpoint_corrupt".to_string(),
                                next_expected_segment: 0,
                                files_committed: 0,
                                bytes_committed: 0,
                            },
                        )
                        .await?;
                        anyhow::bail!("dir transfer {transfer_id} is in failed state");
                    }
                    TransferLifecycleState::Active => {}
                }
                if now > existing.expires_unix {
                    if let Some(active) = existing.active_file.take() {
                        let _ = tokio::fs::remove_file(&active.part_path).await;
                    }
                    existing.state = TransferLifecycleState::Expired;
                    existing.updated_unix = now;
                    let _ = dir_store.save_meta_async(&existing).await;
                    dir_store.remove_segment_journals(&transfer_id).await;
                    write_json_line(
                        w,
                        &DirSessionAck {
                            ok: false,
                            status: "transfer_expired".to_string(),
                            next_expected_segment: 0,
                            files_committed: 0,
                            bytes_committed: 0,
                        },
                    )
                    .await?;
                    anyhow::bail!("dir transfer {transfer_id} expired");
                }
                if existing.save_root != canon_dest_root {
                    write_json_line(
                        w,
                        &DirSessionAck {
                            ok: false,
                            status: "unauthorized".to_string(),
                            next_expected_segment: 0,
                            files_committed: 0,
                            bytes_committed: 0,
                        },
                    )
                    .await?;
                    anyhow::bail!("dir transfer {transfer_id} save root mismatch");
                }
                existing.updated_unix = now;
                existing.expires_unix = now.saturating_add(ttl_secs);
                dir_store.save_meta_async(&existing).await?;
                (existing, "resume")
            }
            Ok(None) => {
                if estimated_total_bytes > limits.max_transfer_bytes {
                    write_json_line(
                        w,
                        &DirSessionAck {
                            ok: false,
                            status: "transfer_too_large".to_string(),
                            next_expected_segment: 0,
                            files_committed: 0,
                            bytes_committed: 0,
                        },
                    )
                    .await?;
                    anyhow::bail!("estimated transfer size exceeds max_transfer_bytes");
                }
                if estimated_total_bytes > 0
                    && let Err(code) = check_free_space(
                        &canon_dest_root,
                        estimated_total_bytes,
                        limits.min_free_space_reserve_bytes,
                        limits.free_space_override_bytes,
                    )
                {
                    write_json_line(
                        w,
                        &DirSessionAck {
                            ok: false,
                            status: code.to_string(),
                            next_expected_segment: 0,
                            files_committed: 0,
                            bytes_committed: 0,
                        },
                    )
                    .await?;
                    anyhow::bail!("dir session preflight rejected: {code}");
                }
                let created = ReceiverTransferCheckpoint {
                    version: CHECKPOINT_SCHEMA_VERSION,
                    transfer_id: transfer_id.clone(),
                    peer_fingerprint: verified_fp.to_string(),
                    sender_alias,
                    save_root: canon_dest_root.clone(),
                    conflict_policy,
                    state: TransferLifecycleState::Active,
                    created_unix: now,
                    updated_unix: now,
                    expires_unix: now.saturating_add(ttl_secs),
                    estimated_total_bytes,
                    bytes_committed: 0,
                    files_committed: 0,
                    files_skipped: 0,
                    directories_created: 0,
                    entries_accepted: 0,
                    next_expected_segment: 0,
                    highest_segment_received: None,
                    final_segment_received: false,
                    active_file: None,
                };
                dir_store.save_meta_async(&created).await?;
                (created, "fresh")
            }
        };

        write_json_line(
            w,
            &DirSessionAck {
                ok: true,
                status: init_status.to_string(),
                next_expected_segment: meta.next_expected_segment,
                files_committed: meta.files_committed,
                bytes_committed: meta.bytes_committed,
            },
        )
        .await?;

        let mut cached_seg_idx: Option<u32> = None;
        let mut cached_completed: HashMap<String, CompletedFileRecord> = HashMap::new();
        let mut files_since_meta_sync = 0u64;
        let max_cmd_line = MAX_MANIFEST_SEGMENT_BYTES.saturating_add(64 * 1024);
        let mut buf = vec![0u8; BUF_SIZE];

        while let Some(cmd_line) =
            read_bounded_line(reader, max_cmd_line, limits.header_read_timeout).await?
        {
            let cmd: DirCommand = match serde_json::from_str(cmd_line.trim()) {
                Ok(c) => c,
                Err(_) => {
                    write_ack(w, false, "manifest_invalid").await?;
                    anyhow::bail!("malformed directory transfer command JSON");
                }
            };

            match cmd {
                DirCommand::Segment {
                    segment_index,
                    is_final,
                    entries,
                } => {
                    if entries.len() > limits.max_manifest_segment_entries {
                        write_json_line(
                            w,
                            &DirSegmentAck {
                                ok: false,
                                status: "too_many_entries".to_string(),
                                directories_created: 0,
                            },
                        )
                        .await?;
                        anyhow::bail!("manifest segment entry count exceeds limit");
                    }
                    if segment_index > meta.next_expected_segment {
                        write_json_line(
                            w,
                            &DirSegmentAck {
                                ok: false,
                                status: "segment_out_of_order".to_string(),
                                directories_created: 0,
                            },
                        )
                        .await?;
                        anyhow::bail!(
                            "out-of-order segment {segment_index} > expected {}",
                            meta.next_expected_segment
                        );
                    }
                    if meta.final_segment_received && segment_index > meta.next_expected_segment {
                        write_json_line(
                            w,
                            &DirSegmentAck {
                                ok: false,
                                status: "segment_out_of_order".to_string(),
                                directories_created: 0,
                            },
                        )
                        .await?;
                        anyhow::bail!("segment received after final segment");
                    }

                    // Load completed map for this segment (bounded to one segment in memory).
                    if cached_seg_idx != Some(segment_index) {
                        cached_completed = match dir_store
                            .load_segment_completed(&meta.transfer_id, segment_index)
                        {
                            Ok(m) => m,
                            Err(code) => {
                                write_json_line(
                                    w,
                                    &DirSegmentAck {
                                        ok: false,
                                        status: code.to_string(),
                                        directories_created: 0,
                                    },
                                )
                                .await?;
                                anyhow::bail!("failed to load segment journal: {code}");
                            }
                        };
                        cached_seg_idx = Some(segment_index);
                    }

                    // Validate every manifest entry before touching the filesystem.
                    let mut seen_paths: HashSet<String> = HashSet::with_capacity(entries.len());
                    let mut validated_dirs: Vec<String> = Vec::new();
                    let mut segment_needed_bytes = 0u64;
                    let mut segment_total_bytes = 0u64;

                    for entry in &entries {
                        let safe_rel = match sanitize_manifest_rel_path(&entry.rel_path) {
                            Ok(p) => p,
                            Err(code) => {
                                write_json_line(
                                    w,
                                    &DirSegmentAck {
                                        ok: false,
                                        status: code.to_string(),
                                        directories_created: 0,
                                    },
                                )
                                .await?;
                                anyhow::bail!("unsafe manifest path rejected: {code}");
                            }
                        };
                        if !seen_paths.insert(safe_rel.clone()) {
                            write_json_line(
                                w,
                                &DirSegmentAck {
                                    ok: false,
                                    status: "manifest_invalid".to_string(),
                                    directories_created: 0,
                                },
                            )
                            .await?;
                            anyhow::bail!("duplicate relative path in manifest segment");
                        }
                        match entry.kind {
                            ManifestEntryKind::Directory => {
                                if entry.size != 0 {
                                    write_json_line(
                                        w,
                                        &DirSegmentAck {
                                            ok: false,
                                            status: "manifest_invalid".to_string(),
                                            directories_created: 0,
                                        },
                                    )
                                    .await?;
                                    anyhow::bail!("directory entry has non-zero size");
                                }
                                validated_dirs.push(safe_rel);
                            }
                            ManifestEntryKind::File => {
                                if entry.size > limits.max_file_bytes {
                                    write_json_line(
                                        w,
                                        &DirSegmentAck {
                                            ok: false,
                                            status: "file_too_large".to_string(),
                                            directories_created: 0,
                                        },
                                    )
                                    .await?;
                                    anyhow::bail!("manifest file exceeds max_file_bytes");
                                }
                                let Some(next_seg_total) =
                                    segment_total_bytes.checked_add(entry.size)
                                else {
                                    write_json_line(
                                        w,
                                        &DirSegmentAck {
                                            ok: false,
                                            status: "transfer_too_large".to_string(),
                                            directories_created: 0,
                                        },
                                    )
                                    .await?;
                                    anyhow::bail!("manifest byte total overflow");
                                };
                                if next_seg_total > limits.max_transfer_bytes {
                                    write_json_line(
                                        w,
                                        &DirSegmentAck {
                                            ok: false,
                                            status: "transfer_too_large".to_string(),
                                            directories_created: 0,
                                        },
                                    )
                                    .await?;
                                    anyhow::bail!("manifest segment exceeds max_transfer_bytes");
                                }
                                segment_total_bytes = next_seg_total;
                                if !cached_completed.contains_key(&safe_rel) {
                                    let already_on_part = meta
                                        .active_file
                                        .as_ref()
                                        .filter(|a| a.rel_path == safe_rel)
                                        .map(|a| a.bytes_received.min(entry.size))
                                        .unwrap_or(0);
                                    let rem = entry.size.saturating_sub(already_on_part);
                                    segment_needed_bytes =
                                        segment_needed_bytes.saturating_add(rem);
                                }
                            }
                        }
                    }

                    let is_new_segment = meta
                        .highest_segment_received
                        .is_none_or(|highest| segment_index > highest);
                    if is_new_segment {
                        let Some(next_entries) =
                            meta.entries_accepted.checked_add(entries.len() as u64)
                        else {
                            write_json_line(
                                w,
                                &DirSegmentAck {
                                    ok: false,
                                    status: "too_many_entries".to_string(),
                                    directories_created: 0,
                                },
                            )
                            .await?;
                            anyhow::bail!("transfer entry count overflow");
                        };
                        if next_entries > limits.max_total_transfer_entries {
                            write_json_line(
                                w,
                                &DirSegmentAck {
                                    ok: false,
                                    status: "too_many_entries".to_string(),
                                    directories_created: 0,
                                },
                            )
                            .await?;
                            anyhow::bail!("total transfer entry count exceeds limit");
                        }
                        meta.entries_accepted = next_entries;
                        meta.highest_segment_received = Some(segment_index);
                    }

                    if segment_needed_bytes > 0
                        && let Err(code) = check_free_space(
                            &meta.save_root,
                            segment_needed_bytes,
                            limits.min_free_space_reserve_bytes,
                            limits.free_space_override_bytes,
                        )
                    {
                        write_json_line(
                            w,
                            &DirSegmentAck {
                                ok: false,
                                status: code.to_string(),
                                directories_created: 0,
                            },
                        )
                        .await?;
                        anyhow::bail!("segment free-space preflight rejected: {code}");
                    }

                    let mut dirs_created_now = 0u64;
                    for dir_rel in validated_dirs {
                        if let Err(code) =
                            create_safe_dir_all(&meta.save_root, Path::new(&dir_rel)).await
                        {
                            write_json_line(
                                w,
                                &DirSegmentAck {
                                    ok: false,
                                    status: code.to_string(),
                                    directories_created: dirs_created_now,
                                },
                            )
                            .await?;
                            anyhow::bail!("safe directory creation rejected: {code}");
                        }
                        dirs_created_now = dirs_created_now.saturating_add(1);
                    }

                    meta.directories_created =
                        meta.directories_created.saturating_add(dirs_created_now);
                    if is_final {
                        meta.final_segment_received = true;
                    }
                    let now_seg = now_unix();
                    meta.updated_unix = now_seg;
                    meta.expires_unix = now_seg.saturating_add(ttl_secs);
                    dir_store.save_meta_async(&meta).await?;

                    write_json_line(
                        w,
                        &DirSegmentAck {
                            ok: true,
                            status: "ok".to_string(),
                            directories_created: dirs_created_now,
                        },
                    )
                    .await?;
                }
                DirCommand::FileStart {
                    segment_index,
                    rel_path,
                    total_bytes,
                    blake3_expected,
                } => {
                    let safe_rel = match sanitize_manifest_rel_path(&rel_path) {
                        Ok(p) => p,
                        Err(code) => {
                            write_json_line(
                                w,
                                &DirFileStartAck {
                                    ok: false,
                                    status: code.to_string(),
                                    offset: 0,
                                },
                            )
                            .await?;
                            anyhow::bail!("unsafe file path rejected: {code}");
                        }
                    };
                    if !is_valid_blake3_hex(&blake3_expected) {
                        write_json_line(
                            w,
                            &DirFileStartAck {
                                ok: false,
                                status: "invalid_blake3".to_string(),
                                offset: 0,
                            },
                        )
                        .await?;
                        anyhow::bail!("invalid blake3_expected digest");
                    }
                    if total_bytes > limits.max_file_bytes {
                        write_json_line(
                            w,
                            &DirFileStartAck {
                                ok: false,
                                status: "file_too_large".to_string(),
                                offset: 0,
                            },
                        )
                        .await?;
                        anyhow::bail!("file exceeds max_file_bytes");
                    }
                    if segment_index > meta.next_expected_segment {
                        write_json_line(
                            w,
                            &DirFileStartAck {
                                ok: false,
                                status: "segment_out_of_order".to_string(),
                                offset: 0,
                            },
                        )
                        .await?;
                        anyhow::bail!("file segment_index out of order");
                    }

                    if cached_seg_idx != Some(segment_index) {
                        cached_completed = match dir_store
                            .load_segment_completed(&meta.transfer_id, segment_index)
                        {
                            Ok(m) => m,
                            Err(code) => {
                                write_json_line(
                                    w,
                                    &DirFileStartAck {
                                        ok: false,
                                        status: code.to_string(),
                                        offset: 0,
                                    },
                                )
                                .await?;
                                anyhow::bail!("failed to load segment journal: {code}");
                            }
                        };
                        cached_seg_idx = Some(segment_index);
                    }

                    // 1. Skip already verified completed files from this transfer's checkpoint.
                    if let Some(done_rec) = cached_completed.get(&safe_rel)
                        && done_rec.size == total_bytes
                        && done_rec.blake3_hex.eq_ignore_ascii_case(&blake3_expected)
                        && let Ok(disk_meta) =
                            tokio::fs::symlink_metadata(&done_rec.final_path).await
                        && disk_meta.is_file()
                        && !disk_meta.file_type().is_symlink()
                        && disk_meta.len() == total_bytes
                    {
                        write_json_line(
                            w,
                            &DirFileStartAck {
                                ok: true,
                                status: "skip_completed".to_string(),
                                offset: total_bytes,
                            },
                        )
                        .await?;
                        continue;
                    }

                    // 2. Check for resumable partial `.sff.part` recorded in meta.active_file.
                    let mut resumed_open: Option<(PathBuf, PathBuf, u64, tokio::fs::File)> = None;
                    if let Some(active) = meta.active_file.clone()
                        && active.rel_path == safe_rel
                        && active.total_bytes == total_bytes
                        && active.blake3_expected.eq_ignore_ascii_case(&blake3_expected)
                    {
                        if let Err(code) =
                            ensure_no_symlink_escape(&meta.save_root, Path::new(&safe_rel)).await
                        {
                            write_json_line(
                                w,
                                &DirFileStartAck {
                                    ok: false,
                                    status: code.to_string(),
                                    offset: 0,
                                },
                            )
                            .await?;
                            anyhow::bail!("symlink escape rejected on resume: {code}");
                        }
                        if let Ok(part_meta) =
                            tokio::fs::symlink_metadata(&active.part_path).await
                            && part_meta.is_file()
                            && !part_meta.file_type().is_symlink()
                        {
                            {
                                let mut locked = active_dir_paths.lock().await;
                                if locked.contains(&active.part_path)
                                    || locked.contains(&active.final_path)
                                {
                                    write_json_line(
                                        w,
                                        &DirFileStartAck {
                                            ok: false,
                                            status: "path_in_use".to_string(),
                                            offset: 0,
                                        },
                                    )
                                    .await?;
                                    anyhow::bail!("resume destination path already in use");
                                }
                                locked.insert(active.part_path.clone());
                                locked.insert(active.final_path.clone());
                            }
                            match tokio::fs::OpenOptions::new()
                                .read(true)
                                .write(true)
                                .open(&active.part_path)
                                .await
                            {
                                Ok(mut f) => {
                                    let disk_len = f
                                        .metadata()
                                        .await
                                        .map(|m| m.len())
                                        .unwrap_or(0)
                                        .min(total_bytes);
                                    let rem = total_bytes.saturating_sub(disk_len);
                                    if rem > 0
                                        && let Err(code) = check_free_space(
                                            &meta.save_root,
                                            rem,
                                            limits.min_free_space_reserve_bytes,
                                            limits.free_space_override_bytes,
                                        )
                                    {
                                        drop(f);
                                        release_dir_paths(
                                            &active_dir_paths,
                                            &active.part_path,
                                            &active.final_path,
                                        )
                                        .await;
                                        write_json_line(
                                            w,
                                            &DirFileStartAck {
                                                ok: false,
                                                status: code.to_string(),
                                                offset: 0,
                                            },
                                        )
                                        .await?;
                                        anyhow::bail!("insufficient space on resume");
                                    }
                                    f.set_len(disk_len).await?;
                                    f.seek(SeekFrom::Start(disk_len)).await?;
                                    resumed_open =
                                        Some((active.part_path, active.final_path, disk_len, f));
                                }
                                Err(_) => {
                                    release_dir_paths(
                                        &active_dir_paths,
                                        &active.part_path,
                                        &active.final_path,
                                    )
                                    .await;
                                }
                            }
                        }
                    }

                    // 3. Otherwise start a fresh destination file (checking caps, symlinks, conflicts, free space).
                    let (part_path, final_path, start_offset, start_status, mut file) =
                        if let Some((part, dest, off, f)) = resumed_open {
                            (part, dest, off, "resume", f)
                        } else {
                            let Some(next_total) = meta.bytes_committed.checked_add(total_bytes)
                            else {
                                write_json_line(
                                    w,
                                    &DirFileStartAck {
                                        ok: false,
                                        status: "transfer_too_large".to_string(),
                                        offset: 0,
                                    },
                                )
                                .await?;
                                anyhow::bail!("transfer byte counter overflow");
                            };
                            if next_total > limits.max_transfer_bytes {
                                write_json_line(
                                    w,
                                    &DirFileStartAck {
                                        ok: false,
                                        status: "transfer_too_large".to_string(),
                                        offset: 0,
                                    },
                                )
                                .await?;
                                anyhow::bail!("aggregate transfer exceeds max_transfer_bytes");
                            }

                            let rel_pb = Path::new(&safe_rel);
                            if let Some(parent) = rel_pb.parent()
                                && !parent.as_os_str().is_empty()
                                && let Err(code) =
                                    create_safe_dir_all(&meta.save_root, parent).await
                            {
                                write_json_line(
                                    w,
                                    &DirFileStartAck {
                                        ok: false,
                                        status: code.to_string(),
                                        offset: 0,
                                    },
                                )
                                .await?;
                                anyhow::bail!("safe parent directory rejected: {code}");
                            }
                            let candidate = match ensure_no_symlink_escape(&meta.save_root, rel_pb)
                                .await
                            {
                                Ok(p) => p,
                                Err(code) => {
                                    write_json_line(
                                        w,
                                        &DirFileStartAck {
                                            ok: false,
                                            status: code.to_string(),
                                            offset: 0,
                                        },
                                    )
                                    .await?;
                                    anyhow::bail!("symlink escape rejected: {code}");
                                }
                            };

                            let mut reserved = active_dir_paths.lock().await.clone();
                            {
                                let guard = sessions.lock().await;
                                for slot in guard.values() {
                                    slot.collect_claimed_paths(&mut reserved);
                                }
                            }
                            let final_path = match resolve_destination_blake3_with_reserved(
                                &candidate,
                                Some(&blake3_expected),
                                Some(total_bytes),
                                meta.conflict_policy,
                                &reserved,
                            )
                            .await
                            {
                                Ok(DestinationDecision::SkipIdentical { existing, sha256_hex }) => {
                                    let rec = CompletedFileRecord {
                                        rel_path: safe_rel.clone(),
                                        size: total_bytes,
                                        blake3_hex: sha256_hex,
                                        final_path: existing,
                                    };
                                    dir_store
                                        .append_segment_completed_async(
                                            &meta.transfer_id,
                                            segment_index,
                                            &rec,
                                        )
                                        .await?;
                                    cached_completed.insert(safe_rel.clone(), rec);
                                    meta.files_skipped = meta.files_skipped.saturating_add(1);
                                    meta.updated_unix = now_unix();
                                    files_since_meta_sync = files_since_meta_sync.saturating_add(1);
                                    if files_since_meta_sync >= 64 {
                                        files_since_meta_sync = 0;
                                        dir_store
                                            .sync_segment_journal_async(
                                                &meta.transfer_id,
                                                segment_index,
                                            )
                                            .await;
                                        dir_store.save_meta_async(&meta).await?;
                                    }
                                    write_json_line(
                                        w,
                                        &DirFileStartAck {
                                            ok: true,
                                            status: "skip_identical".to_string(),
                                            offset: total_bytes,
                                        },
                                    )
                                    .await?;
                                    continue;
                                }
                                Ok(DestinationDecision::WriteTo(dest)) => dest,
                                Err(err) if err.kind() == std::io::ErrorKind::IsADirectory => {
                                    write_json_line(
                                        w,
                                        &DirFileStartAck {
                                            ok: false,
                                            status: "path_conflict".to_string(),
                                            offset: 0,
                                        },
                                    )
                                    .await?;
                                    anyhow::bail!("destination path is a directory");
                                }
                                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                                    write_json_line(
                                        w,
                                        &DirFileStartAck {
                                            ok: false,
                                            status: "path_in_use".to_string(),
                                            offset: 0,
                                        },
                                    )
                                    .await?;
                                    anyhow::bail!("destination path in use");
                                }
                                Err(err) => return Err(err.into()),
                            };

                            // Re-verify resolved destination (in case AutoRename picked a sibling).
                            if let Ok(rel_final) = final_path.strip_prefix(&meta.save_root)
                                && let Err(code) =
                                    ensure_no_symlink_escape(&meta.save_root, rel_final).await
                            {
                                write_json_line(
                                    w,
                                    &DirFileStartAck {
                                        ok: false,
                                        status: code.to_string(),
                                        offset: 0,
                                    },
                                )
                                .await?;
                                anyhow::bail!("symlink escape rejected on final path: {code}");
                            }

                            if total_bytes > 0
                                && let Err(code) = check_free_space(
                                    &meta.save_root,
                                    total_bytes,
                                    limits.min_free_space_reserve_bytes,
                                    limits.free_space_override_bytes,
                                )
                            {
                                write_json_line(
                                    w,
                                    &DirFileStartAck {
                                        ok: false,
                                        status: code.to_string(),
                                        offset: 0,
                                    },
                                )
                                .await?;
                                anyhow::bail!("insufficient space for file");
                            }

                            let part_path = part_path_for(&final_path);
                            if let Ok(pm) = tokio::fs::symlink_metadata(&part_path).await
                                && pm.file_type().is_symlink()
                            {
                                write_json_line(
                                    w,
                                    &DirFileStartAck {
                                        ok: false,
                                        status: "symlink_escape".to_string(),
                                        offset: 0,
                                    },
                                )
                                .await?;
                                anyhow::bail!("part path is a symlink");
                            }

                            {
                                let mut locked = active_dir_paths.lock().await;
                                if locked.contains(&part_path) || locked.contains(&final_path) {
                                    write_json_line(
                                        w,
                                        &DirFileStartAck {
                                            ok: false,
                                            status: "path_in_use".to_string(),
                                            offset: 0,
                                        },
                                    )
                                    .await?;
                                    anyhow::bail!("destination path already reserved");
                                }
                                locked.insert(part_path.clone());
                                locked.insert(final_path.clone());
                            }

                            // Clean up any stale previous active_file belonging to a different file.
                            if let Some(prev) = meta.active_file.take()
                                && prev.part_path != part_path
                            {
                                let _ = tokio::fs::remove_file(&prev.part_path).await;
                            }

                            let f = match tokio::fs::OpenOptions::new()
                                .create(true)
                                .truncate(true)
                                .write(true)
                                .read(true)
                                .open(&part_path)
                                .await
                            {
                                Ok(f) => f,
                                Err(err) => {
                                    release_dir_paths(&active_dir_paths, &part_path, &final_path)
                                        .await;
                                    return Err(err.into());
                                }
                            };
                            (part_path, final_path, 0u64, "fresh", f)
                        };

                    // Stream body and always release active_dir_paths on exit.
                    let file_transfer_res: Result<()> = async {
                        meta.active_file = Some(ActivePartialFile {
                            rel_path: safe_rel.clone(),
                            segment_index,
                            total_bytes,
                            blake3_expected: blake3_expected.clone(),
                            part_path: part_path.clone(),
                            final_path: final_path.clone(),
                            bytes_received: start_offset,
                        });
                        meta.updated_unix = now_unix();
                        meta.expires_unix = meta.updated_unix.saturating_add(ttl_secs);
                        // Flush active_file to meta.json immediately for large files (>= 1 MiB)
                        // or resumed files; small files always flush on EOF/disconnect or batch boundary.
                        if total_bytes >= DIR_CHECKPOINT_INTERVAL_BYTES || start_offset > 0 {
                            dir_store.save_meta_async(&meta).await?;
                        }

                        write_json_line(
                            w,
                            &DirFileStartAck {
                                ok: true,
                                status: start_status.to_string(),
                                offset: start_offset,
                            },
                        )
                        .await?;

                        let mut bytes_received = start_offset;
                        let mut since_cp = 0u64;
                        let mut read_err: Option<anyhow::Error> = None;

                        while bytes_received < total_bytes {
                            let want =
                                (total_bytes - bytes_received).min(buf.len() as u64) as usize;
                            let r_res = tokio::time::timeout(
                                limits.body_idle_timeout,
                                reader.read(&mut buf[..want]),
                            )
                            .await;
                            match r_res {
                                Err(_) => {
                                    read_err = Some(anyhow::anyhow!(
                                        "dir file read timed out at {bytes_received}/{total_bytes}"
                                    ));
                                    break;
                                }
                                Ok(Ok(0)) => {
                                    read_err = Some(anyhow::anyhow!(
                                        "dir file EOF at {bytes_received}/{total_bytes}"
                                    ));
                                    break;
                                }
                                Ok(Ok(n)) => {
                                    if let Err(err) = file.write_all(&buf[..n]).await {
                                        read_err = Some(err.into());
                                        break;
                                    }
                                    bytes_received += n as u64;
                                    since_cp += n as u64;
                                    if since_cp >= DIR_CHECKPOINT_INTERVAL_BYTES {
                                        let _ = file.flush().await;
                                        since_cp = 0;
                                        if let Some(a) = meta.active_file.as_mut() {
                                            a.bytes_received = bytes_received;
                                        }
                                        let ts = now_unix();
                                        meta.updated_unix = ts;
                                        meta.expires_unix = ts.saturating_add(ttl_secs);
                                        let _ = dir_store.save_meta_async(&meta).await;
                                    }
                                }
                                Ok(Err(err)) => {
                                    read_err = Some(err.into());
                                    break;
                                }
                            }
                        }

                        file.flush().await?;
                        drop(file);

                        if let Some(err) = read_err {
                            // Preserve `.sff.part` and durably save exact offset for resumption.
                            if let Some(a) = meta.active_file.as_mut() {
                                a.bytes_received = bytes_received;
                            }
                            let ts = now_unix();
                            meta.updated_unix = ts;
                            meta.expires_unix = ts.saturating_add(ttl_secs);
                            let _ = dir_store.save_meta_async(&meta).await;
                            return Err(err);
                        }

                        // Mandatory final BLAKE3 integrity verification before atomic commit.
                        let digest = hash_file_blake3(&part_path).await?;
                        if !digest.blake3_hex.eq_ignore_ascii_case(&blake3_expected) {
                            let _ = tokio::fs::remove_file(&part_path).await;
                            meta.active_file = None;
                            meta.updated_unix = now_unix();
                            let _ = dir_store.save_meta_async(&meta).await;
                            let _ = write_json_line(
                                w,
                                &DirFileFinalAck {
                                    ok: false,
                                    status: "blake3_mismatch".to_string(),
                                    blake3_hex: None,
                                },
                            )
                            .await;
                            anyhow::bail!("BLAKE3 mismatch on directory transfer file");
                        }

                        if let Err(err) = finalize_part(&part_path, &final_path).await {
                            let _ = write_json_line(
                                w,
                                &DirFileFinalAck {
                                    ok: false,
                                    status: "finalize_failed".to_string(),
                                    blake3_hex: None,
                                },
                            )
                            .await;
                            return Err(err.into());
                        }

                        let rec = CompletedFileRecord {
                            rel_path: safe_rel.clone(),
                            size: total_bytes,
                            blake3_hex: digest.blake3_hex.clone(),
                            final_path: final_path.clone(),
                        };
                        dir_store
                            .append_segment_completed_async(&meta.transfer_id, segment_index, &rec)
                            .await?;
                        cached_completed.insert(safe_rel.clone(), rec);

                        meta.active_file = None;
                        meta.files_committed = meta.files_committed.saturating_add(1);
                        meta.bytes_committed = meta.bytes_committed.saturating_add(total_bytes);
                        let ts = now_unix();
                        meta.updated_unix = ts;
                        meta.expires_unix = ts.saturating_add(ttl_secs);
                        files_since_meta_sync = files_since_meta_sync.saturating_add(1);
                        if total_bytes >= DIR_CHECKPOINT_INTERVAL_BYTES
                            || files_since_meta_sync >= 64
                        {
                            files_since_meta_sync = 0;
                            dir_store
                                .sync_segment_journal_async(&meta.transfer_id, segment_index)
                                .await;
                            dir_store.save_meta_async(&meta).await?;
                        }

                        let _ = events_tx
                            .send(FastEvent::FileSaved {
                                rel_path: safe_rel,
                                path: final_path.clone(),
                                bytes: total_bytes,
                                blake3_hex: digest.blake3_hex.clone(),
                                streams: 1,
                            })
                            .await;

                        write_json_line(
                            w,
                            &DirFileFinalAck {
                                ok: true,
                                status: "committed".to_string(),
                                blake3_hex: Some(digest.blake3_hex),
                            },
                        )
                        .await?;
                        Ok(())
                    }
                    .await;

                    release_dir_paths(&active_dir_paths, &part_path, &final_path).await;
                    file_transfer_res?;
                }
                DirCommand::SegmentComplete { segment_index } => {
                    if meta.active_file.is_some() {
                        write_ack(w, false, "manifest_invalid").await?;
                        anyhow::bail!("cannot commit segment while partial file is active");
                    }
                    if segment_index > meta.next_expected_segment {
                        write_ack(w, false, "segment_out_of_order").await?;
                        anyhow::bail!("cannot commit out-of-order segment");
                    }
                    meta.next_expected_segment =
                        meta.next_expected_segment.max(segment_index.saturating_add(1));
                    let ts = now_unix();
                    meta.updated_unix = ts;
                    meta.expires_unix = ts.saturating_add(ttl_secs);
                    files_since_meta_sync = 0;
                    dir_store
                        .sync_segment_journal_async(&meta.transfer_id, segment_index)
                        .await;
                    dir_store.save_meta_async(&meta).await?;
                    write_ack(w, true, "segment_committed").await?;
                }
                DirCommand::Finish => {
                    if !meta.final_segment_received || meta.active_file.is_some() {
                        write_ack(w, false, "manifest_invalid").await?;
                        anyhow::bail!("cannot finish incomplete directory transfer");
                    }
                    meta.state = TransferLifecycleState::Completed;
                    meta.updated_unix = now_unix();
                    dir_store.save_meta_async(&meta).await?;
                    dir_store.remove_segment_journals(&meta.transfer_id).await;
                    let _ = events_tx
                        .send(FastEvent::DirTransferCompleted {
                            transfer_id: meta.transfer_id.clone(),
                            files_committed: meta.files_committed,
                            files_skipped: meta.files_skipped,
                            directories_created: meta.directories_created,
                            bytes_committed: meta.bytes_committed,
                        })
                        .await;
                    write_ack(w, true, "completed").await?;
                    break;
                }
                DirCommand::Cancel { delete_partials } => {
                    if let Some(active) = meta.active_file.take()
                        && delete_partials
                    {
                        let _ = tokio::fs::remove_file(&active.part_path).await;
                    }
                    meta.state = TransferLifecycleState::Cancelled;
                    meta.updated_unix = now_unix();
                    dir_store.save_meta_async(&meta).await?;
                    if delete_partials {
                        dir_store.remove_segment_journals(&meta.transfer_id).await;
                    }
                    write_ack(w, true, "cancelled").await?;
                    break;
                }
            }
        }

        if meta.state == TransferLifecycleState::Active && files_since_meta_sync > 0 {
            if let Some(seg) = cached_seg_idx {
                dir_store
                    .sync_segment_journal_async(&meta.transfer_id, seg)
                    .await;
            }
            let _ = dir_store.save_meta_async(&meta).await;
        }

        Ok(())
    }
    .await;

    active_dir_transfers.lock().await.remove(&transfer_id);
    session_result
}

async fn read_ack<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<FastAck> {
    let Some(line) =
        read_bounded_line(reader, MAX_HEADER_LINE_BYTES, Duration::from_secs(60)).await?
    else {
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
        anyhow::bail!("text send {}", describe_sidecar_rejection(&ack.status));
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
            anyhow::bail!("parallel init {}", describe_sidecar_rejection(&ack.status));
        }
        if ack.status == "done" || ack.status == "skip_identical" {
            return Ok((0, 0));
        }
    }

    let chunk_span = total_bytes.div_ceil(stream_count as u64);
    let mut workers = tokio::task::JoinSet::new();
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

        workers.spawn(async move {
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
        });
    }

    while let Some(res) = workers.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                workers.abort_all();
                while workers.join_next().await.is_some() {}
                return Err(err);
            }
            Err(join_err) => {
                workers.abort_all();
                while workers.join_next().await.is_some() {}
                return Err(join_err.into());
            }
        }
    }
    Ok((total_bytes, actual_streams))
}

/// Send one or more files/directories batched over a single mTLS `sff-v1` TCP stream,
/// with per-file `SkipIdentical` negotiation and verification acks.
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
    w.flush().await?;

    let init_ack = read_ack(&mut reader).await?;
    if !init_ack.ok {
        anyhow::bail!("batch init {}", describe_sidecar_rejection(&init_ack.status));
    }

    let mut files_transferred = 0usize;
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
        w.flush().await?;

        let file_ready = read_ack(&mut reader).await?;
        if !file_ready.ok {
            anyhow::bail!("batch file '{}' rejected: {}", rel, file_ready.status);
        }
        if file_ready.status == "skip_identical" {
            continue;
        }

        let mut file = tokio::fs::File::open(abs).await?;
        let mut remaining = digest.bytes;
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = file.read(&mut buf[..want]).await?;
            if n == 0 {
                anyhow::bail!("unexpected EOF reading batch file '{}'", abs.display());
            }
            w.write_all(&buf[..n]).await?;
            remaining -= n as u64;
        }
        w.flush().await?;

        let file_done = read_ack(&mut reader).await?;
        if !file_done.ok {
            anyhow::bail!("batch file '{}' failed: {}", rel, file_done.status);
        }
        files_transferred += 1;
        total_bytes += digest.bytes;
    }

    let ack = read_ack(&mut reader).await?;
    if !ack.ok {
        anyhow::bail!("batch transfer failed: {}", ack.status);
    }
    Ok((files_transferred, total_bytes))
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
