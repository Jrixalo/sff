//! `sff-v1` optional fast transport mode for SFF-to-SFF transfers.
//!
//! Keeps upstream LocalSend Protocol v2.2 untouched while adding:
//! - Parallel chunked TCP streams for large files (default 4 streams)
//! - Batched recursive folder transfer with safe relative paths
//! - Instant UTF-8 text / clipboard messages

use crate::device_cert::DeviceIdentity;
use crate::dir_transfer::{
    ActivePartialFile, CHECKPOINT_SCHEMA_VERSION, CompletedFileRecord,
    DIR_CHECKPOINT_INTERVAL_BYTES, DirCapabilities, DirCommand, DirFileFinalAck, DirFileStartAck,
    DirSegmentAck, DirSessionAck, DirSmallBatchAccept, DirSmallBatchCommit, DirTransferStore,
    MAX_MANIFEST_SEGMENT_BYTES, MAX_WORKERS_PER_TRANSFER, ManifestEntryKind,
    ReceiverTransferCheckpoint, SMALL_FILE_BATCH_MAX_BYTES, SMALL_FILE_BATCH_MAX_COUNT,
    SMALL_FILE_BATCH_MAX_FILE_BYTES, SafeDirFd, SegmentJournalWriter, SmallBatchFileOffer,
    TransferLifecycleState, is_valid_blake3_hex, sanitize_manifest_rel_path, validate_transfer_id,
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
const BUF_SIZE: usize = 1024 * 1024; // 1 MiB streaming buffer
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
    /// Bounded auxiliary mTLS worker stream attached to an active `DirSession`
    /// owned by the exact same verified client certificate fingerprint.
    DirWorker {
        transfer_id: String,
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
    start_fast_server_on(
        None,
        port,
        save_dir,
        conflict_policy,
        auth,
        limits,
        events_tx,
    )
    .await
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

struct ActiveDirSession {
    owner_fingerprint: String,
    root_fd: Arc<SafeDirFd>,
    meta: ReceiverTransferCheckpoint,
    cached_seg_idx: Option<u32>,
    cached_completed: HashMap<String, CompletedFileRecord>,
    journal: Option<SegmentJournalWriter>,
    files_since_meta_sync: u64,
    active_workers: usize,
}

impl ActiveDirSession {
    fn ensure_segment_loaded(
        &mut self,
        dir_store: &DirTransferStore,
        segment_index: u32,
    ) -> std::result::Result<(), &'static str> {
        if self.cached_seg_idx == Some(segment_index) {
            return Ok(());
        }
        if let Some(j) = self.journal.as_mut() {
            let _ = j.flush_and_sync();
        }
        self.journal = None;
        self.cached_completed =
            dir_store.load_segment_completed(&self.meta.transfer_id, segment_index)?;
        self.cached_seg_idx = Some(segment_index);
        Ok(())
    }

    fn append_journal_record(
        &mut self,
        dir_store: &DirTransferStore,
        segment_index: u32,
        record: &CompletedFileRecord,
    ) -> Result<()> {
        let need_open = self
            .journal
            .as_ref()
            .is_none_or(|j| j.segment_index != segment_index);
        if need_open {
            if let Some(j) = self.journal.as_mut() {
                let _ = j.flush_and_sync();
            }
            self.journal =
                Some(dir_store.open_segment_journal(&self.meta.transfer_id, segment_index)?);
        }
        if let Some(j) = self.journal.as_mut() {
            j.append_record(record)?;
        }
        Ok(())
    }

    fn flush_journal(&mut self, sync: bool) {
        if let Some(j) = self.journal.as_mut() {
            if sync {
                let _ = j.flush_and_sync();
            } else {
                let _ = j.flush();
            }
        }
    }
}

type ActiveDirSessionsMap = Arc<Mutex<HashMap<String, Arc<Mutex<ActiveDirSession>>>>>;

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
    let active_dir_transfers: ActiveDirSessionsMap = Arc::new(Mutex::new(HashMap::new()));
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
        reader
            .take((max_bytes + 1) as u64)
            .read_until(b'\n', &mut buf),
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
    active_dir_transfers: ActiveDirSessionsMap,
    active_dir_paths: Arc<Mutex<HashSet<PathBuf>>>,
    dir_store: Arc<DirTransferStore>,
    events_tx: mpsc::Sender<FastEvent>,
) -> Result<()> {
    let verified_fp = extract_verified_client_fingerprint(&stream)?;
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(64 * 1024, r);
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
                if !digest
                    .blake3_hex
                    .eq_ignore_ascii_case(&sess.blake3_expected)
                {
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
                if !digest
                    .blake3_hex
                    .eq_ignore_ascii_case(&entry.blake3_expected)
                {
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
                if active.contains_key(&transfer_id) {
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
        FastHeader::DirWorker { transfer_id, pin } => {
            handle_dir_worker(
                &mut reader,
                &mut w,
                peer_ip,
                &verified_fp,
                transfer_id,
                pin,
                save_dir,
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
async fn handle_dir_worker<R, W>(
    reader: &mut R,
    w: &mut W,
    peer_ip: IpAddr,
    verified_fp: &str,
    transfer_id: String,
    pin: Option<String>,
    save_dir: &Path,
    auth: &SidecarAuthConfig,
    limits: &SidecarLimits,
    pin_limiter: &PinRateLimiter,
    sessions: Arc<Mutex<HashMap<String, ParallelSessionSlot>>>,
    active_dir_transfers: ActiveDirSessionsMap,
    active_dir_paths: Arc<Mutex<HashSet<PathBuf>>>,
    dir_store: Arc<DirTransferStore>,
    events_tx: mpsc::Sender<FastEvent>,
) -> Result<()>
where
    R: AsyncBufRead + AsyncReadExt + Unpin,
    W: AsyncWrite + Unpin,
{
    if let Err(code) = authorize_sidecar_peer_with_rate_limit(
        auth,
        pin_limiter,
        peer_ip,
        verified_fp,
        pin.as_deref(),
        save_dir,
    )
    .await
    {
        write_ack(w, false, code).await?;
        anyhow::bail!("dir worker rejected: {code}");
    }
    if let Err(code) = validate_transfer_id(&transfer_id) {
        write_ack(w, false, code).await?;
        anyhow::bail!("dir worker rejected: {code}");
    }

    let session_arc = {
        let map = active_dir_transfers.lock().await;
        map.get(&transfer_id).cloned()
    };
    let Some(session_arc) = session_arc else {
        write_ack(w, false, "transfer_not_found").await?;
        anyhow::bail!("dir worker requested unknown or inactive transfer {transfer_id}");
    };

    {
        let mut s = session_arc.lock().await;
        if !s.owner_fingerprint.eq_ignore_ascii_case(verified_fp) {
            write_ack(w, false, "unauthorized").await?;
            anyhow::bail!("dir worker peer does not own transfer {transfer_id}");
        }
        if s.active_workers >= MAX_WORKERS_PER_TRANSFER {
            write_ack(w, false, "transfer_in_progress").await?;
            anyhow::bail!("dir worker cap reached for transfer {transfer_id}");
        }
        s.active_workers = s.active_workers.saturating_add(1);
    }

    let worker_res: Result<()> = async {
        write_ack(w, true, "ready").await?;
        let max_cmd_line = MAX_MANIFEST_SEGMENT_BYTES.saturating_add(64 * 1024);
        let mut buf = vec![0u8; BUF_SIZE];

        while let Some(cmd_line) =
            read_bounded_line(reader, max_cmd_line, limits.header_read_timeout).await?
        {
            let cmd: DirCommand = match serde_json::from_str(cmd_line.trim()) {
                Ok(c) => c,
                Err(_) => {
                    write_ack(w, false, "manifest_invalid").await?;
                    anyhow::bail!("malformed dir worker command JSON");
                }
            };
            match cmd {
                DirCommand::FileStart {
                    segment_index,
                    rel_path,
                    total_bytes,
                    blake3_expected,
                } => {
                    handle_dir_file_start(
                        reader,
                        w,
                        &session_arc,
                        &dir_store,
                        &sessions,
                        &active_dir_paths,
                        limits,
                        &events_tx,
                        &mut buf,
                        segment_index,
                        rel_path,
                        total_bytes,
                        blake3_expected,
                    )
                    .await?;
                }
                DirCommand::SmallBatchOffer {
                    segment_index,
                    files,
                } => {
                    handle_dir_small_batch(
                        reader,
                        w,
                        &session_arc,
                        &dir_store,
                        &sessions,
                        &active_dir_paths,
                        limits,
                        &events_tx,
                        segment_index,
                        files,
                    )
                    .await?;
                }
                _ => {
                    write_ack(w, false, "manifest_invalid").await?;
                    anyhow::bail!("unsupported control command on dir worker connection");
                }
            }
        }
        Ok(())
    }
    .await;

    {
        let mut s = session_arc.lock().await;
        s.active_workers = s.active_workers.saturating_sub(1);
    }
    worker_res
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
    active_dir_transfers: ActiveDirSessionsMap,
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
                    capabilities: DirCapabilities::default(),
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
                capabilities: DirCapabilities::default(),
            },
        )
        .await?;
        anyhow::bail!("dir session rejected: {code}");
    }

    let root_fd = match SafeDirFd::open_root(&dest_root) {
        Ok(fd) => Arc::new(fd),
        Err(code) => {
            write_json_line(
                w,
                &DirSessionAck {
                    ok: false,
                    status: code.to_string(),
                    next_expected_segment: 0,
                    files_committed: 0,
                    bytes_committed: 0,
                    capabilities: DirCapabilities::default(),
                },
            )
            .await?;
            anyhow::bail!("failed to open safe root directory: {code}");
        }
    };
    let canon_dest_root = root_fd.path().to_path_buf();
    let now = now_unix();
    let ttl_secs = limits.transfer_checkpoint_ttl.as_secs().max(1);

    // Atomically check that transfer_id is not already held by another primary session.
    let session_arc = {
        let mut active = active_dir_transfers.lock().await;
        if active.contains_key(&transfer_id) {
            write_json_line(
                w,
                &DirSessionAck {
                    ok: false,
                    status: "transfer_in_progress".to_string(),
                    next_expected_segment: 0,
                    files_committed: 0,
                    bytes_committed: 0,
                    capabilities: DirCapabilities::default(),
                },
            )
            .await?;
            anyhow::bail!("dir transfer {transfer_id} is already active");
        }

        let (meta, init_status) = match dir_store.load_meta(&transfer_id) {
            Err(code) => {
                write_json_line(
                    w,
                    &DirSessionAck {
                        ok: false,
                        status: code.to_string(),
                        next_expected_segment: 0,
                        files_committed: 0,
                        bytes_committed: 0,
                        capabilities: DirCapabilities::default(),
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
                            capabilities: DirCapabilities::default(),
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
                                capabilities: DirCapabilities::default(),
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
                                capabilities: DirCapabilities::default(),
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
                                capabilities: DirCapabilities::default(),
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
                                capabilities: DirCapabilities::default(),
                            },
                        )
                        .await?;
                        anyhow::bail!("dir transfer {transfer_id} is in failed state");
                    }
                    TransferLifecycleState::Active => {}
                }
                if now > existing.expires_unix {
                    for active_p in existing.drain_all_active_partials() {
                        let _ = tokio::fs::remove_file(&active_p.part_path).await;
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
                            capabilities: DirCapabilities::default(),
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
                            capabilities: DirCapabilities::default(),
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
                            capabilities: DirCapabilities::default(),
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
                            capabilities: DirCapabilities::default(),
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
                    active_files: Vec::new(),
                };
                dir_store.save_meta_async(&created).await?;
                (created, "fresh")
            }
        };

        let ack = DirSessionAck {
            ok: true,
            status: init_status.to_string(),
            next_expected_segment: meta.next_expected_segment,
            files_committed: meta.files_committed,
            bytes_committed: meta.bytes_committed,
            capabilities: DirCapabilities::phase3_full(),
        };
        let arc = Arc::new(Mutex::new(ActiveDirSession {
            owner_fingerprint: verified_fp.to_string(),
            root_fd,
            meta,
            cached_seg_idx: None,
            cached_completed: HashMap::new(),
            journal: None,
            files_since_meta_sync: 0,
            active_workers: 1,
        }));
        active.insert(transfer_id.clone(), arc.clone());
        drop(active);

        write_json_line(w, &ack).await?;
        arc
    };

    let session_result: Result<()> = async {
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
                    let seg_res = {
                        let mut s = session_arc.lock().await;
                        if entries.len() > limits.max_manifest_segment_entries {
                            Err((
                                "too_many_entries",
                                "manifest segment entry count exceeds limit",
                            ))
                        } else if segment_index > s.meta.next_expected_segment {
                            Err(("segment_out_of_order", "out-of-order segment"))
                        } else if let Err(code) = s.ensure_segment_loaded(&dir_store, segment_index)
                        {
                            Err((code, "failed to load segment journal"))
                        } else {
                            let mut seen_paths: HashSet<String> =
                                HashSet::with_capacity(entries.len());
                            let mut validated_dirs: Vec<String> = Vec::new();
                            let mut segment_needed_bytes = 0u64;
                            let mut segment_total_bytes = 0u64;
                            let mut validation_err: Option<(&'static str, &'static str)> = None;

                            for entry in &entries {
                                let safe_rel = match sanitize_manifest_rel_path(&entry.rel_path) {
                                    Ok(p) => p,
                                    Err(code) => {
                                        validation_err = Some((code, "unsafe manifest path"));
                                        break;
                                    }
                                };
                                if !seen_paths.insert(safe_rel.clone()) {
                                    validation_err =
                                        Some(("manifest_invalid", "duplicate relative path"));
                                    break;
                                }
                                match entry.kind {
                                    ManifestEntryKind::Directory => {
                                        if entry.size != 0 {
                                            validation_err = Some((
                                                "manifest_invalid",
                                                "directory entry has non-zero size",
                                            ));
                                            break;
                                        }
                                        validated_dirs.push(safe_rel);
                                    }
                                    ManifestEntryKind::File => {
                                        if entry.size > limits.max_file_bytes {
                                            validation_err = Some((
                                                "file_too_large",
                                                "manifest file exceeds max_file_bytes",
                                            ));
                                            break;
                                        }
                                        let Some(next_seg_total) =
                                            segment_total_bytes.checked_add(entry.size)
                                        else {
                                            validation_err = Some((
                                                "transfer_too_large",
                                                "manifest byte total overflow",
                                            ));
                                            break;
                                        };
                                        if next_seg_total > limits.max_transfer_bytes {
                                            validation_err = Some((
                                                "transfer_too_large",
                                                "manifest segment exceeds max_transfer_bytes",
                                            ));
                                            break;
                                        }
                                        segment_total_bytes = next_seg_total;
                                        if !s.cached_completed.contains_key(&safe_rel) {
                                            let already_on_part = s
                                                .meta
                                                .active_file
                                                .as_ref()
                                                .filter(|a| a.rel_path == safe_rel)
                                                .or_else(|| {
                                                    s.meta
                                                        .active_files
                                                        .iter()
                                                        .find(|a| a.rel_path == safe_rel)
                                                })
                                                .map(|a| a.bytes_received.min(entry.size))
                                                .unwrap_or(0);
                                            let rem = entry.size.saturating_sub(already_on_part);
                                            segment_needed_bytes =
                                                segment_needed_bytes.saturating_add(rem);
                                        }
                                    }
                                }
                            }

                            if let Some(e) = validation_err {
                                Err(e)
                            } else {
                                let is_new_segment = s
                                    .meta
                                    .highest_segment_received
                                    .is_none_or(|highest| segment_index > highest);
                                let mut cap_err = None;
                                if is_new_segment {
                                    match s.meta.entries_accepted.checked_add(entries.len() as u64)
                                    {
                                        Some(next_entries)
                                            if next_entries
                                                <= limits.max_total_transfer_entries =>
                                        {
                                            s.meta.entries_accepted = next_entries;
                                            s.meta.highest_segment_received = Some(segment_index);
                                        }
                                        _ => {
                                            cap_err = Some((
                                                "too_many_entries",
                                                "total transfer entry count exceeds limit",
                                            ));
                                        }
                                    }
                                }

                                if let Some(e) = cap_err {
                                    Err(e)
                                } else if segment_needed_bytes > 0
                                    && let Err(code) = check_free_space(
                                        &s.meta.save_root,
                                        segment_needed_bytes,
                                        limits.min_free_space_reserve_bytes,
                                        limits.free_space_override_bytes,
                                    )
                                {
                                    Err((code, "segment free-space preflight rejected"))
                                } else {
                                    let mut dirs_created_now = 0u64;
                                    let mut dir_err = None;
                                    for dir_rel in validated_dirs {
                                        if let Err(code) =
                                            s.root_fd.open_subdir(Path::new(&dir_rel), true)
                                        {
                                            dir_err =
                                                Some((code, "safe directory creation rejected"));
                                            break;
                                        }
                                        dirs_created_now = dirs_created_now.saturating_add(1);
                                    }
                                    if let Some(e) = dir_err {
                                        Err(e)
                                    } else {
                                        s.meta.directories_created = s
                                            .meta
                                            .directories_created
                                            .saturating_add(dirs_created_now);
                                        if is_final {
                                            s.meta.final_segment_received = true;
                                        }
                                        let now_seg = now_unix();
                                        s.meta.updated_unix = now_seg;
                                        s.meta.expires_unix = now_seg.saturating_add(ttl_secs);
                                        Ok((dirs_created_now, s.meta.clone()))
                                    }
                                }
                            }
                        }
                    };

                    match seg_res {
                        Err((code, msg)) => {
                            write_json_line(
                                w,
                                &DirSegmentAck {
                                    ok: false,
                                    status: code.to_string(),
                                    directories_created: 0,
                                },
                            )
                            .await?;
                            anyhow::bail!("{msg}: {code}");
                        }
                        Ok((dirs_created_now, meta_snap)) => {
                            dir_store.save_meta_async(&meta_snap).await?;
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
                    }
                }
                DirCommand::FileStart {
                    segment_index,
                    rel_path,
                    total_bytes,
                    blake3_expected,
                } => {
                    handle_dir_file_start(
                        reader,
                        w,
                        &session_arc,
                        &dir_store,
                        &sessions,
                        &active_dir_paths,
                        limits,
                        &events_tx,
                        &mut buf,
                        segment_index,
                        rel_path,
                        total_bytes,
                        blake3_expected,
                    )
                    .await?;
                }
                DirCommand::SmallBatchOffer {
                    segment_index,
                    files,
                } => {
                    handle_dir_small_batch(
                        reader,
                        w,
                        &session_arc,
                        &dir_store,
                        &sessions,
                        &active_dir_paths,
                        limits,
                        &events_tx,
                        segment_index,
                        files,
                    )
                    .await?;
                }
                DirCommand::SegmentComplete { segment_index } => {
                    let meta_snap = {
                        let mut s = session_arc.lock().await;
                        if s.meta.has_any_active_partial() {
                            drop(s);
                            write_ack(w, false, "manifest_invalid").await?;
                            anyhow::bail!("cannot commit segment while partial file is active");
                        }
                        if segment_index > s.meta.next_expected_segment {
                            drop(s);
                            write_ack(w, false, "segment_out_of_order").await?;
                            anyhow::bail!("cannot commit out-of-order segment");
                        }
                        s.meta.next_expected_segment = s
                            .meta
                            .next_expected_segment
                            .max(segment_index.saturating_add(1));
                        let ts = now_unix();
                        s.meta.updated_unix = ts;
                        s.meta.expires_unix = ts.saturating_add(ttl_secs);
                        s.files_since_meta_sync = 0;
                        s.flush_journal(true);
                        s.meta.clone()
                    };
                    dir_store.save_meta_async(&meta_snap).await?;
                    write_ack(w, true, "segment_committed").await?;
                }
                DirCommand::Finish => {
                    let (meta_snap, evt) = {
                        let mut s = session_arc.lock().await;
                        if !s.meta.final_segment_received || s.meta.has_any_active_partial() {
                            drop(s);
                            write_ack(w, false, "manifest_invalid").await?;
                            anyhow::bail!("cannot finish incomplete directory transfer");
                        }
                        s.flush_journal(true);
                        s.journal = None;
                        s.meta.state = TransferLifecycleState::Completed;
                        s.meta.updated_unix = now_unix();
                        let evt = FastEvent::DirTransferCompleted {
                            transfer_id: s.meta.transfer_id.clone(),
                            files_committed: s.meta.files_committed,
                            files_skipped: s.meta.files_skipped,
                            directories_created: s.meta.directories_created,
                            bytes_committed: s.meta.bytes_committed,
                        };
                        (s.meta.clone(), evt)
                    };
                    dir_store.save_meta_async(&meta_snap).await?;
                    dir_store
                        .remove_segment_journals(&meta_snap.transfer_id)
                        .await;
                    let _ = events_tx.send(evt).await;
                    write_ack(w, true, "completed").await?;
                    break;
                }
                DirCommand::Cancel { delete_partials } => {
                    let (meta_snap, parts) = {
                        let mut s = session_arc.lock().await;
                        s.journal = None;
                        let parts = s.meta.drain_all_active_partials();
                        s.meta.state = TransferLifecycleState::Cancelled;
                        s.meta.updated_unix = now_unix();
                        (s.meta.clone(), parts)
                    };
                    if delete_partials {
                        for p in parts {
                            let _ = tokio::fs::remove_file(&p.part_path).await;
                        }
                        dir_store
                            .remove_segment_journals(&meta_snap.transfer_id)
                            .await;
                    }
                    dir_store.save_meta_async(&meta_snap).await?;
                    write_ack(w, true, "cancelled").await?;
                    break;
                }
            }
        }

        let flush_snap = {
            let mut s = session_arc.lock().await;
            s.flush_journal(true);
            if s.meta.state == TransferLifecycleState::Active && s.files_since_meta_sync > 0 {
                s.files_since_meta_sync = 0;
                Some(s.meta.clone())
            } else {
                None
            }
        };
        if let Some(meta_snap) = flush_snap {
            let _ = dir_store.save_meta_async(&meta_snap).await;
        }

        Ok(())
    }
    .await;

    active_dir_transfers.lock().await.remove(&transfer_id);
    session_result
}

#[allow(clippy::too_many_arguments)]
async fn handle_dir_file_start<R, W>(
    reader: &mut R,
    w: &mut W,
    session_arc: &Arc<Mutex<ActiveDirSession>>,
    dir_store: &Arc<DirTransferStore>,
    sessions: &Arc<Mutex<HashMap<String, ParallelSessionSlot>>>,
    active_dir_paths: &Arc<Mutex<HashSet<PathBuf>>>,
    limits: &SidecarLimits,
    events_tx: &mpsc::Sender<FastEvent>,
    buf: &mut [u8],
    segment_index: u32,
    rel_path: String,
    total_bytes: u64,
    blake3_expected: String,
) -> Result<()>
where
    R: AsyncBufRead + AsyncReadExt + Unpin,
    W: AsyncWrite + Unpin,
{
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

    let ttl_secs = limits.transfer_checkpoint_ttl.as_secs().max(1);

    enum FilePrepOutcome {
        Skip(&'static str),
        Ready {
            parent_fd: SafeDirFd,
            part_path: PathBuf,
            final_path: PathBuf,
            start_offset: u64,
            start_status: &'static str,
            file: tokio::fs::File,
            meta_to_save: Option<Box<ReceiverTransferCheckpoint>>,
        },
        Reject(&'static str, &'static str),
    }

    // Prepare file slot under lock, releasing lock before all streaming I/O.
    let prep = {
        let mut s = session_arc.lock().await;
        if segment_index > s.meta.next_expected_segment {
            FilePrepOutcome::Reject("segment_out_of_order", "file segment_index out of order")
        } else if let Err(code) = s.ensure_segment_loaded(dir_store, segment_index) {
            FilePrepOutcome::Reject(code, "failed to load segment journal")
        } else if let Some(done_rec) = s.cached_completed.get(&safe_rel)
            && done_rec.size == total_bytes
            && done_rec.blake3_hex.eq_ignore_ascii_case(&blake3_expected)
            && let Some(final_name) = done_rec.final_path.file_name()
            && let Ok(true) = s.root_fd.verify_existing_regular_file(
                Path::new(&safe_rel)
                    .parent()
                    .unwrap_or_else(|| Path::new("")),
                final_name,
                total_bytes,
            )
        {
            FilePrepOutcome::Skip("skip_completed")
        } else {
            let save_root = s.meta.save_root.clone();
            let root_fd = s.root_fd.clone();
            let conflict_policy = s.meta.conflict_policy;

            // Check for resumable `.sff.part` in checkpoint using directory-relative O_NOFOLLOW open.
            let mut resumed_open: Option<(SafeDirFd, PathBuf, PathBuf, u64, tokio::fs::File)> =
                None;
            let mut resume_err: Option<(&'static str, &'static str)> = None;
            if let Some(active) =
                s.meta
                    .find_active_partial(&safe_rel, total_bytes, &blake3_expected)
            {
                let rel_pb = Path::new(&safe_rel);
                let parent_rel = rel_pb.parent().unwrap_or_else(|| Path::new(""));
                match root_fd.open_subdir(parent_rel, false) {
                    Err(code) => {
                        resume_err = Some((code, "ancestor symlink escape rejected on resume"));
                    }
                    Ok(parent_fd) => {
                        let part_name = active.part_path.file_name();
                        let final_name = active.final_path.file_name();
                        if let (Some(part_name), Some(final_name)) = (part_name, final_name) {
                            if let Err(code) = parent_fd.check_entry_not_symlink(final_name) {
                                resume_err = Some((code, "target symlink rejected on resume"));
                            } else {
                                let mut locked = active_dir_paths.lock().await;
                                if locked.contains(&active.part_path)
                                    || locked.contains(&active.final_path)
                                {
                                    resume_err = Some((
                                        "path_in_use",
                                        "resume destination path already in use",
                                    ));
                                } else {
                                    locked.insert(active.part_path.clone());
                                    locked.insert(active.final_path.clone());
                                    drop(locked);
                                    match parent_fd.open_part_resume(part_name) {
                                        Ok(Some(std_file)) => {
                                            let mut f = tokio::fs::File::from_std(std_file);
                                            let disk_len = f
                                                .metadata()
                                                .await
                                                .map(|m| m.len())
                                                .unwrap_or(0)
                                                .min(total_bytes);
                                            let rem = total_bytes.saturating_sub(disk_len);
                                            if rem > 0
                                                && let Err(code) = check_free_space(
                                                    &save_root,
                                                    rem,
                                                    limits.min_free_space_reserve_bytes,
                                                    limits.free_space_override_bytes,
                                                )
                                            {
                                                drop(f);
                                                release_dir_paths(
                                                    active_dir_paths,
                                                    &active.part_path,
                                                    &active.final_path,
                                                )
                                                .await;
                                                resume_err =
                                                    Some((code, "insufficient space on resume"));
                                            } else if f.set_len(disk_len).await.is_ok()
                                                && f.seek(SeekFrom::Start(disk_len)).await.is_ok()
                                            {
                                                resumed_open = Some((
                                                    parent_fd,
                                                    active.part_path,
                                                    active.final_path,
                                                    disk_len,
                                                    f,
                                                ));
                                            } else {
                                                release_dir_paths(
                                                    active_dir_paths,
                                                    &active.part_path,
                                                    &active.final_path,
                                                )
                                                .await;
                                            }
                                        }
                                        Ok(None) => {
                                            release_dir_paths(
                                                active_dir_paths,
                                                &active.part_path,
                                                &active.final_path,
                                            )
                                            .await;
                                        }
                                        Err(code) => {
                                            release_dir_paths(
                                                active_dir_paths,
                                                &active.part_path,
                                                &active.final_path,
                                            )
                                            .await;
                                            resume_err = Some((code, "resume part open rejected"));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if let Some((code, msg)) = resume_err {
                FilePrepOutcome::Reject(code, msg)
            } else if let Some((parent_fd, part_path, final_path, start_offset, file)) =
                resumed_open
            {
                s.meta.upsert_active_partial(ActivePartialFile {
                    rel_path: safe_rel.clone(),
                    segment_index,
                    total_bytes,
                    blake3_expected: blake3_expected.clone(),
                    part_path: part_path.clone(),
                    final_path: final_path.clone(),
                    bytes_received: start_offset,
                });
                let ts = now_unix();
                s.meta.updated_unix = ts;
                s.meta.expires_unix = ts.saturating_add(ttl_secs);
                FilePrepOutcome::Ready {
                    parent_fd,
                    part_path,
                    final_path,
                    start_offset,
                    start_status: "resume",
                    file,
                    meta_to_save: Some(Box::new(s.meta.clone())),
                }
            } else {
                // Fresh destination file: always walk EVERY ancestor from root_fd via O_NOFOLLOW.
                let over_cap = !matches!(
                    s.meta.bytes_committed.checked_add(total_bytes),
                    Some(next) if next <= limits.max_transfer_bytes
                );
                if over_cap {
                    FilePrepOutcome::Reject(
                        "transfer_too_large",
                        "aggregate transfer exceeds max_transfer_bytes",
                    )
                } else {
                    let rel_pb = Path::new(&safe_rel);
                    let parent_rel = rel_pb.parent().unwrap_or_else(|| Path::new(""));
                    match root_fd.open_subdir(parent_rel, true) {
                        Err(code) => {
                            FilePrepOutcome::Reject(code, "safe parent directory rejected")
                        }
                        Ok(parent_fd) => {
                            let Some(leaf_name) = rel_pb.file_name() else {
                                return Err(anyhow::anyhow!("invalid file name"));
                            };
                            if let Err(code) = parent_fd.check_entry_not_symlink(leaf_name) {
                                FilePrepOutcome::Reject(code, "symlink escape rejected")
                            } else {
                                let candidate = parent_fd.path().join(leaf_name);
                                let mut reserved = active_dir_paths.lock().await.clone();
                                {
                                    let guard = sessions.lock().await;
                                    for slot in guard.values() {
                                        slot.collect_claimed_paths(&mut reserved);
                                    }
                                }
                                match resolve_destination_blake3_with_reserved(
                                    &candidate,
                                    Some(&blake3_expected),
                                    Some(total_bytes),
                                    conflict_policy,
                                    &reserved,
                                )
                                .await
                                {
                                    Ok(DestinationDecision::SkipIdentical {
                                        existing,
                                        sha256_hex,
                                    }) => {
                                        let rec = CompletedFileRecord {
                                            rel_path: safe_rel.clone(),
                                            size: total_bytes,
                                            blake3_hex: sha256_hex,
                                            final_path: existing,
                                        };
                                        let _ =
                                            s.append_journal_record(dir_store, segment_index, &rec);
                                        s.cached_completed.insert(safe_rel.clone(), rec);
                                        s.meta.files_skipped =
                                            s.meta.files_skipped.saturating_add(1);
                                        s.meta.updated_unix = now_unix();
                                        s.files_since_meta_sync =
                                            s.files_since_meta_sync.saturating_add(1);
                                        if s.files_since_meta_sync >= 64 {
                                            s.files_since_meta_sync = 0;
                                            s.flush_journal(true);
                                            let snap = s.meta.clone();
                                            drop(s);
                                            let _ = dir_store.save_meta_async(&snap).await;
                                        }
                                        FilePrepOutcome::Skip("skip_identical")
                                    }
                                    Ok(DestinationDecision::WriteTo(final_path)) => {
                                        let final_name = final_path.file_name();
                                        let part_path = part_path_for(&final_path);
                                        let part_name = part_path.file_name();
                                        if let (Some(final_name), Some(part_name)) =
                                            (final_name, part_name)
                                        {
                                            if let Err(code) =
                                                parent_fd.check_entry_not_symlink(final_name)
                                            {
                                                FilePrepOutcome::Reject(
                                                    code,
                                                    "symlink escape rejected on final path",
                                                )
                                            } else if total_bytes > 0
                                                && let Err(code) = check_free_space(
                                                    &save_root,
                                                    total_bytes,
                                                    limits.min_free_space_reserve_bytes,
                                                    limits.free_space_override_bytes,
                                                )
                                            {
                                                FilePrepOutcome::Reject(
                                                    code,
                                                    "insufficient space for file",
                                                )
                                            } else {
                                                let mut locked = active_dir_paths.lock().await;
                                                if locked.contains(&part_path)
                                                    || locked.contains(&final_path)
                                                {
                                                    FilePrepOutcome::Reject(
                                                        "path_in_use",
                                                        "destination path already reserved",
                                                    )
                                                } else {
                                                    locked.insert(part_path.clone());
                                                    locked.insert(final_path.clone());
                                                    drop(locked);
                                                    match parent_fd.open_part_fresh(part_name) {
                                                        Ok(std_file) => {
                                                            let file =
                                                                tokio::fs::File::from_std(std_file);
                                                            s.meta.upsert_active_partial(
                                                                ActivePartialFile {
                                                                    rel_path: safe_rel.clone(),
                                                                    segment_index,
                                                                    total_bytes,
                                                                    blake3_expected:
                                                                        blake3_expected.clone(),
                                                                    part_path: part_path.clone(),
                                                                    final_path: final_path.clone(),
                                                                    bytes_received: 0,
                                                                },
                                                            );
                                                            let ts = now_unix();
                                                            s.meta.updated_unix = ts;
                                                            s.meta.expires_unix =
                                                                ts.saturating_add(ttl_secs);
                                                            let meta_to_save = if total_bytes
                                                                >= DIR_CHECKPOINT_INTERVAL_BYTES
                                                            {
                                                                Some(Box::new(s.meta.clone()))
                                                            } else {
                                                                None
                                                            };
                                                            FilePrepOutcome::Ready {
                                                                parent_fd,
                                                                part_path,
                                                                final_path,
                                                                start_offset: 0,
                                                                start_status: "fresh",
                                                                file,
                                                                meta_to_save,
                                                            }
                                                        }
                                                        Err(code) => {
                                                            release_dir_paths(
                                                                active_dir_paths,
                                                                &part_path,
                                                                &final_path,
                                                            )
                                                            .await;
                                                            FilePrepOutcome::Reject(
                                                                code,
                                                                "failed to create part file safely",
                                                            )
                                                        }
                                                    }
                                                }
                                            }
                                        } else {
                                            FilePrepOutcome::Reject(
                                                "path_traversal",
                                                "missing destination filename",
                                            )
                                        }
                                    }
                                    Err(err) if err.kind() == std::io::ErrorKind::IsADirectory => {
                                        FilePrepOutcome::Reject(
                                            "path_conflict",
                                            "destination path is a directory",
                                        )
                                    }
                                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                                        FilePrepOutcome::Reject(
                                            "path_in_use",
                                            "destination path in use",
                                        )
                                    }
                                    Err(_) => FilePrepOutcome::Reject(
                                        "path_conflict",
                                        "destination resolution failed",
                                    ),
                                }
                            }
                        }
                    }
                }
            }
        }
    };

    let (parent_fd, part_path, final_path, start_offset, start_status, mut file, meta_to_save) =
        match prep {
            FilePrepOutcome::Skip(status) => {
                write_json_line(
                    w,
                    &DirFileStartAck {
                        ok: true,
                        status: status.to_string(),
                        offset: total_bytes,
                    },
                )
                .await?;
                return Ok(());
            }
            FilePrepOutcome::Reject(code, msg) => {
                write_json_line(
                    w,
                    &DirFileStartAck {
                        ok: false,
                        status: code.to_string(),
                        offset: 0,
                    },
                )
                .await?;
                anyhow::bail!("{msg}: {code}");
            }
            FilePrepOutcome::Ready {
                parent_fd,
                part_path,
                final_path,
                start_offset,
                start_status,
                file,
                meta_to_save,
            } => (
                parent_fd,
                part_path,
                final_path,
                start_offset,
                start_status,
                file,
                meta_to_save,
            ),
        };

    // Stream body WITHOUT holding session_arc lock (enables concurrent multi-worker streaming!).
    let file_transfer_res: Result<()> = async {
        if let Some(snap) = meta_to_save {
            dir_store.save_meta_async(&snap).await?;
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
        // Fresh files hash inline with BLAKE3 as chunks arrive (zero post-write disk re-read!).
        let mut inline_hasher = if start_offset == 0 {
            Some(blake3::Hasher::new())
        } else {
            None
        };
        let mut read_err: Option<anyhow::Error> = None;

        while bytes_received < total_bytes {
            let want = (total_bytes - bytes_received).min(buf.len() as u64) as usize;
            let r_res =
                tokio::time::timeout(limits.body_idle_timeout, reader.read(&mut buf[..want])).await;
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
                    if let Some(h) = inline_hasher.as_mut() {
                        h.update(&buf[..n]);
                    }
                    if let Err(err) = file.write_all(&buf[..n]).await {
                        read_err = Some(err.into());
                        break;
                    }
                    bytes_received += n as u64;
                    since_cp += n as u64;
                    if since_cp >= DIR_CHECKPOINT_INTERVAL_BYTES {
                        let _ = file.flush().await;
                        since_cp = 0;
                        let snap = {
                            let mut s = session_arc.lock().await;
                            s.meta.upsert_active_partial(ActivePartialFile {
                                rel_path: safe_rel.clone(),
                                segment_index,
                                total_bytes,
                                blake3_expected: blake3_expected.clone(),
                                part_path: part_path.clone(),
                                final_path: final_path.clone(),
                                bytes_received,
                            });
                            let ts = now_unix();
                            s.meta.updated_unix = ts;
                            s.meta.expires_unix = ts.saturating_add(ttl_secs);
                            s.meta.clone()
                        };
                        let _ = dir_store.save_meta_async(&snap).await;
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
            let snap = {
                let mut s = session_arc.lock().await;
                s.meta.upsert_active_partial(ActivePartialFile {
                    rel_path: safe_rel.clone(),
                    segment_index,
                    total_bytes,
                    blake3_expected: blake3_expected.clone(),
                    part_path: part_path.clone(),
                    final_path: final_path.clone(),
                    bytes_received,
                });
                let ts = now_unix();
                s.meta.updated_unix = ts;
                s.meta.expires_unix = ts.saturating_add(ttl_secs);
                s.meta.clone()
            };
            let _ = dir_store.save_meta_async(&snap).await;
            return Err(err);
        }

        // Mandatory final BLAKE3 integrity verification before atomic commit.
        // Fresh files use inline single-pass hash; resumed files verify full `.sff.part` via
        // the pinned directory descriptor (`openat(O_NOFOLLOW)`).
        let actual_hex = if let Some(h) = inline_hasher {
            h.finalize().to_hex().to_string()
        } else {
            let part_name_os = part_path
                .file_name()
                .context("missing part filename for resume hash")?
                .to_os_string();
            let dir_fd_for_hash = parent_fd
                .try_clone()
                .map_err(|code| anyhow::anyhow!("failed to clone parent fd for hash: {code}"))?;
            tokio::task::spawn_blocking(move || dir_fd_for_hash.hash_part_blake3(&part_name_os))
                .await
                .map_err(|e| anyhow::anyhow!("resume hash worker failed: {e}"))?
                .map_err(|code| anyhow::anyhow!("resume part hash failed: {code}"))?
        };

        if !actual_hex.eq_ignore_ascii_case(&blake3_expected) {
            if let Some(part_name) = part_path.file_name() {
                parent_fd.unlink_entry(part_name);
            }
            let snap = {
                let mut s = session_arc.lock().await;
                s.meta.remove_active_partial(&safe_rel);
                s.meta.updated_unix = now_unix();
                s.meta.clone()
            };
            let _ = dir_store.save_meta_async(&snap).await;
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

        let (Some(part_name), Some(final_name)) = (part_path.file_name(), final_path.file_name())
        else {
            anyhow::bail!("missing destination filename");
        };
        if let Err(code) = parent_fd.rename_part_to_final(part_name, final_name) {
            let _ = write_json_line(
                w,
                &DirFileFinalAck {
                    ok: false,
                    status: code.to_string(),
                    blake3_hex: None,
                },
            )
            .await;
            anyhow::bail!("directory-relative atomic commit failed: {code}");
        }

        let meta_snap_to_save = {
            let mut s = session_arc.lock().await;
            let rec = CompletedFileRecord {
                rel_path: safe_rel.clone(),
                size: total_bytes,
                blake3_hex: actual_hex.clone(),
                final_path: final_path.clone(),
            };
            s.append_journal_record(dir_store, segment_index, &rec)?;
            s.cached_completed.insert(safe_rel.clone(), rec);
            s.meta.remove_active_partial(&safe_rel);
            s.meta.files_committed = s.meta.files_committed.saturating_add(1);
            s.meta.bytes_committed = s.meta.bytes_committed.saturating_add(total_bytes);
            let ts = now_unix();
            s.meta.updated_unix = ts;
            s.meta.expires_unix = ts.saturating_add(ttl_secs);
            s.files_since_meta_sync = s.files_since_meta_sync.saturating_add(1);
            if total_bytes >= DIR_CHECKPOINT_INTERVAL_BYTES || s.files_since_meta_sync >= 64 {
                s.files_since_meta_sync = 0;
                s.flush_journal(true);
                Some(s.meta.clone())
            } else {
                None
            }
        };
        if let Some(snap) = meta_snap_to_save {
            dir_store.save_meta_async(&snap).await?;
        }

        let _ = events_tx
            .send(FastEvent::FileSaved {
                rel_path: safe_rel,
                path: final_path.clone(),
                bytes: total_bytes,
                blake3_hex: actual_hex.clone(),
                streams: 1,
            })
            .await;

        write_json_line(
            w,
            &DirFileFinalAck {
                ok: true,
                status: "committed".to_string(),
                blake3_hex: Some(actual_hex),
            },
        )
        .await?;
        Ok(())
    }
    .await;

    release_dir_paths(active_dir_paths, &part_path, &final_path).await;
    file_transfer_res
}

#[allow(clippy::too_many_arguments)]
async fn handle_dir_small_batch<R, W>(
    reader: &mut R,
    w: &mut W,
    session_arc: &Arc<Mutex<ActiveDirSession>>,
    dir_store: &Arc<DirTransferStore>,
    sessions: &Arc<Mutex<HashMap<String, ParallelSessionSlot>>>,
    active_dir_paths: &Arc<Mutex<HashSet<PathBuf>>>,
    limits: &SidecarLimits,
    events_tx: &mpsc::Sender<FastEvent>,
    segment_index: u32,
    files: Vec<SmallBatchFileOffer>,
) -> Result<()>
where
    R: AsyncBufRead + AsyncReadExt + Unpin,
    W: AsyncWrite + Unpin,
{
    if files.is_empty() || files.len() > SMALL_FILE_BATCH_MAX_COUNT {
        write_json_line(
            w,
            &DirSmallBatchAccept {
                ok: false,
                status: "manifest_invalid".to_string(),
                needed_indices: Vec::new(),
                skipped_count: 0,
            },
        )
        .await?;
        anyhow::bail!("invalid small-file batch size");
    }

    struct PlannedSmallFile {
        idx: usize,
        safe_rel: String,
        size: u64,
        blake3_expected: String,
        part_path: PathBuf,
        final_path: PathBuf,
    }

    let ttl_secs = limits.transfer_checkpoint_ttl.as_secs().max(1);
    let mut planned: Vec<PlannedSmallFile> = Vec::with_capacity(files.len());
    let mut skipped_count = 0u64;
    let mut total_needed_bytes = 0u64;

    // 1. Validate every entry, check completed/identical skips, reserve paths, and check free space.
    let (root_fd, plan_err) = {
        let mut s = session_arc.lock().await;
        let save_root = s.meta.save_root.clone();
        let root_fd = s.root_fd.clone();
        let conflict_policy = s.meta.conflict_policy;

        let mut err_out: Option<(&'static str, &'static str)> = None;
        if segment_index > s.meta.next_expected_segment {
            err_out = Some(("segment_out_of_order", "batch segment out of order"));
        } else if let Err(code) = s.ensure_segment_loaded(dir_store, segment_index) {
            err_out = Some((code, "failed to load segment journal"));
        } else {
            let mut batch_reserved = active_dir_paths.lock().await.clone();
            {
                let guard = sessions.lock().await;
                for slot in guard.values() {
                    slot.collect_claimed_paths(&mut batch_reserved);
                }
            }
            let mut seen_rels = HashSet::with_capacity(files.len());
            // Batch-local pinned directory fds (re-validated from root_fd on every batch).
            let mut batch_dir_fds: HashMap<PathBuf, SafeDirFd> = HashMap::new();

            for (idx, offer) in files.iter().enumerate() {
                if offer.size > SMALL_FILE_BATCH_MAX_FILE_BYTES
                    || offer.size > limits.max_file_bytes
                {
                    err_out = Some(("file_too_large", "small-batch file exceeds size limit"));
                    break;
                }
                if !is_valid_blake3_hex(&offer.blake3_expected) {
                    err_out = Some(("invalid_blake3", "invalid blake3 in small batch"));
                    break;
                }
                let safe_rel = match sanitize_manifest_rel_path(&offer.rel_path) {
                    Ok(p) => p,
                    Err(code) => {
                        err_out = Some((code, "unsafe path in small batch"));
                        break;
                    }
                };
                if !seen_rels.insert(safe_rel.clone()) {
                    err_out = Some(("manifest_invalid", "duplicate path in small batch"));
                    break;
                }

                // Skip already verified completed file from this transfer's segment journal,
                // re-validating every ancestor from root_fd so symlink swaps are never skipped.
                if let Some(done_rec) = s.cached_completed.get(&safe_rel)
                    && done_rec.size == offer.size
                    && done_rec
                        .blake3_hex
                        .eq_ignore_ascii_case(&offer.blake3_expected)
                    && let Some(final_name) = done_rec.final_path.file_name()
                {
                    let done_parent_rel = Path::new(&safe_rel)
                        .parent()
                        .unwrap_or_else(|| Path::new(""));
                    match root_fd.verify_existing_regular_file(
                        done_parent_rel,
                        final_name,
                        offer.size,
                    ) {
                        Ok(true) => {
                            skipped_count = skipped_count.saturating_add(1);
                            continue;
                        }
                        Err(code) => {
                            err_out = Some((code, "ancestor symlink escape on completed check"));
                            break;
                        }
                        Ok(false) => {}
                    }
                }

                let Some(next_needed) = total_needed_bytes.checked_add(offer.size) else {
                    err_out = Some(("transfer_too_large", "small-batch byte overflow"));
                    break;
                };
                if next_needed > SMALL_FILE_BATCH_MAX_BYTES as u64 {
                    err_out = Some(("manifest_invalid", "small-batch exceeds 2 MiB byte cap"));
                    break;
                }
                if s.meta
                    .bytes_committed
                    .checked_add(next_needed)
                    .is_none_or(|t| t > limits.max_transfer_bytes)
                {
                    err_out = Some(("transfer_too_large", "transfer exceeds max_transfer_bytes"));
                    break;
                }

                let rel_pb = Path::new(&safe_rel);
                let parent_rel = rel_pb
                    .parent()
                    .unwrap_or_else(|| Path::new(""))
                    .to_path_buf();
                if !batch_dir_fds.contains_key(&parent_rel) {
                    match root_fd.open_subdir(&parent_rel, true) {
                        Ok(fd) => {
                            batch_dir_fds.insert(parent_rel.clone(), fd);
                        }
                        Err(code) => {
                            err_out = Some((code, "safe parent dir failed in small batch"));
                            break;
                        }
                    }
                }
                let parent_fd = batch_dir_fds.get(&parent_rel).expect("parent fd cached");
                let Some(leaf_name) = rel_pb.file_name() else {
                    err_out = Some(("path_traversal", "missing filename in small batch"));
                    break;
                };
                if let Err(code) = parent_fd.check_entry_not_symlink(leaf_name) {
                    err_out = Some((code, "symlink escape in small batch"));
                    break;
                }
                let candidate = parent_fd.path().join(leaf_name);

                let final_path = match resolve_destination_blake3_with_reserved(
                    &candidate,
                    Some(&offer.blake3_expected),
                    Some(offer.size),
                    conflict_policy,
                    &batch_reserved,
                )
                .await
                {
                    Ok(DestinationDecision::SkipIdentical {
                        existing,
                        sha256_hex,
                    }) => {
                        let rec = CompletedFileRecord {
                            rel_path: safe_rel.clone(),
                            size: offer.size,
                            blake3_hex: sha256_hex,
                            final_path: existing,
                        };
                        let _ = s.append_journal_record(dir_store, segment_index, &rec);
                        s.cached_completed.insert(safe_rel, rec);
                        s.meta.files_skipped = s.meta.files_skipped.saturating_add(1);
                        skipped_count = skipped_count.saturating_add(1);
                        continue;
                    }
                    Ok(DestinationDecision::WriteTo(p)) => p,
                    Err(e) if e.kind() == std::io::ErrorKind::IsADirectory => {
                        err_out = Some(("path_conflict", "destination is a directory"));
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        err_out = Some(("path_in_use", "destination path in use"));
                        break;
                    }
                    Err(_) => {
                        err_out = Some(("path_conflict", "destination resolution failed"));
                        break;
                    }
                };

                let part_path = part_path_for(&final_path);
                if let (Some(final_name), Some(part_name)) =
                    (final_path.file_name(), part_path.file_name())
                {
                    if let Err(code) = parent_fd.check_entry_not_symlink(final_name) {
                        err_out = Some((code, "final path is symlink"));
                        break;
                    }
                    if let Err(code) = parent_fd.check_entry_not_symlink(part_name) {
                        err_out = Some((code, "part path is symlink"));
                        break;
                    }
                } else {
                    err_out = Some(("path_traversal", "missing batch filename"));
                    break;
                }

                batch_reserved.insert(final_path.clone());
                batch_reserved.insert(part_path.clone());
                total_needed_bytes = next_needed;
                planned.push(PlannedSmallFile {
                    idx,
                    safe_rel,
                    size: offer.size,
                    blake3_expected: offer.blake3_expected.clone(),
                    part_path,
                    final_path,
                });
            }

            if err_out.is_none()
                && total_needed_bytes > 0
                && let Err(code) = check_free_space(
                    &save_root,
                    total_needed_bytes,
                    limits.min_free_space_reserve_bytes,
                    limits.free_space_override_bytes,
                )
            {
                err_out = Some((code, "insufficient space for small batch"));
            }

            if err_out.is_none() {
                let mut locked = active_dir_paths.lock().await;
                for p in &planned {
                    locked.insert(p.part_path.clone());
                    locked.insert(p.final_path.clone());
                }
            }
        }

        (root_fd, err_out)
    };

    if let Some((code, msg)) = plan_err {
        write_json_line(
            w,
            &DirSmallBatchAccept {
                ok: false,
                status: code.to_string(),
                needed_indices: Vec::new(),
                skipped_count: 0,
            },
        )
        .await?;
        anyhow::bail!("{msg}: {code}");
    }

    let needed_indices: Vec<usize> = planned.iter().map(|p| p.idx).collect();
    write_json_line(
        w,
        &DirSmallBatchAccept {
            ok: true,
            status: "ok".to_string(),
            needed_indices,
            skipped_count,
        },
    )
    .await?;

    if planned.is_empty() {
        return Ok(());
    }

    // 2. Read raw bytes of all needed files into a single bounded buffer (<= 2 MiB),
    // verifying every file's BLAKE3 digest in memory BEFORE touching disk!
    let batch_exec: Result<()> = async {
        let mut raw_buf = vec![0u8; total_needed_bytes as usize];
        if !raw_buf.is_empty() {
            tokio::time::timeout(limits.body_idle_timeout, reader.read_exact(&mut raw_buf))
                .await
                .context("small-file batch body read timed out")??;
        }

        // Verify BLAKE3 digests in memory before writing any `.sff.part`.
        let mut offset = 0usize;
        let mut verified_hexes = Vec::with_capacity(planned.len());
        for p in &planned {
            let end = offset + p.size as usize;
            let actual_hex = blake3::hash(&raw_buf[offset..end]).to_hex().to_string();
            if !actual_hex.eq_ignore_ascii_case(&p.blake3_expected) {
                write_json_line(
                    w,
                    &DirSmallBatchCommit {
                        ok: false,
                        status: "blake3_mismatch".to_string(),
                        committed_count: 0,
                    },
                )
                .await?;
                anyhow::bail!("BLAKE3 mismatch in small-file batch for '{}'", p.safe_rel);
            }
            verified_hexes.push(actual_hex);
            offset = end;
        }

        // 3. Commit the entire verified batch atomically via directory-relative O_NOFOLLOW
        // openat + renameat in ONE blocking call, re-validating every ancestor from root_fd.
        let write_specs: Vec<(
            PathBuf,
            std::ffi::OsString,
            std::ffi::OsString,
            usize,
            usize,
        )> = {
            let mut off = 0usize;
            let mut specs = Vec::with_capacity(planned.len());
            for p in &planned {
                let start = off;
                let end = off + p.size as usize;
                off = end;
                let parent_rel = Path::new(&p.safe_rel)
                    .parent()
                    .unwrap_or_else(|| Path::new(""))
                    .to_path_buf();
                let part_name = p
                    .part_path
                    .file_name()
                    .context("missing batch part filename")?
                    .to_os_string();
                let final_name = p
                    .final_path
                    .file_name()
                    .context("missing batch final filename")?
                    .to_os_string();
                specs.push((parent_rel, part_name, final_name, start, end));
            }
            specs
        };
        let root_fd_c = root_fd.clone();
        let commit_res = tokio::task::spawn_blocking(move || {
            let mut commit_dirs: HashMap<PathBuf, SafeDirFd> = HashMap::new();
            for (parent_rel, part_name, final_name, start, end) in write_specs {
                if !commit_dirs.contains_key(&parent_rel) {
                    let fd = root_fd_c
                        .open_subdir(&parent_rel, false)
                        .map_err(|code| anyhow::anyhow!("{code}"))?;
                    commit_dirs.insert(parent_rel.clone(), fd);
                }
                let dir_fd = commit_dirs.get(&parent_rel).expect("commit dir fd");
                dir_fd
                    .write_and_rename_small_file(&part_name, &final_name, &raw_buf[start..end])
                    .map_err(|code| anyhow::anyhow!("{code}"))?;
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .map_err(|e| anyhow::anyhow!("batch commit worker failed: {e}"))?;

        if let Err(err) = commit_res {
            let code = if err.to_string().contains("symlink_escape") {
                "symlink_escape"
            } else {
                "finalize_failed"
            };
            let _ = write_json_line(
                w,
                &DirSmallBatchCommit {
                    ok: false,
                    status: code.to_string(),
                    committed_count: 0,
                },
            )
            .await;
            return Err(err);
        }

        // 4. Update segment journal & checkpoint metadata once for the whole batch.
        let committed_count = planned.len() as u64;
        let meta_snap_to_save = {
            let mut s = session_arc.lock().await;
            for (p, hex) in planned.iter().zip(verified_hexes.iter()) {
                let rec = CompletedFileRecord {
                    rel_path: p.safe_rel.clone(),
                    size: p.size,
                    blake3_hex: hex.clone(),
                    final_path: p.final_path.clone(),
                };
                s.append_journal_record(dir_store, segment_index, &rec)?;
                s.cached_completed.insert(p.safe_rel.clone(), rec);
            }
            s.meta.files_committed = s.meta.files_committed.saturating_add(committed_count);
            s.meta.bytes_committed = s.meta.bytes_committed.saturating_add(total_needed_bytes);
            let ts = now_unix();
            s.meta.updated_unix = ts;
            s.meta.expires_unix = ts.saturating_add(ttl_secs);
            s.files_since_meta_sync = s.files_since_meta_sync.saturating_add(committed_count);
            if s.files_since_meta_sync >= 64 {
                s.files_since_meta_sync = 0;
                s.flush_journal(true);
                Some(s.meta.clone())
            } else {
                s.flush_journal(false);
                None
            }
        };
        if let Some(snap) = meta_snap_to_save {
            dir_store.save_meta_async(&snap).await?;
        }

        for (p, hex) in planned.iter().zip(verified_hexes) {
            let _ = events_tx
                .send(FastEvent::FileSaved {
                    rel_path: p.safe_rel.clone(),
                    path: p.final_path.clone(),
                    bytes: p.size,
                    blake3_hex: hex,
                    streams: 1,
                })
                .await;
        }

        write_json_line(
            w,
            &DirSmallBatchCommit {
                ok: true,
                status: "committed".to_string(),
                committed_count,
            },
        )
        .await?;
        Ok(())
    }
    .await;

    {
        let mut locked = active_dir_paths.lock().await;
        for p in &planned {
            locked.remove(&p.part_path);
            locked.remove(&p.final_path);
        }
    }
    batch_exec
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
        anyhow::bail!(
            "batch init {}",
            describe_sidecar_rejection(&init_ack.status)
        );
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
