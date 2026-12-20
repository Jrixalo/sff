//! Unified, secure, interruption-resistant large-directory transfer engine.
//!
//! Built directly on SFF's mTLS `sff-v1` transport (`fast_mode.rs`), offset-based
//! `.sff.part` resumption (`resume.rs`), and atomic persistence (`integrity.rs`):
//! - Streaming manifest walker with bounded memory (`O(depth + segment_size)`).
//! - Automatic manifest segmentation beyond 10,000 entries (`DEFAULT_MANIFEST_SEGMENT_ENTRIES`).
//! - Complete relative-path hierarchy and empty-directory preservation.
//! - Configurable individual-file limits supporting >= 1 TiB (`ONE_TIB`).
//! - Persistent peer-bound transfer identities, segment journals, and checkpoints.
//! - Mid-file offset resume across TCP drops and full sender/receiver restarts.
//! - Verified skip of already-completed and identical destination files.
//! - Bounded automatic retries with exponential backoff and cancellation.
//! - Destination free-space preflight, safe collision handling, symlink-escape defense,
//!   path traversal rejection, checked arithmetic, and explicit lifecycle semantics.

use crate::device_cert::DeviceIdentity;
use crate::fast_mode::FastHeader;
use crate::integrity::{
    ConflictPolicy, clamp_destination_filename, hash_file_blake3, write_atomic_bytes_async,
    write_atomic_bytes_sync,
};
use crate::peers::now_unix;
use crate::sidecar_tls::{
    DEFAULT_CHECKPOINT_TTL_SECS, DEFAULT_MANIFEST_SEGMENT_ENTRIES, connect_sidecar_tls,
    describe_sidecar_rejection,
};
use crate::stats::TransferStats;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::SeekFrom;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader,
};
pub use tokio_util::sync::CancellationToken;

/// Maximum length of a `transfer_id` in bytes (strict ASCII `[A-Za-z0-9_-]`).
pub const MAX_TRANSFER_ID_LEN: usize = 128;
/// Maximum allowed relative directory nesting depth.
pub const MAX_PATH_DEPTH: usize = 64;
/// Maximum allowed relative path UTF-8 byte length.
pub const MAX_REL_PATH_BYTES: usize = 4096;
/// Maximum serialized JSON frame size for a single streamed manifest segment (4 MiB).
pub const MAX_MANIFEST_SEGMENT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum control JSON response line size (256 KiB).
pub const MAX_DIR_ACK_BYTES: usize = 256 * 1024;
/// Streaming read/write chunk buffer size (512 KiB).
pub const DIR_STREAM_BUF_SIZE: usize = 512 * 1024;
/// Atomic receiver checkpoint flush interval while streaming a file (1 MiB).
pub const DIR_CHECKPOINT_INTERVAL_BYTES: u64 = 1024 * 1024;
/// Current on-disk checkpoint schema version.
pub const CHECKPOINT_SCHEMA_VERSION: u32 = 1;

/// How the sender's streaming walker treats filesystem symlinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SymlinkPolicy {
    /// Never follow symlinks; skip them and increment `symlinks_skipped`.
    #[default]
    Skip,
    /// Reject the transfer immediately if any symlink is encountered.
    Reject,
}

/// Kind of entry in a streamed directory manifest segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestEntryKind {
    Directory,
    File,
}

/// Wire metadata for a single directory or file in a streamed manifest segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// Sanitized slash-separated relative path (never leading `/`, never `..`).
    pub rel_path: String,
    pub kind: ManifestEntryKind,
    /// File size in bytes (`0` for directories).
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub mtime_unix: Option<u64>,
}

/// Local sender item pairing wire [`ManifestEntry`] with its local absolute path
/// (the local path is never transmitted over the wire).
#[derive(Debug, Clone)]
pub struct LocalManifestItem {
    pub entry: ManifestEntry,
    pub abs_path: PathBuf,
}

/// One bounded segment produced by [`StreamingManifestWalker`].
#[derive(Debug, Clone)]
pub struct ManifestSegmentBatch {
    pub segment_index: u32,
    pub is_final: bool,
    pub items: Vec<LocalManifestItem>,
    pub segment_bytes: u64,
}

/// Explicit transfer lifecycle state persisted in checkpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferLifecycleState {
    Active,
    Completed,
    Cancelled,
    Expired,
    Failed,
}

/// Currently in-flight partial file recorded in a receiver checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivePartialFile {
    pub rel_path: String,
    pub segment_index: u32,
    pub total_bytes: u64,
    pub blake3_expected: String,
    pub part_path: PathBuf,
    pub final_path: PathBuf,
    pub bytes_received: u64,
}

/// Verified completed file record stored in per-segment receiver journals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletedFileRecord {
    pub rel_path: String,
    pub size: u64,
    pub blake3_hex: String,
    pub final_path: PathBuf,
}

/// Compact atomic receiver checkpoint (`<state_dir>/dir-transfers/<transfer_id>/meta.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiverTransferCheckpoint {
    pub version: u32,
    pub transfer_id: String,
    /// Always derived from the mTLS-verified client certificate fingerprint.
    pub peer_fingerprint: String,
    pub sender_alias: String,
    pub save_root: PathBuf,
    pub conflict_policy: ConflictPolicy,
    pub state: TransferLifecycleState,
    pub created_unix: u64,
    pub updated_unix: u64,
    pub expires_unix: u64,
    pub estimated_total_bytes: u64,
    pub bytes_committed: u64,
    pub files_committed: u64,
    pub files_skipped: u64,
    pub directories_created: u64,
    pub entries_accepted: u64,
    pub next_expected_segment: u32,
    #[serde(default)]
    pub highest_segment_received: Option<u32>,
    pub final_segment_received: bool,
    pub active_file: Option<ActivePartialFile>,
}

/// Compact atomic sender checkpoint (`<state_dir>/sender-transfers/<transfer_id>.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SenderTransferCheckpoint {
    pub version: u32,
    pub transfer_id: String,
    pub peer_fingerprint: Option<String>,
    pub target_addr: String,
    pub source_roots: Vec<PathBuf>,
    pub state: TransferLifecycleState,
    pub created_unix: u64,
    pub updated_unix: u64,
    pub expires_unix: u64,
    pub last_completed_segment: Option<u32>,
    pub files_sent: u64,
    pub files_skipped: u64,
    pub directories_created: u64,
    pub bytes_transferred: u64,
}

/// Wire response to `FastHeader::DirSession`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirSessionAck {
    pub ok: bool,
    /// `"fresh"` | `"resume"` | machine-readable rejection code.
    pub status: String,
    #[serde(default)]
    pub next_expected_segment: u32,
    #[serde(default)]
    pub files_committed: u64,
    #[serde(default)]
    pub bytes_committed: u64,
}

/// Wire command frames sent inside an authenticated `FastHeader::DirSession`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum DirCommand {
    Segment {
        segment_index: u32,
        is_final: bool,
        entries: Vec<ManifestEntry>,
    },
    FileStart {
        segment_index: u32,
        rel_path: String,
        total_bytes: u64,
        blake3_expected: String,
    },
    SegmentComplete {
        segment_index: u32,
    },
    Finish,
    Cancel {
        #[serde(default)]
        delete_partials: bool,
    },
}

/// Wire response to [`DirCommand::Segment`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirSegmentAck {
    pub ok: bool,
    pub status: String,
    #[serde(default)]
    pub directories_created: u64,
}

/// Wire response to [`DirCommand::FileStart`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirFileStartAck {
    pub ok: bool,
    /// `"fresh"` | `"resume"` | `"skip_completed"` | `"skip_identical"` | error code.
    pub status: String,
    #[serde(default)]
    pub offset: u64,
}

/// Mandatory final integrity verification ack sent after streaming all bytes of a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirFileFinalAck {
    pub ok: bool,
    /// `"committed"` | `"blake3_mismatch"` | `"finalize_failed"` | error code.
    pub status: String,
    #[serde(default)]
    pub blake3_hex: Option<String>,
}

/// Validate that a `transfer_id` is safe for use as a directory/checkpoint identifier.
pub fn validate_transfer_id(id: &str) -> std::result::Result<(), &'static str> {
    if id.is_empty() || id.len() > MAX_TRANSFER_ID_LEN {
        return Err("invalid_transfer_id");
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invalid_transfer_id");
    }
    Ok(())
}

/// Validate that a BLAKE3 hex digest string is strictly 64 ASCII hex characters.
pub fn is_valid_blake3_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Strictly validate and sanitize a slash-separated relative path from a directory manifest.
///
/// Rejects empty paths, NUL bytes, backslashes, absolute paths, `..` / `.` segments,
/// excessive depth (`> MAX_PATH_DEPTH`), and excessive length (`> MAX_REL_PATH_BYTES`).
/// Clamps each component on UTF-8 boundaries so `<component>.sff.part` always fits in 255 bytes.
pub fn sanitize_manifest_rel_path(raw: &str) -> std::result::Result<String, &'static str> {
    if raw.is_empty() || raw.len() > MAX_REL_PATH_BYTES {
        return Err("path_traversal");
    }
    if raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') || raw.ends_with('/') {
        return Err("path_traversal");
    }
    // Reject Windows drive prefixes or root components up front.
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(_) => {}
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => {
                return Err("path_traversal");
            }
        }
    }

    let mut clean_parts = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err("path_traversal");
        }
        let sanitized =
            localsend::util::filename::sanitize(segment, localsend::util::filename::Rules::Windows);
        if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
            return Err("path_traversal");
        }
        let clamped_pb = clamp_destination_filename(Path::new(&sanitized));
        let clamped = clamped_pb
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("path_traversal")?;
        if clamped.is_empty() || clamped == "." || clamped == ".." {
            return Err("path_traversal");
        }
        clean_parts.push(clamped.to_string());
        if clean_parts.len() > MAX_PATH_DEPTH {
            return Err("path_traversal");
        }
    }
    if clean_parts.is_empty() {
        return Err("path_traversal");
    }
    let joined = clean_parts.join("/");
    if joined.len() > MAX_REL_PATH_BYTES {
        return Err("path_traversal");
    }
    Ok(joined)
}

/// Verify that no existing component along `dest_root / rel_path` is a symlink and that
/// the deepest existing ancestor resolves strictly inside canonical `dest_root`.
pub async fn ensure_no_symlink_escape(
    dest_root: &Path,
    rel_path: &Path,
) -> std::result::Result<PathBuf, &'static str> {
    tokio::fs::create_dir_all(dest_root)
        .await
        .map_err(|_| "path_conflict")?;
    let canon_root = tokio::fs::canonicalize(dest_root)
        .await
        .map_err(|_| "path_conflict")?;

    let mut cur = dest_root.to_path_buf();
    let mut deepest_existing = dest_root.to_path_buf();
    for comp in rel_path.components() {
        let Component::Normal(part) = comp else {
            return Err("path_traversal");
        };
        cur.push(part);
        match tokio::fs::symlink_metadata(&cur).await {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err("symlink_escape");
                }
                deepest_existing = cur.clone();
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Remaining components do not exist yet; stop checking disk here.
                // Continue validating that no subsequent components are invalid.
            }
            Err(_) => return Err("path_conflict"),
        }
    }

    let canon_existing = tokio::fs::canonicalize(&deepest_existing)
        .await
        .map_err(|_| "symlink_escape")?;
    if !canon_existing.starts_with(&canon_root) {
        return Err("symlink_escape");
    }

    Ok(cur)
}

/// Safely create every directory component of `dest_root / rel_dir` one step at a time,
/// rejecting any symlink component (`symlink_escape`) or file collision (`path_conflict`).
pub async fn create_safe_dir_all(
    dest_root: &Path,
    rel_dir: &Path,
) -> std::result::Result<PathBuf, &'static str> {
    tokio::fs::create_dir_all(dest_root)
        .await
        .map_err(|_| "path_conflict")?;
    let canon_root = tokio::fs::canonicalize(dest_root)
        .await
        .map_err(|_| "path_conflict")?;

    let mut cur = dest_root.to_path_buf();
    for comp in rel_dir.components() {
        let Component::Normal(part) = comp else {
            return Err("path_traversal");
        };
        cur.push(part);
        match tokio::fs::symlink_metadata(&cur).await {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err("symlink_escape");
                }
                if !meta.is_dir() {
                    return Err("path_conflict");
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Err(create_err) = tokio::fs::create_dir(&cur).await
                    && create_err.kind() != std::io::ErrorKind::AlreadyExists
                {
                    return Err("path_conflict");
                }
                // Re-verify newly created component is a real directory, not a raced symlink.
                let meta = tokio::fs::symlink_metadata(&cur)
                    .await
                    .map_err(|_| "path_conflict")?;
                if meta.file_type().is_symlink() {
                    return Err("symlink_escape");
                }
                if !meta.is_dir() {
                    return Err("path_conflict");
                }
            }
            Err(_) => return Err("path_conflict"),
        }
    }

    let canon_dir = tokio::fs::canonicalize(&cur)
        .await
        .map_err(|_| "symlink_escape")?;
    if !canon_dir.starts_with(&canon_root) {
        return Err("symlink_escape");
    }
    Ok(cur)
}

struct WalkNode {
    abs_path: PathBuf,
    rel_path: String,
    depth: usize,
    is_dir: bool,
    size: u64,
    mtime_unix: Option<u64>,
}

fn metadata_mtime_unix(meta: &fs::Metadata) -> Option<u64> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
}

/// Bounded-memory depth-first streaming directory walker that preserves full relative
/// hierarchy and empty directories while never following symlinks.
pub struct StreamingManifestWalker {
    stack: Vec<WalkNode>,
    peeked: Option<LocalManifestItem>,
    symlink_policy: SymlinkPolicy,
    next_segment_index: u32,
    pub total_files_seen: u64,
    pub total_dirs_seen: u64,
    pub total_bytes_seen: u64,
    pub symlinks_skipped: u64,
}

impl StreamingManifestWalker {
    /// Initialize a streaming walker over one or more files or directories.
    pub fn new(inputs: &[PathBuf], symlink_policy: SymlinkPolicy) -> Result<Self> {
        if inputs.is_empty() {
            anyhow::bail!("no input paths supplied for directory transfer");
        }
        let mut stack = Vec::new();
        let mut used_roots: HashSet<String> = HashSet::new();
        let mut symlinks_skipped = 0u64;

        // Collect roots in reverse order so popping from stack preserves input order.
        let mut root_nodes = Vec::new();
        for input in inputs {
            let meta = fs::symlink_metadata(input)
                .with_context(|| format!("failed to stat '{}'", input.display()))?;
            if meta.file_type().is_symlink() {
                match symlink_policy {
                    SymlinkPolicy::Skip => {
                        symlinks_skipped = symlinks_skipped.saturating_add(1);
                        continue;
                    }
                    SymlinkPolicy::Reject => {
                        anyhow::bail!("symlink rejected at '{}'", input.display());
                    }
                }
            }
            let raw_name = input
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "transfer".to_string());
            let base_rel = sanitize_manifest_rel_path(&raw_name)
                .map_err(|code| anyhow::anyhow!("invalid root name ({code})"))?;
            let rel = unique_root_name(&base_rel, &mut used_roots);

            if meta.is_file() {
                root_nodes.push(WalkNode {
                    abs_path: input.clone(),
                    rel_path: rel,
                    depth: 1,
                    is_dir: false,
                    size: meta.len(),
                    mtime_unix: metadata_mtime_unix(&meta),
                });
            } else if meta.is_dir() {
                root_nodes.push(WalkNode {
                    abs_path: input.clone(),
                    rel_path: rel,
                    depth: 1,
                    is_dir: true,
                    size: 0,
                    mtime_unix: metadata_mtime_unix(&meta),
                });
            }
        }
        for node in root_nodes.into_iter().rev() {
            stack.push(node);
        }

        let mut walker = Self {
            stack,
            peeked: None,
            symlink_policy,
            next_segment_index: 0,
            total_files_seen: 0,
            total_dirs_seen: 0,
            total_bytes_seen: 0,
            symlinks_skipped,
        };
        walker.peeked = walker.pull_next_item()?;
        Ok(walker)
    }

    fn pull_next_item(&mut self) -> Result<Option<LocalManifestItem>> {
        let Some(node) = self.stack.pop() else {
            return Ok(None);
        };
        if !node.is_dir {
            self.total_files_seen = self
                .total_files_seen
                .checked_add(1)
                .context("file count overflow")?;
            self.total_bytes_seen = self
                .total_bytes_seen
                .checked_add(node.size)
                .context("total byte count overflow")?;
            return Ok(Some(LocalManifestItem {
                entry: ManifestEntry {
                    rel_path: node.rel_path,
                    kind: ManifestEntryKind::File,
                    size: node.size,
                    mtime_unix: node.mtime_unix,
                },
                abs_path: node.abs_path,
            }));
        }

        // Directory node: push sorted immediate children onto stack (in reverse order),
        // then emit this directory entry so empty directories are always preserved!
        let next_depth = node.depth + 1;
        if next_depth > MAX_PATH_DEPTH {
            anyhow::bail!(
                "directory nesting exceeds maximum depth ({MAX_PATH_DEPTH}) at '{}'",
                node.rel_path
            );
        }
        let mut entries: Vec<_> = fs::read_dir(&node.abs_path)
            .with_context(|| format!("failed to read directory '{}'", node.abs_path.display()))?
            .collect::<std::io::Result<_>>()?;
        entries.sort_by_key(|e| e.file_name());

        let mut children = Vec::with_capacity(entries.len());
        for dir_entry in entries {
            let child_path = dir_entry.path();
            let ft = dir_entry.file_type()?;
            if ft.is_symlink() {
                match self.symlink_policy {
                    SymlinkPolicy::Skip => {
                        self.symlinks_skipped = self.symlinks_skipped.saturating_add(1);
                        continue;
                    }
                    SymlinkPolicy::Reject => {
                        anyhow::bail!("symlink rejected at '{}'", child_path.display());
                    }
                }
            }
            let child_name = dir_entry.file_name().to_string_lossy().into_owned();
            let raw_rel = format!("{}/{}", node.rel_path, child_name);
            let safe_rel = sanitize_manifest_rel_path(&raw_rel)
                .map_err(|code| anyhow::anyhow!("invalid child path '{raw_rel}' ({code})"))?;
            if ft.is_dir() {
                let mtime = fs::symlink_metadata(&child_path)
                    .ok()
                    .and_then(|m| metadata_mtime_unix(&m));
                children.push(WalkNode {
                    abs_path: child_path,
                    rel_path: safe_rel,
                    depth: next_depth,
                    is_dir: true,
                    size: 0,
                    mtime_unix: mtime,
                });
            } else if ft.is_file() {
                let meta = fs::symlink_metadata(&child_path)?;
                children.push(WalkNode {
                    abs_path: child_path,
                    rel_path: safe_rel,
                    depth: next_depth,
                    is_dir: false,
                    size: meta.len(),
                    mtime_unix: metadata_mtime_unix(&meta),
                });
            }
        }

        for child in children.into_iter().rev() {
            self.stack.push(child);
        }

        self.total_dirs_seen = self
            .total_dirs_seen
            .checked_add(1)
            .context("directory count overflow")?;
        Ok(Some(LocalManifestItem {
            entry: ManifestEntry {
                rel_path: node.rel_path,
                kind: ManifestEntryKind::Directory,
                size: 0,
                mtime_unix: node.mtime_unix,
            },
            abs_path: node.abs_path,
        }))
    }

    /// Pull the next bounded manifest segment (at most `max_entries` entries and
    /// `max_segment_bytes` estimated serialized JSON bytes).
    pub fn next_segment(
        &mut self,
        max_entries: usize,
        max_segment_bytes: usize,
    ) -> Result<Option<ManifestSegmentBatch>> {
        let max_entries = max_entries.max(1);
        let max_segment_bytes = max_segment_bytes.max(4096);
        let Some(first) = self.peeked.take() else {
            return Ok(None);
        };

        let mut items = Vec::new();
        let mut approx_bytes = 128usize;
        let mut segment_bytes = 0u64;

        let mut current = Some(first);
        while let Some(item) = current {
            let item_json_est = item.entry.rel_path.len() + 96;
            if !items.is_empty()
                && (items.len() >= max_entries
                    || approx_bytes.saturating_add(item_json_est) > max_segment_bytes)
            {
                self.peeked = Some(item);
                break;
            }
            if item.entry.kind == ManifestEntryKind::File {
                segment_bytes = segment_bytes
                    .checked_add(item.entry.size)
                    .context("segment byte count overflow")?;
            }
            approx_bytes = approx_bytes.saturating_add(item_json_est);
            items.push(item);
            current = self.pull_next_item()?;
        }

        let is_final = self.peeked.is_none();
        let segment_index = self.next_segment_index;
        self.next_segment_index = self
            .next_segment_index
            .checked_add(1)
            .context("manifest segment index overflow")?;

        Ok(Some(ManifestSegmentBatch {
            segment_index,
            is_final,
            items,
            segment_bytes,
        }))
    }
}

fn unique_root_name(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    for idx in 1u32.. {
        let candidate = format!("{base} ({idx})");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    unreachable!("exhausted unique root names")
}

/// Persistent receiver-side directory transfer checkpoint store (`<state_dir>/dir-transfers`).
#[derive(Debug, Clone)]
pub struct DirTransferStore {
    root_dir: PathBuf,
}

impl DirTransferStore {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            root_dir: state_dir.join("dir-transfers"),
        }
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn transfer_dir(&self, transfer_id: &str) -> std::result::Result<PathBuf, &'static str> {
        validate_transfer_id(transfer_id)?;
        Ok(self.root_dir.join(transfer_id))
    }

    fn meta_path(&self, transfer_id: &str) -> std::result::Result<PathBuf, &'static str> {
        Ok(self.transfer_dir(transfer_id)?.join("meta.json"))
    }

    fn segment_path(
        &self,
        transfer_id: &str,
        segment_index: u32,
    ) -> std::result::Result<PathBuf, &'static str> {
        Ok(self
            .transfer_dir(transfer_id)?
            .join(format!("seg-{segment_index:06}.jsonl")))
    }

    pub fn load_meta(
        &self,
        transfer_id: &str,
    ) -> std::result::Result<Option<ReceiverTransferCheckpoint>, &'static str> {
        let path = self.meta_path(transfer_id)?;
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path).map_err(|_| "checkpoint_corrupt")?;
        let meta: ReceiverTransferCheckpoint =
            serde_json::from_str(&raw).map_err(|_| "checkpoint_corrupt")?;
        if meta.transfer_id != transfer_id {
            return Err("checkpoint_corrupt");
        }
        Ok(Some(meta))
    }

    pub fn save_meta_sync(&self, meta: &ReceiverTransferCheckpoint) -> Result<()> {
        let path = self
            .meta_path(&meta.transfer_id)
            .map_err(|c| anyhow::anyhow!("{c}"))?;
        let data = serde_json::to_vec_pretty(meta)?;
        write_atomic_bytes_sync(&path, &data)
            .with_context(|| format!("failed to persist {}", path.display()))?;
        Ok(())
    }

    pub async fn save_meta_async(&self, meta: &ReceiverTransferCheckpoint) -> Result<()> {
        let path = self
            .meta_path(&meta.transfer_id)
            .map_err(|c| anyhow::anyhow!("{c}"))?;
        let data = serde_json::to_vec_pretty(meta)?;
        write_atomic_bytes_async(path.clone(), data)
            .await
            .with_context(|| format!("failed to persist {}", path.display()))?;
        Ok(())
    }

    pub fn load_segment_completed(
        &self,
        transfer_id: &str,
        segment_index: u32,
    ) -> std::result::Result<HashMap<String, CompletedFileRecord>, &'static str> {
        let path = self.segment_path(transfer_id, segment_index)?;
        if !path.exists() {
            return Ok(HashMap::new());
        }
        let raw = fs::read_to_string(&path).map_err(|_| "checkpoint_corrupt")?;
        let mut out = HashMap::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            // Ignore a truncated trailing line caused by an abrupt power loss mid-append.
            if let Ok(rec) = serde_json::from_str::<CompletedFileRecord>(trimmed) {
                out.insert(rec.rel_path.clone(), rec);
            }
        }
        Ok(out)
    }

    /// O(1) append of a verified completed file record to the segment's JSONL journal.
    pub async fn append_segment_completed_async(
        &self,
        transfer_id: &str,
        segment_index: u32,
        record: &CompletedFileRecord,
    ) -> Result<()> {
        let path = self
            .segment_path(transfer_id, segment_index)
            .map_err(|c| anyhow::anyhow!("{c}"))?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut line = serde_json::to_vec(record)?;
        line.push(b'\n');
        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .await
            .with_context(|| format!("failed to open segment journal {}", path.display()))?;
        file.write_all(&line).await?;
        Ok(())
    }

    /// Durably fsync a segment's JSONL journal at checkpoint boundaries.
    pub async fn sync_segment_journal_async(&self, transfer_id: &str, segment_index: u32) {
        let Ok(path) = self.segment_path(transfer_id, segment_index) else {
            return;
        };
        if let Ok(file) = tokio::fs::OpenOptions::new().write(true).open(&path).await {
            let _ = file.sync_data().await;
        }
    }

    /// Delete per-segment journal files after a transfer completes, cancels, or expires.
    pub async fn remove_segment_journals(&self, transfer_id: &str) {
        let Ok(dir) = self.transfer_dir(transfer_id) else {
            return;
        };
        let Ok(mut rd) = tokio::fs::read_dir(&dir).await else {
            return;
        };
        while let Ok(Some(entry)) = rd.next_entry().await {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("seg-") && (name.ends_with(".jsonl") || name.ends_with(".json")) {
                let _ = tokio::fs::remove_file(entry.path()).await;
            }
        }
    }

    /// Cancel a transfer checkpoint (verifying `expected_peer_fp` when invoked remotely).
    pub async fn cancel_transfer(
        &self,
        transfer_id: &str,
        expected_peer_fp: Option<&str>,
        delete_partials: bool,
    ) -> std::result::Result<ReceiverTransferCheckpoint, &'static str> {
        let mut meta = self.load_meta(transfer_id)?.ok_or("transfer_not_found")?;
        if let Some(fp) = expected_peer_fp
            && !meta.peer_fingerprint.eq_ignore_ascii_case(fp)
        {
            return Err("unauthorized");
        }
        if let Some(active) = meta.active_file.take()
            && delete_partials
        {
            let _ = tokio::fs::remove_file(&active.part_path).await;
        }
        meta.state = TransferLifecycleState::Cancelled;
        meta.updated_unix = now_unix();
        self.save_meta_async(&meta)
            .await
            .map_err(|_| "checkpoint_corrupt")?;
        if delete_partials {
            self.remove_segment_journals(transfer_id).await;
        }
        Ok(meta)
    }

    /// Sweep expired `Active` checkpoints: remove `.sff.part` files, mark `Expired`, and prune journals.
    pub async fn sweep_expired(&self, now: u64) -> usize {
        let mut expired_count = 0usize;
        for mut meta in self.list_transfers() {
            if meta.state == TransferLifecycleState::Active && now > meta.expires_unix {
                if let Some(active) = meta.active_file.take() {
                    let _ = tokio::fs::remove_file(&active.part_path).await;
                }
                meta.state = TransferLifecycleState::Expired;
                meta.updated_unix = now;
                let _ = self.save_meta_async(&meta).await;
                self.remove_segment_journals(&meta.transfer_id).await;
                expired_count += 1;
            }
        }
        expired_count
    }

    /// List all readable receiver directory transfer checkpoints sorted by most recent update.
    pub fn list_transfers(&self) -> Vec<ReceiverTransferCheckpoint> {
        let Ok(rd) = fs::read_dir(&self.root_dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in rd.flatten() {
            let meta_file = entry.path().join("meta.json");
            if let Ok(raw) = fs::read_to_string(&meta_file)
                && let Ok(meta) = serde_json::from_str::<ReceiverTransferCheckpoint>(&raw)
            {
                out.push(meta);
            }
        }
        out.sort_by_key(|m| std::cmp::Reverse(m.updated_unix));
        out
    }

    /// Clean checkpoint directories and optionally delete active `.sff.part` files.
    pub fn clean(&self, delete_files: bool, expired_only: bool) -> usize {
        let now = now_unix();
        let mut removed = 0usize;
        for meta in self.list_transfers() {
            let is_expired = meta.state == TransferLifecycleState::Expired
                || (meta.state == TransferLifecycleState::Active && now > meta.expires_unix);
            let is_terminal = matches!(
                meta.state,
                TransferLifecycleState::Completed
                    | TransferLifecycleState::Cancelled
                    | TransferLifecycleState::Expired
                    | TransferLifecycleState::Failed
            );
            let part_missing = meta
                .active_file
                .as_ref()
                .is_some_and(|a| !a.part_path.exists());

            let should_remove = if expired_only {
                is_expired
            } else if delete_files {
                true
            } else {
                is_terminal || is_expired || part_missing
            };

            if should_remove {
                if (delete_files || is_expired)
                    && let Some(active) = &meta.active_file
                {
                    let _ = fs::remove_file(&active.part_path);
                }
                if let Ok(dir) = self.transfer_dir(&meta.transfer_id) {
                    let _ = fs::remove_dir_all(dir);
                    removed += 1;
                }
            }
        }
        removed
    }
}

/// Persistent sender-side directory transfer checkpoint store (`<state_dir>/sender-transfers`).
#[derive(Debug, Clone)]
pub struct SenderTransferStore {
    root_dir: PathBuf,
}

impl SenderTransferStore {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            root_dir: state_dir.join("sender-transfers"),
        }
    }

    fn path_for(&self, transfer_id: &str) -> std::result::Result<PathBuf, &'static str> {
        validate_transfer_id(transfer_id)?;
        Ok(self.root_dir.join(format!("{transfer_id}.json")))
    }

    pub fn load(&self, transfer_id: &str) -> Result<Option<SenderTransferCheckpoint>> {
        let path = self
            .path_for(transfer_id)
            .map_err(|c| anyhow::anyhow!("{c}"))?;
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)?;
        let cp: SenderTransferCheckpoint = serde_json::from_str(&raw)?;
        Ok(Some(cp))
    }

    pub async fn save_async(&self, cp: &SenderTransferCheckpoint) -> Result<()> {
        let path = self
            .path_for(&cp.transfer_id)
            .map_err(|c| anyhow::anyhow!("{c}"))?;
        let data = serde_json::to_vec_pretty(cp)?;
        write_atomic_bytes_async(path, data).await?;
        Ok(())
    }

    pub fn list(&self) -> Vec<SenderTransferCheckpoint> {
        let Ok(rd) = fs::read_dir(&self.root_dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in rd.flatten() {
            if let Ok(raw) = fs::read_to_string(entry.path())
                && let Ok(cp) = serde_json::from_str::<SenderTransferCheckpoint>(&raw)
            {
                out.push(cp);
            }
        }
        out.sort_by_key(|c| std::cmp::Reverse(c.updated_unix));
        out
    }

    /// Find an active, unexpired transfer checkpoint matching `(peer_fingerprint, canonical_roots)`
    /// so restarting `sff send` automatically resumes the interrupted directory transfer.
    pub fn find_resumable(
        &self,
        peer_fingerprint: Option<&str>,
        canonical_roots: &[PathBuf],
    ) -> Option<SenderTransferCheckpoint> {
        let now = now_unix();
        self.list().into_iter().find(|cp| {
            cp.state == TransferLifecycleState::Active
                && now <= cp.expires_unix
                && cp.source_roots == canonical_roots
                && match (cp.peer_fingerprint.as_deref(), peer_fingerprint) {
                    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                    (None, None) => true,
                    _ => false,
                }
        })
    }

    pub fn cancel_local(&self, transfer_id: &str) -> Result<bool> {
        let Some(mut cp) = self.load(transfer_id)? else {
            return Ok(false);
        };
        cp.state = TransferLifecycleState::Cancelled;
        cp.updated_unix = now_unix();
        let path = self
            .path_for(&cp.transfer_id)
            .map_err(|c| anyhow::anyhow!("{c}"))?;
        let data = serde_json::to_vec_pretty(&cp)?;
        write_atomic_bytes_sync(&path, &data)?;
        Ok(true)
    }

    pub fn clean(&self, delete_all: bool, expired_only: bool) -> usize {
        let now = now_unix();
        let mut removed = 0usize;
        for cp in self.list() {
            let is_expired = cp.state == TransferLifecycleState::Expired
                || (cp.state == TransferLifecycleState::Active && now > cp.expires_unix);
            let is_terminal = cp.state != TransferLifecycleState::Active;
            let should_remove = if expired_only {
                is_expired
            } else if delete_all {
                true
            } else {
                is_terminal || is_expired
            };
            if should_remove
                && let Ok(path) = self.path_for(&cp.transfer_id)
                && fs::remove_file(path).is_ok()
            {
                removed += 1;
            }
        }
        removed
    }
}

/// Bounded automatic retry and reconnection policy for directory transfers.
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    pub max_retries_per_file: u32,
    pub max_total_reconnects: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries_per_file: 5,
            max_total_reconnects: 25,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(10),
        }
    }
}

impl RetryPolicy {
    pub fn backoff_for_attempt(&self, attempt: u32) -> Duration {
        let shift = attempt.saturating_sub(1).min(16);
        let mult = 1u32 << shift;
        self.initial_backoff
            .saturating_mul(mult)
            .min(self.max_backoff)
    }
}

/// Options controlling a resumable streaming directory transfer.
#[derive(Debug, Clone)]
pub struct DirTransferOptions {
    pub transfer_id: Option<String>,
    pub state_dir: Option<PathBuf>,
    pub pin: Option<String>,
    pub interface: Option<String>,
    pub segment_max_entries: usize,
    pub symlink_policy: SymlinkPolicy,
    pub retry_policy: RetryPolicy,
    pub cancel: CancellationToken,
    pub cancel_deletes_partials: bool,
    /// Optional deterministic fault-injection cap: simulate a connection drop after N bytes
    /// on each connection (resumed via automatic retry/reconnection).
    pub fault_inject_drop_after_bytes: Option<u64>,
    /// Optional deterministic fault-injection stop: abort the sender completely after N bytes
    /// without retrying (simulates process crash/restart).
    pub fault_inject_abort_after_bytes: Option<u64>,
}

impl Default for DirTransferOptions {
    fn default() -> Self {
        Self {
            transfer_id: None,
            state_dir: None,
            pin: None,
            interface: None,
            segment_max_entries: DEFAULT_MANIFEST_SEGMENT_ENTRIES,
            symlink_policy: SymlinkPolicy::Skip,
            retry_policy: RetryPolicy::default(),
            cancel: CancellationToken::new(),
            cancel_deletes_partials: false,
            fault_inject_drop_after_bytes: None,
            fault_inject_abort_after_bytes: None,
        }
    }
}

/// Live progress snapshot emitted during a directory transfer.
#[derive(Debug, Clone)]
pub struct DirTransferProgress {
    pub transfer_id: String,
    pub segment_index: u32,
    pub current_file: String,
    pub bytes_done: u64,
    pub bytes_total_known: u64,
    pub files_sent: u64,
    pub files_skipped: u64,
    pub directories_created: u64,
    pub instant_bps: f64,
    pub average_bps: f64,
    pub eta_seconds: Option<f64>,
    pub reconnects: u32,
}

/// Final summary returned when a directory transfer completes cleanly.
#[derive(Debug, Clone)]
pub struct DirTransferOutcome {
    pub transfer_id: String,
    pub segments_sent: u32,
    pub files_sent: u64,
    pub files_skipped: u64,
    pub directories_created: u64,
    pub symlinks_skipped: u64,
    pub bytes_transferred: u64,
    pub bytes_resumed: u64,
    pub reconnects: u32,
    pub upload_bps: f64,
    pub end_to_end_bps: f64,
}

/// Errors that must NEVER be automatically retried (security, policy, space, or manifest errors).
pub fn is_fatal_rejection_code(code: &str) -> bool {
    matches!(
        code,
        "unauthorized"
            | "invalid_pin"
            | "pin_rate_limited"
            | "insufficient_space"
            | "symlink_escape"
            | "path_traversal"
            | "path_conflict"
            | "file_too_large"
            | "transfer_too_large"
            | "too_many_entries"
            | "manifest_invalid"
            | "segment_out_of_order"
            | "transfer_cancelled"
            | "transfer_expired"
            | "transfer_completed"
            | "transfer_not_found"
            | "invalid_transfer_id"
            | "invalid_blake3"
            | "checkpoint_corrupt"
    )
}

#[derive(Debug)]
enum SendStepError {
    Fatal(anyhow::Error),
    Retryable(anyhow::Error),
    Cancelled,
}

async fn read_json_line<R, T>(reader: &mut R, timeout: Duration) -> Result<T>
where
    R: AsyncBufRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    let mut buf = Vec::new();
    let n = tokio::time::timeout(
        timeout,
        reader
            .take((MAX_DIR_ACK_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf),
    )
    .await
    .context("timed out reading directory transfer ack")??;
    if n == 0 {
        anyhow::bail!("connection closed before ack");
    }
    if buf.len() > MAX_DIR_ACK_BYTES {
        anyhow::bail!("directory transfer ack exceeds {MAX_DIR_ACK_BYTES} byte limit");
    }
    let s = String::from_utf8(buf).context("directory transfer ack is not valid UTF-8")?;
    serde_json::from_str(s.trim()).context("invalid directory transfer ack JSON")
}

struct DirConn {
    reader: BufReader<
        tokio::io::ReadHalf<localsend::tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    >,
    writer: tokio::io::WriteHalf<localsend::tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    bytes_sent_on_conn: u64,
}

impl DirConn {
    async fn connect(
        identity: &DeviceIdentity,
        addr: &str,
        expected_fingerprint: Option<&str>,
        pin: Option<&str>,
        transfer_id: &str,
        estimated_total_bytes: u64,
    ) -> std::result::Result<(Self, DirSessionAck), SendStepError> {
        let stream = match connect_sidecar_tls(addr, identity, expected_fingerprint).await {
            Ok(s) => s,
            Err(err) => {
                let msg = format!("{err:#}");
                if msg.to_lowercase().contains("fingerprint mismatch") {
                    return Err(SendStepError::Fatal(err));
                }
                return Err(SendStepError::Retryable(err));
            }
        };
        let (r, mut w) = tokio::io::split(stream);
        let mut reader = BufReader::new(r);

        let hdr = serde_json::to_string(&FastHeader::DirSession {
            transfer_id: transfer_id.to_string(),
            sender_alias: identity.alias.clone(),
            estimated_total_bytes,
            pin: pin.map(str::to_string),
        })
        .map_err(|e| SendStepError::Fatal(e.into()))?;

        if let Err(err) = w.write_all(format!("{hdr}\n").as_bytes()).await {
            return Err(SendStepError::Retryable(err.into()));
        }
        if let Err(err) = w.flush().await {
            return Err(SendStepError::Retryable(err.into()));
        }

        let ack: DirSessionAck = match read_json_line(&mut reader, Duration::from_secs(60)).await {
            Ok(a) => a,
            Err(err) => return Err(SendStepError::Retryable(err)),
        };
        if !ack.ok {
            let err = anyhow::anyhow!(
                "directory session {}",
                describe_sidecar_rejection(&ack.status)
            );
            if is_fatal_rejection_code(&ack.status) {
                return Err(SendStepError::Fatal(err));
            }
            return Err(SendStepError::Retryable(err));
        }

        Ok((
            Self {
                reader,
                writer: w,
                bytes_sent_on_conn: 0,
            },
            ack,
        ))
    }

    async fn send_cmd(&mut self, cmd: &DirCommand) -> std::result::Result<(), SendStepError> {
        let line = serde_json::to_string(cmd).map_err(|e| SendStepError::Fatal(e.into()))?;
        self.writer
            .write_all(format!("{line}\n").as_bytes())
            .await
            .map_err(|e| SendStepError::Retryable(e.into()))?;
        self.writer
            .flush()
            .await
            .map_err(|e| SendStepError::Retryable(e.into()))?;
        Ok(())
    }
}

/// Cancel an existing directory transfer on a remote receiver over mTLS.
pub async fn cancel_remote_directory_transfer(
    identity: &DeviceIdentity,
    addr: &str,
    expected_fingerprint: Option<&str>,
    pin: Option<&str>,
    transfer_id: &str,
    delete_partials: bool,
) -> Result<()> {
    validate_transfer_id(transfer_id).map_err(|c| anyhow::anyhow!("{c}"))?;
    let stream = connect_sidecar_tls(addr, identity, expected_fingerprint).await?;
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    let hdr = serde_json::to_string(&FastHeader::DirCancel {
        transfer_id: transfer_id.to_string(),
        delete_partials,
        pin: pin.map(str::to_string),
    })?;
    w.write_all(format!("{hdr}\n").as_bytes()).await?;
    w.flush().await?;
    let ack: crate::fast_mode::FastAck =
        read_json_line(&mut reader, Duration::from_secs(30)).await?;
    if !ack.ok {
        anyhow::bail!(
            "directory cancel {}",
            describe_sidecar_rejection(&ack.status)
        );
    }
    Ok(())
}

/// Send one or more directories/files using SFF's streaming, segmented, resumable,
/// mTLS-authenticated directory transfer engine.
#[allow(clippy::too_many_arguments)]
pub async fn send_directory_resumable(
    identity: &DeviceIdentity,
    addr: &str,
    expected_fingerprint: Option<&str>,
    inputs: &[PathBuf],
    options: DirTransferOptions,
    on_progress: impl Fn(DirTransferProgress),
) -> Result<DirTransferOutcome> {
    let overall_start = Instant::now();
    let canonical_roots: Vec<PathBuf> = inputs
        .iter()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();

    let sender_store = options.state_dir.as_deref().map(SenderTransferStore::new);

    // Resolve persistent transfer_id: explicit -> resumable checkpoint -> new deterministic-safe ID.
    let (transfer_id, mut sender_cp) = if let Some(explicit_id) = options.transfer_id.clone() {
        validate_transfer_id(&explicit_id)
            .map_err(|c| anyhow::anyhow!("invalid transfer_id ({c})"))?;
        let existing = sender_store
            .as_ref()
            .and_then(|s| s.load(&explicit_id).ok().flatten());
        let cp = existing.unwrap_or_else(|| {
            let now = now_unix();
            SenderTransferCheckpoint {
                version: CHECKPOINT_SCHEMA_VERSION,
                transfer_id: explicit_id.clone(),
                peer_fingerprint: expected_fingerprint.map(|s| s.to_ascii_uppercase()),
                target_addr: addr.to_string(),
                source_roots: canonical_roots.clone(),
                state: TransferLifecycleState::Active,
                created_unix: now,
                updated_unix: now,
                expires_unix: now.saturating_add(DEFAULT_CHECKPOINT_TTL_SECS),
                last_completed_segment: None,
                files_sent: 0,
                files_skipped: 0,
                directories_created: 0,
                bytes_transferred: 0,
            }
        });
        (explicit_id, cp)
    } else if let Some(existing) = sender_store
        .as_ref()
        .and_then(|s| s.find_resumable(expected_fingerprint, &canonical_roots))
    {
        (existing.transfer_id.clone(), existing)
    } else {
        let tid = format!("dir-{}", uuid::Uuid::new_v4().simple());
        let now = now_unix();
        let cp = SenderTransferCheckpoint {
            version: CHECKPOINT_SCHEMA_VERSION,
            transfer_id: tid.clone(),
            peer_fingerprint: expected_fingerprint.map(|s| s.to_ascii_uppercase()),
            target_addr: addr.to_string(),
            source_roots: canonical_roots.clone(),
            state: TransferLifecycleState::Active,
            created_unix: now,
            updated_unix: now,
            expires_unix: now.saturating_add(DEFAULT_CHECKPOINT_TTL_SECS),
            last_completed_segment: None,
            files_sent: 0,
            files_skipped: 0,
            directories_created: 0,
            bytes_transferred: 0,
        };
        (tid, cp)
    };

    if let Some(store) = &sender_store {
        store.save_async(&sender_cp).await?;
    }

    let mut walker = StreamingManifestWalker::new(inputs, options.symlink_policy)?;
    let segment_max_entries = options.segment_max_entries.max(1);

    let mut total_reconnects = 0u32;
    let mut segments_sent = 0u32;
    let mut files_sent = 0u64;
    let mut files_skipped = 0u64;
    let mut directories_created = 0u64;
    let mut bytes_transferred_this_run = 0u64;
    let mut bytes_resumed = 0u64;
    let mut bytes_completed_overall = 0u64;
    let mut stats = TransferStats::new(0, options.interface.clone());
    let mut upload_elapsed = Duration::ZERO;
    let mut buf = vec![0u8; DIR_STREAM_BUF_SIZE];

    // Establish initial session (with bounded retries on transient connection errors).
    let mut connect_attempt = 0u32;
    let (mut conn_opt, receiver_next_segment) = loop {
        if options.cancel.is_cancelled() {
            handle_sender_cancel(
                identity,
                addr,
                expected_fingerprint,
                options.pin.as_deref(),
                &transfer_id,
                options.cancel_deletes_partials,
                sender_store.as_ref(),
                &mut sender_cp,
            )
            .await;
            anyhow::bail!("directory transfer cancelled");
        }
        match DirConn::connect(
            identity,
            addr,
            expected_fingerprint,
            options.pin.as_deref(),
            &transfer_id,
            0,
        )
        .await
        {
            Ok((conn, ack)) => {
                break (Some(conn), ack.next_expected_segment);
            }
            Err(SendStepError::Fatal(err)) => {
                sender_cp.state = TransferLifecycleState::Failed;
                sender_cp.updated_unix = now_unix();
                if let Some(store) = &sender_store {
                    let _ = store.save_async(&sender_cp).await;
                }
                return Err(err);
            }
            Err(SendStepError::Retryable(err)) => {
                connect_attempt = connect_attempt.saturating_add(1);
                if connect_attempt > options.retry_policy.max_retries_per_file
                    || total_reconnects >= options.retry_policy.max_total_reconnects
                {
                    return Err(err).context("directory transfer failed to connect after retries");
                }
                total_reconnects = total_reconnects.saturating_add(1);
                let backoff = options.retry_policy.backoff_for_attempt(connect_attempt);
                tokio::select! {
                    _ = options.cancel.cancelled() => {
                        handle_sender_cancel(
                            identity,
                            addr,
                            expected_fingerprint,
                            options.pin.as_deref(),
                            &transfer_id,
                            options.cancel_deletes_partials,
                            sender_store.as_ref(),
                            &mut sender_cp,
                        )
                        .await;
                        anyhow::bail!("directory transfer cancelled");
                    }
                    _ = tokio::time::sleep(backoff) => {}
                }
            }
            Err(SendStepError::Cancelled) => {
                anyhow::bail!("directory transfer cancelled");
            }
        }
    };

    while let Some(segment) =
        walker.next_segment(segment_max_entries, MAX_MANIFEST_SEGMENT_BYTES)?
    {
        // Fast-forward segments already committed on the receiver!
        if segment.segment_index < receiver_next_segment {
            for item in &segment.items {
                if item.entry.kind == ManifestEntryKind::File {
                    files_skipped = files_skipped.saturating_add(1);
                    bytes_completed_overall =
                        bytes_completed_overall.saturating_add(item.entry.size);
                }
            }
            segments_sent = segments_sent.saturating_add(1);
            continue;
        }

        let wire_entries: Vec<ManifestEntry> =
            segment.items.iter().map(|i| i.entry.clone()).collect();

        // Send manifest segment (with retry/reconnect on transient drop).
        let mut seg_attempt = 0u32;
        loop {
            if options.cancel.is_cancelled() {
                drop(conn_opt.take());
                handle_sender_cancel(
                    identity,
                    addr,
                    expected_fingerprint,
                    options.pin.as_deref(),
                    &transfer_id,
                    options.cancel_deletes_partials,
                    sender_store.as_ref(),
                    &mut sender_cp,
                )
                .await;
                anyhow::bail!("directory transfer cancelled");
            }

            if conn_opt.is_none() {
                match reconnect_dir_session(
                    identity,
                    addr,
                    expected_fingerprint,
                    options.pin.as_deref(),
                    &transfer_id,
                    &options.retry_policy,
                    &options.cancel,
                    &mut total_reconnects,
                )
                .await
                {
                    Ok((conn, _)) => conn_opt = Some(conn),
                    Err(SendStepError::Cancelled) => {
                        handle_sender_cancel(
                            identity,
                            addr,
                            expected_fingerprint,
                            options.pin.as_deref(),
                            &transfer_id,
                            options.cancel_deletes_partials,
                            sender_store.as_ref(),
                            &mut sender_cp,
                        )
                        .await;
                        anyhow::bail!("directory transfer cancelled");
                    }
                    Err(SendStepError::Fatal(err)) | Err(SendStepError::Retryable(err)) => {
                        return Err(err);
                    }
                }
            }

            let conn = conn_opt.as_mut().expect("connection established");
            let step_res: std::result::Result<DirSegmentAck, SendStepError> = async {
                conn.send_cmd(&DirCommand::Segment {
                    segment_index: segment.segment_index,
                    is_final: segment.is_final,
                    entries: wire_entries.clone(),
                })
                .await?;
                let ack: DirSegmentAck = read_json_line(&mut conn.reader, Duration::from_secs(120))
                    .await
                    .map_err(SendStepError::Retryable)?;
                if !ack.ok {
                    let err = anyhow::anyhow!(
                        "manifest segment {} {}",
                        segment.segment_index,
                        describe_sidecar_rejection(&ack.status)
                    );
                    if is_fatal_rejection_code(&ack.status) {
                        return Err(SendStepError::Fatal(err));
                    }
                    return Err(SendStepError::Retryable(err));
                }
                Ok(ack)
            }
            .await;

            match step_res {
                Ok(ack) => {
                    directories_created =
                        directories_created.saturating_add(ack.directories_created);
                    break;
                }
                Err(SendStepError::Fatal(err)) => return Err(err),
                Err(SendStepError::Cancelled) => anyhow::bail!("directory transfer cancelled"),
                Err(SendStepError::Retryable(err)) => {
                    conn_opt = None;
                    seg_attempt = seg_attempt.saturating_add(1);
                    if seg_attempt > options.retry_policy.max_retries_per_file
                        || total_reconnects >= options.retry_policy.max_total_reconnects
                    {
                        return Err(err).with_context(|| {
                            format!("segment {} failed after retries", segment.segment_index)
                        });
                    }
                    total_reconnects = total_reconnects.saturating_add(1);
                    let backoff = options.retry_policy.backoff_for_attempt(seg_attempt);
                    tokio::select! {
                        _ = options.cancel.cancelled() => {
                            handle_sender_cancel(
                                identity,
                                addr,
                                expected_fingerprint,
                                options.pin.as_deref(),
                                &transfer_id,
                                options.cancel_deletes_partials,
                                sender_store.as_ref(),
                                &mut sender_cp,
                            )
                            .await;
                            anyhow::bail!("directory transfer cancelled");
                        }
                        _ = tokio::time::sleep(backoff) => {}
                    }
                }
            }
        }

        // Stream every file in this segment (with per-file BLAKE3, offset resume, and bounded retry).
        for item in &segment.items {
            if item.entry.kind != ManifestEntryKind::File {
                continue;
            }
            let digest = hash_file_blake3(&item.abs_path)
                .await
                .with_context(|| format!("failed to hash source file '{}'", item.entry.rel_path))?;
            let file_size = digest.bytes;
            let blake3_expected = digest.blake3_hex;

            let mut file_attempt = 0u32;
            loop {
                if options.cancel.is_cancelled() {
                    drop(conn_opt.take());
                    handle_sender_cancel(
                        identity,
                        addr,
                        expected_fingerprint,
                        options.pin.as_deref(),
                        &transfer_id,
                        options.cancel_deletes_partials,
                        sender_store.as_ref(),
                        &mut sender_cp,
                    )
                    .await;
                    anyhow::bail!("directory transfer cancelled");
                }

                if conn_opt.is_none() {
                    match reconnect_dir_session(
                        identity,
                        addr,
                        expected_fingerprint,
                        options.pin.as_deref(),
                        &transfer_id,
                        &options.retry_policy,
                        &options.cancel,
                        &mut total_reconnects,
                    )
                    .await
                    {
                        Ok((conn, _)) => conn_opt = Some(conn),
                        Err(SendStepError::Cancelled) => {
                            handle_sender_cancel(
                                identity,
                                addr,
                                expected_fingerprint,
                                options.pin.as_deref(),
                                &transfer_id,
                                options.cancel_deletes_partials,
                                sender_store.as_ref(),
                                &mut sender_cp,
                            )
                            .await;
                            anyhow::bail!("directory transfer cancelled");
                        }
                        Err(SendStepError::Fatal(err)) | Err(SendStepError::Retryable(err)) => {
                            return Err(err);
                        }
                    }
                }

                let conn = conn_opt.as_mut().expect("connection established");
                let file_res: std::result::Result<(bool, u64, u64), SendStepError> = async {
                    conn.send_cmd(&DirCommand::FileStart {
                        segment_index: segment.segment_index,
                        rel_path: item.entry.rel_path.clone(),
                        total_bytes: file_size,
                        blake3_expected: blake3_expected.clone(),
                    })
                    .await?;

                    let start_ack: DirFileStartAck =
                        read_json_line(&mut conn.reader, Duration::from_secs(60))
                            .await
                            .map_err(SendStepError::Retryable)?;
                    if !start_ack.ok {
                        let err = anyhow::anyhow!(
                            "file '{}' {}",
                            item.entry.rel_path,
                            describe_sidecar_rejection(&start_ack.status)
                        );
                        if is_fatal_rejection_code(&start_ack.status) {
                            return Err(SendStepError::Fatal(err));
                        }
                        return Err(SendStepError::Retryable(err));
                    }

                    match start_ack.status.as_str() {
                        "skip_completed" | "skip_identical" => {
                            return Ok((true, file_size, 0));
                        }
                        "fresh" | "resume" => {}
                        other => {
                            return Err(SendStepError::Fatal(anyhow::anyhow!(
                                "unexpected file start status '{other}' for '{}'",
                                item.entry.rel_path
                            )));
                        }
                    }

                    if start_ack.offset > file_size {
                        return Err(SendStepError::Fatal(anyhow::anyhow!(
                            "receiver returned invalid resume offset {} > {} for '{}'",
                            start_ack.offset,
                            file_size,
                            item.entry.rel_path
                        )));
                    }

                    let mut src = tokio::fs::File::open(&item.abs_path)
                        .await
                        .map_err(|e| SendStepError::Fatal(e.into()))?;
                    src.seek(SeekFrom::Start(start_ack.offset))
                        .await
                        .map_err(|e| SendStepError::Fatal(e.into()))?;

                    let upload_start = Instant::now();
                    let mut sent_pos = start_ack.offset;
                    let mut sent_this = 0u64;

                    while sent_pos < file_size {
                        if options.cancel.is_cancelled() {
                            return Err(SendStepError::Cancelled);
                        }
                        let mut to_read = (file_size - sent_pos).min(buf.len() as u64) as usize;
                        if let Some(abort_cap) = options.fault_inject_abort_after_bytes {
                            let rem_abort =
                                abort_cap.saturating_sub(bytes_transferred_this_run + sent_this);
                            if rem_abort == 0 {
                                let _ = conn.writer.flush().await;
                                return Err(SendStepError::Fatal(anyhow::anyhow!(
                                    "injected sender abort after {abort_cap} bytes"
                                )));
                            }
                            to_read = to_read.min(rem_abort as usize);
                        }
                        if let Some(drop_cap) = options.fault_inject_drop_after_bytes {
                            let rem_drop = drop_cap.saturating_sub(conn.bytes_sent_on_conn);
                            if rem_drop == 0 {
                                let _ = conn.writer.flush().await;
                                return Err(SendStepError::Retryable(anyhow::anyhow!(
                                    "injected connection drop after {drop_cap} bytes"
                                )));
                            }
                            to_read = to_read.min(rem_drop as usize);
                        }

                        let n = src
                            .read(&mut buf[..to_read])
                            .await
                            .map_err(|e| SendStepError::Fatal(e.into()))?;
                        if n == 0 {
                            return Err(SendStepError::Fatal(anyhow::anyhow!(
                                "source file '{}' truncated while reading",
                                item.entry.rel_path
                            )));
                        }
                        conn.writer
                            .write_all(&buf[..n])
                            .await
                            .map_err(|e| SendStepError::Retryable(e.into()))?;
                        sent_pos += n as u64;
                        sent_this += n as u64;
                        conn.bytes_sent_on_conn += n as u64;

                        stats.record(bytes_transferred_this_run + sent_this);
                        let snap = stats.snapshot();
                        on_progress(DirTransferProgress {
                            transfer_id: transfer_id.clone(),
                            segment_index: segment.segment_index,
                            current_file: item.entry.rel_path.clone(),
                            bytes_done: bytes_completed_overall + sent_pos,
                            bytes_total_known: walker.total_bytes_seen,
                            files_sent,
                            files_skipped,
                            directories_created,
                            instant_bps: snap.instant_bps,
                            average_bps: snap.average_bps,
                            eta_seconds: snap.eta_seconds,
                            reconnects: total_reconnects,
                        });
                    }

                    conn.writer
                        .flush()
                        .await
                        .map_err(|e| SendStepError::Retryable(e.into()))?;
                    upload_elapsed += upload_start.elapsed();

                    let final_ack: DirFileFinalAck =
                        read_json_line(&mut conn.reader, Duration::from_secs(300))
                            .await
                            .map_err(SendStepError::Retryable)?;
                    if !final_ack.ok {
                        let err = anyhow::anyhow!(
                            "file '{}' final verification {}",
                            item.entry.rel_path,
                            describe_sidecar_rejection(&final_ack.status)
                        );
                        if final_ack.status == "blake3_mismatch" {
                            // Server deleted the corrupt .sff.part; bounded retry from offset 0 can recover.
                            return Err(SendStepError::Retryable(err));
                        }
                        if is_fatal_rejection_code(&final_ack.status) {
                            return Err(SendStepError::Fatal(err));
                        }
                        return Err(SendStepError::Retryable(err));
                    }

                    Ok((false, start_ack.offset, sent_this))
                }
                .await;

                match file_res {
                    Ok((skipped, resumed_offset, sent_this)) => {
                        if skipped {
                            files_skipped = files_skipped.saturating_add(1);
                        } else {
                            files_sent = files_sent.saturating_add(1);
                            bytes_resumed = bytes_resumed.saturating_add(resumed_offset);
                            bytes_transferred_this_run =
                                bytes_transferred_this_run.saturating_add(sent_this);
                        }
                        bytes_completed_overall = bytes_completed_overall.saturating_add(file_size);
                        break;
                    }
                    Err(SendStepError::Cancelled) => {
                        drop(conn_opt.take());
                        handle_sender_cancel(
                            identity,
                            addr,
                            expected_fingerprint,
                            options.pin.as_deref(),
                            &transfer_id,
                            options.cancel_deletes_partials,
                            sender_store.as_ref(),
                            &mut sender_cp,
                        )
                        .await;
                        anyhow::bail!("directory transfer cancelled");
                    }
                    Err(SendStepError::Fatal(err)) => {
                        drop(conn_opt.take());
                        return Err(err);
                    }
                    Err(SendStepError::Retryable(err)) => {
                        conn_opt = None;
                        file_attempt = file_attempt.saturating_add(1);
                        if file_attempt > options.retry_policy.max_retries_per_file
                            || total_reconnects >= options.retry_policy.max_total_reconnects
                        {
                            return Err(err).with_context(|| {
                                format!(
                                    "file '{}' failed after {file_attempt} retries",
                                    item.entry.rel_path
                                )
                            });
                        }
                        total_reconnects = total_reconnects.saturating_add(1);
                        let backoff = options.retry_policy.backoff_for_attempt(file_attempt);
                        tokio::select! {
                            _ = options.cancel.cancelled() => {
                                handle_sender_cancel(
                                    identity,
                                    addr,
                                    expected_fingerprint,
                                    options.pin.as_deref(),
                                    &transfer_id,
                                    options.cancel_deletes_partials,
                                    sender_store.as_ref(),
                                    &mut sender_cp,
                                )
                                .await;
                                anyhow::bail!("directory transfer cancelled");
                            }
                            _ = tokio::time::sleep(backoff) => {}
                        }
                    }
                }
            }
        }

        // Commit segment completion on receiver + persist sender checkpoint.
        let mut commit_attempt = 0u32;
        loop {
            if conn_opt.is_none() {
                match reconnect_dir_session(
                    identity,
                    addr,
                    expected_fingerprint,
                    options.pin.as_deref(),
                    &transfer_id,
                    &options.retry_policy,
                    &options.cancel,
                    &mut total_reconnects,
                )
                .await
                {
                    Ok((conn, _)) => conn_opt = Some(conn),
                    Err(SendStepError::Cancelled) => anyhow::bail!("directory transfer cancelled"),
                    Err(SendStepError::Fatal(err)) | Err(SendStepError::Retryable(err)) => {
                        return Err(err);
                    }
                }
            }
            let conn = conn_opt.as_mut().expect("connection established");
            let commit_res: std::result::Result<(), SendStepError> = async {
                conn.send_cmd(&DirCommand::SegmentComplete {
                    segment_index: segment.segment_index,
                })
                .await?;
                let ack: crate::fast_mode::FastAck =
                    read_json_line(&mut conn.reader, Duration::from_secs(60))
                        .await
                        .map_err(SendStepError::Retryable)?;
                if !ack.ok {
                    let err = anyhow::anyhow!(
                        "segment {} commit {}",
                        segment.segment_index,
                        describe_sidecar_rejection(&ack.status)
                    );
                    if is_fatal_rejection_code(&ack.status) {
                        return Err(SendStepError::Fatal(err));
                    }
                    return Err(SendStepError::Retryable(err));
                }
                Ok(())
            }
            .await;

            match commit_res {
                Ok(()) => break,
                Err(SendStepError::Fatal(err)) => return Err(err),
                Err(SendStepError::Cancelled) => anyhow::bail!("directory transfer cancelled"),
                Err(SendStepError::Retryable(err)) => {
                    conn_opt = None;
                    commit_attempt = commit_attempt.saturating_add(1);
                    if commit_attempt > options.retry_policy.max_retries_per_file
                        || total_reconnects >= options.retry_policy.max_total_reconnects
                    {
                        return Err(err);
                    }
                    total_reconnects = total_reconnects.saturating_add(1);
                    tokio::time::sleep(options.retry_policy.backoff_for_attempt(commit_attempt))
                        .await;
                }
            }
        }

        segments_sent = segments_sent.saturating_add(1);
        sender_cp.last_completed_segment = Some(segment.segment_index);
        sender_cp.files_sent = files_sent;
        sender_cp.files_skipped = files_skipped;
        sender_cp.directories_created = directories_created;
        sender_cp.bytes_transferred = bytes_transferred_this_run;
        sender_cp.updated_unix = now_unix();
        if let Some(store) = &sender_store {
            let _ = store.save_async(&sender_cp).await;
        }
    }

    // Finalize the directory transfer cleanly on the receiver.
    let mut fin_attempt = 0u32;
    loop {
        if conn_opt.is_none() {
            match reconnect_dir_session(
                identity,
                addr,
                expected_fingerprint,
                options.pin.as_deref(),
                &transfer_id,
                &options.retry_policy,
                &options.cancel,
                &mut total_reconnects,
            )
            .await
            {
                Ok((conn, _)) => conn_opt = Some(conn),
                Err(SendStepError::Cancelled) => anyhow::bail!("directory transfer cancelled"),
                Err(SendStepError::Fatal(err)) | Err(SendStepError::Retryable(err)) => {
                    return Err(err);
                }
            }
        }
        let conn = conn_opt.as_mut().expect("connection established");
        let fin_res: std::result::Result<(), SendStepError> = async {
            conn.send_cmd(&DirCommand::Finish).await?;
            let ack: crate::fast_mode::FastAck =
                read_json_line(&mut conn.reader, Duration::from_secs(60))
                    .await
                    .map_err(SendStepError::Retryable)?;
            if !ack.ok {
                let err = anyhow::anyhow!(
                    "directory finish {}",
                    describe_sidecar_rejection(&ack.status)
                );
                if is_fatal_rejection_code(&ack.status) {
                    return Err(SendStepError::Fatal(err));
                }
                return Err(SendStepError::Retryable(err));
            }
            Ok(())
        }
        .await;

        match fin_res {
            Ok(()) => break,
            Err(SendStepError::Fatal(err)) => return Err(err),
            Err(SendStepError::Cancelled) => anyhow::bail!("directory transfer cancelled"),
            Err(SendStepError::Retryable(err)) => {
                conn_opt = None;
                fin_attempt = fin_attempt.saturating_add(1);
                if fin_attempt > options.retry_policy.max_retries_per_file
                    || total_reconnects >= options.retry_policy.max_total_reconnects
                {
                    return Err(err);
                }
                total_reconnects = total_reconnects.saturating_add(1);
                tokio::time::sleep(options.retry_policy.backoff_for_attempt(fin_attempt)).await;
            }
        }
    }

    sender_cp.state = TransferLifecycleState::Completed;
    sender_cp.updated_unix = now_unix();
    if let Some(store) = &sender_store {
        let _ = store.save_async(&sender_cp).await;
    }

    let upload_bps = if upload_elapsed.as_secs_f64() > 0.0 {
        bytes_transferred_this_run as f64 / upload_elapsed.as_secs_f64()
    } else {
        0.0
    };
    let total_elapsed = overall_start.elapsed().as_secs_f64();
    let end_to_end_bps = if total_elapsed > 0.0 {
        bytes_transferred_this_run as f64 / total_elapsed
    } else {
        upload_bps
    };

    on_progress(DirTransferProgress {
        transfer_id: transfer_id.clone(),
        segment_index: segments_sent.saturating_sub(1),
        current_file: String::new(),
        bytes_done: bytes_completed_overall,
        bytes_total_known: walker.total_bytes_seen,
        files_sent,
        files_skipped,
        directories_created,
        instant_bps: upload_bps,
        average_bps: upload_bps,
        eta_seconds: Some(0.0),
        reconnects: total_reconnects,
    });

    Ok(DirTransferOutcome {
        transfer_id,
        segments_sent,
        files_sent,
        files_skipped,
        directories_created,
        symlinks_skipped: walker.symlinks_skipped,
        bytes_transferred: bytes_transferred_this_run,
        bytes_resumed,
        reconnects: total_reconnects,
        upload_bps,
        end_to_end_bps,
    })
}

#[allow(clippy::too_many_arguments)]
async fn reconnect_dir_session(
    identity: &DeviceIdentity,
    addr: &str,
    expected_fingerprint: Option<&str>,
    pin: Option<&str>,
    transfer_id: &str,
    retry_policy: &RetryPolicy,
    cancel: &CancellationToken,
    total_reconnects: &mut u32,
) -> std::result::Result<(DirConn, DirSessionAck), SendStepError> {
    let mut attempt = 0u32;
    loop {
        if cancel.is_cancelled() {
            return Err(SendStepError::Cancelled);
        }
        match DirConn::connect(identity, addr, expected_fingerprint, pin, transfer_id, 0).await {
            Ok(pair) => return Ok(pair),
            Err(SendStepError::Fatal(err)) => return Err(SendStepError::Fatal(err)),
            Err(SendStepError::Cancelled) => return Err(SendStepError::Cancelled),
            Err(SendStepError::Retryable(err)) => {
                attempt = attempt.saturating_add(1);
                if attempt > retry_policy.max_retries_per_file
                    || *total_reconnects >= retry_policy.max_total_reconnects
                {
                    return Err(SendStepError::Retryable(err));
                }
                *total_reconnects = total_reconnects.saturating_add(1);
                let backoff = retry_policy.backoff_for_attempt(attempt);
                tokio::select! {
                    _ = cancel.cancelled() => return Err(SendStepError::Cancelled),
                    _ = tokio::time::sleep(backoff) => {}
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_sender_cancel(
    identity: &DeviceIdentity,
    addr: &str,
    expected_fingerprint: Option<&str>,
    pin: Option<&str>,
    transfer_id: &str,
    delete_partials: bool,
    sender_store: Option<&SenderTransferStore>,
    sender_cp: &mut SenderTransferCheckpoint,
) {
    if delete_partials {
        let _ = cancel_remote_directory_transfer(
            identity,
            addr,
            expected_fingerprint,
            pin,
            transfer_id,
            true,
        )
        .await;
        sender_cp.state = TransferLifecycleState::Cancelled;
    }
    sender_cp.updated_unix = now_unix();
    if let Some(store) = sender_store {
        let _ = store.save_async(sender_cp).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_manifest_rel_path_blocks_traversal_and_clamps_long_utf8_components() {
        assert_eq!(
            sanitize_manifest_rel_path("../secret.txt"),
            Err("path_traversal")
        );
        assert_eq!(
            sanitize_manifest_rel_path("a/../../b"),
            Err("path_traversal")
        );
        assert_eq!(
            sanitize_manifest_rel_path("/etc/passwd"),
            Err("path_traversal")
        );
        assert_eq!(sanitize_manifest_rel_path("a\\b\\c"), Err("path_traversal"));
        assert_eq!(sanitize_manifest_rel_path("a//b"), Err("path_traversal"));
        assert_eq!(sanitize_manifest_rel_path("a/./b"), Err("path_traversal"));
        assert_eq!(sanitize_manifest_rel_path("a/\0b"), Err("path_traversal"));
        assert_eq!(
            sanitize_manifest_rel_path("game/assets/pak0.pak").unwrap(),
            "game/assets/pak0.pak"
        );

        let deep = (0..=MAX_PATH_DEPTH)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>()
            .join("/");
        assert_eq!(sanitize_manifest_rel_path(&deep), Err("path_traversal"));

        let long_utf8 = format!("root/{}.dat", "日本語ファイル".repeat(30));
        let cleaned = sanitize_manifest_rel_path(&long_utf8).unwrap();
        for comp in cleaned.split('/') {
            assert!(comp.len() <= 246);
        }
    }

    #[test]
    fn validate_transfer_id_rejects_traversal_and_bad_chars() {
        assert!(validate_transfer_id("dir-abc_123").is_ok());
        assert!(validate_transfer_id("").is_err());
        assert!(validate_transfer_id("../escape").is_err());
        assert!(validate_transfer_id("a/b").is_err());
        assert!(validate_transfer_id(&"x".repeat(MAX_TRANSFER_ID_LEN + 1)).is_err());
    }

    #[test]
    fn streaming_walker_preserves_empty_dirs_skips_symlinks_and_segments() {
        let dir = std::env::temp_dir().join(format!("sff-walk-{}", uuid::Uuid::new_v4()));
        let root = dir.join("game");
        fs::create_dir_all(root.join("empty_top")).unwrap();
        fs::create_dir_all(root.join("nested/empty_leaf")).unwrap();
        fs::create_dir_all(root.join("data")).unwrap();
        for i in 0..12 {
            fs::write(root.join(format!("data/f{i:02}.bin")), b"abc").unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("/etc/passwd", root.join("data/evil_link")).unwrap();
        }

        let mut walker = StreamingManifestWalker::new(&[root], SymlinkPolicy::Skip).unwrap();
        let mut segments = Vec::new();
        while let Some(seg) = walker.next_segment(5, MAX_MANIFEST_SEGMENT_BYTES).unwrap() {
            segments.push(seg);
        }
        assert!(segments.len() >= 3);
        assert!(segments.last().unwrap().is_final);
        for seg in &segments[..segments.len() - 1] {
            assert!(!seg.is_final);
        }
        let all_paths: Vec<String> = segments
            .iter()
            .flat_map(|s| s.items.iter().map(|i| i.entry.rel_path.clone()))
            .collect();
        assert!(all_paths.contains(&"game/empty_top".to_string()));
        assert!(all_paths.contains(&"game/nested/empty_leaf".to_string()));
        assert!(!all_paths.iter().any(|p| p.contains("evil_link")));
        #[cfg(unix)]
        assert_eq!(walker.symlinks_skipped, 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
