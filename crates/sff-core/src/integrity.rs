use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const HASH_BUF_SIZE: usize = 1024 * 1024; // 1 MiB reusable streaming hash buffer
/// Standard POSIX/Linux `NAME_MAX` limit in bytes.
pub const MAX_FILENAME_BYTES: usize = 255;
const PART_SUFFIX: &str = ".sff.part";
/// Maximum final filename length so `<final>.sff.part` always fits within 255 bytes.
const MAX_FINAL_FILENAME_BYTES: usize = MAX_FILENAME_BYTES - PART_SUFFIX.len();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ConflictPolicy {
    /// Skip writing when destination exists with the exact same SHA-256 digest (and size).
    SkipIdentical,
    /// Save alongside the existing file as `name (1).ext`, `name (2).ext`, etc.
    #[default]
    AutoRename,
    /// Atomically replace the destination file once checksum verification succeeds.
    Overwrite,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestinationDecision {
    WriteTo(PathBuf),
    SkipIdentical { existing: PathBuf, sha256_hex: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDigest {
    pub blake3_hex: String,
    pub bytes: u64,
}

/// Compute a streaming BLAKE3 digest synchronously using a single reusable 1 MiB buffer.
pub fn hash_file_blake3_sync(path: &Path) -> io::Result<FileDigest> {
    let mut file = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_BUF_SIZE];
    let mut total = 0u64;

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }

    Ok(FileDigest {
        blake3_hex: hasher.finalize().to_hex().to_string(),
        bytes: total,
    })
}

/// Compute a streaming BLAKE3 digest off the async executor without loading the file into memory.
pub async fn hash_file_blake3(path: &Path) -> io::Result<FileDigest> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || hash_file_blake3_sync(&path))
        .await
        .map_err(|e| io::Error::other(format!("blocking blake3 hash task failed: {e}")))?
}

/// Compute a streaming SHA-256 digest (lowercase hex) compatible with Protocol v2.2
/// off the async executor using a single reusable 1 MiB buffer.
pub async fn hash_file_sha256(path: &Path) -> io::Result<String> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut file = fs::File::open(&path)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; HASH_BUF_SIZE];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Ok(hex)
    })
    .await
    .map_err(|e| io::Error::other(format!("blocking sha256 hash task failed: {e}")))?
}

/// Atomically write `data` to `path` using a unique temporary sibling file and `sync_all()`
/// before renaming into place.
pub fn write_atomic_bytes_sync(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("store");
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", uuid::Uuid::new_v4()));

    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Offload atomic + durable file write onto Tokio's blocking pool (outside async locks).
pub async fn write_atomic_bytes_async(path: PathBuf, data: Vec<u8>) -> io::Result<()> {
    tokio::task::spawn_blocking(move || write_atomic_bytes_sync(&path, &data))
        .await
        .map_err(|e| io::Error::other(format!("blocking write task failed: {e}")))?
}

/// Truncate `s` to at most `max_bytes` bytes on a valid UTF-8 character boundary.
pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn split_stem_and_ext(file_name: &str) -> (&str, &str) {
    // Preserve dotfiles like `.bashrc` as stems with no extension.
    if let Some(dot) = file_name.rfind('.')
        && dot > 0
        && dot + 1 < file_name.len()
    {
        (&file_name[..dot], &file_name[dot..])
    } else {
        (file_name, "")
    }
}

fn bounded_filename(stem: &str, middle: &str, ext: &str, max_bytes: usize) -> String {
    let ext_budget = max_bytes.saturating_sub(middle.len() + 1).min(64);
    let safe_ext = if ext.len() <= ext_budget {
        ext
    } else {
        truncate_utf8_bytes(ext, ext_budget)
    };
    let stem_budget = max_bytes.saturating_sub(middle.len() + safe_ext.len());
    let mut safe_stem = truncate_utf8_bytes(stem, stem_budget);
    if safe_stem.is_empty() && middle.is_empty() && safe_ext.is_empty() {
        safe_stem = truncate_utf8_bytes("file", max_bytes);
    }
    format!("{safe_stem}{middle}{safe_ext}")
}

/// Clamp `dest`'s filename on UTF-8 boundaries so both `dest` and `part_path_for(dest)`
/// fit strictly within `MAX_FILENAME_BYTES` (255 bytes).
pub fn clamp_destination_filename(dest: &Path) -> PathBuf {
    let Some(name_os) = dest.file_name() else {
        return dest.to_path_buf();
    };
    let name = name_os.to_string_lossy();
    if name.len() <= MAX_FINAL_FILENAME_BYTES {
        return dest.to_path_buf();
    }
    let (stem, ext) = split_stem_and_ext(&name);
    let short_hash = &blake3::hash(name.as_bytes()).to_hex()[..8];
    let middle = format!("-{short_hash}");
    let clamped = bounded_filename(stem, &middle, ext, MAX_FINAL_FILENAME_BYTES);
    dest.with_file_name(clamped)
}

fn path_occupied(path: &Path, reserved: &HashSet<PathBuf>) -> bool {
    reserved.contains(path) || fs::symlink_metadata(path).is_ok()
}

fn path_is_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

/// Resolve the destination path according to `ConflictPolicy` without stalling on prompts.
pub async fn resolve_destination(
    dest: &Path,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
    policy: ConflictPolicy,
) -> io::Result<DestinationDecision> {
    resolve_destination_with_reserved(
        dest,
        expected_sha256,
        expected_size,
        policy,
        &HashSet::new(),
    )
    .await
}

/// Resolve destination path while avoiding collisions with `reserved` active/batch paths,
/// enforcing 255-byte filename limits, checking `symlink_metadata`, and rejecting `EISDIR`.
pub async fn resolve_destination_with_reserved(
    dest: &Path,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
    policy: ConflictPolicy,
    reserved: &HashSet<PathBuf>,
) -> io::Result<DestinationDecision> {
    let dest = clamp_destination_filename(dest);
    let part = part_path_for(&dest);
    let exists_on_disk = fs::symlink_metadata(&dest).is_ok();
    let in_reserved = reserved.contains(&dest) || reserved.contains(&part);

    if !exists_on_disk && !in_reserved {
        return Ok(DestinationDecision::WriteTo(dest));
    }

    match policy {
        ConflictPolicy::Overwrite => {
            if path_is_dir(&dest) {
                return Err(io::Error::new(
                    io::ErrorKind::IsADirectory,
                    format!("destination '{}' is an existing directory", dest.display()),
                ));
            }
            if in_reserved {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("destination '{}' is currently in use", dest.display()),
                ));
            }
            Ok(DestinationDecision::WriteTo(dest))
        }
        ConflictPolicy::AutoRename => Ok(DestinationDecision::WriteTo(
            next_available_path_avoiding(&dest, reserved),
        )),
        ConflictPolicy::SkipIdentical => {
            if exists_on_disk
                && !in_reserved
                && let Ok(meta) = tokio::fs::symlink_metadata(&dest).await
                && meta.is_file()
            {
                let size_matches = expected_size.is_none_or(|s| meta.len() == s);
                if size_matches
                    && let Some(expected) = expected_sha256
                {
                    let actual = hash_file_sha256(&dest).await?;
                    if actual.eq_ignore_ascii_case(expected) {
                        return Ok(DestinationDecision::SkipIdentical {
                            existing: dest,
                            sha256_hex: actual,
                        });
                    }
                }
            }
            Ok(DestinationDecision::WriteTo(
                next_available_path_avoiding(&dest, reserved),
            ))
        }
    }
}

/// Like [`resolve_destination_with_reserved`], matching `ConflictPolicy::SkipIdentical` via
/// streaming `BLAKE3` digest (used by `sff-v1` fast mode).
pub async fn resolve_destination_blake3_with_reserved(
    dest: &Path,
    expected_blake3: Option<&str>,
    expected_size: Option<u64>,
    policy: ConflictPolicy,
    reserved: &HashSet<PathBuf>,
) -> io::Result<DestinationDecision> {
    let dest = clamp_destination_filename(dest);
    let part = part_path_for(&dest);
    let exists_on_disk = fs::symlink_metadata(&dest).is_ok();
    let in_reserved = reserved.contains(&dest) || reserved.contains(&part);

    if !exists_on_disk && !in_reserved {
        return Ok(DestinationDecision::WriteTo(dest));
    }

    match policy {
        ConflictPolicy::Overwrite => {
            if path_is_dir(&dest) {
                return Err(io::Error::new(
                    io::ErrorKind::IsADirectory,
                    format!("destination '{}' is an existing directory", dest.display()),
                ));
            }
            if in_reserved {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("destination '{}' is currently in use", dest.display()),
                ));
            }
            Ok(DestinationDecision::WriteTo(dest))
        }
        ConflictPolicy::AutoRename => Ok(DestinationDecision::WriteTo(
            next_available_path_avoiding(&dest, reserved),
        )),
        ConflictPolicy::SkipIdentical => {
            if exists_on_disk
                && !in_reserved
                && let Ok(meta) = tokio::fs::symlink_metadata(&dest).await
                && meta.is_file()
            {
                let size_matches = expected_size.is_none_or(|s| meta.len() == s);
                if size_matches
                    && let Some(expected) = expected_blake3
                {
                    let actual = hash_file_blake3(&dest).await?;
                    if actual.blake3_hex.eq_ignore_ascii_case(expected) {
                        return Ok(DestinationDecision::SkipIdentical {
                            existing: dest,
                            sha256_hex: actual.blake3_hex,
                        });
                    }
                }
            }
            Ok(DestinationDecision::WriteTo(
                next_available_path_avoiding(&dest, reserved),
            ))
        }
    }
}

/// Return the temporary `.sff.part` path for an in-flight destination file,
/// guaranteed to be `<= 255` bytes on UTF-8 character boundaries.
pub fn part_path_for(dest: &Path) -> PathBuf {
    let name = dest
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    if name.len() + PART_SUFFIX.len() <= MAX_FILENAME_BYTES {
        return dest.with_file_name(format!("{name}{PART_SUFFIX}"));
    }
    let short_hash = &blake3::hash(name.as_bytes()).to_hex()[..8];
    let suffix = format!("-{short_hash}{PART_SUFFIX}");
    let prefix = truncate_utf8_bytes(&name, MAX_FILENAME_BYTES.saturating_sub(suffix.len()));
    dest.with_file_name(format!("{prefix}{suffix}"))
}

/// Choose a non-colliding sibling path: `file.txt` -> `file (1).txt`.
pub fn next_available_path(dest: &Path) -> PathBuf {
    next_available_path_avoiding(dest, &HashSet::new())
}

/// Choose a non-colliding sibling path avoiding both on-disk entries (via `symlink_metadata`)
/// and `reserved` in-flight paths, guaranteed to fit within 255 bytes including `.sff.part`.
pub fn next_available_path_avoiding(dest: &Path, reserved: &HashSet<PathBuf>) -> PathBuf {
    let bounded = clamp_destination_filename(dest);
    if !path_occupied(&bounded, reserved) && !reserved.contains(&part_path_for(&bounded)) {
        return bounded;
    }
    let parent = bounded.parent().unwrap_or_else(|| Path::new("."));
    let base_name = bounded
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let (stem, ext) = split_stem_and_ext(&base_name);

    for idx in 1u32.. {
        let name = bounded_filename(stem, &format!(" ({idx})"), ext, MAX_FINAL_FILENAME_BYTES);
        let candidate = parent.join(name);
        if !path_occupied(&candidate, reserved) && !reserved.contains(&part_path_for(&candidate)) {
            return candidate;
        }
    }
    unreachable!("exhausted u32 rename attempts")
}

/// Atomically finalize a `.part` file into `final_dest` once verified.
pub async fn finalize_part(part: &Path, final_dest: &Path) -> io::Result<()> {
    tokio::fs::rename(part, final_dest).await
}

/// Query available unprivileged disk space (in bytes) on the filesystem containing `path`
/// (walking up to the nearest existing ancestor if `path` does not exist yet).
pub fn available_space_bytes(path: &Path) -> io::Result<u64> {
    let mut probe = path.to_path_buf();
    while !probe.exists() {
        let Some(parent) = probe.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            probe = PathBuf::from(".");
            break;
        }
        probe = parent.to_path_buf();
    }
    if !probe.exists() {
        probe = PathBuf::from(".");
    }

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(probe.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let block_size = if stat.f_frsize > 0 {
            stat.f_frsize as u128
        } else {
            stat.f_bsize as u128
        };
        let avail_blocks = stat.f_bavail as u128;
        let avail_bytes = avail_blocks.saturating_mul(block_size);
        Ok(avail_bytes.min(u128::from(u64::MAX)) as u64)
    }

    #[cfg(not(unix))]
    {
        let _ = probe;
        Ok(u64::MAX)
    }
}

/// Preflight check ensuring `required_bytes + reserve_bytes` fits within available space.
/// Uses `override_available` when provided (for deterministic tests), otherwise queries the OS.
pub fn check_free_space(
    dest_root: &Path,
    required_bytes: u64,
    reserve_bytes: u64,
    override_available: Option<u64>,
) -> std::result::Result<u64, &'static str> {
    let Some(needed) = required_bytes.checked_add(reserve_bytes) else {
        return Err("insufficient_space");
    };
    let avail = match override_available {
        Some(v) => v,
        None => available_space_bytes(dest_root).map_err(|_| "insufficient_space")?,
    };
    if avail < needed {
        return Err("insufficient_space");
    }
    Ok(avail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn part_path_preserves_extension() {
        assert_eq!(
            part_path_for(Path::new("/tmp/video.mp4")),
            PathBuf::from("/tmp/video.mp4.sff.part")
        );
    }

    #[test]
    fn next_available_path_handles_collisions() {
        let dir = std::env::temp_dir().join(format!("sff-test-{}", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let base = dir.join("note.txt");
        assert_eq!(next_available_path(&base), base);

        std::fs::write(&base, b"a").unwrap();
        assert_eq!(next_available_path(&base), dir.join("note (1).txt"));

        std::fs::write(dir.join("note (1).txt"), b"b").unwrap();
        assert_eq!(next_available_path(&base), dir.join("note (2).txt"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn hash_file_matches_blake3_crate() {
        let dir = std::env::temp_dir().join(format!("sff-hash-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.bin");
        let payload = b"somewhat fucking fast";
        std::fs::write(&file, payload).unwrap();

        let digest = hash_file_blake3(&file).await.unwrap();
        assert_eq!(digest.bytes, payload.len() as u64);
        assert_eq!(digest.blake3_hex, blake3::hash(payload).to_hex().as_str());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn conflict_policy_resolves_all_three_modes() {
        let dir = std::env::temp_dir().join(format!("sff-conflict-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let base = dir.join("doc.txt");
        let payload = b"exact content match";
        std::fs::write(&base, payload).unwrap();
        let sha = hash_file_sha256(&base).await.unwrap();

        // SkipIdentical with matching hash + size => skips!
        assert!(matches!(
            resolve_destination(&base, Some(&sha), Some(payload.len() as u64), ConflictPolicy::SkipIdentical)
                .await
                .unwrap(),
            DestinationDecision::SkipIdentical { .. }
        ));

        // SkipIdentical with differing hash => non-blocking auto-rename!
        assert_eq!(
            resolve_destination(&base, Some("0000"), Some(payload.len() as u64), ConflictPolicy::SkipIdentical)
                .await
                .unwrap(),
            DestinationDecision::WriteTo(dir.join("doc (1).txt"))
        );

        // AutoRename => sibling path
        assert_eq!(
            resolve_destination(&base, Some(&sha), Some(payload.len() as u64), ConflictPolicy::AutoRename)
                .await
                .unwrap(),
            DestinationDecision::WriteTo(dir.join("doc (1).txt"))
        );

        // Overwrite => same path
        assert_eq!(
            resolve_destination(&base, Some(&sha), Some(payload.len() as u64), ConflictPolicy::Overwrite)
                .await
                .unwrap(),
            DestinationDecision::WriteTo(base.clone())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn long_utf8_filenames_stay_within_255_bytes_and_reject_dirs() {
        let dir = std::env::temp_dir().join(format!("sff-long-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        // 255+ byte multi-byte UTF-8 filename must stay valid UTF-8 and <= 255 bytes with `.sff.part`.
        let long_stem = "日本語ファイル名🚀".repeat(20);
        let raw_dest = dir.join(format!("{long_stem}.tar.gz"));
        let part = part_path_for(&raw_dest);
        assert!(part.file_name().unwrap().len() <= MAX_FILENAME_BYTES);

        let clamped = clamp_destination_filename(&raw_dest);
        assert!(clamped.file_name().unwrap().len() <= MAX_FINAL_FILENAME_BYTES);
        assert!(part_path_for(&clamped).file_name().unwrap().len() <= MAX_FILENAME_BYTES);

        std::fs::write(&clamped, b"x").unwrap();
        let next = next_available_path(&raw_dest);
        assert_ne!(next, clamped);
        assert!(next.file_name().unwrap().len() <= MAX_FINAL_FILENAME_BYTES);
        assert!(part_path_for(&next).file_name().unwrap().len() <= MAX_FILENAME_BYTES);

        // Existing directory must fail with IsADirectory on Overwrite, and rename on AutoRename.
        let existing_dir = dir.join("subdir");
        std::fs::create_dir_all(&existing_dir).unwrap();
        let ow_err = resolve_destination(&existing_dir, None, Some(10), ConflictPolicy::Overwrite)
            .await
            .unwrap_err();
        assert_eq!(ow_err.kind(), io::ErrorKind::IsADirectory);

        let ar_res = resolve_destination(&existing_dir, None, Some(10), ConflictPolicy::AutoRename)
            .await
            .unwrap();
        assert_eq!(ar_res, DestinationDecision::WriteTo(dir.join("subdir (1)")));

        // Reserved batch path prevents duplicate allocation within same batch.
        let mut reserved = HashSet::new();
        let target = dir.join("dup.bin");
        reserved.insert(target.clone());
        let second = resolve_destination_with_reserved(
            &target,
            None,
            Some(5),
            ConflictPolicy::AutoRename,
            &reserved,
        )
        .await
        .unwrap();
        assert_eq!(second, DestinationDecision::WriteTo(dir.join("dup (1).bin")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn broken_symlink_is_treated_as_occupied() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("sff-sym-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join("broken.txt");
        symlink(dir.join("nonexistent-target"), &link).unwrap();
        assert_eq!(next_available_path(&link), dir.join("broken (1).txt"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
