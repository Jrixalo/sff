use localsend::crypto::hash::sha256_file_content;
use localsend::model::transfer::FileContent;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;

const HASH_BUF_SIZE: usize = 256 * 1024;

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

/// Compute a streaming BLAKE3 digest for a file without loading it into memory.
pub async fn hash_file_blake3(path: &Path) -> io::Result<FileDigest> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_BUF_SIZE];
    let mut total = 0u64;

    loop {
        let n = file.read(&mut buf).await?;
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

/// Compute a streaming SHA-256 digest (lowercase hex) compatible with Protocol v2.2.
pub async fn hash_file_sha256(path: &Path) -> io::Result<String> {
    let cancel = CancellationToken::new();
    sha256_file_content(FileContent::Path(path.to_path_buf()), &cancel, |_| {})
        .await
        .map_err(|e| io::Error::other(e.to_string()))
}

/// Resolve the destination path according to `ConflictPolicy` without stalling on prompts.
pub async fn resolve_destination(
    dest: &Path,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
    policy: ConflictPolicy,
) -> io::Result<DestinationDecision> {
    if !dest.exists() {
        return Ok(DestinationDecision::WriteTo(dest.to_path_buf()));
    }

    match policy {
        ConflictPolicy::Overwrite => Ok(DestinationDecision::WriteTo(dest.to_path_buf())),
        ConflictPolicy::AutoRename => Ok(DestinationDecision::WriteTo(next_available_path(dest))),
        ConflictPolicy::SkipIdentical => {
            let meta = tokio::fs::metadata(dest).await?;
            let size_matches = expected_size.is_none_or(|s| meta.len() == s);
            if size_matches
                && let Some(expected) = expected_sha256
            {
                let actual = hash_file_sha256(dest).await?;
                if actual.eq_ignore_ascii_case(expected) {
                    return Ok(DestinationDecision::SkipIdentical {
                        existing: dest.to_path_buf(),
                        sha256_hex: actual,
                    });
                }
            }
            // Different contents (or no hash provided): non-blocking rename instead of stalling.
            Ok(DestinationDecision::WriteTo(next_available_path(dest)))
        }
    }
}

/// Return the temporary `.part` path for an in-flight destination file.
pub fn part_path_for(dest: &Path) -> PathBuf {
    let mut name = dest
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_default();
    name.push(".sff.part");
    dest.with_file_name(name)
}

/// Choose a non-colliding sibling path: `file.txt` -> `file (1).txt`.
pub fn next_available_path(dest: &Path) -> PathBuf {
    if !dest.exists() {
        return dest.to_path_buf();
    }
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let stem = dest
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let ext = dest
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();

    for idx in 1u32.. {
        let candidate = parent.join(format!("{stem} ({idx}){ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    unreachable!("exhausted u32 rename attempts")
}

/// Atomically finalize a `.part` file into `final_dest` once verified.
pub async fn finalize_part(part: &Path, final_dest: &Path) -> io::Result<()> {
    tokio::fs::rename(part, final_dest).await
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
}
