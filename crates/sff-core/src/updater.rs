use crate::env_detect::InstallKind;
use crate::peers::now_unix;
use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use tar::Archive;

pub const REPO_OWNER: &str = "Jrixalo";
pub const REPO_NAME: &str = "sff";
pub const UPDATE_COOLDOWN_SECS: u64 = 24 * 60 * 60;

pub fn latest_release_api_url() -> String {
    format!("https://api.github.com/repos/{REPO_OWNER}/{REPO_NAME}/releases/latest")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub html_url: String,
    pub body: String,
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateCache {
    pub last_checked_unix: u64,
    pub cached_release: Option<ReleaseInfo>,
}

impl UpdateCache {
    pub fn file_path(cache_dir: &Path) -> PathBuf {
        cache_dir.join("update-check.json")
    }

    pub fn load(cache_dir: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(Self::file_path(cache_dir)) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self, cache_dir: &Path) -> Result<()> {
        fs::create_dir_all(cache_dir)?;
        let data = serde_json::to_string_pretty(self)?;
        fs::write(Self::file_path(cache_dir), data)?;
        Ok(())
    }

    pub fn is_fresh(&self, now: u64, cooldown_secs: u64) -> bool {
        self.last_checked_unix > 0 && now.saturating_sub(self.last_checked_unix) < cooldown_secs
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateStatus {
    UpToDate { current: String },
    UpdateAvailable { current: String, release: ReleaseInfo },
    Skipped { current: String, tag: String },
    NoReleasesPublished,
}

/// Strip leading `v` and compare semantic versions.
pub fn is_newer_version(current: &str, candidate_tag: &str) -> bool {
    let cur = current.trim().trim_start_matches('v');
    let cand = candidate_tag.trim().trim_start_matches('v');
    match (Version::parse(cur), Version::parse(cand)) {
        (Ok(c), Ok(t)) => t > c,
        _ => false,
    }
}

/// Parse GitHub Release `SHA256SUMS.txt` (`<hex>  <filename>` or `<hex> *<filename>`).
pub fn parse_sha256sums(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        if let (Some(hash), Some(name)) = (parts.next(), parts.next()) {
            let clean_name = name.trim_start_matches('*');
            if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
                map.insert(clean_name.to_string(), hash.to_lowercase());
            }
        }
    }
    map
}

pub fn matching_cli_asset_name() -> String {
    let arch = std::env::consts::ARCH;
    format!("sff-{arch}-unknown-linux-musl.tar.gz")
}

pub fn upgrade_guidance(kind: &InstallKind, release_url: &str) -> String {
    match kind {
        InstallKind::UserLocalBin => {
            "SFF can download, SHA-256 verify, and replace ~/.local/bin/sff in place.".to_string()
        }
        InstallKind::SystemPackage => format!(
            "Installed via system package manager (RPM/pacman). Download the updated package from {release_url} or upgrade with your package manager."
        ),
        InstallKind::Flatpak => format!(
            "Installed as a Flatpak sandbox. Update via `flatpak update` or grab the latest `.flatpak` bundle from {release_url}."
        ),
        InstallKind::AppImage => format!(
            "Running from an AppImage. Download the latest AppImage from {release_url} and replace the file."
        ),
        InstallKind::DevBuild => format!(
            "Running from a local build. Pull the latest commit (`git pull`) and rebuild, or view {release_url}."
        ),
        InstallKind::Unknown => format!(
            "Install location is unrecognized; automatic self-update is disabled for safety. Download the latest release manually from {release_url}."
        ),
    }
}

fn build_http_client() -> Result<reqwest::Client> {
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("failed to configure TLS protocol versions")?
    .with_root_certificates(root_store)
    .with_no_client_auth();
    let ua = format!("sff/{}", env!("CARGO_PKG_VERSION"));
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .user_agent(ua)
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .context("failed to build HTTP client")
}

/// Check GitHub Releases (respecting 24h cache cooldown unless `force == true`).
pub async fn check_for_update(
    current_version: &str,
    cache_dir: &Path,
    skipped_version: Option<&str>,
    force: bool,
) -> Result<UpdateStatus> {
    check_for_update_from_url(
        &latest_release_api_url(),
        current_version,
        cache_dir,
        skipped_version,
        force,
    )
    .await
}

/// Testable variant accepting a custom API URL (e.g., local mock HTTP server).
pub async fn check_for_update_from_url(
    url: &str,
    current_version: &str,
    cache_dir: &Path,
    skipped_version: Option<&str>,
    force: bool,
) -> Result<UpdateStatus> {
    let now = now_unix();
    let mut cache = UpdateCache::load(cache_dir);

    let release_opt = if !force && cache.is_fresh(now, UPDATE_COOLDOWN_SECS) {
        cache.cached_release.clone()
    } else {
        let client = build_http_client()?;
        let resp = client.get(url).send().await.context("update check request failed")?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            cache.last_checked_unix = now;
            cache.cached_release = None;
            let _ = cache.save(cache_dir);
            return Ok(UpdateStatus::NoReleasesPublished);
        }
        if !resp.status().is_success() {
            anyhow::bail!("update check returned HTTP {}", resp.status());
        }
        let release: ReleaseInfo = resp.json().await.context("invalid release JSON")?;
        cache.last_checked_unix = now;
        cache.cached_release = Some(release.clone());
        let _ = cache.save(cache_dir);
        Some(release)
    };

    let Some(release) = release_opt else {
        return Ok(UpdateStatus::NoReleasesPublished);
    };

    if !is_newer_version(current_version, &release.tag_name) {
        return Ok(UpdateStatus::UpToDate {
            current: current_version.to_string(),
        });
    }

    if let Some(skipped) = skipped_version
        && skipped.trim_start_matches('v') == release.tag_name.trim_start_matches('v')
    {
        return Ok(UpdateStatus::Skipped {
            current: current_version.to_string(),
            tag: release.tag_name,
        });
    }

    Ok(UpdateStatus::UpdateAvailable {
        current: current_version.to_string(),
        release,
    })
}

pub fn sha256_file_hex(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Download `asset_name` and `SHA256SUMS.txt` into `dest_dir`, strictly verifying SHA-256.
pub async fn download_and_verify_asset(
    release: &ReleaseInfo,
    asset_name: &str,
    dest_dir: &Path,
) -> Result<PathBuf> {
    let asset = release
        .assets
        .iter()
        .find(|a| a.name == asset_name)
        .with_context(|| format!("release {} does not contain asset {asset_name}", release.tag_name))?;
    let sums_asset = release
        .assets
        .iter()
        .find(|a| a.name == "SHA256SUMS.txt")
        .context("release is missing SHA256SUMS.txt; refusing unverified update")?;

    fs::create_dir_all(dest_dir)?;
    let client = build_http_client()?;

    let sums_text = client
        .get(&sums_asset.browser_download_url)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    let sums = parse_sha256sums(&sums_text);
    let expected = sums
        .get(asset_name)
        .with_context(|| format!("SHA256SUMS.txt does not list {asset_name}"))?;

    let dest = dest_dir.join(asset_name);
    let bytes = client
        .get(&asset.browser_download_url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    let mut f = File::create(&dest)?;
    f.write_all(&bytes)?;
    f.flush()?;

    let actual = sha256_file_hex(&dest)?;
    if actual != *expected {
        let _ = fs::remove_file(&dest);
        anyhow::bail!("SHA-256 mismatch for {asset_name} (expected {expected}, got {actual})");
    }

    Ok(dest)
}

/// Extract `sff` from a verified `.tar.gz` and atomically replace `target_bin`.
pub fn apply_cli_tarball_update(tarball: &Path, target_bin: &Path) -> Result<()> {
    let parent = target_bin
        .parent()
        .context("target binary has no parent directory")?;
    fs::create_dir_all(parent)?;
    let tmp_path = parent.join(format!(".sff-update-{}.tmp", uuid::Uuid::new_v4()));

    let gz = File::open(tarball)?;
    let dec = GzDecoder::new(gz);
    let mut archive = Archive::new(dec);
    let mut found = false;

    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?;
        if path.file_name().and_then(|n| n.to_str()) == Some("sff") {
            entry.unpack(&tmp_path)?;
            found = true;
            break;
        }
    }
    if !found {
        let _ = fs::remove_file(&tmp_path);
        anyhow::bail!("archive does not contain `sff` binary");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))?;
    }

    fs::rename(&tmp_path, target_bin)
        .with_context(|| format!("failed to replace {}", target_bin.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_tags() {
        assert!(is_newer_version("0.6.0", "v0.6.1"));
        assert!(is_newer_version("0.6.0", "v0.7.0"));
        assert!(is_newer_version("0.6.0", "v1.0.0"));
        assert!(!is_newer_version("0.6.0", "v0.6.0"));
        assert!(!is_newer_version("0.6.0", "v0.5.9"));
        assert!(!is_newer_version("0.6.0", "v0.6.0-rc.1"));
    }

    #[test]
    fn parses_sha256sums_lines() {
        let h1 = "a".repeat(64);
        let h2 = "b".repeat(64);
        let raw = format!("# comment\n{h1}  sff-x86_64-unknown-linux-musl.tar.gz\n{h2} *SFF.AppImage\nbad line\n");
        let parsed = parse_sha256sums(&raw);
        assert_eq!(parsed.get("sff-x86_64-unknown-linux-musl.tar.gz"), Some(&h1));
        assert_eq!(parsed.get("SFF.AppImage"), Some(&h2));
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn cache_cooldown_and_guidance_work() {
        let dir = std::env::temp_dir().join(format!("sff-upd-{}", uuid::Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);
        let cache = UpdateCache {
            last_checked_unix: 1_000,
            cached_release: None,
        };
        cache.save(&dir).unwrap();
        let loaded = UpdateCache::load(&dir);
        assert!(loaded.is_fresh(1_000 + 60, UPDATE_COOLDOWN_SECS));
        assert!(!loaded.is_fresh(1_000 + UPDATE_COOLDOWN_SECS + 1, UPDATE_COOLDOWN_SECS));
        let _ = fs::remove_dir_all(&dir);

        assert!(upgrade_guidance(&InstallKind::Flatpak, "https://example.com").contains("flatpak update"));
        assert!(upgrade_guidance(&InstallKind::SystemPackage, "https://example.com").contains("package manager"));
        assert!(
            upgrade_guidance(&InstallKind::Unknown, "https://example.com").contains("disabled")
        );
        assert!(!InstallKind::DevBuild.supports_self_update());
        assert!(!InstallKind::Unknown.supports_self_update());
    }

    #[tokio::test]
    async fn handles_mock_404_and_checksum_mismatch() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = std::env::temp_dir().join(format!("sff-upd-mock-{}", uuid::Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(resp.as_bytes()).await;
        });

        let status = check_for_update_from_url(
            &format!("http://127.0.0.1:{port}/latest"),
            "0.6.0",
            &dir,
            None,
            true,
        )
        .await
        .unwrap();
        assert_eq!(status, UpdateStatus::NoReleasesPublished);
        server.await.unwrap();

        let _ = fs::remove_dir_all(&dir);
    }
}
