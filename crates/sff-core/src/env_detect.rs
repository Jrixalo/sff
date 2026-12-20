use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InstallKind {
    UserLocalBin,
    Flatpak,
    AppImage,
    SystemPackage,
    DevBuild,
    Unknown,
}

impl InstallKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            InstallKind::UserLocalBin => "user-local (~/.local/bin)",
            InstallKind::Flatpak => "flatpak",
            InstallKind::AppImage => "appimage",
            InstallKind::SystemPackage => "system package",
            InstallKind::DevBuild => "dev build",
            InstallKind::Unknown => "unknown",
        }
    }

    pub fn supports_self_update(&self) -> bool {
        matches!(self, InstallKind::UserLocalBin)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DesktopEnv {
    Gnome,
    Kde,
    Cosmic,
    Other(String),
    Headless,
}

impl DesktopEnv {
    pub fn as_str(&self) -> &str {
        match self {
            DesktopEnv::Gnome => "GNOME",
            DesktopEnv::Kde => "KDE Plasma",
            DesktopEnv::Cosmic => "COSMIC",
            DesktopEnv::Other(name) => name.as_str(),
            DesktopEnv::Headless => "Headless",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistroInfo {
    pub id: String,
    pub pretty_name: String,
    pub id_like: Vec<String>,
    pub is_immutable: bool,
}

impl DistroInfo {
    pub fn is_fedora(&self) -> bool {
        self.id == "fedora" || self.id_like.iter().any(|x| x == "fedora")
    }

    pub fn is_arch_like(&self) -> bool {
        matches!(
            self.id.as_str(),
            "cachyos" | "arch" | "endeavouros" | "manjaro"
        ) || self.id_like.iter().any(|x| x == "arch")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallMarker {
    pub install_kind: InstallKind,
    pub version: String,
    pub prefix: PathBuf,
    pub distro: String,
    pub desktop_env: String,
}

impl InstallMarker {
    pub fn path_in(data_dir: &Path) -> PathBuf {
        data_dir.join("install.json")
    }

    pub fn load(data_dir: &Path) -> Option<Self> {
        let raw = std::fs::read_to_string(Self::path_in(data_dir)).ok()?;
        serde_json::from_str(&raw).ok()
    }
}

/// Parse `/etc/os-release` content into structured distro metadata.
pub fn parse_os_release(content: &str, is_immutable: bool) -> DistroInfo {
    let mut id = "unknown".to_string();
    let mut pretty = String::new();
    let mut id_like = Vec::new();

    for line in content.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("ID=") {
            id = unquote(rest).to_lowercase();
        } else if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
            pretty = unquote(rest);
        } else if let Some(rest) = line.strip_prefix("ID_LIKE=") {
            id_like = unquote(rest)
                .to_lowercase()
                .split_whitespace()
                .map(|s| s.to_string())
                .collect();
        }
    }

    if pretty.is_empty() {
        pretty = id.clone();
    }

    DistroInfo {
        id,
        pretty_name: pretty,
        id_like,
        is_immutable,
    }
}

fn unquote(s: &str) -> String {
    s.trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_string()
}

/// Detect the active Linux distribution from `/etc/os-release` and `/run/ostree-booted`.
pub fn detect_distro() -> DistroInfo {
    let content = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let is_immutable = Path::new("/run/ostree-booted").exists();
    parse_os_release(&content, is_immutable)
}

/// Classify desktop environment from explicit env values (pure helper for testing).
pub fn classify_desktop_env(
    xdg_current_desktop: Option<&str>,
    desktop_session: Option<&str>,
    has_display: bool,
) -> DesktopEnv {
    let combined = format!(
        "{}:{}",
        xdg_current_desktop.unwrap_or(""),
        desktop_session.unwrap_or("")
    )
    .to_lowercase();

    if combined.contains("cosmic") {
        DesktopEnv::Cosmic
    } else if combined.contains("gnome") || combined.contains("ubuntu") {
        DesktopEnv::Gnome
    } else if combined.contains("kde") || combined.contains("plasma") {
        DesktopEnv::Kde
    } else if !has_display {
        DesktopEnv::Headless
    } else {
        let name = xdg_current_desktop
            .filter(|s| !s.trim().is_empty())
            .or_else(|| desktop_session.filter(|s| !s.trim().is_empty()))
            .unwrap_or("Unknown")
            .to_string();
        DesktopEnv::Other(name)
    }
}

pub fn detect_desktop_env() -> DesktopEnv {
    let xdg = std::env::var("XDG_CURRENT_DESKTOP").ok();
    let session = std::env::var("DESKTOP_SESSION").ok();
    let has_display = std::env::var_os("WAYLAND_DISPLAY").is_some()
        || std::env::var_os("DISPLAY").is_some();
    classify_desktop_env(xdg.as_deref(), session.as_deref(), has_display)
}

pub fn detect_session_type() -> String {
    if let Ok(t) = std::env::var("XDG_SESSION_TYPE")
        && !t.trim().is_empty()
    {
        return t.to_lowercase();
    }
    if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        "wayland".to_string()
    } else if std::env::var_os("DISPLAY").is_some() {
        "x11".to_string()
    } else {
        "headless".to_string()
    }
}

fn command_exists(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| {
        let candidate = dir.join(name);
        candidate.is_file()
    })
}

/// Detect supported file managers currently available on `PATH`.
pub fn detect_file_managers() -> Vec<String> {
    ["nautilus", "dolphin", "cosmic-files"]
        .into_iter()
        .filter(|name| command_exists(name))
        .map(|s| s.to_string())
        .collect()
}

fn canonicalize_or_keep(path: PathBuf) -> PathBuf {
    std::fs::canonicalize(&path).unwrap_or(path)
}

/// Check whether an ancestor of `exe_path` looks like a Cargo target directory.
pub fn has_cargo_target_marker(exe_path: &Path) -> bool {
    let mut cur = exe_path.parent();
    for _ in 0..3 {
        let Some(dir) = cur else {
            break;
        };
        if dir.join(".rustc_info.json").is_file() || dir.join("CACHEDIR.TAG").is_file() {
            return true;
        }
        cur = dir.parent();
    }
    false
}

/// Detailed install-kind classifier (pure helper for deterministic testing).
#[allow(clippy::too_many_arguments)]
pub fn classify_install_kind_detailed(
    exe_path: &Path,
    home_dir: Option<&Path>,
    cache_dir: Option<&Path>,
    cargo_target_dir: Option<&Path>,
    install_marker_prefix: Option<&Path>,
    has_flatpak_id: bool,
    has_appimage_env: bool,
    is_debug_build: bool,
    has_cargo_marker: bool,
) -> InstallKind {
    if has_flatpak_id || exe_path.starts_with("/app/") {
        return InstallKind::Flatpak;
    }
    if has_appimage_env {
        return InstallKind::AppImage;
    }
    if is_debug_build {
        return InstallKind::DevBuild;
    }
    if let Some(target_dir) = cargo_target_dir
        && !target_dir.as_os_str().is_empty()
        && exe_path.starts_with(target_dir)
    {
        return InstallKind::DevBuild;
    }
    if has_cargo_marker {
        return InstallKind::DevBuild;
    }
    if let Some(cache) = cache_dir
        && !cache.as_os_str().is_empty()
        && exe_path.starts_with(cache)
    {
        return InstallKind::DevBuild;
    }
    if let Some(home) = home_dir
        && exe_path.starts_with(home.join(".cache"))
    {
        return InstallKind::DevBuild;
    }
    let exe_str = exe_path.to_string_lossy();
    if exe_str.contains("/target/debug/")
        || exe_str.contains("/target/release/")
        || exe_str.contains("/debug/deps/")
        || exe_str.contains("/release/deps/")
    {
        return InstallKind::DevBuild;
    }
    if let Some(home) = home_dir
        && exe_path.starts_with(home.join(".local/bin"))
    {
        return InstallKind::UserLocalBin;
    }
    if let Some(prefix) = install_marker_prefix
        && exe_path.starts_with(prefix.join("bin"))
    {
        return InstallKind::UserLocalBin;
    }
    if exe_path.starts_with("/usr/bin")
        || exe_path.starts_with("/usr/local/bin")
        || exe_path.starts_with("/opt/")
    {
        return InstallKind::SystemPackage;
    }
    InstallKind::Unknown
}

/// Classify how the current binary was installed (pure helper for testing).
pub fn classify_install_kind(
    exe_path: &Path,
    home_dir: Option<&Path>,
    has_flatpak_id: bool,
    has_appimage_env: bool,
) -> InstallKind {
    classify_install_kind_detailed(
        exe_path,
        home_dir,
        None,
        None,
        None,
        has_flatpak_id,
        has_appimage_env,
        false,
        false,
    )
}

pub fn detect_install_kind() -> InstallKind {
    let raw_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("sff"));
    let exe = canonicalize_or_keep(raw_exe);
    let home = dirs::home_dir().map(canonicalize_or_keep);
    let cache = dirs::cache_dir().map(canonicalize_or_keep);
    let cargo_target = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .map(canonicalize_or_keep);
    let marker_prefix = crate::identity::data_dir()
        .and_then(|d| InstallMarker::load(&d))
        .filter(|m| m.install_kind == InstallKind::UserLocalBin)
        .map(|m| canonicalize_or_keep(m.prefix));
    let has_flatpak = std::env::var_os("FLATPAK_ID").is_some();
    let has_appimage = std::env::var_os("APPIMAGE").is_some();
    let has_marker = has_cargo_target_marker(&exe);
    let kind = classify_install_kind_detailed(
        &exe,
        home.as_deref(),
        cache.as_deref(),
        cargo_target.as_deref(),
        marker_prefix.as_deref(),
        has_flatpak,
        has_appimage,
        cfg!(debug_assertions),
        has_marker,
    );
    // Handle symlinked ~/.local/bin or custom <prefix>/bin directories (e.g., ostree /mnt mounts)
    // without overriding DevBuild/Flatpak/AppImage classifications.
    if kind == InstallKind::Unknown {
        let symlinked_local_bin = home
            .as_deref()
            .map(|h| canonicalize_or_keep(h.join(".local/bin")))
            .is_some_and(|dir| exe.starts_with(dir));
        let symlinked_marker_bin = marker_prefix
            .as_deref()
            .map(|p| canonicalize_or_keep(p.join("bin")))
            .is_some_and(|dir| exe.starts_with(dir));
        if symlinked_local_bin || symlinked_marker_bin {
            return InstallKind::UserLocalBin;
        }
    }
    kind
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fedora_cachyos_and_ubuntu_os_release() {
        let fedora = parse_os_release(
            "NAME=\"Fedora Linux\"\nID=fedora\nPRETTY_NAME=\"Fedora Linux 45\"\n",
            true,
        );
        assert!(fedora.is_fedora());
        assert!(!fedora.is_arch_like());
        assert!(fedora.is_immutable);

        let cachy = parse_os_release(
            "NAME=\"CachyOS Linux\"\nID=cachyos\nID_LIKE=arch\nPRETTY_NAME=\"CachyOS\"\n",
            false,
        );
        assert!(cachy.is_arch_like());
        assert!(!cachy.is_fedora());
        assert_eq!(cachy.pretty_name, "CachyOS");

        let ubuntu = parse_os_release("ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME=\"Ubuntu 24.04\"\n", false);
        assert!(!ubuntu.is_fedora());
        assert!(!ubuntu.is_arch_like());
    }

    #[test]
    fn classifies_desktop_environments() {
        assert_eq!(classify_desktop_env(Some("GNOME"), None, true), DesktopEnv::Gnome);
        assert_eq!(classify_desktop_env(Some("KDE"), None, true), DesktopEnv::Kde);
        assert_eq!(classify_desktop_env(Some("COSMIC"), None, true), DesktopEnv::Cosmic);
        assert_eq!(classify_desktop_env(None, None, false), DesktopEnv::Headless);
        assert_eq!(
            classify_desktop_env(Some("Hyprland"), None, true),
            DesktopEnv::Other("Hyprland".into())
        );
    }

    #[test]
    fn classifies_install_kinds() {
        let home = Path::new("/home/alice");
        assert_eq!(
            classify_install_kind(Path::new("/home/alice/.local/bin/sff"), Some(home), false, false),
            InstallKind::UserLocalBin
        );
        assert_eq!(
            classify_install_kind(Path::new("/app/bin/sff-gui"), Some(home), true, false),
            InstallKind::Flatpak
        );
        assert_eq!(
            classify_install_kind(Path::new("/tmp/.mount_SFF/usr/bin/sff-gui"), Some(home), false, true),
            InstallKind::AppImage
        );
        assert_eq!(
            classify_install_kind(Path::new("/usr/bin/sff"), Some(home), false, false),
            InstallKind::SystemPackage
        );
        assert_eq!(
            classify_install_kind(Path::new("/home/alice/Projects/sff/target/debug/sff"), Some(home), false, false),
            InstallKind::DevBuild
        );
        assert_eq!(
            classify_install_kind(
                Path::new("/home/alice/.cache/sff-target/release/sff"),
                Some(home),
                false,
                false,
            ),
            InstallKind::DevBuild
        );
        assert_eq!(
            classify_install_kind(Path::new("/tmp/random-dir/sff"), Some(home), false, false),
            InstallKind::Unknown
        );
        // Non-Cargo `/deps/` paths must not be misclassified as DevBuild.
        assert_eq!(
            classify_install_kind(Path::new("/opt/vendor/deps/sff"), Some(home), false, false),
            InstallKind::SystemPackage
        );
        assert_eq!(
            classify_install_kind(Path::new("/srv/deps/sff"), Some(home), false, false),
            InstallKind::Unknown
        );
        // Cargo `{debug,release}/deps/` harnesses remain DevBuild.
        assert_eq!(
            classify_install_kind(
                Path::new("/srv/build/debug/deps/sff-abc123"),
                Some(home),
                false,
                false,
            ),
            InstallKind::DevBuild
        );
    }

    #[test]
    fn custom_target_debug_and_unknown_never_self_update() {
        let home = Path::new("/home/alice");
        let custom_target = Path::new("/var/tmp/my-sff-target");

        // Custom CARGO_TARGET_DIR release binary must classify as DevBuild.
        let custom_rel = classify_install_kind_detailed(
            Path::new("/var/tmp/my-sff-target/release/sff"),
            Some(home),
            None,
            Some(custom_target),
            None,
            false,
            false,
            false,
            false,
        );
        assert_eq!(custom_rel, InstallKind::DevBuild);
        assert!(!custom_rel.supports_self_update());

        // Debug binary copied into ~/.local/bin must still be DevBuild.
        let debug_local = classify_install_kind_detailed(
            Path::new("/home/alice/.local/bin/sff"),
            Some(home),
            None,
            None,
            None,
            false,
            false,
            true,
            false,
        );
        assert_eq!(debug_local, InstallKind::DevBuild);
        assert!(!debug_local.supports_self_update());

        // Binary inside a directory with Cargo target marker must be DevBuild.
        let marker_rel = classify_install_kind_detailed(
            Path::new("/srv/builds/sff-out/release/sff"),
            Some(home),
            None,
            None,
            None,
            false,
            false,
            false,
            true,
        );
        assert_eq!(marker_rel, InstallKind::DevBuild);
        assert!(!marker_rel.supports_self_update());

        // Unrecognized install path defaults to Unknown with self-update disabled.
        let unknown = classify_install_kind_detailed(
            Path::new("/srv/custom/sff"),
            Some(home),
            None,
            None,
            None,
            false,
            false,
            false,
            false,
        );
        assert_eq!(unknown, InstallKind::Unknown);
        assert!(!unknown.supports_self_update());

        // Custom prefix recorded in install.json is eligible as UserLocalBin (release only).
        let custom_prefix = classify_install_kind_detailed(
            Path::new("/home/alice/apps/sff/bin/sff"),
            Some(home),
            None,
            None,
            Some(Path::new("/home/alice/apps/sff")),
            false,
            false,
            false,
            false,
        );
        assert_eq!(custom_prefix, InstallKind::UserLocalBin);
        assert!(custom_prefix.supports_self_update());
    }

    #[test]
    fn detects_cargo_target_marker_in_ancestors() {
        let base = std::env::temp_dir().join(format!("sff-env-marker-{}", uuid::Uuid::new_v4()));
        let rel_dir = base.join("release");
        std::fs::create_dir_all(&rel_dir).unwrap();
        let fake_bin = rel_dir.join("sff");
        std::fs::write(&fake_bin, b"").unwrap();
        assert!(!has_cargo_target_marker(&fake_bin));

        std::fs::write(base.join(".rustc_info.json"), b"{}").unwrap();
        assert!(has_cargo_target_marker(&fake_bin));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn canonicalizes_symlinked_home_and_dev_target() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("sff-env-canon-{}", uuid::Uuid::new_v4()));
        let real_home = base.join("real-home");
        let link_home = base.join("link-home");
        let local_bin = real_home.join(".local/bin");
        let target_rel = base.join("sff-target/release");
        std::fs::create_dir_all(&local_bin).unwrap();
        std::fs::create_dir_all(&target_rel).unwrap();
        symlink(&real_home, &link_home).unwrap();

        let installed_bin = local_bin.join("sff");
        std::fs::write(&installed_bin, b"").unwrap();
        let dev_bin = target_rel.join("sff");
        std::fs::write(&dev_bin, b"").unwrap();
        std::fs::write(base.join("sff-target/.rustc_info.json"), b"{}").unwrap();

        let dev_symlink = local_bin.join("sff-dev-link");
        symlink(&dev_bin, &dev_symlink).unwrap();

        // Canonicalizing both exe and symlinked home preserves UserLocalBin.
        let canon_home = canonicalize_or_keep(link_home);
        let canon_installed = canonicalize_or_keep(installed_bin);
        assert_eq!(
            classify_install_kind(&canon_installed, Some(&canon_home), false, false),
            InstallKind::UserLocalBin
        );

        // Symlink inside ~/.local/bin pointing to a Cargo target binary resolves to DevBuild.
        let canon_dev = canonicalize_or_keep(dev_symlink);
        assert!(has_cargo_target_marker(&canon_dev));
        assert_eq!(
            classify_install_kind_detailed(
                &canon_dev,
                Some(&canon_home),
                None,
                None,
                None,
                false,
                false,
                false,
                has_cargo_target_marker(&canon_dev),
            ),
            InstallKind::DevBuild
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
