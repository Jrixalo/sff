use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InstallKind {
    UserLocalBin,
    Flatpak,
    AppImage,
    SystemPackage,
    DevBuild,
}

impl InstallKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            InstallKind::UserLocalBin => "user-local (~/.local/bin)",
            InstallKind::Flatpak => "flatpak",
            InstallKind::AppImage => "appimage",
            InstallKind::SystemPackage => "system package",
            InstallKind::DevBuild => "dev build",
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

/// Classify how the current binary was installed (pure helper for testing).
pub fn classify_install_kind(
    exe_path: &Path,
    home_dir: Option<&Path>,
    has_flatpak_id: bool,
    has_appimage_env: bool,
) -> InstallKind {
    if has_flatpak_id || exe_path.starts_with("/app/") {
        return InstallKind::Flatpak;
    }
    if has_appimage_env {
        return InstallKind::AppImage;
    }
    let exe_str = exe_path.to_string_lossy();
    if exe_str.contains("/target/debug/") || exe_str.contains("/target/release/") {
        return InstallKind::DevBuild;
    }
    if let Some(home) = home_dir
        && exe_path.starts_with(home.join(".local/bin"))
    {
        return InstallKind::UserLocalBin;
    }
    if exe_path.starts_with("/usr/bin")
        || exe_path.starts_with("/usr/local/bin")
        || exe_path.starts_with("/opt/")
    {
        return InstallKind::SystemPackage;
    }
    InstallKind::UserLocalBin
}

pub fn detect_install_kind() -> InstallKind {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("sff"));
    let home = dirs::home_dir();
    let has_flatpak = std::env::var_os("FLATPAK_ID").is_some();
    let has_appimage = std::env::var_os("APPIMAGE").is_some();
    classify_install_kind(&exe, home.as_deref(), has_flatpak, has_appimage)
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
    }
}
