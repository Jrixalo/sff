use std::path::PathBuf;

/// Reverse-DNS application identifier used for Flatpak, `.desktop`, D-Bus, and GTK.
pub const APP_ID: &str = "io.github.jrixalo.sff";

/// Clean short name (safe for public app stores and compact UI headers).
pub const SHORT_NAME: &str = "SFF";

/// Full project display name.
pub const FULL_NAME: &str = "Somewhat Fucking Fast";

/// Default Protocol v2.2 TCP/UDP port.
pub const DEFAULT_PORT: u16 = 53317;

/// Default Protocol v2.2 UDP multicast address.
pub const DEFAULT_MULTICAST_ADDR: &str = "224.0.0.167";

pub fn config_dir() -> Option<PathBuf> {
    dirs::config_dir().map(|p| p.join("sff"))
}

pub fn data_dir() -> Option<PathBuf> {
    dirs::data_dir().map(|p| p.join("sff"))
}

pub fn cache_dir() -> Option<PathBuf> {
    dirs::cache_dir().map(|p| p.join("sff"))
}
