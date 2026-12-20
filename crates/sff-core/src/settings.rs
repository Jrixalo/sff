use crate::identity::DEFAULT_PORT;
use crate::integrity::{ConflictPolicy, write_atomic_bytes_sync};
use crate::sidecar_tls::DEFAULT_MAX_FILE_BYTES;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

fn default_true() -> bool {
    true
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

fn default_max_file_bytes() -> u64 {
    DEFAULT_MAX_FILE_BYTES
}

/// Current `settings.json` schema version.
///
/// Version 2 resets legacy `v0.7.0` (version 0/1) `auto_accept_all = true` values
/// back to `false` because `v0.7.0` defaulted `auto_accept_all` to `true` without
/// requiring explicit user consent.
pub const CURRENT_SETTINGS_VERSION: u32 = 2;

/// Persistent user settings stored at `~/.config/sff/settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub settings_version: u32,
    // Transfers & defaults
    pub save_dir: Option<PathBuf>,
    #[serde(default)]
    pub conflict_policy: ConflictPolicy,
    #[serde(default)]
    pub auto_accept_all: bool,
    #[serde(default)]
    pub plain_http: bool,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub resume_port: Option<u16>,
    #[serde(default)]
    pub fast_port: Option<u16>,
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    #[serde(default)]
    pub pinned_interface: Option<String>,
    #[serde(default = "default_true")]
    pub desktop_notifications: bool,
    // Updates (Idea 1)
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub skipped_version: Option<String>,
    // Logging & bug reports (Idea 3)
    #[serde(default = "default_true")]
    pub error_logging_enabled: bool,
    #[serde(default = "default_true")]
    pub redact_network_details: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            settings_version: CURRENT_SETTINGS_VERSION,
            save_dir: None,
            conflict_policy: ConflictPolicy::AutoRename,
            auto_accept_all: false,
            plain_http: false,
            port: DEFAULT_PORT,
            resume_port: None,
            fast_port: None,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            pinned_interface: None,
            desktop_notifications: true,
            auto_check_updates: true,
            skipped_version: None,
            error_logging_enabled: true,
            redact_network_details: true,
        }
    }
}

impl Settings {
    pub fn file_path(config_dir: &Path) -> PathBuf {
        config_dir.join("settings.json")
    }

    /// Load settings from `config_dir/settings.json`, migrating unsafe legacy
    /// `v0.7.0` `auto_accept_all` defaults and falling back to defaults if missing or corrupt.
    pub fn load(config_dir: &Path) -> Self {
        let path = Self::file_path(config_dir);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Self::default();
        };
        let Ok(mut settings) = serde_json::from_str::<Self>(&raw) else {
            return Self::default();
        };
        if settings.settings_version < CURRENT_SETTINGS_VERSION {
            if settings.auto_accept_all {
                tracing::warn!(
                    "Migrating legacy settings (v{} -> v{}): resetting auto_accept_all to false; re-enable explicitly in Receive if desired",
                    settings.settings_version,
                    CURRENT_SETTINGS_VERSION
                );
                settings.auto_accept_all = false;
            }
            settings.settings_version = CURRENT_SETTINGS_VERSION;
            let _ = settings.save(config_dir);
        }
        settings
    }

    /// Atomically persist settings via unique temp file, `sync_all()`, and rename.
    pub fn save(&self, config_dir: &Path) -> Result<()> {
        let dest = Self::file_path(config_dir);
        let data = serde_json::to_vec_pretty(self)?;
        write_atomic_bytes_sync(&dest, &data)
            .with_context(|| format!("failed to save {}", dest.display()))?;
        Ok(())
    }

    pub fn effective_save_dir(&self) -> PathBuf {
        self.save_dir
            .clone()
            .or_else(dirs::download_dir)
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_recovers_from_missing_or_corrupt_file() {
        let dir = std::env::temp_dir().join(format!("sff-settings-{}", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&dir);

        // Missing file => defaults (with privacy-safe and confirmation-safe defaults enabled).
        let def = Settings::load(&dir);
        assert!(!def.auto_accept_all);
        assert!(def.auto_check_updates);
        assert!(def.error_logging_enabled);
        assert!(def.redact_network_details);
        assert_eq!(def.port, DEFAULT_PORT);

        // Round-trip save/load.
        let mut custom = def;
        custom.conflict_policy = ConflictPolicy::SkipIdentical;
        custom.skipped_version = Some("v0.7.0".to_string());
        custom.redact_network_details = false;
        custom.save(&dir).unwrap();
        let loaded = Settings::load(&dir);
        assert_eq!(loaded, custom);

        // Corrupt JSON => falls back cleanly to defaults.
        std::fs::write(Settings::file_path(&dir), "{ not valid json").unwrap();
        assert_eq!(Settings::load(&dir), Settings::default());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrates_legacy_v070_auto_accept_all_without_clobbering_explicit_v2_opt_in() {
        let dir = std::env::temp_dir().join(format!("sff-settings-mig-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        // Simulate a v0.7.0 settings.json (missing settings_version, auto_accept_all: true).
        let legacy_json = r#"{
            "save_dir": null,
            "conflict_policy": "SkipIdentical",
            "auto_accept_all": true,
            "plain_http": false,
            "port": 53317,
            "skipped_version": "v0.7.0"
        }"#;
        std::fs::write(Settings::file_path(&dir), legacy_json).unwrap();

        let migrated = Settings::load(&dir);
        assert_eq!(migrated.settings_version, CURRENT_SETTINGS_VERSION);
        assert!(
            !migrated.auto_accept_all,
            "legacy v0.7.0 auto_accept_all must be reset to false on migration"
        );
        assert_eq!(migrated.conflict_policy, ConflictPolicy::SkipIdentical);
        assert_eq!(migrated.skipped_version.as_deref(), Some("v0.7.0"));

        // Explicit opt-in after migration (settings_version >= 2) must be preserved.
        let mut explicit = migrated;
        explicit.auto_accept_all = true;
        explicit.save(&dir).unwrap();
        let reloaded = Settings::load(&dir);
        assert_eq!(reloaded.settings_version, CURRENT_SETTINGS_VERSION);
        assert!(reloaded.auto_accept_all);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
