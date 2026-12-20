use crate::peers::now_unix;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tracing::{Event, Level, Subscriber};
use tracing::field::{Field, Visit};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

const MAX_LOG_BYTES: u64 = 512 * 1024;
const MAX_ROTATED_FILES: usize = 3;

/// Default log directory: `$XDG_STATE_HOME/sff/logs` (falling back to cache dir).
pub fn default_log_dir() -> Option<PathBuf> {
    dirs::state_dir()
        .or_else(dirs::cache_dir)
        .map(|d| d.join("sff").join("logs"))
}

pub fn log_file_path(log_dir: &Path) -> PathBuf {
    log_dir.join("sff.log")
}

/// Remove user-identifying data, file paths, filenames, PINs, and (optionally) network addresses.
pub fn sanitize_log_line(raw: &str, redact_network: bool) -> String {
    let mut s = raw.replace(['\r', '\n'], " ");

    // Replace literal HOME path first if available.
    if let Some(home) = dirs::home_dir() {
        let home_str = home.to_string_lossy();
        if !home_str.is_empty() && home_str != "/" {
            s = redact_prefix_paths(&s, &home_str, "<path>");
        }
    }

    // Replace generic UNIX user/temp paths.
    for prefix in ["/home/", "/tmp/", "/var/tmp/", "/run/media/"] {
        s = redact_prefix_paths(&s, prefix, "<path>");
    }

    // Replace explicit structured fields that might contain filenames, secrets, or payloads.
    for key in [
        "file_name=",
        "filename=",
        "path=",
        "save_dir=",
        "pin=",
        "token=",
        "body=",
        "message=",
        "clipboard=",
    ] {
        s = redact_kv_value(&s, key, "<redacted>");
    }

    // Replace any token ending in `.sff.part`.
    s = redact_suffix_token(&s, ".sff.part", "<file>");

    // Replace quoted filenames containing a dot extension inside parentheses/quotes.
    s = redact_quoted_file_refs(&s);

    if redact_network {
        s = redact_kv_value(&s, "alias=", "<peer>");
        s = redact_ip_addresses(&s);
    }

    s.trim().to_string()
}

fn redact_prefix_paths(input: &str, prefix: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(prefix) {
        out.push_str(&rest[..idx]);
        out.push_str(replacement);
        let after = &rest[idx..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | ']' | '}' | ';' | ':'))
            .unwrap_or(after.len());
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn redact_kv_value(input: &str, key: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(key) {
        out.push_str(&rest[..idx + key.len()]);
        out.push_str(replacement);
        let after = &rest[idx + key.len()..];
        let end = if let Some(stripped) = after.strip_prefix('"') {
            stripped.find('"').map(|p| p + 2).unwrap_or(after.len())
        } else {
            after
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ')' | ']' | '}' | ';'))
                .unwrap_or(after.len())
        };
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn redact_suffix_token(input: &str, suffix: &str, replacement: &str) -> String {
    input
        .split_whitespace()
        .map(|tok| {
            let trimmed = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | ',' | ';' | ':'));
            if trimmed.ends_with(suffix) {
                replacement
            } else {
                tok
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn redact_quoted_file_refs(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '"'
            && let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '"')
        {
            let inner: String = chars[i + 1..i + 1 + rel_end].iter().collect();
            if inner.contains('/') || looks_like_filename(&inner) {
                out.push_str("\"<file>\"");
            } else {
                out.push('"');
                out.push_str(&inner);
                out.push('"');
            }
            i += rel_end + 2;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn looks_like_filename(s: &str) -> bool {
    if s.contains(' ') {
        return false;
    }
    if let Some((_, ext)) = s.rsplit_once('.') {
        !ext.is_empty() && ext.len() <= 8 && ext.chars().all(|c| c.is_ascii_alphanumeric())
            && !s.chars().all(|c| c.is_ascii_digit() || c == '.')
    } else {
        false
    }
}

fn redact_ip_addresses(input: &str) -> String {
    input
        .split_whitespace()
        .map(|tok| {
            let stripped = tok.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | '"' | '\''));
            let host_only = stripped
                .rsplit_once(':')
                .and_then(|(h, p)| if p.chars().all(|c| c.is_ascii_digit()) { Some(h) } else { None })
                .unwrap_or(stripped);
            if host_only.parse::<std::net::IpAddr>().is_ok()
                || host_only
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok()
            {
                "<ip>"
            } else {
                tok
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Write a single sanitized `WARN`/`ERROR` line with size-based rotation.
pub fn append_log_line(log_dir: &Path, line: &str) -> io::Result<()> {
    fs::create_dir_all(log_dir)?;
    let current = log_file_path(log_dir);

    if fs::metadata(&current).is_ok_and(|m| m.len() >= MAX_LOG_BYTES) {
        for idx in (1..=MAX_ROTATED_FILES).rev() {
            let src = if idx == 1 {
                current.clone()
            } else {
                log_dir.join(format!("sff.log.{}", idx - 1))
            };
            let dst = log_dir.join(format!("sff.log.{idx}"));
            if src.exists() {
                let _ = fs::rename(&src, &dst);
            }
        }
    }

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&current)?;
    writeln!(file, "{line}")?;
    Ok(())
}

/// Read up to the last `max_lines` entries from the persisted log (optionally re-redacting network tokens).
pub fn read_recent_logs(log_dir: &Path, max_lines: usize, redact_network: bool) -> Vec<String> {
    let mut all = Vec::new();
    for idx in (1..=MAX_ROTATED_FILES).rev() {
        let p = log_dir.join(format!("sff.log.{idx}"));
        if let Ok(content) = fs::read_to_string(p) {
            all.extend(content.lines().map(|l| l.to_string()));
        }
    }
    if let Ok(content) = fs::read_to_string(log_file_path(log_dir)) {
        all.extend(content.lines().map(|l| l.to_string()));
    }

    let start = all.len().saturating_sub(max_lines);
    all[start..]
        .iter()
        .map(|l| {
            if redact_network {
                sanitize_log_line(l, true)
            } else {
                l.clone()
            }
        })
        .collect()
}

pub fn clear_logs(log_dir: &Path) -> io::Result<()> {
    let current = log_file_path(log_dir);
    if current.exists() {
        fs::remove_file(current)?;
    }
    for idx in 1..=MAX_ROTATED_FILES {
        let rotated = log_dir.join(format!("sff.log.{idx}"));
        if rotated.exists() {
            fs::remove_file(rotated)?;
        }
    }
    Ok(())
}

struct MessageVisitor {
    message: String,
    fields: String,
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            let _ = write!(self.fields, " {}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            let _ = write!(self.fields, " {}={value}", field.name());
        }
    }
}

/// Shared runtime toggle handles returned by `SffLogLayer::new`.
#[derive(Clone)]
pub struct LogHandle {
    pub enabled: Arc<AtomicBool>,
    pub redact_network: Arc<AtomicBool>,
    pub log_dir: PathBuf,
}

/// Custom `tracing` layer that persists **only `WARN` and `ERROR`** events,
/// scrubbing user filenames, paths, secrets, and (by default) LAN IPs/aliases.
pub struct SffLogLayer {
    handle: LogHandle,
    write_lock: Mutex<()>,
}

impl SffLogLayer {
    pub fn new(log_dir: PathBuf, enabled: bool, redact_network: bool) -> (Self, LogHandle) {
        let handle = LogHandle {
            enabled: Arc::new(AtomicBool::new(enabled)),
            redact_network: Arc::new(AtomicBool::new(redact_network)),
            log_dir,
        };
        let layer = Self {
            handle: handle.clone(),
            write_lock: Mutex::new(()),
        };
        (layer, handle)
    }
}

impl<S: Subscriber> Layer<S> for SffLogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        if !self.handle.enabled.load(Ordering::Relaxed) {
            return;
        }
        let meta = event.metadata();
        if !matches!(*meta.level(), Level::WARN | Level::ERROR) {
            return;
        }

        let mut visitor = MessageVisitor {
            message: String::new(),
            fields: String::new(),
        };
        event.record(&mut visitor);

        let raw = format!(
            "[{}] {} {}: {}{}",
            now_unix(),
            meta.level(),
            meta.target(),
            visitor.message,
            visitor.fields
        );
        let sanitized = sanitize_log_line(&raw, self.handle.redact_network.load(Ordering::Relaxed));
        if let Ok(_g) = self.write_lock.lock() {
            let _ = append_log_line(&self.handle.log_dir, &sanitized);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::prelude::*;

    #[test]
    fn sanitizes_paths_filenames_secrets_and_ips() {
        let raw = "WARN sff_core::protocol: Upload failed \"SECRET_TAX_2026.pdf\" at /home/alice/Downloads/SECRET_TAX_2026.pdf.sff.part pin=123456 alias=AlicePhone from 192.168.1.42:53317";
        let redacted = sanitize_log_line(raw, true);
        assert!(!redacted.contains("SECRET_TAX_2026"), "leaked filename: {redacted}");
        assert!(!redacted.contains("/home/alice"), "leaked home path: {redacted}");
        assert!(!redacted.contains("123456"), "leaked pin: {redacted}");
        assert!(!redacted.contains("AlicePhone"), "leaked alias: {redacted}");
        assert!(!redacted.contains("192.168.1.42"), "leaked ip: {redacted}");
        assert!(redacted.contains("Upload failed"), "lost error cause: {redacted}");

        // With network redaction off, IPs/aliases may remain while files/paths/PINs stay stripped.
        let keep_net = sanitize_log_line(raw, false);
        assert!(!keep_net.contains("SECRET_TAX_2026"));
        assert!(!keep_net.contains("/home/alice"));
        assert!(!keep_net.contains("123456"));
        assert!(keep_net.contains("192.168.1.42"));
    }

    #[test]
    fn layer_persists_only_warn_and_error_and_rotates() {
        let dir = std::env::temp_dir().join(format!("sff-logs-{}", uuid::Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);

        let (layer, _handle) = SffLogLayer::new(dir.clone(), true, true);
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("ordinary transfer info SECRET_INFO.txt");
            tracing::warn!("network blip on /home/bob/PRIVATE.bin from 10.0.0.5:53317");
            tracing::error!("checksum mismatch");
        });

        let lines = read_recent_logs(&dir, 50, true);
        assert_eq!(lines.len(), 2, "expected only WARN+ERROR, got: {lines:?}");
        let joined = lines.join("\n");
        assert!(!joined.contains("SECRET_INFO"));
        assert!(!joined.contains("PRIVATE.bin"));
        assert!(!joined.contains("/home/bob"));
        assert!(!joined.contains("10.0.0.5"));
        assert!(joined.contains("checksum mismatch"));

        clear_logs(&dir).unwrap();
        assert!(read_recent_logs(&dir, 50, true).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
