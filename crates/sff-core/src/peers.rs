use anyhow::{Context, Result};
use localsend::model::discovery::ProtocolType;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRecord {
    pub alias: String,
    pub fingerprint: Option<String>,
    pub ip: String,
    pub port: u16,
    pub protocol: ProtocolType,
    pub device_model: Option<String>,
    pub pinned: bool,
    pub last_seen_unix: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PeerStore {
    #[serde(skip)]
    path: Option<PathBuf>,
    pub peers: Vec<PeerRecord>,
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Parse a peer address string into `(host, port)`:
/// supports `192.168.0.5`, `192.168.0.5:53317`, `[::1]:53317`, `::1`, `[fe80::1%wlp194s0]:53317`.
pub fn parse_peer_addr(input: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        anyhow::bail!("empty peer address");
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .context("unclosed '[' in IPv6 address")?;
        if tail.is_empty() {
            return Ok((host.to_string(), default_port));
        }
        let port_str = tail
            .strip_prefix(':')
            .context("expected ':port' after ']'")?;
        let port = port_str.parse::<u16>().context("invalid port number")?;
        return Ok((host.to_string(), port));
    }

    // Multiple colons => bare IPv6 address without brackets.
    if trimmed.matches(':').count() > 1 {
        return Ok((trimmed.to_string(), default_port));
    }

    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        let port = port_str.parse::<u16>().context("invalid port number")?;
        return Ok((host.to_string(), port));
    }

    Ok((trimmed.to_string(), default_port))
}

impl PeerStore {
    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = data_dir.join("peers.json");
        if !path.exists() {
            return Ok(Self {
                path: Some(path),
                peers: Vec::new(),
            });
        }
        let content = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let mut store: Self = serde_json::from_str(&content)
            .with_context(|| format!("failed to parse {}", path.display()))?;
        store.path = Some(path);
        Ok(store)
    }

    pub fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Insert or refresh a peer, preserving `pinned` if it already exists.
    pub fn upsert(&mut self, mut record: PeerRecord) {
        if let Some(existing) = self.peers.iter_mut().find(|p| match (&p.fingerprint, &record.fingerprint) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => p.ip == record.ip && p.port == record.port,
        }) {
            let was_pinned = existing.pinned;
            record.pinned = record.pinned || was_pinned;
            if record.fingerprint.is_none() {
                record.fingerprint = existing.fingerprint.clone();
            }
            if record.device_model.is_none() {
                record.device_model = existing.device_model.clone();
            }
            *existing = record;
        } else {
            self.peers.push(record);
        }
        self.peers
            .sort_by(|a, b| b.pinned.cmp(&a.pinned).then(b.last_seen_unix.cmp(&a.last_seen_unix)));
    }

    /// Pin an existing peer by target match, or create a new pinned manual IP entry.
    pub fn pin(&mut self, target: &str, default_port: u16, alias: Option<String>, protocol: ProtocolType, fingerprint: Option<String>) -> Result<PeerRecord> {
        if let Some(existing) = self.find_mut(target) {
            existing.pinned = true;
            if let Some(alias) = alias {
                existing.alias = alias;
            }
            if let Some(fp) = fingerprint {
                existing.fingerprint = Some(fp.to_uppercase());
            }
            existing.last_seen_unix = now_unix();
            return Ok(existing.clone());
        }

        let (ip, port) = parse_peer_addr(target, default_port)?;
        let rec = PeerRecord {
            alias: alias.unwrap_or_else(|| ip.clone()),
            fingerprint: fingerprint.map(|f| f.to_uppercase()),
            ip,
            port,
            protocol,
            device_model: None,
            pinned: true,
            last_seen_unix: now_unix(),
        };
        self.upsert(rec.clone());
        Ok(rec)
    }

    pub fn unpin(&mut self, target: &str) -> bool {
        if let Some(existing) = self.find_mut(target) {
            existing.pinned = false;
            true
        } else {
            false
        }
    }

    /// Resolve a peer by exact alias (case-insensitive), fingerprint prefix, or IP match.
    pub fn resolve(&self, target: &str) -> Option<&PeerRecord> {
        let q = target.trim();
        let q_lower = q.to_lowercase();
        self.peers.iter().find(|p| p.alias.to_lowercase() == q_lower).or_else(|| {
            self.peers.iter().find(|p| {
                p.ip == q
                    || p.fingerprint
                        .as_deref()
                        .is_some_and(|fp| fp.len() >= 8 && fp.to_lowercase().starts_with(&q_lower))
            })
        })
    }

    fn find_mut(&mut self, target: &str) -> Option<&mut PeerRecord> {
        let q = target.trim();
        let q_lower = q.to_lowercase();
        if let Some(idx) = self
            .peers
            .iter()
            .position(|p| p.alias.to_lowercase() == q_lower || p.ip == q)
        {
            return Some(&mut self.peers[idx]);
        }
        self.peers.iter_mut().find(|p| {
            p.fingerprint
                .as_deref()
                .is_some_and(|fp| fp.len() >= 8 && fp.to_lowercase().starts_with(&q_lower))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_ipv6_and_scoped_addrs() {
        assert_eq!(parse_peer_addr("192.168.0.41", 53317).unwrap(), ("192.168.0.41".into(), 53317));
        assert_eq!(parse_peer_addr("192.168.0.41:54000", 53317).unwrap(), ("192.168.0.41".into(), 54000));
        assert_eq!(parse_peer_addr("[::1]:54001", 53317).unwrap(), ("::1".into(), 54001));
        assert_eq!(parse_peer_addr("::1", 53317).unwrap(), ("::1".into(), 53317));
        assert_eq!(
            parse_peer_addr("[fe80::1%wlp194s0]:53317", 53317).unwrap(),
            ("fe80::1%wlp194s0".into(), 53317)
        );
    }

    #[test]
    fn persists_pins_and_resolves() {
        let dir = std::env::temp_dir().join(format!("sff-peers-{}", uuid::Uuid::new_v4()));
        let mut store = PeerStore::load(&dir).unwrap();
        let rec = store
            .pin("192.168.0.50:53317", 53317, Some("Phone".into()), ProtocolType::Https, Some("aabbccdd1122".into()))
            .unwrap();
        assert!(rec.pinned);
        store.save().unwrap();

        let reloaded = PeerStore::load(&dir).unwrap();
        assert_eq!(reloaded.resolve("phone").unwrap().ip, "192.168.0.50");
        assert_eq!(reloaded.resolve("aabbccdd").unwrap().alias, "Phone");
        let _ = fs::remove_dir_all(&dir);
    }
}
