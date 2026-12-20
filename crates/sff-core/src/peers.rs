use crate::integrity::{write_atomic_bytes_async, write_atomic_bytes_sync};
use anyhow::{Context, Result};
use localsend::model::discovery::ProtocolType;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::Ipv6Addr;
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
    #[serde(default)]
    pub trusted: bool,
    #[serde(default)]
    pub auto_accept: bool,
    #[serde(default)]
    pub save_dir: Option<PathBuf>,
    pub last_seen_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
        if host.trim().is_empty() {
            anyhow::bail!("empty host in bracketed peer address");
        }
        if tail.is_empty() {
            return Ok((host.to_string(), default_port));
        }
        let port_str = tail
            .strip_prefix(':')
            .context("expected ':port' after ']'")?;
        let port = port_str.parse::<u16>().context("invalid port number")?;
        return Ok((host.to_string(), port));
    }

    if trimmed.matches(':').count() > 1 {
        return Ok((trimmed.to_string(), default_port));
    }

    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.trim().is_empty() {
            anyhow::bail!("empty host in peer address '{trimmed}'");
        }
        let port = port_str.parse::<u16>().context("invalid port number")?;
        return Ok((host.to_string(), port));
    }

    Ok((trimmed.to_string(), default_port))
}

/// Resolve an IPv6 link-local interface-name scope (`fe80::1%wlp194s0`) to a numeric
/// interface index (`fe80::1%3`) compatible with LocalSend's `TargetUrl` scoped host encoder.
pub fn resolve_scoped_ipv6_host(host: &str) -> Result<String> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    let Some((addr_part, zone)) = trimmed.split_once('%') else {
        return Ok(trimmed.to_string());
    };
    if addr_part.parse::<Ipv6Addr>().is_err() {
        return Ok(trimmed.to_string());
    }
    if zone.parse::<u32>().is_ok() {
        return Ok(trimmed.to_string());
    }
    if zone.is_empty() || zone.contains('/') || zone.contains('\0') || zone.contains("..") {
        anyhow::bail!("invalid IPv6 scope interface name '{zone}'");
    }

    // Prefer Linux sysfs `ifindex` (no unsafe FFI required), falling back to `if_addrs`.
    let sysfs_path = format!("/sys/class/net/{zone}/ifindex");
    if let Ok(raw) = fs::read_to_string(&sysfs_path)
        && let Ok(idx) = raw.trim().parse::<u32>()
        && idx > 0
    {
        return Ok(format!("{addr_part}%{idx}"));
    }

    if let Ok(addrs) = if_addrs::get_if_addrs()
        && let Some(iface) = addrs.into_iter().find(|i| i.name == zone)
        && let Some(idx) = iface.index
        && idx > 0
    {
        return Ok(format!("{addr_part}%{idx}"));
    }

    anyhow::bail!("could not resolve IPv6 scope interface '{zone}' to a numeric index")
}

/// Validate that a peer fingerprint consists of at least 8 ASCII hex digits.
pub fn is_valid_hex_fingerprint(fp: &str) -> bool {
    let trimmed = fp.trim();
    trimmed.len() >= 8 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

impl PeerStore {
    /// Create an empty store bound to `data_dir/peers.json` so future saves still persist.
    pub fn empty_at(data_dir: &Path) -> Self {
        Self {
            path: Some(data_dir.join("peers.json")),
            peers: Vec::new(),
        }
    }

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
        let json = serde_json::to_vec_pretty(self)?;
        write_atomic_bytes_sync(path, &json)
            .with_context(|| format!("failed to save {}", path.display()))?;
        Ok(())
    }

    /// Snapshot the serialized store so async callers can persist via `spawn_blocking`
    /// after releasing the async `Mutex`.
    pub fn snapshot_for_save(&self) -> Result<Option<(PathBuf, Vec<u8>)>> {
        let Some(path) = &self.path else {
            return Ok(None);
        };
        let json = serde_json::to_vec_pretty(self)?;
        Ok(Some((path.clone(), json)))
    }

    /// Persist a snapshot produced by [`Self::snapshot_for_save`] without blocking Tokio workers.
    pub async fn persist_snapshot(snapshot: Option<(PathBuf, Vec<u8>)>) -> Result<()> {
        if let Some((path, data)) = snapshot {
            write_atomic_bytes_async(path.clone(), data)
                .await
                .with_context(|| format!("failed to save {}", path.display()))?;
        }
        Ok(())
    }

    /// Insert or refresh a peer, preserving `pinned`, `trusted`, `auto_accept`, and `save_dir`.
    /// Never downgrades an existing `Https` peer to `Http`.
    pub fn upsert(&mut self, record: PeerRecord) {
        self.upsert_with_verification(record, true);
    }

    /// Insert or refresh a peer from an unverified source (plain HTTP, multicast announcement,
    /// or one-off HTTP fallback). Refuses to overwrite routing/protocol/identity of an existing
    /// trusted peer and never downgrades `Https` to `Http`.
    pub fn upsert_unverified(&mut self, record: PeerRecord) {
        self.upsert_with_verification(record, false);
    }

    /// Insert or refresh a peer with explicit mTLS verification provenance.
    pub fn upsert_with_verification(&mut self, mut record: PeerRecord, verified: bool) {
        let matched_idx = self
            .peers
            .iter()
            .position(|p| match (&p.fingerprint, &record.fingerprint) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => p.ip == record.ip && p.port == record.port,
            })
            .or_else(|| {
                if !verified {
                    // Prevent unverified records with a different/spoofed fingerprint from
                    // spawning duplicate peer rows at the same (ip, port).
                    self.peers
                        .iter()
                        .position(|p| p.ip == record.ip && p.port == record.port)
                } else {
                    None
                }
            });

        if let Some(idx) = matched_idx {
            let existing = &mut self.peers[idx];
            if !verified {
                if existing.trusted || existing.pinned {
                    // Never allow unverified plain-HTTP or multicast packets to hijack or
                    // mutate a trusted/pinned peer's IP, port, protocol, alias, or fingerprint.
                    return;
                }
                if let (Some(existing_fp), Some(incoming_fp)) =
                    (&existing.fingerprint, &record.fingerprint)
                    && !existing_fp.eq_ignore_ascii_case(incoming_fp)
                {
                    // Ignore conflicting unverified fingerprint claims on the same endpoint.
                    return;
                }
            }
            if existing.protocol == ProtocolType::Https && record.protocol == ProtocolType::Http {
                // Never silently downgrade a stored HTTPS peer to plaintext HTTP.
                record.protocol = ProtocolType::Https;
            }
            if record.alias == record.ip && existing.alias != existing.ip {
                // Preserve a user-assigned or previously known friendly alias across IP changes
                // when an update only supplies the raw IP string as the alias.
                record.alias = existing.alias.clone();
            }
            record.pinned = record.pinned || existing.pinned;
            record.trusted = record.trusted || existing.trusted;
            record.auto_accept = record.auto_accept || existing.auto_accept;
            if record.save_dir.is_none() {
                record.save_dir = existing.save_dir.clone();
            }
            if record.fingerprint.is_none() {
                record.fingerprint = existing.fingerprint.clone();
            }
            if record.device_model.is_none() {
                record.device_model = existing.device_model.clone();
            }
            *existing = record;
        } else {
            if !verified {
                let alias_conflict = self.peers.iter().any(|p| {
                    (p.trusted || p.pinned) && p.alias.eq_ignore_ascii_case(&record.alias)
                });
                if alias_conflict {
                    // Refuse to insert an unverified shadow peer impersonating a trusted/pinned alias.
                    return;
                }
            }
            self.peers.push(record);
        }
        self.peers.sort_by(|a, b| {
            b.trusted
                .cmp(&a.trusted)
                .then(b.pinned.cmp(&a.pinned))
                .then(b.last_seen_unix.cmp(&a.last_seen_unix))
        });
    }

    /// Pin an existing peer by target match, or create a new pinned manual IP entry.
    pub fn pin(
        &mut self,
        target: &str,
        default_port: u16,
        alias: Option<String>,
        protocol: ProtocolType,
        fingerprint: Option<String>,
    ) -> Result<PeerRecord> {
        self.pin_with_overrides(target, None, default_port, alias, Some(protocol), fingerprint)
    }

    /// Pin an existing peer (applying any explicit port/protocol/alias/fingerprint overrides)
    /// or create a new pinned manual IP entry.
    pub fn pin_with_overrides(
        &mut self,
        target: &str,
        explicit_port: Option<u16>,
        default_port: u16,
        alias: Option<String>,
        explicit_protocol: Option<ProtocolType>,
        fingerprint: Option<String>,
    ) -> Result<PeerRecord> {
        let validated_fp = match fingerprint {
            Some(fp) => {
                let trimmed = fp.trim();
                if !is_valid_hex_fingerprint(trimmed) {
                    anyhow::bail!(
                        "invalid SHA-256 fingerprint '{trimmed}': must be at least 8 ASCII hex digits"
                    );
                }
                Some(trimmed.to_ascii_uppercase())
            }
            None => None,
        };

        // Check if `target` itself specifies an explicit host:port when matching an existing peer.
        let parsed_target = parse_peer_addr(target, default_port).ok();
        let target_lookup = parsed_target
            .as_ref()
            .map(|(ip, _)| ip.as_str())
            .unwrap_or(target);

        let existing_idx = self
            .find_idx(target)
            .or_else(|| self.find_idx(target_lookup));
        if let Some(idx) = existing_idx {
            let existing = &mut self.peers[idx];
            existing.pinned = true;
            if let Some(alias) = alias {
                existing.alias = alias;
            }
            if let Some(port) = explicit_port {
                existing.port = port;
            } else if let Some((_, parsed_port)) = &parsed_target
                && target.trim() != existing.ip
                && *parsed_port != default_port
            {
                existing.port = *parsed_port;
            }
            if let Some(proto) = explicit_protocol {
                existing.protocol = proto;
            }
            if let Some(fp) = validated_fp {
                existing.fingerprint = Some(fp);
            }
            existing.last_seen_unix = now_unix();
            return Ok(existing.clone());
        }

        let fallback_port = explicit_port.unwrap_or(default_port);
        let (ip, port) = parse_peer_addr(target, fallback_port)?;
        let final_port = explicit_port.unwrap_or(port);
        let rec = PeerRecord {
            alias: alias.unwrap_or_else(|| ip.clone()),
            fingerprint: validated_fp,
            ip,
            port: final_port,
            protocol: explicit_protocol.unwrap_or(ProtocolType::Https),
            device_model: None,
            pinned: true,
            trusted: false,
            auto_accept: false,
            save_dir: None,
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

    /// Mark an existing peer as trusted (pairing it via verified SHA-256 fingerprint),
    /// optionally enabling auto-accept and assigning a dedicated save folder.
    pub fn set_trust(
        &mut self,
        target: &str,
        auto_accept: bool,
        save_dir: Option<PathBuf>,
    ) -> Result<PeerRecord> {
        let Some(existing) = self.find_mut(target) else {
            anyhow::bail!("peer '{target}' not found — discover or pin it first");
        };
        if !existing
            .fingerprint
            .as_deref()
            .is_some_and(is_valid_hex_fingerprint)
        {
            anyhow::bail!(
                "peer '{}' has no valid SHA-256 hex fingerprint (>= 8 hex digits); refusing to trust an unverified peer",
                existing.alias
            );
        }
        existing.trusted = true;
        existing.auto_accept = auto_accept;
        if let Some(dir) = save_dir {
            existing.save_dir = Some(dir);
        }
        existing.last_seen_unix = now_unix();
        Ok(existing.clone())
    }

    pub fn untrust(&mut self, target: &str) -> bool {
        if let Some(existing) = self.find_mut(target) {
            existing.trusted = false;
            existing.auto_accept = false;
            true
        } else {
            false
        }
    }

    /// Return whether an incoming transfer from `verified_fingerprint` should auto-accept.
    /// Never matches when `verified_fingerprint` is `None` (anonymous/unverified sender).
    pub fn should_auto_accept(
        &self,
        verified_fingerprint: Option<&str>,
        global_auto_accept: bool,
    ) -> bool {
        if global_auto_accept {
            return true;
        }
        let Some(fp) = verified_fingerprint else {
            return false;
        };
        self.peers.iter().any(|p| {
            p.trusted
                && p.auto_accept
                && p.fingerprint
                    .as_deref()
                    .is_some_and(|known| known.eq_ignore_ascii_case(fp))
        })
    }

    /// Resolve the destination directory for a verified sender (per-device override or default).
    pub fn save_dir_for(&self, verified_fingerprint: Option<&str>, default_dir: &Path) -> PathBuf {
        if let Some(fp) = verified_fingerprint
            && let Some(peer) = self.peers.iter().find(|p| {
                p.trusted
                    && p.save_dir.is_some()
                    && p.fingerprint
                        .as_deref()
                        .is_some_and(|known| known.eq_ignore_ascii_case(fp))
            })
            && let Some(dir) = &peer.save_dir
        {
            return dir.clone();
        }
        default_dir.to_path_buf()
    }

    /// Resolve a peer by exact alias (case-insensitive), exact IP, or an unambiguous
    /// fingerprint prefix of at least 8 characters. Empty or ambiguous queries return `None`.
    pub fn resolve(&self, target: &str) -> Option<&PeerRecord> {
        let q = target.trim();
        if q.is_empty() {
            return None;
        }
        let q_lower = q.to_lowercase();
        if let Some(peer) = self.peers.iter().find(|p| p.alias.to_lowercase() == q_lower) {
            return Some(peer);
        }
        if let Some(peer) = self.peers.iter().find(|p| p.ip == q) {
            return Some(peer);
        }
        if q_lower.len() < 8 {
            return None;
        }
        let mut matches = self.peers.iter().filter(|p| {
            p.fingerprint
                .as_deref()
                .is_some_and(|fp| fp.to_lowercase().starts_with(&q_lower))
        });
        let first = matches.next()?;
        if matches.next().is_some() {
            // Ambiguous fingerprint prefix: refuse to guess an unintended peer.
            return None;
        }
        Some(first)
    }

    fn find_idx(&self, target: &str) -> Option<usize> {
        let q = target.trim();
        if q.is_empty() {
            return None;
        }
        let q_lower = q.to_lowercase();
        if let Some(idx) = self
            .peers
            .iter()
            .position(|p| p.alias.to_lowercase() == q_lower || p.ip == q)
        {
            return Some(idx);
        }
        if q_lower.len() < 8 {
            return None;
        }
        let matching_indices: Vec<usize> = self
            .peers
            .iter()
            .enumerate()
            .filter_map(|(idx, p)| {
                p.fingerprint
                    .as_deref()
                    .is_some_and(|fp| fp.to_lowercase().starts_with(&q_lower))
                    .then_some(idx)
            })
            .collect();
        if matching_indices.len() == 1 {
            Some(matching_indices[0])
        } else {
            None
        }
    }

    fn find_mut(&mut self, target: &str) -> Option<&mut PeerRecord> {
        let idx = self.find_idx(target)?;
        Some(&mut self.peers[idx])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_ipv6_and_scoped_addrs() {
        assert_eq!(
            parse_peer_addr("192.168.0.41", 53317).unwrap(),
            ("192.168.0.41".into(), 53317)
        );
        assert_eq!(
            parse_peer_addr("192.168.0.41:54000", 53317).unwrap(),
            ("192.168.0.41".into(), 54000)
        );
        assert_eq!(
            parse_peer_addr("[::1]:54001", 53317).unwrap(),
            ("::1".into(), 54001)
        );
        assert_eq!(
            parse_peer_addr("::1", 53317).unwrap(),
            ("::1".into(), 53317)
        );
        assert_eq!(
            parse_peer_addr("[fe80::1%wlp194s0]:53317", 53317).unwrap(),
            ("fe80::1%wlp194s0".into(), 53317)
        );
    }

    #[test]
    fn persists_pins_trust_auto_accept_and_save_dir() {
        let dir = std::env::temp_dir().join(format!("sff-peers-{}", uuid::Uuid::new_v4()));
        let mut store = PeerStore::load(&dir).unwrap();
        let rec = store
            .pin(
                "192.168.0.50:53317",
                53317,
                Some("Phone".into()),
                ProtocolType::Https,
                Some("aabbccdd1122".into()),
            )
            .unwrap();
        assert!(rec.pinned);

        let phone_dir = dir.join("from-phone");
        store
            .set_trust("phone", true, Some(phone_dir.clone()))
            .unwrap();
        store.save().unwrap();

        let reloaded = PeerStore::load(&dir).unwrap();
        assert_eq!(reloaded.resolve("phone").unwrap().ip, "192.168.0.50");
        assert!(reloaded.should_auto_accept(Some("AABBCCDD1122"), false));
        assert!(!reloaded.should_auto_accept(Some("FFFFFFFF"), false));
        assert!(!reloaded.should_auto_accept(None, false));
        assert_eq!(
            reloaded.save_dir_for(Some("AABBCCDD1122"), Path::new("/tmp/default")),
            phone_dir
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unverified_updates_cannot_hijack_trusted_peers_or_downgrade_https() {
        let mut store = PeerStore::default();
        store
            .pin(
                "192.168.0.50:53317",
                53317,
                Some("TrustedPhone".into()),
                ProtocolType::Https,
                Some("AABBCCDD11223344".into()),
            )
            .unwrap();
        store.set_trust("TrustedPhone", true, None).unwrap();

        // Spoofed unverified plain-HTTP update claiming the trusted fingerprint must be ignored.
        store.upsert_unverified(PeerRecord {
            alias: "Attacker".into(),
            fingerprint: Some("AABBCCDD11223344".into()),
            ip: "192.168.0.99".into(),
            port: 55555,
            protocol: ProtocolType::Http,
            device_model: None,
            pinned: false,
            trusted: false,
            auto_accept: false,
            save_dir: None,
            last_seen_unix: now_unix(),
        });

        let trusted = store.resolve("TrustedPhone").unwrap();
        assert_eq!(trusted.ip, "192.168.0.50");
        assert_eq!(trusted.port, 53317);
        assert_eq!(trusted.protocol, ProtocolType::Https);
        assert!(trusted.trusted);

        // Even for a non-trusted HTTPS peer, an HTTP update must not downgrade protocol to Http.
        store.upsert(PeerRecord {
            alias: "Laptop".into(),
            fingerprint: Some("1122334455667788".into()),
            ip: "192.168.0.60".into(),
            port: 53317,
            protocol: ProtocolType::Https,
            device_model: None,
            pinned: false,
            trusted: false,
            auto_accept: false,
            save_dir: None,
            last_seen_unix: now_unix(),
        });
        store.upsert_unverified(PeerRecord {
            alias: "Laptop".into(),
            fingerprint: Some("1122334455667788".into()),
            ip: "192.168.0.60".into(),
            port: 53317,
            protocol: ProtocolType::Http,
            device_model: None,
            pinned: false,
            trusted: false,
            auto_accept: false,
            save_dir: None,
            last_seen_unix: now_unix(),
        });
        assert_eq!(
            store.resolve("Laptop").unwrap().protocol,
            ProtocolType::Https
        );
    }

    #[test]
    fn unverified_records_cannot_spawn_duplicate_endpoints_or_shadow_trusted_aliases() {
        let mut store = PeerStore::default();
        store
            .pin(
                "192.168.0.50:53317",
                53317,
                Some("TrustedPhone".into()),
                ProtocolType::Https,
                Some("AABBCCDD11223344".into()),
            )
            .unwrap();
        store.set_trust("TrustedPhone", true, None).unwrap();

        // 1. Unverified record on the same (ip, port) with a DIFFERENT fingerprint must not
        //    spawn a duplicate peer record or overwrite the trusted peer.
        store.upsert_unverified(PeerRecord {
            alias: "RogueSameIp".into(),
            fingerprint: Some("DEADBEEF00001111".into()),
            ip: "192.168.0.50".into(),
            port: 53317,
            protocol: ProtocolType::Http,
            device_model: None,
            pinned: false,
            trusted: false,
            auto_accept: false,
            save_dir: None,
            last_seen_unix: now_unix(),
        });
        assert_eq!(store.peers.len(), 1);
        assert_eq!(store.peers[0].alias, "TrustedPhone");
        assert_eq!(
            store.peers[0].fingerprint.as_deref(),
            Some("AABBCCDD11223344")
        );

        // 2. Unverified record on a DIFFERENT IP cloning a trusted peer's alias must be refused.
        store.upsert_unverified(PeerRecord {
            alias: "trustedphone".into(),
            fingerprint: Some("9999888877776666".into()),
            ip: "192.168.0.99".into(),
            port: 53317,
            protocol: ProtocolType::Http,
            device_model: None,
            pinned: false,
            trusted: false,
            auto_accept: false,
            save_dir: None,
            last_seen_unix: now_unix(),
        });
        assert_eq!(store.peers.len(), 1);
        assert_eq!(store.resolve("TrustedPhone").unwrap().ip, "192.168.0.50");

        // 3. Unverified record with conflicting fingerprint on an existing untrusted endpoint
        //    must not spawn a duplicate or overwrite its stored fingerprint.
        store.upsert(PeerRecord {
            alias: "Workstation".into(),
            fingerprint: Some("1111222233334444".into()),
            ip: "192.168.0.61".into(),
            port: 53317,
            protocol: ProtocolType::Https,
            device_model: None,
            pinned: false,
            trusted: false,
            auto_accept: false,
            save_dir: None,
            last_seen_unix: now_unix(),
        });
        store.upsert_unverified(PeerRecord {
            alias: "Workstation".into(),
            fingerprint: Some("5555666677778888".into()),
            ip: "192.168.0.61".into(),
            port: 53317,
            protocol: ProtocolType::Http,
            device_model: None,
            pinned: false,
            trusted: false,
            auto_accept: false,
            save_dir: None,
            last_seen_unix: now_unix(),
        });
        assert_eq!(store.peers.len(), 2);
        assert_eq!(
            store.resolve("Workstation").unwrap().fingerprint.as_deref(),
            Some("1111222233334444")
        );
    }

    #[test]
    fn issue_13_rejects_empty_short_ambiguous_queries_and_empty_hosts() {
        assert!(parse_peer_addr("", 53317).is_err());
        assert!(parse_peer_addr(":53317", 53317).is_err());
        assert!(parse_peer_addr("[]:53317", 53317).is_err());

        let mut store = PeerStore::default();
        store.upsert(PeerRecord {
            alias: "Alpha".into(),
            fingerprint: Some("AABBCCDD11111111".into()),
            ip: "192.168.0.10".into(),
            port: 53317,
            protocol: ProtocolType::Https,
            device_model: None,
            pinned: false,
            trusted: false,
            auto_accept: false,
            save_dir: None,
            last_seen_unix: now_unix(),
        });
        store.upsert(PeerRecord {
            alias: "Beta".into(),
            fingerprint: Some("AABBCCDD22222222".into()),
            ip: "192.168.0.11".into(),
            port: 53317,
            protocol: ProtocolType::Https,
            device_model: None,
            pinned: false,
            trusted: false,
            auto_accept: false,
            save_dir: None,
            last_seen_unix: now_unix(),
        });

        // Empty or <8 char prefix must not match.
        assert!(store.resolve("").is_none());
        assert!(store.resolve("   ").is_none());
        assert!(store.resolve("a").is_none());
        assert!(store.resolve("AABBCCD").is_none());
        assert!(!store.unpin(""));
        assert!(!store.untrust("a"));

        // Ambiguous 8-char prefix matching two peers must return None.
        assert!(store.resolve("AABBCCDD").is_none());
        assert!(!store.unpin("AABBCCDD"));

        // Unambiguous 9+ char prefix resolves cleanly.
        assert_eq!(store.resolve("AABBCCDD1").unwrap().alias, "Alpha");
        assert_eq!(store.resolve("AABBCCDD2").unwrap().alias, "Beta");
    }

    #[test]
    fn resolves_loopback_scoped_ipv6_interface_name_to_numeric_index() {
        assert_eq!(resolve_scoped_ipv6_host("192.168.0.1").unwrap(), "192.168.0.1");
        assert_eq!(resolve_scoped_ipv6_host("fe80::1%3").unwrap(), "fe80::1%3");
        let resolved = resolve_scoped_ipv6_host("fe80::1%lo").unwrap();
        let (addr, idx) = resolved.split_once('%').unwrap();
        assert_eq!(addr, "fe80::1");
        assert!(idx.parse::<u32>().unwrap() > 0);
        assert!(resolve_scoped_ipv6_host("fe80::1%../etc").is_err());
    }

    #[test]
    fn phase3_validates_hex_fingerprints_updates_pinned_overrides_and_preserves_alias() {
        let mut store = PeerStore::default();

        // #12: non-ASCII / short / non-hex fingerprints must be rejected.
        assert!(
            store
                .pin(
                    "192.168.0.50",
                    53317,
                    Some("BadFp".into()),
                    ProtocolType::Https,
                    Some("éééééééé".into()),
                )
                .is_err()
        );
        assert!(
            store
                .pin(
                    "192.168.0.50",
                    53317,
                    Some("ShortFp".into()),
                    ProtocolType::Https,
                    Some("aabb".into()),
                )
                .is_err()
        );

        // #28: set_trust rejects empty or short fingerprints.
        store.upsert(PeerRecord {
            alias: "ShortPeer".into(),
            fingerprint: Some("1234".into()),
            ip: "192.168.0.51".into(),
            port: 53317,
            protocol: ProtocolType::Https,
            device_model: None,
            pinned: false,
            trusted: false,
            auto_accept: false,
            save_dir: None,
            last_seen_unix: now_unix(),
        });
        assert!(store.set_trust("ShortPeer", true, None).is_err());

        // #28: pin_with_overrides updates port and protocol on existing peer.
        store
            .pin_with_overrides(
                "192.168.0.60",
                None,
                53317,
                Some("Workstation".into()),
                Some(ProtocolType::Https),
                Some("0123456789ABCDEF".into()),
            )
            .unwrap();
        let updated = store
            .pin_with_overrides(
                "Workstation",
                Some(54444),
                53317,
                None,
                Some(ProtocolType::Http),
                None,
            )
            .unwrap();
        assert_eq!(updated.port, 54444);
        assert_eq!(updated.protocol, ProtocolType::Http);

        // #28: IP change update with raw IP alias preserves custom alias "Workstation".
        store.upsert_with_verification(
            PeerRecord {
                alias: "192.168.0.99".into(),
                fingerprint: Some("0123456789ABCDEF".into()),
                ip: "192.168.0.99".into(),
                port: 54444,
                protocol: ProtocolType::Https,
                device_model: None,
                pinned: false,
                trusted: false,
                auto_accept: false,
                save_dir: None,
                last_seen_unix: now_unix(),
            },
            true,
        );
        let kept = store.resolve("0123456789ABCDEF").unwrap();
        assert_eq!(kept.alias, "Workstation");
        assert_eq!(kept.ip, "192.168.0.99");
    }
}
