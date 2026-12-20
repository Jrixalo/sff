use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransferDirection {
    Sent,
    Received,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: String,
    pub direction: TransferDirection,
    pub peer_alias: String,
    pub file_name: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub average_bps: f64,
    pub blake3_hex: Option<String>,
    pub timestamp_unix: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct HistoryStore {
    #[serde(skip)]
    path: Option<PathBuf>,
    pub entries: Vec<HistoryEntry>,
}

const MAX_ENTRIES: usize = 500;

impl HistoryStore {
    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = data_dir.join("history.json");
        if !path.exists() {
            return Ok(Self {
                path: Some(path),
                entries: Vec::new(),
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

    pub fn push(&mut self, entry: HistoryEntry) {
        self.entries.insert(0, entry);
        if self.entries.len() > MAX_ENTRIES {
            self.entries.truncate(MAX_ENTRIES);
        }
    }

    pub fn search(&self, query: &str) -> Vec<&HistoryEntry> {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return self.entries.iter().collect();
        }
        self.entries
            .iter()
            .filter(|e| {
                e.file_name.to_lowercase().contains(&q)
                    || e.peer_alias.to_lowercase().contains(&q)
                    || e.blake3_hex
                        .as_deref()
                        .is_some_and(|h| h.to_lowercase().contains(&q))
            })
            .collect()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_searches_and_clears_history() {
        let dir = std::env::temp_dir().join(format!("sff-hist-{}", uuid::Uuid::new_v4()));
        let mut store = HistoryStore::load(&dir).unwrap();
        store.push(HistoryEntry {
            id: "1".into(),
            direction: TransferDirection::Received,
            peer_alias: "Phone".into(),
            file_name: "photo.jpg".into(),
            path: dir.join("photo.jpg"),
            bytes: 1_250_000,
            average_bps: 42_000_000.0,
            blake3_hex: Some("deadbeef12345678".into()),
            timestamp_unix: 100,
        });
        store.push(HistoryEntry {
            id: "2".into(),
            direction: TransferDirection::Sent,
            peer_alias: "Laptop".into(),
            file_name: "notes.md".into(),
            path: dir.join("notes.md"),
            bytes: 4096,
            average_bps: 2_000_000.0,
            blake3_hex: None,
            timestamp_unix: 101,
        });
        store.save().unwrap();

        let mut reloaded = HistoryStore::load(&dir).unwrap();
        assert_eq!(reloaded.entries.len(), 2);
        assert_eq!(reloaded.search("phone").len(), 1);
        assert_eq!(reloaded.search("deadbeef").len(), 1);
        assert_eq!(reloaded.search("notes").len(), 1);
        assert_eq!(reloaded.search("").len(), 2);
        reloaded.clear();
        assert!(reloaded.entries.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
