use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsSnapshot {
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub instant_bps: f64,
    pub average_bps: f64,
    pub eta_seconds: Option<f64>,
    pub interface: Option<String>,
}

impl StatsSnapshot {
    pub fn progress_fraction(&self) -> f64 {
        if self.bytes_total == 0 {
            1.0
        } else {
            (self.bytes_done as f64 / self.bytes_total as f64).clamp(0.0, 1.0)
        }
    }

    /// Human-readable one-line telemetry readout using decimal MB/s and ETA.
    pub fn summary_line(&self) -> String {
        let pct = self.progress_fraction() * 100.0;
        let done = format_bytes_mb(self.bytes_done);
        let total = format_bytes_mb(self.bytes_total);
        let cur = format_speed_mbps(self.instant_bps);
        let avg = format_speed_mbps(self.average_bps);
        let eta = format_eta(self.eta_seconds);
        let iface = self
            .interface
            .as_deref()
            .map(|i| format!(" · {i}"))
            .unwrap_or_default();
        format!("{pct:5.1}% · {done}/{total} · {cur} (avg {avg}) · ETA {eta}{iface}")
    }
}

pub fn format_bytes_mb(bytes: u64) -> String {
    if bytes >= 1_000_000_000 {
        format!("{:.2} GB", bytes as f64 / 1_000_000_000.0)
    } else if bytes >= 1_000_000 {
        format!("{:.1} MB", bytes as f64 / 1_000_000.0)
    } else if bytes >= 1_000 {
        format!("{:.1} KB", bytes as f64 / 1_000.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_speed_mbps(bps: f64) -> String {
    if bps >= 1_000_000.0 {
        format!("{:.2} MB/s", bps / 1_000_000.0)
    } else if bps >= 1_000.0 {
        format!("{:.1} KB/s", bps / 1_000.0)
    } else {
        format!("{:.0} B/s", bps)
    }
}

pub fn format_eta(seconds: Option<f64>) -> String {
    let Some(s) = seconds else {
        return "--".to_string();
    };
    let secs = s.max(0.0).round() as u64;
    if secs >= 3600 {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

/// Rolling throughput & ETA calculator for honest live transfer telemetry.
pub struct TransferStats {
    started_at: Instant,
    base_offset: u64,
    bytes_total: u64,
    bytes_done: u64,
    interface: Option<String>,
    window: VecDeque<(Instant, u64)>,
    window_span: Duration,
}

impl TransferStats {
    pub fn new(bytes_total: u64, interface: Option<String>) -> Self {
        let now = Instant::now();
        let mut window = VecDeque::new();
        window.push_back((now, 0));
        Self {
            started_at: now,
            base_offset: 0,
            bytes_total,
            bytes_done: 0,
            interface,
            window,
            window_span: Duration::from_secs(2),
        }
    }

    /// Seed the initial offset when resuming so speed only measures newly transferred bytes.
    pub fn record_initial(&mut self, offset: u64) {
        let now = Instant::now();
        self.started_at = now;
        self.base_offset = offset;
        self.bytes_done = offset;
        self.window.clear();
        self.window.push_back((now, offset));
    }

    pub fn record(&mut self, bytes_done: u64) {
        self.record_at(bytes_done, Instant::now());
    }

    fn record_at(&mut self, bytes_done: u64, now: Instant) {
        self.bytes_done = bytes_done;
        self.window.push_back((now, bytes_done));
        while self.window.len() > 2 {
            if let Some(&(t, _)) = self.window.front()
                && now.duration_since(t) > self.window_span
            {
                self.window.pop_front();
            } else {
                break;
            }
        }
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        self.snapshot_at(Instant::now())
    }

    fn snapshot_at(&self, now: Instant) -> StatsSnapshot {
        let elapsed = now.duration_since(self.started_at).as_secs_f64();
        let transferred_this_run = self.bytes_done.saturating_sub(self.base_offset);
        let average_bps = if elapsed > 0.0 {
            transferred_this_run as f64 / elapsed
        } else {
            0.0
        };

        let instant_bps = match (self.window.front(), self.window.back()) {
            (Some(&(t0, b0)), Some(&(t1, b1))) => {
                let dt = t1.duration_since(t0).as_secs_f64();
                if dt > 0.0 {
                    (b1.saturating_sub(b0)) as f64 / dt
                } else {
                    0.0
                }
            }
            _ => 0.0,
        };

        let rate = if instant_bps > 0.0 {
            instant_bps
        } else {
            average_bps
        };
        let remaining = self.bytes_total.saturating_sub(self.bytes_done);
        let eta_seconds = if rate > 0.0 {
            Some(remaining as f64 / rate)
        } else {
            None
        };

        StatsSnapshot {
            bytes_done: self.bytes_done,
            bytes_total: self.bytes_total,
            instant_bps,
            average_bps,
            eta_seconds,
            interface: self.interface.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_speed_and_eta() {
        let mut stats = TransferStats::new(1000, Some("wlp194s0".into()));
        let t0 = stats.started_at;
        stats.record_at(500, t0 + Duration::from_secs(1));
        let snap = stats.snapshot_at(t0 + Duration::from_secs(1));
        assert!((snap.average_bps - 500.0).abs() < 1e-6);
        assert!((snap.instant_bps - 500.0).abs() < 1e-6);
        assert!((snap.eta_seconds.unwrap() - 1.0).abs() < 1e-6);
        assert!(snap.summary_line().contains("wlp194s0"));
    }

    #[test]
    fn formats_mbps_and_eta_cleanly() {
        assert_eq!(format_speed_mbps(84_200_000.0), "84.20 MB/s");
        assert_eq!(format_bytes_mb(5_500_000), "5.5 MB");
        assert_eq!(format_eta(Some(65.0)), "1m 05s");
        assert_eq!(format_eta(Some(3661.0)), "1h 01m");
        assert_eq!(format_eta(None), "--");
    }
}
