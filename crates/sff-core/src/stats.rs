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

/// Rolling throughput & ETA calculator for honest live transfer telemetry.
pub struct TransferStats {
    started_at: Instant,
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
            bytes_total,
            bytes_done: 0,
            interface,
            window,
            window_span: Duration::from_secs(2),
        }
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
        let average_bps = if elapsed > 0.0 {
            self.bytes_done as f64 / elapsed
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
    }
}
