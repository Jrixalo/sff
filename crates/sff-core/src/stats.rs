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

/// Transfer engine identifier for structured telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferEngineKind {
    ProtocolV2,
    ResumeSidecar,
    ParallelFast,
    DirectoryResumable,
}

/// High-level transfer lifecycle phase exposed to CLI and future GUI views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferPhase {
    Scanning,
    Negotiating,
    Transferring,
    Verifying,
    Retrying,
    Recovering,
    Completed,
    Cancelled,
    Failed,
}

/// Structured live telemetry snapshot covering throughput, ETA, progress,
/// adaptive concurrency, retries, and checkpoint recovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferTelemetry {
    pub transfer_id: Option<String>,
    pub engine: TransferEngineKind,
    pub phase: TransferPhase,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub bytes_resumed: u64,
    pub files_done: u64,
    pub files_skipped: u64,
    pub files_total_known: u64,
    pub directories_created: u64,
    pub current_file: Option<String>,
    pub instant_bps: f64,
    pub average_bps: f64,
    pub end_to_end_bps: f64,
    pub eta_seconds: Option<f64>,
    pub active_workers: usize,
    pub max_workers: usize,
    pub retries: u32,
    pub reconnects: u32,
    pub batches_sent: u64,
    pub recovered_from_checkpoint: bool,
    pub interface: Option<String>,
}

impl TransferTelemetry {
    pub fn progress_fraction(&self) -> f64 {
        if self.bytes_total == 0 {
            if matches!(self.phase, TransferPhase::Completed) {
                1.0
            } else {
                0.0
            }
        } else {
            (self.bytes_done as f64 / self.bytes_total as f64).clamp(0.0, 1.0)
        }
    }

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
        format!(
            "{pct:5.1}% · {done}/{total} · {cur} (avg {avg}) · {}w · retries:{} · ETA {eta}{iface}",
            self.active_workers, self.retries
        )
    }
}

/// Hard upper cap on adaptive worker streams to keep sockets and memory tightly bounded.
pub const MAX_ADAPTIVE_WORKERS_CAP: usize = 8;

/// Configuration for [`AdaptiveConcurrencyController`].
#[derive(Debug, Clone)]
pub struct AdaptiveConcurrencyConfig {
    pub min_workers: usize,
    pub max_workers: usize,
    pub initial_workers: usize,
    /// Soft memory budget for in-flight transfer buffers across all workers.
    pub max_inflight_bytes: u64,
    /// Minimum relative throughput improvement required to scale up (+8% default).
    pub min_gain_ratio: f64,
    /// Relative throughput drop triggering scale-down (-10% default).
    pub degrade_ratio: f64,
    /// Number of windows to hold steady after a pressure/degradation step-down.
    pub cooldown_windows: u32,
}

impl Default for AdaptiveConcurrencyConfig {
    fn default() -> Self {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        let max_workers = (cpus / 2).clamp(2, 4).min(MAX_ADAPTIVE_WORKERS_CAP);
        Self {
            min_workers: 1,
            max_workers,
            initial_workers: 2.min(max_workers),
            max_inflight_bytes: 32 * 1024 * 1024, // 32 MiB bounded in-flight budget
            min_gain_ratio: 1.08,
            degrade_ratio: 0.90,
            cooldown_windows: 2,
        }
    }
}

impl AdaptiveConcurrencyConfig {
    pub fn with_max_workers(max_workers: usize) -> Self {
        let clamped_max = max_workers.clamp(1, MAX_ADAPTIVE_WORKERS_CAP);
        Self {
            min_workers: 1,
            max_workers: clamped_max,
            initial_workers: 2.min(clamped_max),
            ..Self::default()
        }
    }
}

/// Bounded throughput- and pressure-driven adaptive concurrency controller.
///
/// Scales active worker count within `[min_workers, max_workers]` only when additional
/// parallelism measurably improves throughput and memory/error pressure is low; steps
/// down immediately on retries, connection errors, or throughput degradation.
#[derive(Debug, Clone)]
pub struct AdaptiveConcurrencyController {
    cfg: AdaptiveConcurrencyConfig,
    current_workers: usize,
    baseline_bps: Option<f64>,
    last_scaled_up: bool,
    cooldown_remaining: u32,
    pressure_events: u32,
}

impl AdaptiveConcurrencyController {
    pub fn new(cfg: AdaptiveConcurrencyConfig) -> Self {
        let min_w = cfg.min_workers.max(1);
        let max_w = cfg.max_workers.clamp(min_w, MAX_ADAPTIVE_WORKERS_CAP);
        let initial = cfg.initial_workers.clamp(min_w, max_w);
        Self {
            cfg: AdaptiveConcurrencyConfig {
                min_workers: min_w,
                max_workers: max_w,
                initial_workers: initial,
                ..cfg
            },
            current_workers: initial,
            baseline_bps: None,
            last_scaled_up: false,
            cooldown_remaining: 0,
            pressure_events: 0,
        }
    }

    pub fn current_workers(&self) -> usize {
        self.current_workers
    }

    pub fn max_workers(&self) -> usize {
        self.cfg.max_workers
    }

    pub fn pressure_events(&self) -> u32 {
        self.pressure_events
    }

    /// Record a completed throughput window and return the updated target worker count.
    pub fn record_window(
        &mut self,
        bytes_delta: u64,
        elapsed: Duration,
        inflight_bytes: u64,
    ) -> usize {
        let secs = elapsed.as_secs_f64();
        if secs <= 0.0 || bytes_delta == 0 {
            return self.current_workers;
        }
        let bps = bytes_delta as f64 / secs;

        // Memory pressure guard: step down if over budget, never scale up near budget.
        if inflight_bytes > self.cfg.max_inflight_bytes {
            if self.current_workers > self.cfg.min_workers {
                self.current_workers -= 1;
            }
            self.last_scaled_up = false;
            self.cooldown_remaining = self.cfg.cooldown_windows;
            self.baseline_bps = Some(bps);
            return self.current_workers;
        }

        if self.cooldown_remaining > 0 {
            self.cooldown_remaining -= 1;
            self.baseline_bps = Some(bps);
            self.last_scaled_up = false;
            return self.current_workers;
        }

        match self.baseline_bps {
            None => {
                self.baseline_bps = Some(bps);
                // Probe upward once if headroom exists and memory is well below cap.
                if self.current_workers < self.cfg.max_workers
                    && inflight_bytes.saturating_mul(2) <= self.cfg.max_inflight_bytes
                {
                    self.current_workers += 1;
                    self.last_scaled_up = true;
                }
            }
            Some(prev_bps) if prev_bps > 0.0 => {
                let ratio = bps / prev_bps;
                if self.last_scaled_up && ratio < self.cfg.degrade_ratio {
                    // Recent scale-up hurt throughput (contention/saturation): step back down.
                    if self.current_workers > self.cfg.min_workers {
                        self.current_workers -= 1;
                    }
                    self.last_scaled_up = false;
                    self.cooldown_remaining = self.cfg.cooldown_windows;
                    self.baseline_bps = Some(bps);
                } else if ratio >= self.cfg.min_gain_ratio
                    && self.current_workers < self.cfg.max_workers
                    && inflight_bytes.saturating_mul(2) <= self.cfg.max_inflight_bytes
                {
                    // Measurable gain: allow one more worker.
                    self.current_workers += 1;
                    self.last_scaled_up = true;
                    self.baseline_bps = Some(bps);
                } else {
                    // Throughput plateaued: hold steady at current sweet spot.
                    self.last_scaled_up = false;
                    self.baseline_bps = Some(prev_bps.max(bps));
                }
            }
            Some(_) => {
                self.baseline_bps = Some(bps);
            }
        }

        self.current_workers
    }

    /// Record a transient network error, timeout, or retry; immediately step down concurrency.
    pub fn record_pressure_event(&mut self) -> usize {
        self.pressure_events = self.pressure_events.saturating_add(1);
        if self.current_workers > self.cfg.min_workers {
            self.current_workers = (self.current_workers / 2).max(self.cfg.min_workers);
        }
        self.last_scaled_up = false;
        self.cooldown_remaining = self.cfg.cooldown_windows;
        self.baseline_bps = None;
        self.current_workers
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

    #[test]
    fn adaptive_concurrency_scales_up_backs_off_on_degradation_and_respects_bounds() {
        let mut ctrl = AdaptiveConcurrencyController::new(AdaptiveConcurrencyConfig {
            min_workers: 1,
            max_workers: 4,
            initial_workers: 2,
            max_inflight_bytes: 16 * 1024 * 1024,
            min_gain_ratio: 1.08,
            degrade_ratio: 0.90,
            cooldown_windows: 1,
        });
        assert_eq!(ctrl.current_workers(), 2);

        // Initial window probes upward 2 -> 3.
        assert_eq!(
            ctrl.record_window(100_000_000, Duration::from_secs(1), 2 * 1024 * 1024),
            3
        );
        // Throughput grows 100 -> 140 MB/s (+40%): scales up 3 -> 4 (capped at max_workers=4).
        assert_eq!(
            ctrl.record_window(140_000_000, Duration::from_secs(1), 4 * 1024 * 1024),
            4
        );
        // Contention degrades throughput 140 -> 110 MB/s (< 0.90): steps back down 4 -> 3.
        assert_eq!(
            ctrl.record_window(110_000_000, Duration::from_secs(1), 4 * 1024 * 1024),
            3
        );
        // Memory pressure over budget forces step-down 3 -> 2.
        assert_eq!(
            ctrl.record_window(120_000_000, Duration::from_secs(1), 20 * 1024 * 1024),
            2
        );
        // Transient network error halves concurrency 2 -> 1 (bounded by min_workers=1).
        assert_eq!(ctrl.record_pressure_event(), 1);
        assert_eq!(ctrl.record_pressure_event(), 1);
    }

    #[test]
    fn telemetry_summary_and_fraction_are_well_formed() {
        let t = TransferTelemetry {
            transfer_id: Some("dir-123".into()),
            engine: TransferEngineKind::DirectoryResumable,
            phase: TransferPhase::Transferring,
            bytes_done: 500,
            bytes_total: 1000,
            bytes_resumed: 100,
            files_done: 5,
            files_skipped: 2,
            files_total_known: 10,
            directories_created: 3,
            current_file: Some("a/b.bin".into()),
            instant_bps: 50_000_000.0,
            average_bps: 45_000_000.0,
            end_to_end_bps: 40_000_000.0,
            eta_seconds: Some(12.0),
            active_workers: 3,
            max_workers: 4,
            retries: 1,
            reconnects: 1,
            batches_sent: 4,
            recovered_from_checkpoint: true,
            interface: Some("wlp194s0".into()),
        };
        assert!((t.progress_fraction() - 0.5).abs() < 1e-9);
        let line = t.summary_line();
        assert!(line.contains("50.0%"));
        assert!(line.contains("3w"));
        assert!(line.contains("retries:1"));
    }
}
