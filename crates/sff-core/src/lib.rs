//! Core library for **Somewhat Fucking Fast (SFF)**.
//!
//! Wraps upstream LocalSend's Rust core (`localsend`) and adds SFF's
//! Linux-first diagnostics, device identity, peer store, integrity/resume
//! primitives, Protocol v2.2 wiring, and live stats.

pub use localsend;

pub mod bug_report;
pub mod device_cert;
pub mod dir_transfer;
pub mod env_detect;
pub mod fast_mode;
pub mod history;
pub mod identity;
pub mod integrity;
pub mod logging;
pub mod net_diag;
pub mod peers;
pub mod protocol;
pub mod resume;
pub mod settings;
pub mod sidecar_tls;
pub mod stats;
pub mod sysinfo;
pub mod updater;
