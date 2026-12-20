//! Core library for **Somewhat Fucking Fast (SFF)**.
//!
//! Wraps upstream LocalSend's Rust core (`localsend`) and adds SFF's
//! Linux-first diagnostics, device identity, peer store, integrity/resume
//! primitives, Protocol v2.2 wiring, and live stats.

pub use localsend;

pub mod device_cert;
pub mod fast_mode;
pub mod history;
pub mod identity;
pub mod integrity;
pub mod net_diag;
pub mod peers;
pub mod protocol;
pub mod resume;
pub mod stats;
