//! Core library for **Somewhat Fucking Fast (SFF)**.
//!
//! Wraps upstream LocalSend's Rust core (`localsend`) and adds SFF's
//! Linux-first diagnostics, integrity/resume primitives, and live stats.

pub use localsend;

pub mod identity;
pub mod integrity;
pub mod net_diag;
pub mod stats;
