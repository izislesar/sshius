//! SSHius desktop SSH client.
//!
//! The application entry point is the binary in `src/main.rs`. These modules
//! hold the implementation; integration tests exercise them through this
//! crate so behaviour is tested exactly as the binary uses it.
//!
//! Layout:
//!
//! - [`core`]: domain models, validation, trust policy and lifecycle machine. No I/O.
//! - [`ssh`]: russh transport, host-key verification, authentication, session channel.
//! - [`storage`]: SQLite persistence and per-user data locations.
//! - [`terminal`]: `alacritty_terminal` ownership, snapshots and input encoding.
//! - [`logging`]: the single application logging setup.

pub mod core;
pub mod logging;
pub mod sessions;
pub mod ssh;
pub mod storage;
pub mod terminal;
