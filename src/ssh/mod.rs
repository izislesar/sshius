//! SSH transport built on russh.
//!
//! Owns connection lifecycle, host-key verification, authentication and the
//! interactive channel. Emits typed events to the application and receives
//! input/resize commands from the terminal core.

pub mod connection;
pub mod fingerprint;

pub use connection::{
    AuthMethod, Command, ConnectionError, ConnectionHandle, ConnectionRequest,
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_TERM, Event, spawn_connection,
};
pub use fingerprint::describe_key;
