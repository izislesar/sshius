//! Local persistence for non-secret data.
//!
//! Stores connection profiles, trusted host keys and application settings in
//! SQLite. Secrets are never written here.

pub mod paths;
pub mod store;
pub mod worker;

pub use store::{Store, StoreError};
pub use worker::{StorageWorker, StoreRequest, StoreResponse, WorkerError};
