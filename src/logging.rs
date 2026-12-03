//! Single logging setup for the binary.
//!
//! Logs are local, written to the per-user application data directory and never
//! shipped anywhere. The default filter stays at `info` so routine operation
//! does not record terminal byte streams; diagnostics are limited to sizes,
//! states, timings and error classes. Raw SSH bytes, terminal content and
//! credentials must never be passed to the logging macros.

use std::fs::{File, OpenOptions};
use std::path::PathBuf;

use env_logger::Target;

/// Initializes process logging and returns the log file path when file logging
/// was configured.
///
/// Falls back to stderr when the log directory cannot be created or the file
/// cannot be opened, so diagnostics are never silently dropped. Calling this
/// more than once keeps the first configuration.
pub fn init() -> Option<PathBuf> {
    let mut builder =
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"));
    builder.format_timestamp_millis();

    let path = match open_log_file() {
        Some((path, file)) => {
            builder.target(Target::Pipe(Box::new(file)));
            Some(path)
        }
        None => None,
    };

    // `try_init` reports an already-installed logger; that is expected when a
    // test harness or a second call initializes logging first.
    let _ = builder.try_init();

    path
}

fn open_log_file() -> Option<(PathBuf, File)> {
    let dir = crate::storage::paths::log_dir();
    std::fs::create_dir_all(&dir).ok()?;

    let path = dir.join("sshius.log");
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .ok()?;

    Some((path, file))
}
