//! Platform data locations for SSHius.

use std::path::PathBuf;

/// Per-user data directory (`$XDG_DATA_HOME/sshius` on Linux, equivalent
/// application-support paths on macOS and Windows).
pub fn data_dir() -> PathBuf {
    let base = dirs::data_dir().unwrap_or_else(|| {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|home| home.join(".local/share"))
            .unwrap_or_else(|| PathBuf::from("."))
    });

    base.join("sshius")
}

/// Directory for local diagnostic logs.
pub fn log_dir() -> PathBuf {
    dirs::state_dir()
        .or_else(dirs::data_local_dir)
        .unwrap_or_else(data_dir)
        .join("sshius")
        .join("logs")
}

/// SQLite database path for profiles, trust records and settings.
pub fn database_path() -> PathBuf {
    data_dir().join("sshius.db")
}
