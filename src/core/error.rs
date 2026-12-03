//! Application-facing error taxonomy.
//!
//! Crate-specific errors stay in their crates; this type is the stable summary
//! that the UI can display without leaking implementation details. Messages
//! must never contain credentials or private key material.

use std::fmt;

/// A user-facing error category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Invalid or missing configuration.
    Config(String),
    /// Local persistence failure.
    Store(String),
    /// SSH transport, negotiation or protocol failure.
    Ssh(String),
    /// Authentication was rejected or could not be attempted.
    Authentication(String),
    /// Host identity was rejected or changed.
    HostKey(String),
    /// Terminal engine or rendering failure.
    Terminal(String),
    /// The operation was cancelled by the user or by shutdown.
    Cancelled,
    /// Unexpected internal failure.
    Internal(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "{message}"),
            Self::Store(message) => write!(f, "Local data error: {message}"),
            Self::Ssh(message) => write!(f, "SSH error: {message}"),
            Self::Authentication(message) => write!(f, "Authentication failed: {message}"),
            Self::HostKey(message) => write!(f, "Host verification failed: {message}"),
            Self::Terminal(message) => write!(f, "Terminal error: {message}"),
            Self::Cancelled => write!(f, "Operation cancelled"),
            Self::Internal(message) => write!(f, "Internal error: {message}"),
        }
    }
}

impl std::error::Error for Error {}

impl Error {
    /// Short, stable label for status surfaces.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Config(_) => "Configuration",
            Self::Store(_) => "Local data",
            Self::Ssh(_) => "Connection",
            Self::Authentication(_) => "Authentication",
            Self::HostKey(_) => "Host verification",
            Self::Terminal(_) => "Terminal",
            Self::Cancelled => "Cancelled",
            Self::Internal(_) => "Internal",
        }
    }

    /// Whether retrying the same operation could reasonably succeed.
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Ssh(_) | Self::Store(_) | Self::Internal(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<Error> {
        vec![
            Error::Config("bad host".into()),
            Error::Store("database is busy".into()),
            Error::Ssh("connection reset".into()),
            Error::Authentication("rejected".into()),
            Error::HostKey("fingerprint changed".into()),
            Error::Terminal("grid overflow".into()),
            Error::Cancelled,
            Error::Internal("invariant broken".into()),
        ]
    }

    #[test]
    fn every_variant_has_a_distinct_stable_label() {
        let labels: Vec<&str> = sample().iter().map(Error::label).collect();
        assert_eq!(
            labels,
            vec![
                "Configuration",
                "Local data",
                "Connection",
                "Authentication",
                "Host verification",
                "Terminal",
                "Cancelled",
                "Internal",
            ]
        );

        let mut unique = labels.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(
            unique.len(),
            labels.len(),
            "labels must identify a category"
        );
    }

    #[test]
    fn only_transient_failures_are_retryable() {
        assert!(Error::Ssh("reset".into()).is_retryable());
        assert!(Error::Store("busy".into()).is_retryable());
        assert!(Error::Internal("bug".into()).is_retryable());

        assert!(!Error::Config("bad host".into()).is_retryable());
        assert!(!Error::Authentication("rejected".into()).is_retryable());
        assert!(!Error::HostKey("changed".into()).is_retryable());
        assert!(!Error::Terminal("overflow".into()).is_retryable());
        assert!(!Error::Cancelled.is_retryable());
    }

    #[test]
    fn display_prefixes_the_category_and_keeps_the_message() {
        assert_eq!(Error::Config("bad host".into()).to_string(), "bad host");
        assert_eq!(
            Error::Ssh("connection reset".into()).to_string(),
            "SSH error: connection reset"
        );
        assert_eq!(
            Error::HostKey("fingerprint changed".into()).to_string(),
            "Host verification failed: fingerprint changed"
        );
        assert_eq!(Error::Cancelled.to_string(), "Operation cancelled");
        assert_eq!(
            Error::Internal("invariant broken".into()).to_string(),
            "Internal error: invariant broken"
        );
    }

    #[test]
    fn error_is_usable_as_a_std_error_object() {
        let boxed: Box<dyn std::error::Error> = Box::new(Error::Ssh("reset".into()));
        assert_eq!(boxed.to_string(), "SSH error: reset");
    }
}
