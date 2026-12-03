//! Host-key trust policy.
//!
//! Classification is pure: the caller supplies stored records and the key the
//! server presented. russh reports the same `UnknownKey` error for first use
//! and mismatch, so the distinction must be made here.

use std::time::{SystemTime, UNIX_EPOCH};

/// A normalized host and port pair.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostKeyId {
    pub host: String,
    pub port: u16,
}

impl HostKeyId {
    pub fn new(host: &str, port: u16) -> Self {
        Self {
            host: normalize_host(host),
            port,
        }
    }
}

/// Normalizes a host for storage and comparison.
///
/// Host names are case-insensitive; a single trailing dot is removed. IPv6
/// brackets are stripped. The resolved IP address is deliberately not used as
/// the identity because DNS may legitimately change.
pub fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.to_lowercase()
}

/// The key material a server presented, reduced to what trust needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedKey {
    /// SSH key algorithm name, for example `ssh-ed25519`.
    pub algorithm: String,
    /// OpenSSH-style SHA-256 fingerprint, for example `SHA256:abc...`.
    pub fingerprint: String,
}

/// A persisted trust decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustRecord {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint: String,
    pub first_seen: i64,
    pub last_seen: i64,
}

/// The outcome of comparing a presented key with stored records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustVerdict {
    /// The exact key is already trusted.
    Trusted,
    /// No record exists for this host and port.
    FirstUse,
    /// A different key is already trusted for this host and port.
    Mismatch { trusted_fingerprint: String },
}

/// Classifies a presented key. `records` should already be filtered to the
/// host and port, but the function filters defensively.
pub fn classify_host_key(
    records: &[TrustRecord],
    host: &str,
    port: u16,
    presented: &PresentedKey,
) -> TrustVerdict {
    let host = normalize_host(host);

    let matching_host: Vec<&TrustRecord> = records
        .iter()
        .filter(|record| normalize_host(&record.host) == host && record.port == port)
        .collect();

    if matching_host.is_empty() {
        return TrustVerdict::FirstUse;
    }

    for record in &matching_host {
        if record.algorithm == presented.algorithm && record.fingerprint == presented.fingerprint {
            return TrustVerdict::Trusted;
        }
    }

    // A record exists for this host but not this key. Report the closest
    // record so the UI can show what changed.
    let trusted = matching_host
        .iter()
        .find(|record| record.algorithm == presented.algorithm)
        .or_else(|| matching_host.first())
        .map(|record| record.fingerprint.clone())
        .unwrap_or_default();

    TrustVerdict::Mismatch {
        trusted_fingerprint: trusted,
    }
}

/// Current time as Unix seconds, used for trust bookkeeping.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(algorithm: &str, fingerprint: &str) -> TrustRecord {
        TrustRecord {
            host: "Example.COM.".into(),
            port: 22,
            algorithm: algorithm.into(),
            fingerprint: fingerprint.into(),
            first_seen: 1,
            last_seen: 1,
        }
    }

    fn presented(algorithm: &str, fingerprint: &str) -> PresentedKey {
        PresentedKey {
            algorithm: algorithm.into(),
            fingerprint: fingerprint.into(),
        }
    }

    #[test]
    fn normalizes_hosts() {
        assert_eq!(normalize_host("Example.COM."), "example.com");
        assert_eq!(normalize_host("[::1]"), "::1");
    }

    #[test]
    fn first_use_when_no_record() {
        assert_eq!(
            classify_host_key(
                &[],
                "example.com",
                22,
                &presented("ssh-ed25519", "SHA256:a")
            ),
            TrustVerdict::FirstUse
        );
    }

    #[test]
    fn trust_is_exact_key_and_port() {
        let records = [record("ssh-ed25519", "SHA256:a")];
        assert_eq!(
            classify_host_key(
                &records,
                "example.com",
                22,
                &presented("ssh-ed25519", "SHA256:a")
            ),
            TrustVerdict::Trusted
        );
        assert_eq!(
            classify_host_key(
                &records,
                "example.com",
                2222,
                &presented("ssh-ed25519", "SHA256:a")
            ),
            TrustVerdict::FirstUse
        );
    }

    #[test]
    fn mismatch_blocks_a_different_key() {
        let records = [record("ssh-ed25519", "SHA256:a")];
        assert_eq!(
            classify_host_key(
                &records,
                "example.com",
                22,
                &presented("ssh-ed25519", "SHA256:b")
            ),
            TrustVerdict::Mismatch {
                trusted_fingerprint: "SHA256:a".into()
            }
        );
    }

    #[test]
    fn algorithm_change_is_not_implicitly_trusted() {
        let records = [record("ssh-ed25519", "SHA256:a")];
        assert!(matches!(
            classify_host_key(
                &records,
                "example.com",
                22,
                &presented("rsa-sha2-512", "SHA256:rsa")
            ),
            TrustVerdict::Mismatch { .. }
        ));
    }
}
