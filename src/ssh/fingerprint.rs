//! Host-key fingerprinting for trust decisions.
//!
//! Reduces the key material a server presented to the neutral
//! [`PresentedKey`] shape the pure trust policy (`crate::core::trust`)
//! compares, so russh types never leak into trust storage and the presented
//! value is safe to carry in events and logs (fingerprints are not secrets).

use crate::core::PresentedKey;
use russh::keys::PublicKeyOrCertificate;

/// Reduces a presented host key or host certificate to its algorithm name and
/// SHA-256 fingerprint.
///
/// Certificates are reduced to their inner public key. Host certificates are
/// deferred in the MVP; trust classification for them must be revisited with
/// the trust storage task rather than silently extended here.
pub fn describe_key(key: &PublicKeyOrCertificate) -> PresentedKey {
    let public_key = key.public_key();
    PresentedKey {
        algorithm: public_key.algorithm().to_string(),
        fingerprint: public_key.fingerprint(Default::default()).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::PublicKey;
    use std::str::FromStr;

    // Fixed test key material; public keys are not secrets.
    const TEST_ED25519: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFpiBq9Hr7mqnhJk3g6+zUOPEzS6v+mX+wvQiaiMyYiu \
         sshius-test";

    #[test]
    fn describes_algorithm_and_fingerprint() {
        let key = PublicKey::from_str(TEST_ED25519).expect("valid test key");
        let presented = describe_key(&key.into());

        assert_eq!(presented.algorithm, "ssh-ed25519");
        assert!(presented.fingerprint.starts_with("SHA256:"));
        assert!(!presented.fingerprint.contains('\n'));
    }

    #[test]
    fn description_is_stable() {
        let key = PublicKey::from_str(TEST_ED25519).expect("valid test key");
        let first = describe_key(&key.clone().into());
        let second = describe_key(&key.into());

        assert_eq!(first, second);
    }
}
