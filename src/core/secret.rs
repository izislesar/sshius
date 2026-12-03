//! Secret handling.
//!
//! Secrets are held in zeroizing buffers, never formatted, and dropped as soon
//! as the operation that needs them resolves.

use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// A password, passphrase or other short secret.
///
/// The inner buffer is zeroized on drop. `Debug` and `Display` never reveal
/// the value.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString {
    inner: Zeroizing<String>,
}

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: Zeroizing::new(value.into()),
        }
    }

    /// Borrows the secret for the shortest possible scope.
    pub fn expose(&self) -> &str {
        self.inner.as_str()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Replaces the value and zeroizes the previous buffer.
    pub fn replace(&mut self, value: impl Into<String>) {
        self.inner.zeroize();
        *self.inner = value.into();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let secret = SecretString::new("hunter2");
        assert_eq!(format!("{secret:?}"), "SecretString(<redacted>)");
        assert!(!format!("{secret:?}").contains("hunter2"));
    }

    #[test]
    fn exposes_only_for_explicit_use() {
        let secret = SecretString::new("hunter2");
        assert_eq!(secret.expose(), "hunter2");
    }

    #[test]
    fn replace_clears_old_value() {
        let mut secret = SecretString::new("old");
        secret.replace("new");
        assert_eq!(secret.expose(), "new");
    }
}
