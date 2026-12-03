//! Domain types and policies with no I/O.

pub mod connection;
pub mod diagnostics;
pub mod error;
pub mod profile;
pub mod secret;
pub mod trust;

pub use connection::{
    CloseReason, ConnectionEvent, ConnectionMachine, ConnectionState, TransitionError,
};
pub use diagnostics::{MAX_TITLE_CHARS, REDACTED, redact_target, sanitize_title};
pub use error::Error;
pub use profile::{
    AuthPreference, Profile, ProfileDraft, ProfileField, ProfileId, ProfileValidationError,
    validate_profile,
};
pub use secret::SecretString;
pub use trust::{
    HostKeyId, PresentedKey, TrustRecord, TrustVerdict, classify_host_key, normalize_host,
};
