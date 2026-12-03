//! Connection profiles.
//!
//! A profile describes how to reach a host. It never contains private key
//! material, passwords or passphrases.

use std::path::PathBuf;

/// Stable profile identity allocated by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileId(pub i64);

/// How the user wants to authenticate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthPreference {
    /// Try the agent, then the configured key, then ask for a password.
    #[default]
    Auto,
    /// Prefer key-file or agent authentication.
    KeyFile,
    /// Prefer password authentication.
    Password,
}

impl AuthPreference {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::KeyFile => "key",
            Self::Password => "password",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "key" => Some(Self::KeyFile),
            "password" => Some(Self::Password),
            _ => None,
        }
    }
}

/// A saved connection profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub id: ProfileId,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: AuthPreference,
    pub key_path: Option<PathBuf>,
}

/// An editable profile before it is persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileDraft {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: AuthPreference,
    pub key_path: Option<PathBuf>,
}

impl ProfileDraft {
    pub fn to_profile(self, id: ProfileId) -> Profile {
        Profile {
            id,
            name: self.name,
            host: self.host,
            port: self.port,
            username: self.username,
            auth: self.auth,
            key_path: self.key_path,
        }
    }
}

impl From<&Profile> for ProfileDraft {
    fn from(profile: &Profile) -> Self {
        Self {
            name: profile.name.clone(),
            host: profile.host.clone(),
            port: profile.port,
            username: profile.username.clone(),
            auth: profile.auth,
            key_path: profile.key_path.clone(),
        }
    }
}

/// Form field that failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileField {
    Name,
    Host,
    Port,
    Username,
    KeyPath,
}

impl ProfileField {
    pub fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Host => "Host",
            Self::Port => "Port",
            Self::Username => "Username",
            Self::KeyPath => "Private key",
        }
    }
}

/// One validation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileValidationError {
    pub field: ProfileField,
    pub message: String,
}

impl ProfileValidationError {
    fn new(field: ProfileField, message: impl Into<String>) -> Self {
        Self {
            field,
            message: message.into(),
        }
    }
}

/// Validates a draft. The returned list is empty when the draft is acceptable.
pub fn validate_profile(draft: &ProfileDraft) -> Vec<ProfileValidationError> {
    let mut errors = Vec::new();

    let name = draft.name.trim();
    if name.is_empty() {
        errors.push(ProfileValidationError::new(
            ProfileField::Name,
            "A connection name is required.",
        ));
    } else if name.chars().count() > 64 {
        errors.push(ProfileValidationError::new(
            ProfileField::Name,
            "The name must be 64 characters or fewer.",
        ));
    }

    let host = draft.host.trim();
    if host.is_empty() {
        errors.push(ProfileValidationError::new(
            ProfileField::Host,
            "A host name or address is required.",
        ));
    } else if host.chars().count() > 255 {
        errors.push(ProfileValidationError::new(
            ProfileField::Host,
            "The host must be 255 characters or fewer.",
        ));
    } else if host.starts_with('-')
        || host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/')
    {
        errors.push(ProfileValidationError::new(
            ProfileField::Host,
            "The host contains characters that are not valid in a host name.",
        ));
    }

    if draft.port == 0 {
        errors.push(ProfileValidationError::new(
            ProfileField::Port,
            "The port must be between 1 and 65535.",
        ));
    }

    let username = draft.username.trim();
    if username.is_empty() {
        errors.push(ProfileValidationError::new(
            ProfileField::Username,
            "A username is required.",
        ));
    } else if username.chars().count() > 128
        || username
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '@')
    {
        errors.push(ProfileValidationError::new(
            ProfileField::Username,
            "The username contains characters that are not valid.",
        ));
    }

    if let Some(path) = &draft.key_path {
        if path.as_os_str().is_empty() {
            errors.push(ProfileValidationError::new(
                ProfileField::KeyPath,
                "The key path is empty.",
            ));
        }
    } else if draft.auth == AuthPreference::KeyFile {
        errors.push(ProfileValidationError::new(
            ProfileField::KeyPath,
            "Choose a private key file or allow agent authentication.",
        ));
    }

    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft() -> ProfileDraft {
        ProfileDraft {
            name: "Example".into(),
            host: "example.com".into(),
            port: 22,
            username: "alice".into(),
            auth: AuthPreference::Auto,
            key_path: None,
        }
    }

    #[test]
    fn accepts_a_minimal_profile() {
        assert!(validate_profile(&draft()).is_empty());
    }

    #[test]
    fn rejects_empty_name_host_and_user() {
        let mut invalid = draft();
        invalid.name.clear();
        invalid.host.clear();
        invalid.username.clear();
        let errors = validate_profile(&invalid);
        let fields: Vec<_> = errors.iter().map(|error| error.field).collect();
        assert!(fields.contains(&ProfileField::Name));
        assert!(fields.contains(&ProfileField::Host));
        assert!(fields.contains(&ProfileField::Username));
    }

    #[test]
    fn rejects_whitespace_and_control_in_host() {
        for host in ["two words", "bad\tname", "bad/name", "-starts-with-dash"] {
            let mut invalid = draft();
            invalid.host = host.into();
            assert!(!validate_profile(&invalid).is_empty(), "accepted {host:?}");
        }
    }

    #[test]
    fn requires_key_path_for_key_mode() {
        let mut invalid = draft();
        invalid.auth = AuthPreference::KeyFile;
        let errors = validate_profile(&invalid);
        assert!(
            errors
                .iter()
                .any(|error| error.field == ProfileField::KeyPath)
        );
    }

    #[test]
    fn auth_preference_round_trips() {
        for preference in [
            AuthPreference::Auto,
            AuthPreference::KeyFile,
            AuthPreference::Password,
        ] {
            assert_eq!(AuthPreference::parse(preference.as_str()), Some(preference));
        }
    }
}
