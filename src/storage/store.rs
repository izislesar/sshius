//! SQLite store for non-secret local data.

use std::path::{Path, PathBuf};

use crate::core::{
    AuthPreference, Profile, ProfileDraft, ProfileId, TrustRecord, normalize_host, trust::now_unix,
    validate_profile,
};
use rusqlite::{Connection, OptionalExtension, params};

/// Failures from the local store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("profile not found")]
    NotFound,
    #[error("invalid profile: {0}")]
    InvalidProfile(String),
}

const SCHEMA_VERSION: i32 = 1;

const MIGRATION_1: &str = r#"
CREATE TABLE profiles (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    host        TEXT NOT NULL,
    port        INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    username    TEXT NOT NULL,
    auth        TEXT NOT NULL CHECK (auth IN ('auto', 'key', 'password')),
    key_path    TEXT,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE trusted_hosts (
    host         TEXT NOT NULL,
    port         INTEGER NOT NULL,
    algorithm    TEXT NOT NULL,
    fingerprint  TEXT NOT NULL,
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    PRIMARY KEY (host, port, algorithm)
);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"#;

/// A single-threaded SQLite store.
///
/// The application accesses it through a dedicated worker thread so no query
/// runs on the UI thread.
pub struct Store {
    conn: Connection,
    path: Option<PathBuf>,
}

impl Store {
    /// Opens (and creates if needed) the database at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            restrict_dir(parent);
        }

        let mut conn = Connection::open(&path)?;
        configure(&conn)?;
        migrate(&mut conn)?;
        restrict_file(&path);

        Ok(Self {
            conn,
            path: Some(path),
        })
    }

    /// Opens an in-memory database, for tests.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let mut conn = Connection::open_in_memory()?;
        configure(&conn)?;
        migrate(&mut conn)?;
        Ok(Self { conn, path: None })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    // ---- profiles -------------------------------------------------------

    pub fn list_profiles(&self) -> Result<Vec<Profile>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, name, host, port, username, auth, key_path
             FROM profiles ORDER BY name COLLATE NOCASE, id",
        )?;

        let rows = statement.query_map([], profile_from_row)?;
        let mut profiles = Vec::new();
        for row in rows {
            profiles.push(row?);
        }
        Ok(profiles)
    }

    pub fn get_profile(&self, id: ProfileId) -> Result<Profile, StoreError> {
        let profile = self
            .conn
            .query_row(
                "SELECT id, name, host, port, username, auth, key_path
                 FROM profiles WHERE id = ?1",
                params![id.0],
                profile_from_row,
            )
            .optional()?;

        profile.ok_or(StoreError::NotFound)
    }

    pub fn create_profile(&self, draft: &ProfileDraft) -> Result<Profile, StoreError> {
        validate(draft)?;
        let now = now_unix();
        self.conn.execute(
            "INSERT INTO profiles (name, host, port, username, auth, key_path, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
            params![
                draft.name.trim(),
                draft.host.trim(),
                i64::from(draft.port),
                draft.username.trim(),
                draft.auth.as_str(),
                draft.key_path.as_ref().map(|path| path.to_string_lossy().into_owned()),
                now,
            ],
        )?;

        let id = ProfileId(self.conn.last_insert_rowid());
        self.get_profile(id)
    }

    pub fn update_profile(&self, profile: &Profile) -> Result<Profile, StoreError> {
        let draft = ProfileDraft::from(profile);
        validate(&draft)?;

        let changed = self.conn.execute(
            "UPDATE profiles
             SET name = ?2, host = ?3, port = ?4, username = ?5, auth = ?6,
                 key_path = ?7, updated_at = ?8
             WHERE id = ?1",
            params![
                profile.id.0,
                profile.name.trim(),
                profile.host.trim(),
                i64::from(profile.port),
                profile.username.trim(),
                profile.auth.as_str(),
                profile
                    .key_path
                    .as_ref()
                    .map(|path| path.to_string_lossy().into_owned()),
                now_unix(),
            ],
        )?;

        if changed == 0 {
            return Err(StoreError::NotFound);
        }

        self.get_profile(profile.id)
    }

    pub fn delete_profile(&self, id: ProfileId) -> Result<(), StoreError> {
        let changed = self
            .conn
            .execute("DELETE FROM profiles WHERE id = ?1", params![id.0])?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    // ---- host trust -----------------------------------------------------

    pub fn all_trusted_hosts(&self) -> Result<Vec<TrustRecord>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT host, port, algorithm, fingerprint, first_seen, last_seen
             FROM trusted_hosts ORDER BY host, port, algorithm",
        )?;
        let rows = statement.query_map([], trust_from_row)?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        Ok(records)
    }

    pub fn trusted_hosts_for(&self, host: &str, port: u16) -> Result<Vec<TrustRecord>, StoreError> {
        let host = normalize_host(host);
        let mut statement = self.conn.prepare(
            "SELECT host, port, algorithm, fingerprint, first_seen, last_seen
             FROM trusted_hosts WHERE host = ?1 AND port = ?2",
        )?;
        let rows = statement.query_map(params![host, i64::from(port)], trust_from_row)?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        Ok(records)
    }

    /// Records or refreshes a trust decision. Callers must have an explicit
    /// user decision before calling this.
    pub fn upsert_trust(&self, record: &TrustRecord) -> Result<(), StoreError> {
        let host = normalize_host(&record.host);
        self.conn.execute(
            "INSERT INTO trusted_hosts (host, port, algorithm, fingerprint, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(host, port, algorithm) DO UPDATE SET
                 fingerprint = excluded.fingerprint,
                 last_seen = excluded.last_seen",
            params![
                host,
                i64::from(record.port),
                record.algorithm,
                record.fingerprint,
                record.first_seen,
                record.last_seen,
            ],
        )?;
        Ok(())
    }

    pub fn remove_trust(&self, host: &str, port: u16, algorithm: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM trusted_hosts WHERE host = ?1 AND port = ?2 AND algorithm = ?3",
            params![normalize_host(host), i64::from(port), algorithm],
        )?;
        Ok(())
    }

    // ---- settings -------------------------------------------------------

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        let value = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(value)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Schema version reported by SQLite, for diagnostics and tests.
    pub fn schema_version(&self) -> Result<i32, StoreError> {
        Ok(self
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))?)
    }
}

fn configure(conn: &Connection) -> Result<(), StoreError> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(())
}

fn migrate(conn: &mut Connection) -> Result<(), StoreError> {
    let version: i32 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;

    if version > SCHEMA_VERSION {
        return Err(StoreError::InvalidProfile(format!(
            "database schema version {version} is newer than this build supports ({SCHEMA_VERSION})"
        )));
    }

    if version < 1 {
        let tx = conn.transaction()?;
        tx.execute_batch(MIGRATION_1)?;
        tx.pragma_update(None, "user_version", 1)?;
        tx.commit()?;
    }

    Ok(())
}

fn validate(draft: &ProfileDraft) -> Result<(), StoreError> {
    let errors = validate_profile(draft);
    if errors.is_empty() {
        Ok(())
    } else {
        let joined = errors
            .iter()
            .map(|error| format!("{}: {}", error.field.label(), error.message))
            .collect::<Vec<_>>()
            .join(" ");
        Err(StoreError::InvalidProfile(joined))
    }
}

fn profile_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Profile> {
    let auth_text: String = row.get(5)?;
    let auth = AuthPreference::parse(&auth_text).ok_or_else(|| {
        rusqlite::Error::InvalidColumnType(5, "auth".into(), rusqlite::types::Type::Text)
    })?;

    let key_path: Option<String> = row.get(6)?;

    Ok(Profile {
        id: ProfileId(row.get(0)?),
        name: row.get(1)?,
        host: row.get(2)?,
        port: row.get::<_, i64>(3)?.clamp(1, 65535) as u16,
        username: row.get(4)?,
        auth,
        key_path: key_path.map(PathBuf::from),
    })
}

fn trust_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TrustRecord> {
    Ok(TrustRecord {
        host: row.get(0)?,
        port: row.get::<_, i64>(1)?.clamp(1, 65535) as u16,
        algorithm: row.get(2)?,
        fingerprint: row.get(3)?,
        first_seen: row.get(4)?,
        last_seen: row.get(5)?,
    })
}

#[cfg(unix)]
fn restrict_dir(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_dir(_path: &Path) {}

#[cfg(unix)]
fn restrict_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    // WAL side files inherit the directory permissions.
}

#[cfg(not(unix))]
fn restrict_file(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::TrustRecord;

    fn draft(name: &str) -> ProfileDraft {
        ProfileDraft {
            name: name.into(),
            host: "Example.COM".into(),
            port: 22,
            username: "alice".into(),
            auth: AuthPreference::Auto,
            key_path: None,
        }
    }

    fn temporary_database() -> PathBuf {
        let unique = format!(
            "sshius-store-test-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        std::env::temp_dir().join(unique)
    }

    #[test]
    fn migrations_set_schema_version() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
    }

    #[test]
    fn profile_crud() {
        let store = Store::open_in_memory().unwrap();
        let created = store.create_profile(&draft("Work")).unwrap();
        assert_eq!(created.name, "Work");

        let mut updated = created.clone();
        updated.name = "Workstation".into();
        updated.port = 2222;
        let updated = store.update_profile(&updated).unwrap();
        assert_eq!(updated.name, "Workstation");
        assert_eq!(updated.port, 2222);

        assert_eq!(store.list_profiles().unwrap().len(), 1);
        store.delete_profile(updated.id).unwrap();
        assert!(store.list_profiles().unwrap().is_empty());
        assert!(matches!(
            store.get_profile(updated.id),
            Err(StoreError::NotFound)
        ));
    }

    #[test]
    fn invalid_profiles_are_rejected() {
        let store = Store::open_in_memory().unwrap();
        let mut invalid = draft("Bad");
        invalid.port = 0;
        assert!(matches!(
            store.create_profile(&invalid),
            Err(StoreError::InvalidProfile(_))
        ));
    }

    #[test]
    fn trust_records_round_trip_and_replace_by_algorithm() {
        let store = Store::open_in_memory().unwrap();
        let record = TrustRecord {
            host: "Example.COM".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:one".into(),
            first_seen: 1,
            last_seen: 1,
        };
        store.upsert_trust(&record).unwrap();

        let records = store.trusted_hosts_for("example.com.", 22).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].fingerprint, "SHA256:one");

        // An explicit user decision may replace the fingerprint for the same
        // algorithm, but it must be an explicit call.
        let replaced = TrustRecord {
            fingerprint: "SHA256:two".into(),
            last_seen: 2,
            ..record
        };
        store.upsert_trust(&replaced).unwrap();
        let records = store.trusted_hosts_for("example.com", 22).unwrap();
        assert_eq!(records[0].fingerprint, "SHA256:two");

        store
            .remove_trust("example.com", 22, "ssh-ed25519")
            .unwrap();
        assert!(
            store
                .trusted_hosts_for("example.com", 22)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn settings_round_trip() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(store.get_setting("theme").unwrap(), None);
        store.set_setting("theme", "graphite").unwrap();
        store.set_setting("theme", "graphite-dark").unwrap();
        assert_eq!(
            store.get_setting("theme").unwrap().as_deref(),
            Some("graphite-dark")
        );
    }

    #[test]
    fn reopening_a_file_database_preserves_profiles() {
        let path = temporary_database();
        {
            let store = Store::open(&path).unwrap();
            store.create_profile(&draft("Persisted")).unwrap();
        }
        {
            let store = Store::open(&path).unwrap();
            let profiles = store.list_profiles().unwrap();
            assert_eq!(profiles.len(), 1);
            assert_eq!(profiles[0].name, "Persisted");
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    #[test]
    fn schema_has_no_credential_columns() {
        let store = Store::open_in_memory().unwrap();
        let tables = ["profiles", "trusted_hosts", "settings"];
        let forbidden = [
            "password",
            "passphrase",
            "secret",
            "private_key",
            "credential",
        ];
        for table in tables {
            let mut statement = store
                .conn
                .prepare(&format!("PRAGMA table_info({table})"))
                .unwrap();
            let names: Vec<String> = statement
                .query_map([], |row| row.get::<_, String>(1))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            for name in names {
                let lowered = name.to_lowercase();
                assert!(
                    !forbidden.iter().any(|needle| lowered.contains(needle)),
                    "{table}.{name} looks like a credential column"
                );
            }
        }
    }

    #[test]
    fn store_can_be_confined_to_a_background_thread() {
        // The UI thread must never touch SQLite. Confining the store to a
        // worker thread is the supported access model, so the store has to be
        // movable and usable from that thread.
        let store = Store::open_in_memory().unwrap();
        let worker = std::thread::spawn(move || {
            store.create_profile(&draft("Worker")).unwrap();
            store
                .list_profiles()
                .unwrap()
                .into_iter()
                .map(|profile| profile.name)
                .collect::<Vec<_>>()
        });

        assert_eq!(worker.join().unwrap(), vec!["Worker".to_string()]);
    }
}
