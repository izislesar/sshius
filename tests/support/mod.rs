//! Disposable OpenSSH fixture for real end-to-end tests.
//!
//! Everything lives in a temporary directory: host key, client key,
//! `AuthorizedKeysFile` and `known_hosts`. The user's own keys, agent,
//! `~/.ssh` and `known_hosts` are never touched.
//!
//! The fixture runs `sshd` as the current (non-root) user on a free loopback
//! port. If `sshd` is unavailable or cannot start, [`Fixture::start`] returns
//! `None` and every test skips with an explicit reason instead of passing
//! silently.

#![allow(dead_code)]

use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use sshius::ssh::{ConnectionHandle, Event};

/// How long the fixture waits for `sshd` to accept connections.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

/// A running disposable OpenSSH server.
pub struct Fixture {
    dir: tempfile::TempDir,
    child: Option<Child>,
    port: u16,
    client_key: PathBuf,
    log: PathBuf,
}

impl Fixture {
    /// Starts a disposable server, or returns `None` with a printed reason.
    pub fn start() -> Option<Self> {
        if Command::new("sshd")
            .arg("-V")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipping OpenSSH integration test: sshd is not installed");
            return None;
        }

        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(error) => {
                eprintln!("skipping OpenSSH integration test: no temp dir ({error})");
                return None;
            }
        };

        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).ok()?;

        let host_key = dir.path().join("host_key");
        let client_key = dir.path().join("client_key");
        let authorized = dir.path().join("authorized_keys");
        let log = dir.path().join("sshd.log");
        let config = dir.path().join("sshd_config");
        let pid_file = dir.path().join("sshd.pid");

        if !generate_key(&host_key) || !generate_key(&client_key) {
            eprintln!("skipping OpenSSH integration test: ssh-keygen failed");
            return None;
        }

        let public = fs::read_to_string(client_key.with_extension("pub")).ok()?;
        fs::write(&authorized, public).ok()?;
        fs::set_permissions(&authorized, fs::Permissions::from_mode(0o600)).ok()?;

        let port = free_port()?;

        let body = format!(
            "Port {port}\n\
             ListenAddress 127.0.0.1\n\
             HostKey {}\n\
             PidFile {}\n\
             AuthorizedKeysFile {}\n\
             StrictModes no\n\
             UsePAM no\n\
             PasswordAuthentication no\n\
             KbdInteractiveAuthentication no\n\
             PubkeyAuthentication yes\n\
             PrintMotd no\n\
             LogLevel VERBOSE\n",
            host_key.display(),
            pid_file.display(),
            authorized.display()
        );
        fs::write(&config, body).ok()?;

        let stderr = fs::File::create(&log).ok()?;
        let child = Command::new("sshd")
            .arg("-f")
            .arg(&config)
            .arg("-D")
            .arg("-e")
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr))
            .spawn()
            .ok()?;

        let mut fixture = Self {
            dir,
            child: Some(child),
            port,
            client_key,
            log,
        };

        if !fixture.wait_until_listening() {
            let log = fixture.log_contents();
            eprintln!(
                "skipping OpenSSH integration test: sshd did not start on port {port}\n{log}"
            );
            return None;
        }

        Some(fixture)
    }

    /// Loopback port the server listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Path to the generated client private key.
    pub fn client_key(&self) -> &Path {
        &self.client_key
    }

    /// Temporary directory owned by this fixture.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// Server log written by `sshd -e`.
    pub fn log_contents(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Whether the server recorded a successful authentication.
    pub fn authenticated(&self) -> bool {
        self.log_contents().contains("Accepted publickey")
    }

    /// Kills the server, simulating an abrupt network loss.
    pub fn kill_server(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn wait_until_listening(&mut self) -> bool {
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        while Instant::now() < deadline {
            if let Some(child) = &mut self.child
                && matches!(child.try_wait(), Ok(Some(_)))
            {
                return false;
            }
            if TcpStream::connect_timeout(
                &([127, 0, 0, 1], self.port).into(),
                Duration::from_millis(200),
            )
            .is_ok()
            {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.kill_server();
    }
}

/// Everything observed from a connection actor up to one deadline.
#[derive(Default)]
pub struct Observed {
    pub events: Vec<Event>,
    pub data: Vec<u8>,
    pub state: Option<sshius::core::ConnectionState>,
    pub closed: Option<sshius::core::CloseReason>,
}

impl Observed {
    /// All text received so far, lossy on invalid UTF-8.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.data).into_owned()
    }

    /// The trust prompt, if one was shown.
    pub fn trust_prompt(&self) -> Option<(&str, &str)> {
        self.events.iter().find_map(|event| match event {
            Event::TrustRequired {
                algorithm,
                fingerprint,
            } => Some((algorithm.as_str(), fingerprint.as_str())),
            _ => None,
        })
    }

    pub fn reached_active(&self) -> bool {
        self.events.iter().any(|event| {
            matches!(
                event,
                Event::State {
                    state: sshius::core::ConnectionState::Active,
                    ..
                }
            )
        })
    }
}

impl std::fmt::Debug for Observed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Observed")
            .field("events", &self.events)
            .field("state", &self.state)
            .field("closed", &self.closed)
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// Polls a handle until `done` is satisfied or the deadline passes.
///
/// Every test uses a bounded deadline: a missing event fails the test instead
/// of hanging the suite.
pub async fn observe(
    handle: &mut ConnectionHandle,
    timeout: Duration,
    mut done: impl FnMut(&Observed) -> bool,
) -> Observed {
    let mut observed = Observed::default();
    let deadline = Instant::now() + timeout;

    loop {
        while let Some(event) = handle.try_event() {
            match &event {
                Event::State { state, reason } => {
                    observed.state = Some(*state);
                    if let Some(reason) = reason {
                        observed.closed = Some(*reason);
                    }
                }
                Event::Closed(reason) => {
                    observed.state = Some(sshius::core::ConnectionState::Closed);
                    observed.closed = Some(*reason);
                }
                _ => {}
            }
            observed.events.push(event);
        }

        while let Some(chunk) = handle.try_data() {
            observed.data.extend_from_slice(&chunk);
        }

        if done(&observed) {
            return observed;
        }
        if Instant::now() >= deadline {
            return observed;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn free_port() -> Option<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).ok()?;
    let port = listener.local_addr().ok()?.port();
    drop(listener);
    Some(port)
}

fn generate_key(path: &Path) -> bool {
    let mut child = match Command::new("ssh-keygen")
        .arg("-q")
        .arg("-t")
        .arg("ed25519")
        .arg("-N")
        .arg("")
        .arg("-f")
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return false,
    };

    matches!(child.wait(), Ok(status) if status.success())
}

/// Writes a fixed string to a file with restrictive permissions.
pub fn write_private(path: &Path, contents: &str) {
    let mut file = fs::File::create(path).expect("create fixture file");
    file.write_all(contents.as_bytes())
        .expect("write fixture file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod fixture file");
}
