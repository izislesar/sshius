//! The SSH connection actor.
//!
//! One [`spawn_connection`] call starts one Tokio task that owns the russh
//! client handle and drives the pure [`ConnectionMachine`] from `sshius_core`
//! from `Idle` through `Active` or a typed close reason. All network work
//! happens on that task, never on the UI thread.
//!
//! Communication follows the terminal-core style: control commands arrive on
//! an unbounded Tokio channel so they stay prompt during input and output
//! floods, byte input arrives on a bounded channel that propagates
//! backpressure, and events are published to an std channel the UI can poll
//! synchronously. Session output travels on a bounded byte-chunk channel so a
//! slow consumer throttles the SSH reader instead of dropping bytes.
//!
//! Host-key verification runs before any authentication attempt, inside
//! `client::Handler::check_server_key`, and consults the pure trust policy
//! with the caller-provided trust records. There is no accept-all path and no
//! way for a caller to bypass the policy: every presented key is classified,
//! a first use needs an explicit decision command, and a mismatch is always
//! rejected.
//!
//! Failure classes stay distinct: unreachable TCP, timeouts, host-key
//! mismatch, authentication rejection, channel failure, protocol errors,
//! remote close, network loss, local close and shell exit map to different
//! [`CloseReason`] values so the interface can offer different next actions.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc as std_mpsc;
use std::time::{Duration, Instant};

use crate::core::{
    CloseReason, ConnectionEvent, ConnectionMachine, ConnectionState, PresentedKey, SecretString,
    TrustRecord, TrustVerdict, classify_host_key, redact_target,
};
use russh::client::{self, AuthResult, Handle, Msg};
use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, decode_secret_key};
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Disconnect};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Mutex, Notify, mpsc, watch};
use zeroize::Zeroizing;

use crate::ssh::fingerprint::describe_key;

/// Default deadline for connect, handshake and the trust decision.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default terminal name requested for the PTY.
pub const DEFAULT_TERM: &str = "xterm-256color";

/// Chunks of session output that may wait for the pane before the SSH reader
/// is throttled by the channel window.
const DATA_CHANNEL_CAPACITY: usize = 64;

/// Input commands that may wait for the actor before a UI sender observes
/// backpressure.
const INPUT_CHANNEL_CAPACITY: usize = 64;

/// How long an explicit disconnect may take before the actor drops the
/// transport anyway. A hung disconnect must never block shutdown.
const DISCONNECT_WAIT: Duration = Duration::from_secs(2);

/// How the actor authenticates once the host key is trusted.
///
/// Agent authentication is out of scope here (sshius-o93.7.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthMethod {
    /// Password authentication. The password is zeroized on drop.
    Password { password: SecretString },
    /// OpenSSH private key from a file, with an optional passphrase.
    KeyFile {
        path: PathBuf,
        passphrase: Option<SecretString>,
    },
}

/// What one connection attempt should do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionRequest {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: AuthMethod,
    /// Stored trust records for this target; the pure trust policy classifies
    /// the presented key against them.
    pub trust_records: Vec<TrustRecord>,
    /// Initial and default grid size for the PTY.
    pub cols: u32,
    pub rows: u32,
    pub term: String,
    /// Deadline for connect, handshake and the trust decision.
    pub connect_timeout: Duration,
}

impl Default for ConnectionRequest {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 22,
            username: String::new(),
            auth: AuthMethod::Password {
                password: SecretString::new(String::new()),
            },
            trust_records: Vec::new(),
            cols: 80,
            rows: 24,
            term: DEFAULT_TERM.to_owned(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }
}

impl ConnectionRequest {
    /// A request with password authentication for the given target.
    pub fn password(
        host: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        password: SecretString,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            username: username.into(),
            auth: AuthMethod::Password { password },
            ..Self::default()
        }
    }
}

/// A control command for the connection actor.
///
/// Connect is implicit at spawn. `Input` travels on its own bounded channel
/// (see [`ConnectionHandle::input`]) so backpressure applies to keystrokes
/// without ever delaying a `Cancel`, `Disconnect` or `Shutdown`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// User decision for a first-use host key.
    TrustDecision { accept: bool },
    /// Requested grid size; only the latest value matters.
    Resize { cols: u32, rows: u32 },
    /// Session input bytes. Bounded, with backpressure.
    Input(Vec<u8>),
    /// Politely close an active session.
    Disconnect,
    /// Abandon the attempt or session immediately.
    Cancel,
    /// Tear the actor down; used by [`ConnectionHandle::shutdown`] and drop.
    Shutdown,
}

/// An event a sync UI can poll from the connection actor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The state machine transitioned; `reason` is set for terminal states.
    State {
        state: ConnectionState,
        reason: Option<CloseReason>,
    },
    /// No stored trust record exists; a decision is required before
    /// authentication may start.
    TrustRequired {
        algorithm: String,
        fingerprint: String,
    },
    /// The presented key differs from the stored trust record. The
    /// connection closes with [`CloseReason::HostKeyMismatch`].
    HostKeyMismatch {
        algorithm: String,
        fingerprint: String,
        trusted_fingerprint: String,
    },
    /// The connection reached a terminal state.
    Closed(CloseReason),
}

/// Failures of the connection handle boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionError {
    /// The actor is gone; the connection is already closed.
    Closed,
    /// The input channel is full; the session is behind on output.
    Backpressure,
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => write!(f, "connection actor is closed"),
            Self::Backpressure => write!(f, "connection input channel is full"),
        }
    }
}

impl std::error::Error for ConnectionError {}

/// Owner-side handle of a running connection actor.
///
/// The data and event receivers move with the handle, so cloning is not
/// supported. Drop detaches the actor without blocking; [`shutdown`] is the
/// prompt, explicit teardown.
///
/// [`shutdown`]: Self::shutdown
pub struct ConnectionHandle {
    commands: mpsc::UnboundedSender<Command>,
    input: mpsc::Sender<Command>,
    data: mpsc::Receiver<Vec<u8>>,
    events: std_mpsc::Receiver<Event>,
    task: tokio::task::JoinHandle<()>,
}

impl ConnectionHandle {
    /// The next queued event, if any. Never blocks.
    pub fn try_event(&self) -> Option<Event> {
        self.events.try_recv().ok()
    }

    /// Whether the actor task has finished. [`shutdown`] detaches by
    /// aborting the task at its next await point; this reports when it
    /// actually stopped.
    ///
    /// [`shutdown`]: Self::shutdown
    pub fn task_finished(&self) -> bool {
        self.task.is_finished()
    }

    /// The next queued output chunk, if any. Never blocks.
    pub fn try_data(&mut self) -> Option<Vec<u8>> {
        self.data.try_recv().ok()
    }

    /// The next output chunk, awaiting the bounded channel. Returns `None`
    /// when the actor is gone.
    pub async fn data(&mut self) -> Option<Vec<u8>> {
        self.data.recv().await
    }

    /// Sends a command without waiting. `Input` reports
    /// [`ConnectionError::Backpressure`] when the bounded channel is full.
    pub fn command(&self, command: Command) -> Result<(), ConnectionError> {
        if matches!(command, Command::Input(_)) {
            match self.input.try_send(command) {
                Ok(()) => Ok(()),
                Err(TrySendError::Full(_)) => Err(ConnectionError::Backpressure),
                Err(TrySendError::Closed(_)) => Err(ConnectionError::Closed),
            }
        } else {
            self.commands
                .send(command)
                .map_err(|_| ConnectionError::Closed)
        }
    }

    /// Sends session input, waiting for capacity so backpressure propagates
    /// to the UI instead of dropping keystrokes.
    pub async fn input(&self, bytes: Vec<u8>) -> Result<(), ConnectionError> {
        self.input
            .send(Command::Input(bytes))
            .await
            .map_err(|_| ConnectionError::Closed)
    }

    /// Non-blocking variant of [`Self::input`] for a synchronous UI thread.
    ///
    /// Returns [`ConnectionError::Backpressure`] when the bounded input channel
    /// is full; the caller keeps the bytes and retries instead of dropping
    /// them. The channel is bounded, so this can never grow without limit.
    pub fn try_input(&self, bytes: Vec<u8>) -> Result<(), ConnectionError> {
        use tokio::sync::mpsc::error::TrySendError;

        match self.input.try_send(Command::Input(bytes)) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(ConnectionError::Backpressure),
            Err(TrySendError::Closed(_)) => Err(ConnectionError::Closed),
        }
    }

    /// Answers a pending first-use host-key prompt.
    pub fn trust_decision(&self, accept: bool) -> Result<(), ConnectionError> {
        self.command(Command::TrustDecision { accept })
    }

    /// Requests a grid resize. Sizes sent before the channel exists are
    /// coalesced; the latest size is used for the PTY.
    pub fn resize(&self, cols: u32, rows: u32) -> Result<(), ConnectionError> {
        self.command(Command::Resize { cols, rows })
    }

    /// Politely disconnects an active session.
    pub fn disconnect(&self) -> Result<(), ConnectionError> {
        self.command(Command::Disconnect)
    }

    /// Abandons the attempt or session immediately.
    pub fn cancel(&self) -> Result<(), ConnectionError> {
        self.command(Command::Cancel)
    }

    /// Tears the actor down and detaches without waiting. Returns promptly
    /// and never panics, even if the transport is hung: the task is aborted
    /// at its next await point instead of being joined.
    pub fn shutdown(self) -> Result<(), ConnectionError> {
        let _ = self.command(Command::Shutdown);
        self.task.abort();
        Ok(())
    }
}

impl Drop for ConnectionHandle {
    fn drop(&mut self) {
        // Detach without blocking: a dropped handle must never stall the UI.
        // Dropping the senders also signals the actor to close itself.
        let _ = self.commands.send(Command::Shutdown);
    }
}

/// Starts the connection actor for one pane.
///
/// Must be called from a Tokio runtime context; the task runs on the caller's
/// runtime (the application runtime, never the UI thread).
pub fn spawn_connection(request: ConnectionRequest) -> ConnectionHandle {
    let (commands_tx, commands_rx) = mpsc::unbounded_channel();
    let (input_tx, input_rx) = mpsc::channel(INPUT_CHANNEL_CAPACITY);
    let (data_tx, data_rx) = mpsc::channel(DATA_CHANNEL_CAPACITY);
    let (events_tx, events_rx) = std_mpsc::channel();

    let task = tokio::spawn(run_connection(
        request,
        commands_rx,
        input_rx,
        data_tx,
        events_tx,
    ));

    ConnectionHandle {
        commands: commands_tx,
        input: input_tx,
        data: data_rx,
        events: events_rx,
        task,
    }
}

// ---------------------------------------------------------------------------
// Trust gate
// ---------------------------------------------------------------------------

/// What the host-key callback reports to the actor loop.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HostKeyObservation {
    /// The presented key matched a stored record.
    Trusted,
    /// First use: a decision is needed before authentication may start.
    FirstUse { presented: PresentedKey },
    /// A different key is already trusted for this target.
    Mismatch {
        presented: PresentedKey,
        trusted_fingerprint: String,
    },
}

/// Shared state between the actor loop and the russh host-key callback.
struct TrustGate {
    /// The user's first-use decision, if it has arrived.
    decision: Mutex<Option<bool>>,
    /// Signals decision updates.
    notify: Notify,
    /// Reports the classification outcome to the actor loop.
    observation_tx: watch::Sender<Option<HostKeyObservation>>,
}

impl TrustGate {
    fn new() -> (Self, watch::Receiver<Option<HostKeyObservation>>) {
        let (observation_tx, observation_rx) = watch::channel(None);
        (
            Self {
                decision: Mutex::new(None),
                notify: Notify::new(),
                observation_tx,
            },
            observation_rx,
        )
    }

    /// Reports the host-key classification to the actor loop.
    fn report(&self, observation: HostKeyObservation) {
        self.observation_tx.send_replace(Some(observation));
    }

    fn observation(&self) -> Option<HostKeyObservation> {
        self.observation_tx.borrow().clone()
    }

    /// Records the user's decision. The first decision wins, so a granted
    /// trust decision cannot be revoked by a late denial.
    async fn decide(&self, accept: bool) {
        let mut decision = self.decision.lock().await;
        if decision.is_none() {
            *decision = Some(accept);
        }
        drop(decision);
        // notify_one stores a permit when no waiter is registered yet, so a
        // decision published between the waiter's check and its await is
        // observed instead of lost.
        self.notify.notify_one();
    }

    /// Waits for a decision, bounded by the connect deadline. A timeout is a
    /// denial: verification always fails closed.
    async fn requested_decision(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, self.wait_decision())
            .await
            .unwrap_or(false)
    }

    async fn wait_decision(&self) -> bool {
        loop {
            // Create the notified future BEFORE re-checking the decision, so
            // a decision published in between is observed instead of lost.
            let notified = self.notify.notified();
            if let Some(accept) = *self.decision.lock().await {
                return accept;
            }
            notified.await;
        }
    }
}

/// The russh client handler. Only `check_server_key` is overridden; the
/// default rejects every key, which remains the outcome for any path that
/// fails to reach the trust policy.
struct ActorHandler {
    gate: Arc<TrustGate>,
    records: Vec<TrustRecord>,
    host: String,
    port: u16,
    decision_timeout: Duration,
}

impl ActorHandler {
    /// Classifies a presented key purely from the trust policy and the
    /// caller-supplied records, and returns whether the key may be accepted.
    ///
    /// A mismatch is never accepted, even with a trust decision, and a first
    /// use is never accepted without one. There is no accept-all path.
    async fn evaluate(&self, key: &russh::keys::PublicKeyOrCertificate) -> HostKeyObservation {
        let presented = describe_key(key);

        match classify_host_key(&self.records, &self.host, self.port, &presented) {
            TrustVerdict::Trusted => HostKeyObservation::Trusted,
            TrustVerdict::FirstUse => HostKeyObservation::FirstUse { presented },
            TrustVerdict::Mismatch {
                trusted_fingerprint,
            } => HostKeyObservation::Mismatch {
                presented,
                trusted_fingerprint,
            },
        }
    }
}

impl client::Handler for ActorHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let observation = self.evaluate(key).await;

        match observation {
            HostKeyObservation::Trusted => {
                self.gate.report(observation);
                Ok(true)
            }
            HostKeyObservation::FirstUse { .. } => {
                self.gate.report(observation);
                // A first use needs an explicit decision; no decision is a
                // rejection. Fail closed.
                let decision = self.gate.requested_decision(self.decision_timeout).await;
                Ok(decision)
            }
            HostKeyObservation::Mismatch { .. } => {
                // A changed key is always rejected. Never accept.
                self.gate.report(observation);
                Ok(false)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Actor session
// ---------------------------------------------------------------------------

/// The actor's view of one connection: the machine, event publication and
/// coalesced session state.
struct Session {
    machine: ConnectionMachine,
    target: String,
    events: std_mpsc::Sender<Event>,
    data: mpsc::Sender<Vec<u8>>,
    /// Latest requested grid size; resize is coalesced, latest wins.
    cols: u32,
    rows: u32,
    /// Set when a resize arrived while the loop was busy; flushed once per
    /// iteration as a single window-change request.
    pending_resize: Option<(u32, u32)>,
    /// Exit status reported by the remote shell, if any.
    exit_status: Option<u32>,
}

impl Session {
    /// Applies a machine event and publishes the resulting state. A rejected
    /// event is logged and ignored; the machine itself stays untouched.
    fn apply(&mut self, event: ConnectionEvent) {
        let from = self.machine.state();
        match self.machine.apply(event) {
            Ok(to) => {
                log::debug!(target: "sshius_ssh", "connection to {}: {} -> {}", self.target, from.label(), to.label());
                self.emit_state(to);
            }
            Err(rejected) => {
                log::warn!(target: "sshius_ssh", "connection to {}: rejected transition: {rejected}", self.target);
            }
        }
    }

    fn emit_state(&self, state: ConnectionState) {
        let _ = self.events.send(Event::State {
            state,
            reason: self.machine.close_reason(),
        });
    }

    fn emit_event(&self, event: Event) {
        let _ = self.events.send(event);
    }

    fn state(&self) -> ConnectionState {
        self.machine.state()
    }

    fn is_closed(&self) -> bool {
        self.machine.state().is_terminal()
    }

    fn close_reason(&self) -> Option<CloseReason> {
        self.machine.close_reason()
    }

    /// Records a resize request. Coalescing keeps only the latest size: sizes
    /// sent before the channel exists are stored and used for the PTY, sizes
    /// sent while active produce one window-change request each flush.
    fn record_resize(&mut self, cols: u32, rows: u32) {
        self.cols = cols;
        self.rows = rows;
        self.pending_resize = Some((cols, rows));
    }

    /// Closes the machine with a typed reason. The closest machine event for
    /// the reason is applied first; `Cancel` is the valid fallback for any
    /// state before the terminal one.
    fn close_as(&mut self, reason: CloseReason) {
        if self.is_closed() {
            return;
        }

        // A protocol failure during the connect stage: the machine has no
        // direct exit from Connecting, but the handshake did progress past
        // the TCP connect, so route through VerifyingHost.
        if reason == CloseReason::Protocol && self.state() == ConnectionState::Connecting {
            self.apply(ConnectionEvent::HandshakeComplete);
            self.apply(ConnectionEvent::ProtocolError);
            log::warn!(target: "sshius_ssh", "connection to {} closed: {}", self.target, reason);
            return;
        }

        let event = close_event_for(reason);
        if let Some(event) = event
            && self.machine.apply(event).is_ok()
        {
            log::debug!(target: "sshius_ssh", "connection to {}: {} ({})", self.target, self.state().label(), reason);
            self.emit_state(self.state());
            return;
        }

        self.apply(ConnectionEvent::Cancel);
        log::warn!(target: "sshius_ssh", "connection to {} closed: {}", self.target, reason);
    }

    /// First use reached the trust prompt, possibly before the connect task
    /// finished (a denial or transport error can race it).
    fn apply_first_use_prompt(&mut self, presented: &PresentedKey) {
        if self.is_closed() {
            return;
        }
        if self.state() == ConnectionState::Connecting {
            self.apply(ConnectionEvent::HandshakeComplete);
            self.apply(ConnectionEvent::HostTrustRequired);
        }
        self.emit_event(Event::TrustRequired {
            algorithm: presented.algorithm.clone(),
            fingerprint: presented.fingerprint.clone(),
        });
    }

    /// A changed key: report the mismatch, reject, and close with the
    /// mismatch reason. Never accepts.
    fn apply_host_key_mismatch(&mut self, presented: &PresentedKey, trusted_fingerprint: &str) {
        if self.is_closed() {
            return;
        }
        if self.state() == ConnectionState::Connecting {
            self.apply(ConnectionEvent::HandshakeComplete);
        }
        if self.state() == ConnectionState::VerifyingHost {
            self.apply(ConnectionEvent::HostKeyMismatch);
            self.emit_event(Event::HostKeyMismatch {
                algorithm: presented.algorithm.clone(),
                fingerprint: presented.fingerprint.clone(),
                trusted_fingerprint: trusted_fingerprint.to_owned(),
            });
            self.apply(ConnectionEvent::MismatchAcknowledged);
        }
    }
}

/// The machine event that directly expresses a close reason, if one exists.
fn close_event_for(reason: CloseReason) -> Option<ConnectionEvent> {
    use CloseReason as R;
    use ConnectionEvent as E;

    match reason {
        R::Unreachable => Some(E::Unreachable),
        R::Timeout => Some(E::Timeout),
        R::HostKeyMismatch => None,
        R::Authentication => Some(E::AuthenticationFailed),
        R::Channel => Some(E::ChannelFailed),
        R::Protocol => Some(E::ProtocolError),
        R::RemoteClosed => Some(E::RemoteClosed),
        R::NetworkLost => Some(E::NetworkLost),
        R::SessionEnded => Some(E::SessionEnded),
        R::LocalClosed | R::Cancelled => None,
    }
}

async fn run_connection(
    request: ConnectionRequest,
    mut commands: mpsc::UnboundedReceiver<Command>,
    mut input: mpsc::Receiver<Command>,
    data: mpsc::Sender<Vec<u8>>,
    events: std_mpsc::Sender<Event>,
) {
    let target = redact_target(&request.username, &request.host, request.port);
    let mut session = Session {
        machine: ConnectionMachine::new(),
        target: target.clone(),
        events: events.clone(),
        data,
        cols: request.cols,
        rows: request.rows,
        pending_resize: None,
        exit_status: None,
    };

    session.apply(ConnectionEvent::Connect);
    if !session.is_closed() {
        match connect_stage(&mut session, &request, &mut commands).await {
            StageResult::Done(reason) => session.close_as(reason),
            StageResult::Continue(handle, observation) => {
                session_stage(
                    &mut session,
                    &request,
                    handle,
                    &mut commands,
                    &mut input,
                    observation,
                )
                .await;
            }
        }
    }

    if let Some(reason) = session.close_reason() {
        let _ = events.send(Event::Closed(reason));
    }
}

enum StageResult {
    /// The connection closed during the connect stage.
    Done(CloseReason),
    /// The transport is up and the host key was accepted (trusted record or
    /// granted first use).
    Continue(Handle<ActorHandler>, HostKeyObservation),
}

/// Connect, verify the host key and hand the transport over for
/// authentication.
async fn connect_stage(
    session: &mut Session,
    request: &ConnectionRequest,
    commands: &mut mpsc::UnboundedReceiver<Command>,
) -> StageResult {
    let (gate, observation_rx) = TrustGate::new();
    let gate = Arc::new(gate);
    let handler = ActorHandler {
        gate: gate.clone(),
        records: request.trust_records.clone(),
        host: request.host.clone(),
        port: request.port,
        decision_timeout: request.connect_timeout,
    };

    // Keepalive and inactivity handling are explicitly left unconfigured:
    // they were not behaviorally validated in the research probe and stay for
    // the SSH integration suite (sshius-o93.7.16).
    let config = Arc::new(client::Config {
        inactivity_timeout: None,
        keepalive_interval: None,
        ..client::Config::default()
    });

    let address = (request.host.clone(), request.port);
    let mut connect_task = tokio::spawn(client::connect(config, address, handler));

    let result = tokio::time::timeout(
        request.connect_timeout,
        await_connect_stage(session, &gate, observation_rx, commands, &mut connect_task),
    )
    .await;

    match result {
        // The stage loop resolved on its own.
        Ok(stage) => {
            connect_task.abort();
            stage
        }
        // The stage deadline elapsed: connect, handshake or the trust
        // decision took too long.
        Err(_elapsed) => {
            connect_task.abort();
            StageResult::Done(CloseReason::Timeout)
        }
    }
}

/// Selects between commands, host-key observations and connect completion.
///
/// Cancel and Shutdown always win: they abort the connect task immediately,
/// so cancellation completes promptly even during a stalled handshake.
async fn await_connect_stage(
    session: &mut Session,
    gate: &Arc<TrustGate>,
    mut observation_rx: watch::Receiver<Option<HostKeyObservation>>,
    commands: &mut mpsc::UnboundedReceiver<Command>,
    connect_task: &mut tokio::task::JoinHandle<Result<Handle<ActorHandler>, russh::Error>>,
) -> StageResult {
    loop {
        tokio::select! {
            biased;

            command = commands.recv() => match command {
                Some(Command::TrustDecision { accept }) => gate.decide(accept).await,
                Some(Command::Resize { cols, rows }) => {
                    // Coalesced: only the latest size reaches the PTY.
                    session.record_resize(cols, rows);
                }
                Some(Command::Disconnect) | Some(Command::Input(_)) => {}
                Some(Command::Cancel) | Some(Command::Shutdown) | None => {
                    connect_task.abort();
                    return StageResult::Done(CloseReason::Cancelled);
                }
            },

            changed = observation_rx.changed(), if gate.observation().is_none() => {
                if changed.is_err() {
                    connect_task.abort();
                    return StageResult::Done(CloseReason::Protocol);
                }
                match gate.observation() {
                    Some(HostKeyObservation::Trusted) => {}
                    Some(HostKeyObservation::FirstUse { presented }) => {
                        session.apply_first_use_prompt(&presented);
                    }
                    Some(HostKeyObservation::Mismatch {
                        presented,
                        trusted_fingerprint,
                    }) => {
                        session.apply_host_key_mismatch(&presented, &trusted_fingerprint);
                        // Close with the mismatch reason; never accept.
                        connect_task.abort();
                        return StageResult::Done(CloseReason::HostKeyMismatch);
                    }
                    None => {}
                }
            },

            connected = &mut *connect_task => {
                match connected {
                    Ok(Ok(handle)) => {
                        match gate.observation() {
                            Some(HostKeyObservation::Trusted) => {
                                if session.state() == ConnectionState::Connecting {
                                    session.apply(ConnectionEvent::HandshakeComplete);
                                }
                                session.apply(ConnectionEvent::HostTrusted);
                                return StageResult::Continue(handle, HostKeyObservation::Trusted);
                            }
                            Some(HostKeyObservation::FirstUse { presented }) => {
                                // The observation was processed and a grant
                                // decision let the handshake finish.
                                if session.state() == ConnectionState::Connecting {
                                    session.apply_first_use_prompt(&presented);
                                }
                                session.apply(ConnectionEvent::TrustGranted);
                                return StageResult::Continue(handle, HostKeyObservation::FirstUse { presented });
                            }
                            _ => {
                                // The handler always resolves the trust gate
                                // before connect can succeed.
                                connect_task.abort();
                                return StageResult::Done(CloseReason::Protocol);
                            }
                        }
                    }
                    Ok(Err(error)) => {
                        connect_task.abort();
                        let reason = close_reason_for_connect(session, gate, &error);
                        return StageResult::Done(reason);
                    }
                    // The connect task panicked; treat as a protocol failure.
                    Err(join_error) => {
                        connect_task.abort();
                        log::error!(target: "sshius_ssh", "connect task failed: {join_error}");
                        return StageResult::Done(CloseReason::Protocol);
                    }
                }
            },
        }
    }
}

/// Maps a failed connect to a close reason, taking the trust outcome into
/// account: a rejected first use and a decision timeout both close as a user
/// cancellation because no session was established. A mismatch applies its
/// own machine sequence first so its reason is never relabelled.
fn close_reason_for_connect(
    session: &mut Session,
    gate: &Arc<TrustGate>,
    error: &russh::Error,
) -> CloseReason {
    match gate.observation() {
        Some(HostKeyObservation::Mismatch {
            presented,
            trusted_fingerprint,
        }) => {
            session.apply_host_key_mismatch(&presented, &trusted_fingerprint);
            CloseReason::HostKeyMismatch
        }
        Some(HostKeyObservation::FirstUse { .. }) => CloseReason::Cancelled,
        _ => map_transport_error(error, CloseReason::Unreachable),
    }
}

/// Runs authentication, the session channel and the interactive loop until
/// the connection closes for any reason.
#[allow(clippy::too_many_arguments)]
async fn session_stage(
    session: &mut Session,
    request: &ConnectionRequest,
    mut handle: Handle<ActorHandler>,
    commands: &mut mpsc::UnboundedReceiver<Command>,
    input: &mut mpsc::Receiver<Command>,
    _observation: HostKeyObservation,
) {
    // Trusted record or granted first use; recorded for later stages.
    // The machine is in Authenticating: connect_stage applied the host-key
    // transitions before handing the transport over.
    if authenticate(session, &mut handle, request).await.is_none() {
        return;
    }

    let Some(channel) = open_channel(session, &mut handle, request).await else {
        return;
    };
    let (read, write) = channel.split();

    interactive_loop(session, &mut handle, commands, input, read, write).await;
}

/// Authenticates the user. Returns `None` once the machine is closed.
async fn authenticate(
    session: &mut Session,
    handle: &mut Handle<ActorHandler>,
    request: &ConnectionRequest,
) -> Option<()> {
    let result =
        tokio::time::timeout(request.connect_timeout, authenticate_once(handle, request)).await;

    match result {
        Ok(Ok(true)) => {
            session.apply(ConnectionEvent::Authenticated);
            Some(())
        }
        Ok(Ok(false)) => {
            log::warn!(target: "sshius_ssh", "authentication rejected for {}", session.target);
            session.apply(ConnectionEvent::AuthenticationFailed);
            None
        }
        Ok(Err(error)) => {
            log::warn!(
                target: "sshius_ssh",
                "authentication transport error for {}: {}",
                session.target,
                error_class(&error)
            );
            let reason = map_transport_error(&error, CloseReason::NetworkLost);
            session.close_as(reason);
            None
        }
        Err(_elapsed) => {
            session.close_as(CloseReason::Timeout);
            None
        }
    }
}

async fn authenticate_once(
    handle: &mut Handle<ActorHandler>,
    request: &ConnectionRequest,
) -> Result<bool, russh::Error> {
    match &request.auth {
        AuthMethod::Password { password } => {
            let result: AuthResult = handle
                .authenticate_password(request.username.clone(), password.expose().to_owned())
                .await?;
            Ok(result.success())
        }
        AuthMethod::KeyFile { path, passphrase } => {
            let contents = Zeroizing::new(
                std::fs::read_to_string(path).map_err(|_| russh::Error::CouldNotReadKey)?,
            );
            let key: PrivateKey =
                decode_secret_key(&contents, passphrase.as_ref().map(|p| p.expose()))?;

            let hash_alg = if matches!(key.algorithm(), Algorithm::Rsa { .. }) {
                // RSA needs the negotiated signature hash.
                handle.best_supported_rsa_hash().await?.unwrap_or(None)
            } else {
                None
            };

            let result = handle
                .authenticate_publickey(
                    request.username.clone(),
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                )
                .await?;
            Ok(result.success())
        }
    }
}

/// Opens the session channel, requests the PTY with the latest grid size and
/// requests a shell. Returns `None` once the machine is closed.
async fn open_channel(
    session: &mut Session,
    handle: &mut Handle<ActorHandler>,
    request: &ConnectionRequest,
) -> Option<russh::Channel<Msg>> {
    let mut channel = match handle.channel_open_session().await {
        Ok(channel) => channel,
        Err(error) => {
            log::warn!(
                target: "sshius_ssh",
                "channel open failed for {}: {}",
                session.target,
                error_class(&error)
            );
            session.apply(ConnectionEvent::ChannelFailed);
            return None;
        }
    };

    if let Err(error) = channel
        .request_pty(true, &request.term, session.cols, session.rows, 0, 0, &[])
        .await
    {
        log::warn!(
            target: "sshius_ssh",
            "PTY request failed for {}: {}",
            session.target,
            error_class(&error)
        );
        session.close_as(channel_stage_reason(&error));
        return None;
    }
    if let Err(error) = channel.request_shell(true).await {
        log::warn!(
            target: "sshius_ssh",
            "shell request failed for {}: {}",
            session.target,
            error_class(&error)
        );
        session.close_as(channel_stage_reason(&error));
        return None;
    }

    // Consume the two replies. Any failure closes with the channel reason.
    for _ in 0..2 {
        match channel.wait().await {
            Some(ChannelMsg::Success) => {}
            Some(ChannelMsg::Failure) => {
                log::warn!(target: "sshius_ssh", "PTY/shell request rejected for {}", session.target);
                session.apply(ConnectionEvent::ChannelFailed);
                return None;
            }
            // The channel or transport died before the replies arrived.
            Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                session.apply(ConnectionEvent::RemoteClosed);
                return None;
            }
            _ => {}
        }
    }

    session.apply(ConnectionEvent::ChannelOpened);
    Some(channel)
}

/// Maps an error from the channel stage: a dead transport is network loss,
/// any other channel failure is the channel class.
fn channel_stage_reason(error: &russh::Error) -> CloseReason {
    map_transport_error(error, CloseReason::Channel)
}

/// A pending outbound item that must never block control commands.
///
/// Delivery attempts clone the payload, so an interrupted attempt loses
/// nothing: the item stays queued and is retried until the session ends.
enum Pending {
    /// Session input bytes waiting for the channel window.
    Input(Vec<u8>),
    /// Output bytes waiting for the pane consumer.
    Output(Vec<u8>),
    /// A coalesced window-change request; only the latest size is sent.
    Resize { cols: u32, rows: u32 },
}

/// The result of one delivery attempt.
enum Delivery {
    /// The item reached its sink.
    Sent,
    /// The SSH channel writer failed; the transport is gone.
    TransportLost,
    /// The pane consumer is gone; the session cannot continue.
    ConsumerGone,
}

/// Delivers pending input bytes and window-change requests to the SSH
/// channel writer.
trait ChannelSink {
    async fn deliver(&self, item: &Pending) -> Delivery;
}

/// The production sink, bound to the live session channel.
struct ChannelWriter<'a> {
    write: &'a ChannelWriteHalf<Msg>,
}

impl ChannelSink for ChannelWriter<'_> {
    async fn deliver(&self, item: &Pending) -> Delivery {
        let result = match item {
            Pending::Input(bytes) => self.write.data_bytes(bytes.clone()).await,
            // Output items are routed to the consumer, never here.
            Pending::Output(_) => return Delivery::Sent,
            Pending::Resize { cols, rows } => self.write.window_change(*cols, *rows, 0, 0).await,
        };
        match result {
            Ok(()) => Delivery::Sent,
            Err(error) => {
                log::warn!(target: "sshius_ssh", "channel write failed: {}", error_class(&error));
                Delivery::TransportLost
            }
        }
    }
}

/// What a control command means for a running loop.
enum ControlOutcome {
    /// The command was handled or ignored; keep going.
    KeepGoing,
    /// Cancel was applied; the machine is closed.
    Cancelled,
    /// Disconnect or Shutdown was applied; the machine is in Disconnecting
    /// and the caller must finish the bounded local teardown.
    Teardown,
}

/// Applies one control command to the session. Shared by the interactive
/// loop and the responsive flush so Cancel and Shutdown always win.
fn apply_control_command(session: &mut Session, command: Option<Command>) -> ControlOutcome {
    match command {
        Some(Command::Resize { cols, rows }) => {
            session.record_resize(cols, rows);
            ControlOutcome::KeepGoing
        }
        Some(Command::TrustDecision { .. }) | Some(Command::Input(_)) => ControlOutcome::KeepGoing,
        Some(Command::Cancel) => {
            session.apply(ConnectionEvent::Cancel);
            ControlOutcome::Cancelled
        }
        Some(Command::Disconnect) => {
            session.apply(ConnectionEvent::Disconnect);
            ControlOutcome::Teardown
        }
        Some(Command::Shutdown) | None => {
            session.apply(ConnectionEvent::Disconnect);
            ControlOutcome::Teardown
        }
    }
}

/// What one flush pass decided.
enum FlushOutcome {
    /// Every pending item was delivered; the session keeps running.
    Continue,
    /// The machine is closed; stop immediately.
    Stop,
    /// The machine is in Disconnecting; finish the bounded local teardown.
    Teardown,
}

/// Delivers pending items while remaining responsive to control commands.
///
/// A stalled channel write or a stopped pane consumer can therefore delay a
/// `Cancel` or `Shutdown` by nothing: the delivery attempt is selected
/// against the control channel, an interrupted attempt is retried later, and
/// bytes are never dropped while the session lives.
async fn flush_pending<S: ChannelSink>(
    session: &mut Session,
    commands: &mut mpsc::UnboundedReceiver<Command>,
    consumer: &mpsc::Sender<Vec<u8>>,
    sink: &S,
    pending: &mut Option<Pending>,
) -> FlushOutcome {
    loop {
        let item = match pending.take() {
            Some(item) => item,
            // A resize recorded while another item was in flight is folded
            // into the same queue, so a stalled window-change write also
            // cannot block cancellation.
            None => match session.pending_resize.take() {
                Some((cols, rows)) => Pending::Resize { cols, rows },
                None => return FlushOutcome::Continue,
            },
        };

        let attempt = async {
            match &item {
                Pending::Output(bytes) => match consumer.send(bytes.clone()).await {
                    Ok(()) => Delivery::Sent,
                    Err(_) => Delivery::ConsumerGone,
                },
                other => sink.deliver(other).await,
            }
        };

        tokio::select! {
            biased;

            command = commands.recv() => {
                match apply_control_command(session, command) {
                    // The delivery was interrupted, not completed: put the
                    // item back so the next pass retries it. Dropping it here
                    // would lose bytes the peer already sent.
                    ControlOutcome::KeepGoing => *pending = Some(item),
                    // Cancelling or tearing down closes the session, so the
                    // undelivered bytes are no longer meaningful.
                    ControlOutcome::Cancelled => return FlushOutcome::Stop,
                    ControlOutcome::Teardown => return FlushOutcome::Teardown,
                }
            }

            outcome = attempt => {
                match outcome {
                    Delivery::Sent => {}
                    Delivery::TransportLost => {
                        session.close_as(CloseReason::NetworkLost);
                        return FlushOutcome::Stop;
                    }
                    Delivery::ConsumerGone => {
                        // The pane stopped consuming; the session cannot
                        // continue and closes from the local side.
                        session.apply(ConnectionEvent::Disconnect);
                        return FlushOutcome::Teardown;
                    }
                }
            }
        }
    }
}

/// The active-session loop: forwards channel output, forwards input and
/// resize, and handles disconnect, cancel, shutdown and network loss.
async fn interactive_loop(
    session: &mut Session,
    handle: &mut Handle<ActorHandler>,
    commands: &mut mpsc::UnboundedReceiver<Command>,
    input: &mut mpsc::Receiver<Command>,
    mut read: ChannelReadHalf,
    write: ChannelWriteHalf<Msg>,
) {
    // Input typed before the session was live is discarded: the design
    // ignores input while the session is not Active.
    while input.try_recv().is_ok() {}

    // Cloned so a delivery attempt can borrow it while the session is
    // updated by a command that interrupted the attempt.
    let consumer = session.data.clone();
    let sink = ChannelWriter { write: &write };
    // At loop entry the previous flush drained everything, so a new item can
    // be queued directly.
    let mut pending: Option<Pending> = None;

    loop {
        tokio::select! {
            biased;

            command = commands.recv() => {
                match apply_control_command(session, command) {
                    ControlOutcome::KeepGoing => {}
                    ControlOutcome::Cancelled => return,
                    ControlOutcome::Teardown => {
                        drop_transport(handle).await;
                        session.apply(ConnectionEvent::Disconnected);
                        return;
                    }
                }
            }

            command = input.recv() => {
                match command {
                    Some(Command::Input(bytes)) => pending = Some(Pending::Input(bytes)),
                    Some(_) => {}
                    // Every input sender is gone; the pane cannot continue.
                    None => {
                        session.apply(ConnectionEvent::Disconnect);
                        drop_transport(handle).await;
                        session.apply(ConnectionEvent::Disconnected);
                        return;
                    }
                }
            }

            message = read.wait() => {
                match message {
                    Some(ChannelMsg::Data { data }) => {
                        pending = Some(Pending::Output(data.to_vec()));
                    }
                    // stderr is routed with stdout; the byte pipeline task
                    // (sshius-o93.7.9) decides the final split.
                    Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                        pending = Some(Pending::Output(data.to_vec()));
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        session.exit_status = Some(exit_status);
                    }
                    Some(ChannelMsg::WindowAdjusted { .. }) => {
                        log::debug!(target: "sshius_ssh", "channel window adjusted");
                    }
                    // The shell is done: EOF or close ends the session. With
                    // a recorded exit status it is a shell exit, otherwise a
                    // remote close.
                    Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                        let reason = match session.exit_status {
                            Some(_) => CloseReason::SessionEnded,
                            None => CloseReason::RemoteClosed,
                        };
                        session.close_as(reason);
                        return;
                    }
                    _ => {}
                }
            }
        }

        // Deliver the pending item, staying responsive to Cancel and
        // Shutdown; an interrupted attempt is retried, never dropped.
        match flush_pending(session, commands, &consumer, &sink, &mut pending).await {
            FlushOutcome::Continue => {}
            FlushOutcome::Stop => return,
            FlushOutcome::Teardown => {
                drop_transport(handle).await;
                session.apply(ConnectionEvent::Disconnected);
                return;
            }
        }
    }
}

/// Sends a disconnect message and waits a bounded time for the transport to
/// close. A hung disconnect never blocks: every step has a deadline.
async fn drop_transport(handle: &mut Handle<ActorHandler>) {
    let _ = tokio::time::timeout(
        DISCONNECT_WAIT,
        handle.disconnect(Disconnect::ByApplication, "disconnected", "en-US"),
    )
    .await;

    let deadline = Instant::now() + DISCONNECT_WAIT;
    while !handle.is_closed() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

// ---------------------------------------------------------------------------
// Error mapping
// ---------------------------------------------------------------------------

/// Maps a transport error to a close reason. `fallback` decides the class for
/// generic I/O errors: `Unreachable` during connect, `Channel` in the channel
/// stage, `NetworkLost` afterwards.
fn map_transport_error(error: &russh::Error, fallback: CloseReason) -> CloseReason {
    use russh::Error as E;

    match error {
        E::HUP => CloseReason::NetworkLost,
        E::Disconnect => CloseReason::RemoteClosed,
        E::ConnectionTimeout | E::KeepaliveTimeout | E::InactivityTimeout => CloseReason::Timeout,
        E::RecvError | E::SendError => CloseReason::NetworkLost,
        E::IO(io) => map_io_error(io, fallback),
        _ => CloseReason::Protocol,
    }
}

fn map_io_error(error: &std::io::Error, fallback: CloseReason) -> CloseReason {
    use std::io::ErrorKind;

    match error.kind() {
        ErrorKind::TimedOut => CloseReason::Timeout,
        ErrorKind::ConnectionRefused
        | ErrorKind::AddrNotAvailable
        | ErrorKind::HostUnreachable
        | ErrorKind::NetworkUnreachable
        | ErrorKind::NotFound => CloseReason::Unreachable,
        ErrorKind::BrokenPipe
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::NotConnected => CloseReason::NetworkLost,
        _ => fallback,
    }
}

/// A stable, non-secret error class label for logs. Never carries key
/// material, credentials or terminal byte content.
fn error_class(error: &russh::Error) -> &'static str {
    use russh::Error as E;

    match error {
        E::CouldNotReadKey => "key-unreadable",
        E::KexInit | E::Kex | E::NoCommonAlgo { .. } => "key-exchange",
        E::Version => "protocol-version",
        E::PacketAuth | E::DecryptionError => "integrity",
        E::Inconsistent | E::StrictKeyExchangeViolation { .. } => "protocol",
        E::UnknownKey | E::KeyChanged { .. } | E::WrongServerSig => "host-key",
        E::NotAuthenticated | E::UnsupportedAuthMethod | E::NoAuthMethod => "authentication",
        E::ChannelOpenFailure(_) | E::WrongChannel => "channel",
        E::HUP => "hangup",
        E::Disconnect => "disconnected",
        E::ConnectionTimeout | E::KeepaliveTimeout | E::InactivityTimeout => "timeout",
        E::SendError | E::RecvError => "transport",
        E::IO(_) => "io",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::client::Handler as _;
    use russh::keys::PublicKeyOrCertificate;
    use russh::keys::ssh_key::PublicKey;
    use std::net::TcpListener;
    use std::str::FromStr;
    use tokio::time::{Instant, sleep};

    /// Fixed test key; public key material is not a secret.
    const TEST_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFpiBq9Hr7mqnhJk3g6+zUOPEzS6v+mX+wvQiaiMyYiu \
         sshius-test";

    fn test_key() -> PublicKeyOrCertificate {
        PublicKeyOrCertificate::from(PublicKey::from_str(TEST_KEY).expect("valid test key"))
    }

    /// Polls events until the connection closes, bounded by `deadline`.
    async fn wait_closed(handle: &ConnectionHandle, deadline: Duration) -> Option<CloseReason> {
        let start = Instant::now();
        loop {
            if let Some(Event::Closed(reason)) = handle.try_event() {
                return Some(reason);
            }
            if start.elapsed() > deadline {
                return None;
            }
            sleep(Duration::from_millis(5)).await;
        }
    }

    /// A listener whose connections are accepted by the kernel but never
    /// answered: the TCP connect succeeds and the SSH handshake stalls, which
    /// is what a silent peer does. It is a network fixture, not an SSH server.
    struct StallListener {
        listener: TcpListener,
    }

    impl StallListener {
        fn spawn() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let raw = listener.try_clone().expect("clone listener");
            std::thread::spawn(move || {
                for stream in raw.incoming() {
                    match stream {
                        Ok(stream) => {
                            // Accept and hold the socket without sending a
                            // byte so the handshake stays pending.
                            std::thread::spawn(move || {
                                std::thread::sleep(Duration::from_secs(10));
                                drop(stream);
                            });
                        }
                        Err(_) => break,
                    }
                }
            });
            Self { listener }
        }

        fn port(&self) -> u16 {
            self.listener.local_addr().expect("bound").port()
        }
    }

    fn stalled_request(port: u16) -> ConnectionRequest {
        ConnectionRequest::password("127.0.0.1", port, "tester", SecretString::new("unused"))
    }

    /// Builds a session whose machine is in the given state.
    fn session_at(machine: ConnectionMachine, data: mpsc::Sender<Vec<u8>>) -> Session {
        let (events, _events_rx) = std_mpsc::channel();
        Session {
            machine,
            target: "test-target".into(),
            events,
            data,
            cols: 80,
            rows: 24,
            pending_resize: None,
            exit_status: None,
        }
    }

    fn idle_session(data: mpsc::Sender<Vec<u8>>) -> Session {
        session_at(ConnectionMachine::new(), data)
    }

    fn active_session(data: mpsc::Sender<Vec<u8>>) -> Session {
        let mut machine = ConnectionMachine::new();
        for event in [
            ConnectionEvent::Connect,
            ConnectionEvent::HandshakeComplete,
            ConnectionEvent::HostTrusted,
            ConnectionEvent::Authenticated,
            ConnectionEvent::ChannelOpened,
        ] {
            machine.apply(event).expect("valid transition");
        }
        session_at(machine, data)
    }

    /// A sink that records window-change deliveries. These tests never
    /// enqueue input items, and output items must go to the consumer, so any
    /// other delivery reaching the sink is a routing bug.
    struct RecordingSink {
        window_changes: std::sync::Mutex<Vec<(u32, u32)>>,
    }

    impl RecordingSink {
        fn new() -> Self {
            Self {
                window_changes: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn recorded(&self) -> Vec<(u32, u32)> {
            self.window_changes.lock().expect("lock").clone()
        }
    }

    impl ChannelSink for RecordingSink {
        async fn deliver(&self, item: &Pending) -> Delivery {
            match item {
                Pending::Resize { cols, rows } => {
                    self.window_changes
                        .lock()
                        .expect("lock")
                        .push((*cols, *rows));
                    Delivery::Sent
                }
                Pending::Input(_) => {
                    panic!("input items must not be routed to the recording sink")
                }
                Pending::Output(_) => panic!("output items must go to the consumer"),
            }
        }
    }

    /// A sink for tests that only exercise the consumer path.
    struct ChannellessSink;

    impl ChannelSink for ChannellessSink {
        async fn deliver(&self, _item: &Pending) -> Delivery {
            // Byte payloads are deliberately not printed: terminal content
            // must never appear in diagnostics.
            panic!("no channel-bound item was expected in this test");
        }
    }

    #[tokio::test]
    async fn closed_local_port_reaches_unreachable() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener); // The port is now closed.

        let mut request =
            ConnectionRequest::password("127.0.0.1", port, "tester", SecretString::new("unused"));
        request.connect_timeout = Duration::from_secs(5);
        let handle = spawn_connection(request);

        let reason = wait_closed(&handle, Duration::from_secs(5))
            .await
            .expect("connection closes promptly");
        assert_eq!(reason, CloseReason::Unreachable);
    }

    #[tokio::test]
    async fn non_routable_address_times_out_quickly() {
        // TEST-NET-1 (RFC 5737): guaranteed not to be routed.
        let mut request =
            ConnectionRequest::password("192.0.2.1", 22, "tester", SecretString::new("unused"));
        request.connect_timeout = Duration::from_millis(150);

        let started = Instant::now();
        let handle = spawn_connection(request);

        let reason = wait_closed(&handle, Duration::from_secs(2))
            .await
            .expect("connection closes well under 2 s");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(reason, CloseReason::Timeout);
    }

    #[tokio::test]
    async fn cancel_during_stalled_handshake_completes_promptly() {
        let stall = StallListener::spawn();

        let mut request = stalled_request(stall.port());
        request.connect_timeout = Duration::from_secs(15);

        let handle = spawn_connection(request);
        sleep(Duration::from_millis(50)).await;

        let started = Instant::now();
        handle.cancel().expect("cancel is accepted");

        let reason = wait_closed(&handle, Duration::from_secs(2))
            .await
            .expect("cancel closes the connection promptly");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(reason, CloseReason::Cancelled);
        drop(stall);
    }

    #[tokio::test]
    async fn commands_after_close_are_ignored_without_panicking() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);

        let mut request =
            ConnectionRequest::password("127.0.0.1", port, "tester", SecretString::new("unused"));
        request.connect_timeout = Duration::from_secs(5);
        let mut handle = spawn_connection(request);

        let reason = wait_closed(&handle, Duration::from_secs(5))
            .await
            .expect("closes");
        assert_eq!(reason, CloseReason::Unreachable);

        // Late commands are rejected or ignored; none may panic.
        assert_eq!(handle.trust_decision(true), Err(ConnectionError::Closed));
        assert_eq!(handle.trust_decision(false), Err(ConnectionError::Closed));
        assert_eq!(handle.resize(120, 40), Err(ConnectionError::Closed));
        assert_eq!(handle.disconnect(), Err(ConnectionError::Closed));
        assert_eq!(handle.cancel(), Err(ConnectionError::Closed));
        assert!(handle.try_data().is_none());
        assert!(handle.input(b"late".to_vec()).await.is_err());

        handle.shutdown().expect("shutdown after close is prompt");
    }

    #[tokio::test]
    async fn shutdown_returns_promptly_and_detaches() {
        let stall = StallListener::spawn();

        let mut request = stalled_request(stall.port());
        request.connect_timeout = Duration::from_secs(15);

        let handle = spawn_connection(request);
        sleep(Duration::from_millis(20)).await;
        assert!(
            !handle.task_finished(),
            "the actor is running before shutdown"
        );

        let started = Instant::now();
        handle.shutdown().expect("shutdown is prompt");
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(stall);
    }

    #[tokio::test]
    async fn shutdown_command_stops_the_actor_and_reports_closed() {
        let stall = StallListener::spawn();

        let mut request = stalled_request(stall.port());
        request.connect_timeout = Duration::from_secs(15);

        let handle = spawn_connection(request);
        sleep(Duration::from_millis(20)).await;
        handle
            .command(Command::Shutdown)
            .expect("shutdown is accepted");

        let reason = wait_closed(&handle, Duration::from_secs(2))
            .await
            .expect("shutdown closes the connection");
        assert_eq!(reason, CloseReason::Cancelled);

        // The actor side actually stopped, not just the call returning.
        let deadline = Instant::now() + Duration::from_secs(2);
        while !handle.task_finished() && Instant::now() < deadline {
            sleep(Duration::from_millis(5)).await;
        }
        assert!(
            handle.task_finished(),
            "the actor task stopped after Shutdown"
        );
        drop(stall);
    }

    #[tokio::test]
    async fn resize_commands_before_connect_are_accepted_and_cancellable() {
        // Without a server this asserts only that sizes sent before the
        // channel exists are accepted without error and that Cancel still
        // closes promptly. The coalescing behavior itself is observed by the
        // flush tests below.
        let stall = StallListener::spawn();

        let mut request = stalled_request(stall.port());
        request.connect_timeout = Duration::from_secs(15);

        let handle = spawn_connection(request);
        handle.resize(100, 30).expect("accepted");
        handle.resize(120, 40).expect("accepted");

        sleep(Duration::from_millis(50)).await;
        handle.cancel().expect("cancel is accepted");
        let reason = wait_closed(&handle, Duration::from_secs(2)).await;
        assert_eq!(reason, Some(CloseReason::Cancelled));
        drop(stall);
    }

    #[test]
    fn pending_resize_state_coalesces_to_the_latest_size() {
        let (data_tx, _data_rx) = mpsc::channel::<Vec<u8>>(1);
        let mut session = idle_session(data_tx);

        session.record_resize(100, 30);
        session.record_resize(120, 40);

        assert_eq!((session.cols, session.rows), (120, 40));
        assert_eq!(session.pending_resize, Some((120, 40)));
    }

    #[tokio::test]
    async fn coalesced_resizes_produce_a_single_window_change() {
        let (data_tx, _data_rx) = mpsc::channel::<Vec<u8>>(1);
        let (consumer_tx, _consumer_rx) = mpsc::channel::<Vec<u8>>(1);
        let (_commands_tx, mut commands_rx) = mpsc::unbounded_channel::<Command>();

        let mut session = idle_session(data_tx);
        session.record_resize(100, 30);
        session.record_resize(120, 40);

        let sink = RecordingSink::new();
        let mut pending: Option<Pending> = None;

        let outcome = flush_pending(
            &mut session,
            &mut commands_rx,
            &consumer_tx,
            &sink,
            &mut pending,
        )
        .await;

        assert!(matches!(outcome, FlushOutcome::Continue));
        // Exactly one window change, carrying the latest size only.
        assert_eq!(sink.recorded(), vec![(120, 40)]);
        assert!(pending.is_none());
    }

    #[tokio::test]
    async fn cancel_is_prompt_while_output_to_a_stalled_consumer_is_pending() {
        // The consumer never drains: its single slot stays full, so the
        // output delivery below can never complete.
        let (consumer_tx, _held_rx) = mpsc::channel::<Vec<u8>>(1);
        consumer_tx
            .send(vec![0; 8])
            .await
            .expect("fill the only slot");

        let (data_tx, _data_rx) = mpsc::channel::<Vec<u8>>(1);
        let (commands_tx, mut commands_rx) = mpsc::unbounded_channel::<Command>();
        let mut session = active_session(data_tx);

        let canceller = tokio::spawn(async move {
            sleep(Duration::from_millis(50)).await;
            commands_tx.send(Command::Cancel).expect("send cancel");
        });

        let mut pending = Some(Pending::Output(vec![1; 16]));
        let started = Instant::now();
        let outcome = flush_pending(
            &mut session,
            &mut commands_rx,
            &consumer_tx,
            &ChannellessSink,
            &mut pending,
        )
        .await;

        assert!(matches!(outcome, FlushOutcome::Stop));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cancel must be observed promptly during a stalled send"
        );
        assert_eq!(session.close_reason(), Some(CloseReason::Cancelled));
        canceller.await.expect("canceller task");
    }

    #[tokio::test]
    async fn interrupted_output_is_retried_and_not_lost() {
        // The consumer is full, then a resize command interrupts the pending
        // output, then the consumer drains. The chunk must survive the
        // interruption and be delivered afterwards, and the two resizes must
        // collapse into one window change carrying the latest size.
        let (consumer_tx, mut consumer_rx) = mpsc::channel::<Vec<u8>>(1);
        consumer_tx
            .send(vec![0; 8])
            .await
            .expect("fill the only slot");

        let (data_tx, _data_rx) = mpsc::channel::<Vec<u8>>(1);
        let (commands_tx, mut commands_rx) = mpsc::unbounded_channel::<Command>();
        commands_tx
            .send(Command::Resize {
                cols: 100,
                rows: 30,
            })
            .expect("send resize");
        commands_tx
            .send(Command::Resize {
                cols: 120,
                rows: 40,
            })
            .expect("send resize");

        let drainer = tokio::spawn(async move {
            sleep(Duration::from_millis(30)).await;
            let prefilled = consumer_rx.recv().await.expect("pre-filled chunk");
            assert_eq!(prefilled, vec![0; 8]);
            consumer_rx.recv().await.expect("the retried chunk")
        });

        let mut session = active_session(data_tx);
        let sink = RecordingSink::new();
        let mut pending = Some(Pending::Output(vec![7; 5]));

        let outcome = flush_pending(
            &mut session,
            &mut commands_rx,
            &consumer_tx,
            &sink,
            &mut pending,
        )
        .await;

        assert!(matches!(outcome, FlushOutcome::Continue));
        let retried = drainer.await.expect("drainer task");
        assert_eq!(retried, vec![7; 5], "the interrupted chunk was not lost");
        assert_eq!(sink.recorded(), vec![(120, 40)]);
        assert_eq!((session.cols, session.rows), (120, 40));
    }

    #[tokio::test]
    async fn consumer_gone_reports_teardown_without_panicking() {
        let (consumer_tx, consumer_rx) = mpsc::channel::<Vec<u8>>(1);
        drop(consumer_rx);

        let (data_tx, _data_rx) = mpsc::channel::<Vec<u8>>(1);
        let (_commands_tx, mut commands_rx) = mpsc::unbounded_channel::<Command>();
        let mut session = active_session(data_tx);
        let mut pending = Some(Pending::Output(vec![1; 16]));

        let outcome = flush_pending(
            &mut session,
            &mut commands_rx,
            &consumer_tx,
            &ChannellessSink,
            &mut pending,
        )
        .await;

        assert!(matches!(outcome, FlushOutcome::Teardown));
        assert_eq!(session.state(), ConnectionState::Disconnecting);
    }

    #[tokio::test]
    async fn trust_decision_arriving_before_the_prompt_is_honored() {
        // A decision recorded before the host-key callback runs must be
        // applied when the callback classifies the key.
        let (gate, _observation_rx) = TrustGate::new();
        let gate = Arc::new(gate);
        let handler = ActorHandler {
            gate: gate.clone(),
            records: Vec::new(),
            host: "example.com".into(),
            port: 22,
            decision_timeout: Duration::from_secs(5),
        };

        gate.decide(true).await;
        let key = test_key();
        let mut handler = handler;
        let accepted = handler
            .check_server_key(&key)
            .await
            .expect("no handler error");
        drop(handler);
        assert!(accepted, "an explicit grant accepts a first-use key");
        assert!(matches!(
            gate.observation(),
            Some(HostKeyObservation::FirstUse { .. })
        ));
    }

    #[tokio::test]
    async fn first_use_without_a_decision_is_rejected() {
        let (gate, _observation_rx) = TrustGate::new();
        let gate = Arc::new(gate);
        let mut handler = ActorHandler {
            gate: gate.clone(),
            records: Vec::new(),
            host: "example.com".into(),
            port: 22,
            decision_timeout: Duration::from_millis(100),
        };

        let key = test_key();
        // No decision command is ever sent: the callback must fail closed.
        let accepted = handler.check_server_key(&key).await.expect("no error");
        assert!(!accepted, "no approval means no acceptance");
        assert!(matches!(
            gate.observation(),
            Some(HostKeyObservation::FirstUse { .. })
        ));
    }

    #[tokio::test]
    async fn stored_mismatch_is_never_accepted() {
        let (gate, _observation_rx) = TrustGate::new();
        let gate = Arc::new(gate);
        let records = vec![TrustRecord {
            host: "example.com".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:different".into(),
            first_seen: 1,
            last_seen: 1,
        }];
        let mut handler = ActorHandler {
            gate: gate.clone(),
            records,
            host: "example.com".into(),
            port: 22,
            decision_timeout: Duration::from_secs(5),
        };

        let key = test_key();
        // Even a granted decision cannot accept a changed key.
        gate.decide(true).await;
        let accepted = handler.check_server_key(&key).await.expect("no error");
        assert!(!accepted, "a mismatch is never accepted");
        assert_eq!(
            gate.observation(),
            Some(HostKeyObservation::Mismatch {
                presented: describe_key(&key),
                trusted_fingerprint: "SHA256:different".into(),
            })
        );
    }

    #[tokio::test]
    async fn stored_exact_key_is_trusted_without_a_decision() {
        let key = test_key();
        let presented = describe_key(&key);
        let records = vec![TrustRecord {
            host: "example.com".into(),
            port: 22,
            algorithm: presented.algorithm.clone(),
            fingerprint: presented.fingerprint.clone(),
            first_seen: 1,
            last_seen: 1,
        }];

        let (gate, _observation_rx) = TrustGate::new();
        let gate = Arc::new(gate);
        let mut handler = ActorHandler {
            gate: gate.clone(),
            records,
            host: "example.com".into(),
            port: 22,
            decision_timeout: Duration::from_secs(5),
        };

        let accepted = handler.check_server_key(&key).await.expect("no error");
        assert!(accepted, "an exact trusted record needs no prompt");
        drop(handler);
        assert_eq!(gate.observation(), Some(HostKeyObservation::Trusted));
    }

    #[tokio::test]
    async fn decision_timeout_fails_closed() {
        let (gate, _observation_rx) = TrustGate::new();
        let gate = Arc::new(gate);
        // No decision is ever recorded.
        let accepted = gate.requested_decision(Duration::from_millis(50)).await;
        assert!(!accepted, "a timed-out trust decision is a denial");
    }

    #[tokio::test]
    async fn decision_recorded_before_waiting_is_observed_immediately() {
        let (gate, _observation_rx) = TrustGate::new();
        let gate = Arc::new(gate);
        gate.decide(true).await;

        let started = Instant::now();
        let accepted = gate.requested_decision(Duration::from_secs(5)).await;

        assert!(accepted, "a decision recorded before waiting is observed");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn decision_from_another_task_wakes_the_waiter() {
        // A decision published while a waiter is already waiting must wake
        // it, not leave it hanging until the deadline.
        let (gate, _observation_rx) = TrustGate::new();
        let gate = Arc::new(gate);
        let waiter = {
            let gate = gate.clone();
            tokio::spawn(async move { gate.requested_decision(Duration::from_secs(5)).await })
        };
        sleep(Duration::from_millis(20)).await;
        gate.decide(true).await;

        let accepted = waiter.await.expect("waiter task");
        assert!(
            accepted,
            "a decision published while waiting wakes the waiter"
        );

        // An explicit deny is observed the same way, not via the deadline.
        let (gate, _observation_rx) = TrustGate::new();
        let gate = Arc::new(gate);
        let waiter = {
            let gate = gate.clone();
            tokio::spawn(async move { gate.requested_decision(Duration::from_secs(5)).await })
        };
        sleep(Duration::from_millis(20)).await;
        gate.decide(false).await;

        let accepted = waiter.await.expect("waiter task");
        assert!(!accepted, "an explicit deny is observed promptly");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn decisions_survive_concurrent_publishing() {
        // The old missed-wakeup window sat between the waiter's decision
        // check and its notify registration; rapid concurrent publishing
        // across iterations gives the scheduler repeated chances to hit it.
        // A lost decision previously recovered only via the deadline, so any
        // iteration here timing out at the 2 s bound is a regression.
        for i in 0..30 {
            let (gate, _observation_rx) = TrustGate::new();
            let gate = Arc::new(gate);
            let accept = i % 2 == 0;
            let waiter = {
                let gate = gate.clone();
                tokio::spawn(async move { gate.requested_decision(Duration::from_secs(2)).await })
            };
            sleep(Duration::from_micros((i * 37 % 200) as u64 + 1)).await;
            gate.decide(accept).await;

            assert_eq!(
                waiter.await.expect("waiter task"),
                accept,
                "iteration {i} lost its decision"
            );
        }
    }

    #[test]
    fn error_classes_stay_distinct() {
        use russh::Error as E;
        use std::io::Error as IoError;
        use std::io::ErrorKind;

        assert_eq!(
            map_transport_error(&E::HUP, CloseReason::Unreachable),
            CloseReason::NetworkLost
        );
        assert_eq!(
            map_transport_error(&E::RecvError, CloseReason::Unreachable),
            CloseReason::NetworkLost
        );
        assert_eq!(
            map_transport_error(&E::ConnectionTimeout, CloseReason::Unreachable),
            CloseReason::Timeout
        );
        assert_eq!(
            map_transport_error(&E::Disconnect, CloseReason::Unreachable),
            CloseReason::RemoteClosed
        );
        assert_eq!(
            map_transport_error(&E::UnknownKey, CloseReason::Unreachable),
            CloseReason::Protocol
        );
        assert_eq!(
            map_io_error(
                &IoError::from(ErrorKind::ConnectionRefused),
                CloseReason::Unreachable
            ),
            CloseReason::Unreachable
        );
        assert_eq!(
            map_io_error(
                &IoError::from(ErrorKind::ConnectionReset),
                CloseReason::Unreachable
            ),
            CloseReason::NetworkLost
        );
        assert_eq!(
            map_io_error(
                &IoError::from(ErrorKind::TimedOut),
                CloseReason::Unreachable
            ),
            CloseReason::Timeout
        );
    }
}
