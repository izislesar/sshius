//! Session supervision.
//!
//! One session is one SSH connection actor plus one terminal core thread. The
//! UI thread only ever touches these handles; it never parses bytes or holds
//! terminal state.
//!
//! Both directions are bounded:
//!
//! - SSH output is drained from the actor at most [`MAX_PENDING_CHUNKS`] chunks
//!   ahead of what the terminal accepted, and the terminal's bounded byte
//!   channel is what actually applies backpressure.
//! - Terminal input accumulates in a small buffer capped at
//!   [`MAX_PENDING_INPUT`] bytes and is handed to the actor's bounded input
//!   channel. When that channel is full the bytes stay buffered.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::core::{CloseReason, ConnectionState, Profile, TrustRecord};
use crate::ssh::{
    AuthMethod, ConnectionError, ConnectionHandle, ConnectionRequest, DEFAULT_CONNECT_TIMEOUT,
    Event, spawn_connection,
};
use crate::terminal::{
    CursorShape, CursorState, ModeSummary, Row, Snapshot, TerminalConfig, TerminalError,
    TerminalHandle, TerminalWriter, spawn_terminal,
};

/// Output chunks held ahead of the terminal's bounded channel.
const MAX_PENDING_CHUNKS: usize = 16;

/// Terminal input held ahead of the actor's bounded input channel.
const MAX_PENDING_INPUT: usize = 8 * 1024;

/// A pending first-use host-key decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustPrompt {
    pub algorithm: String,
    pub fingerprint: String,
}

/// One live (or closed) session.
pub struct Session {
    pub id: u64,
    pub profile: Profile,
    pub state: ConnectionState,
    pub close_reason: Option<CloseReason>,
    pub trust_prompt: Option<TrustPrompt>,
    pub error: Option<String>,
    pub cols: u32,
    pub rows: u32,
    snapshot: Arc<Snapshot>,
    connection: Option<ConnectionHandle>,
    terminal: Option<TerminalHandle>,
    writer: Option<TerminalWriter>,
    pending_output: VecDeque<Vec<u8>>,
    pending_input: Vec<u8>,
}

impl Session {
    /// Starts a terminal core and an SSH actor for this profile.
    pub fn open(
        id: u64,
        profile: Profile,
        auth: AuthMethod,
        trust_records: Vec<TrustRecord>,
        cols: u32,
        rows: u32,
    ) -> Result<Self, String> {
        let config = TerminalConfig::new(cols as usize, rows as usize);
        let terminal = spawn_terminal(config).map_err(|error| error.to_string())?;
        let writer = terminal.writer();
        let snapshot = terminal
            .snapshot()
            .unwrap_or_else(|| Arc::new(placeholder_snapshot(cols, rows)));

        let request = ConnectionRequest {
            host: profile.host.clone(),
            port: profile.port,
            username: profile.username.clone(),
            auth,
            trust_records,
            cols,
            rows,
            term: ConnectionRequest::default().term,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        };
        let connection = spawn_connection(request);

        Ok(Self {
            id,
            profile,
            state: ConnectionState::Idle,
            close_reason: None,
            trust_prompt: None,
            error: None,
            cols,
            rows,
            snapshot,
            connection: Some(connection),
            terminal: Some(terminal),
            writer: Some(writer),
            pending_output: VecDeque::new(),
            pending_input: Vec::new(),
        })
    }

    /// The latest terminal frame.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.snapshot)
    }

    /// Whether the session still has live resources.
    pub fn is_live(&self) -> bool {
        self.connection.is_some()
    }

    /// Drains actor events, moves output into the terminal and flushes input.
    ///
    /// Returns whether anything changed, so the UI can request a redraw.
    pub fn pump(&mut self) -> bool {
        let mut changed = false;

        let mut events = Vec::new();
        if let Some(connection) = &mut self.connection {
            while let Some(event) = connection.try_event() {
                events.push(event);
            }
            while self.pending_output.len() < MAX_PENDING_CHUNKS {
                match connection.try_data() {
                    Some(chunk) => {
                        self.pending_output.push_back(chunk);
                        changed = true;
                    }
                    None => break,
                }
            }
        }

        for event in events {
            self.apply_event(event);
            changed = true;
        }

        changed |= self.flush_output();
        changed |= self.flush_input();

        if let Some(terminal) = &self.terminal
            && let Some(snapshot) = terminal.snapshot()
            && snapshot.generation != self.snapshot.generation
        {
            self.snapshot = snapshot;
            changed = true;
        }

        if self.state.is_terminal() && self.terminal.is_some() {
            self.release_resources();
            changed = true;
        }

        changed
    }

    /// Answers the first-use host-key prompt.
    pub fn answer_trust(&mut self, accept: bool) {
        if let Some(connection) = &self.connection {
            let _ = connection.trust_decision(accept);
        }
        self.trust_prompt = None;
    }

    /// Queues encoded terminal input. Returns false when it was not accepted.
    pub fn queue_input(&mut self, bytes: &[u8]) -> bool {
        if !self.state.is_live() {
            return false;
        }
        if self.pending_input.len() + bytes.len() > MAX_PENDING_INPUT {
            return false;
        }
        self.pending_input.extend_from_slice(bytes);
        true
    }

    /// Sends the grid size to the terminal core and the remote PTY.
    pub fn resize(&mut self, cols: u32, rows: u32) {
        if cols == 0 || rows == 0 || (cols == self.cols && rows == self.rows) {
            return;
        }
        self.cols = cols;
        self.rows = rows;

        if let Some(writer) = &self.writer {
            let _ = writer.resize(cols as usize, rows as usize);
        }
        if let Some(connection) = &self.connection {
            let _ = connection.resize(cols, rows);
        }
    }

    /// Asks the actor to disconnect politely.
    pub fn disconnect(&mut self) {
        if let Some(connection) = &self.connection {
            let _ = connection.disconnect();
        }
    }

    /// Human-readable status line for the tab and the session header.
    pub fn status_text(&self) -> String {
        match self.state {
            ConnectionState::Closed => match self.close_reason {
                Some(reason) => reason.label().to_owned(),
                None => "Closed".to_owned(),
            },
            state => state.label().to_owned(),
        }
    }

    /// Releases the terminal thread and the actor.
    pub fn release_resources(&mut self) {
        if let Some(connection) = self.connection.take() {
            let _ = connection.shutdown();
        }
        self.writer = None;
        if let Some(terminal) = self.terminal.take() {
            let _ = terminal.shutdown();
        }
        self.pending_output.clear();
        self.pending_input.clear();
    }

    fn apply_event(&mut self, event: Event) {
        match event {
            Event::State { state, reason } => {
                self.state = state;
                if let Some(reason) = reason {
                    self.close_reason = Some(reason);
                }
            }
            Event::TrustRequired {
                algorithm,
                fingerprint,
            } => {
                self.state = ConnectionState::TrustRequired;
                self.trust_prompt = Some(TrustPrompt {
                    algorithm,
                    fingerprint,
                });
            }
            Event::HostKeyMismatch {
                algorithm,
                fingerprint,
                trusted_fingerprint,
            } => {
                self.error = Some(format!(
                    "Host key changed for {}:{}.\nPresented {algorithm} {fingerprint} \
                     but the stored key is {trusted_fingerprint}. The connection was blocked.",
                    self.profile.host, self.profile.port
                ));
            }
            Event::Closed(reason) => {
                self.state = ConnectionState::Closed;
                self.close_reason = Some(reason);
            }
        }
    }

    fn flush_output(&mut self) -> bool {
        let Some(writer) = &self.writer else {
            return false;
        };

        let mut changed = false;
        while let Some(chunk) = self.pending_output.front() {
            match writer.try_feed(chunk.clone()) {
                Ok(()) => {
                    self.pending_output.pop_front();
                    changed = true;
                }
                Err(TerminalError::Backpressure) => break,
                Err(_) => {
                    self.pending_output.clear();
                    break;
                }
            }
        }
        changed
    }

    fn flush_input(&mut self) -> bool {
        if self.pending_input.is_empty() {
            return false;
        }
        let Some(connection) = &self.connection else {
            self.pending_input.clear();
            return false;
        };

        match connection.try_input(self.pending_input.clone()) {
            Ok(()) => {
                self.pending_input.clear();
                true
            }
            Err(ConnectionError::Backpressure) => false,
            Err(ConnectionError::Closed) => {
                self.pending_input.clear();
                true
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.release_resources();
    }
}

fn placeholder_snapshot(cols: u32, rows: u32) -> Snapshot {
    Snapshot {
        generation: 0,
        cols: cols as usize,
        rows: rows as usize,
        grid: vec![Row::default(); rows as usize],
        cursor: CursorState {
            row: 0,
            col: 0,
            shape: CursorShape::Block,
            visible: false,
        },
        selection: None,
        modes: ModeSummary::default(),
        title: None,
        display_offset: 0,
        history_lines: 0,
    }
}
