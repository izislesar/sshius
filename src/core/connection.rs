//! Connection lifecycle state machine.
//!
//! This is pure policy: it knows nothing about sockets, threads or russh. The
//! SSH actor drives it and the pane UI renders it, so both agree on what is
//! happening and why a connection ended.
//!
//! The states and their exits follow the architecture proposal
//! (`sshius-o93.6` section 6). Every failure class stays distinct because the
//! user interface offers different next actions for a timeout, a trust
//! mismatch, an authentication rejection and a network loss.

use std::fmt;

/// A connection lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionState {
    /// No connection attempted.
    Idle,
    /// DNS and TCP connect, version exchange.
    Connecting,
    /// Key exchange done; the host key decision is in progress.
    VerifyingHost,
    /// First use: a prompt is shown and no authentication has started.
    TrustRequired,
    /// Stored and presented host keys differ. Blocked.
    HostKeyMismatch,
    /// Method selection and credential attempts.
    Authenticating,
    /// Session channel, PTY and shell requests.
    OpeningChannel,
    /// Interactive shell running.
    Active,
    /// Explicit disconnect in progress.
    Disconnecting,
    /// Terminal state.
    Closed,
}

impl ConnectionState {
    /// Whether this state ends the lifecycle.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Closed)
    }

    /// Whether an interactive session exists.
    pub fn is_live(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Short label for status surfaces.
    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Connecting => "Connecting",
            Self::VerifyingHost => "Verifying host",
            Self::TrustRequired => "Trust required",
            Self::HostKeyMismatch => "Host key mismatch",
            Self::Authenticating => "Authenticating",
            Self::OpeningChannel => "Opening channel",
            Self::Active => "Connected",
            Self::Disconnecting => "Disconnecting",
            Self::Closed => "Closed",
        }
    }
}

impl fmt::Display for ConnectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Why a connection ended.
///
/// These classes are distinct on purpose: the interface maps each one to a
/// safe next action and never shows a failed connection as a live prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloseReason {
    /// The user cancelled or closed the pane.
    Cancelled,
    /// The host could not be reached.
    Unreachable,
    /// A connect or authentication stage timed out.
    Timeout,
    /// The presented host key did not match the trusted one.
    HostKeyMismatch,
    /// The server rejected the credentials.
    Authentication,
    /// The session channel, PTY or shell request failed.
    Channel,
    /// The protocol was violated or negotiation failed.
    Protocol,
    /// The remote side closed the session.
    RemoteClosed,
    /// The network path disappeared.
    NetworkLost,
    /// The local side closed the session deliberately.
    LocalClosed,
    /// The remote shell exited.
    SessionEnded,
}

impl CloseReason {
    /// Whether the same target can reasonably be retried immediately.
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::Unreachable | Self::Timeout | Self::NetworkLost | Self::Protocol
        )
    }

    /// Short label for status surfaces.
    pub fn label(self) -> &'static str {
        match self {
            Self::Cancelled => "Cancelled",
            Self::Unreachable => "Host unreachable",
            Self::Timeout => "Timed out",
            Self::HostKeyMismatch => "Host key changed",
            Self::Authentication => "Authentication failed",
            Self::Channel => "Channel failed",
            Self::Protocol => "Protocol error",
            Self::RemoteClosed => "Closed by remote host",
            Self::NetworkLost => "Network lost",
            Self::LocalClosed => "Disconnected",
            Self::SessionEnded => "Session ended",
        }
    }
}

impl fmt::Display for CloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// An input to the state machine.
///
/// Events carry no payload: evidence such as fingerprints or error text travels
/// next to the machine, so this type stays copyable and comparable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionEvent {
    /// The user started a connection attempt.
    Connect,
    /// TCP connect and key exchange finished.
    HandshakeComplete,
    /// The host key matched a trusted record.
    HostTrusted,
    /// No trusted record exists; a first-use decision is needed.
    HostTrustRequired,
    /// The presented host key differs from the trusted record.
    HostKeyMismatch,
    /// The user accepted a first-use host key.
    TrustGranted,
    /// The user rejected a first-use host key.
    TrustDenied,
    /// The user acknowledged a host key mismatch.
    MismatchAcknowledged,
    /// Credentials were accepted.
    Authenticated,
    /// Credentials were rejected.
    AuthenticationFailed,
    /// The session channel, PTY and shell are ready.
    ChannelOpened,
    /// The channel, PTY or shell request failed.
    ChannelFailed,
    /// The peer violated the protocol or negotiation failed.
    ProtocolError,
    /// A stage exceeded its deadline.
    Timeout,
    /// The host could not be reached.
    Unreachable,
    /// The user asked to disconnect an active session.
    Disconnect,
    /// The local disconnect finished.
    Disconnected,
    /// The remote side closed the session.
    RemoteClosed,
    /// The network path disappeared.
    NetworkLost,
    /// The remote shell exited.
    SessionEnded,
    /// The user cancelled or closed the pane.
    Cancel,
}

/// A rejected transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionError {
    pub from: ConnectionState,
    pub event: ConnectionEvent,
}

impl fmt::Display for TransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "event {:?} is not valid in state {}",
            self.event, self.from
        )
    }
}

impl std::error::Error for TransitionError {}

/// The connection state machine for one pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionMachine {
    state: ConnectionState,
    reason: Option<CloseReason>,
}

impl Default for ConnectionMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionMachine {
    /// Creates an idle machine.
    pub fn new() -> Self {
        Self {
            state: ConnectionState::Idle,
            reason: None,
        }
    }

    /// Current state.
    pub fn state(&self) -> ConnectionState {
        self.state
    }

    /// Why the connection closed, once it is closed.
    pub fn close_reason(&self) -> Option<CloseReason> {
        self.reason
    }

    /// Applies an event, returning the new state.
    ///
    /// A rejected event leaves the machine untouched.
    pub fn apply(&mut self, event: ConnectionEvent) -> Result<ConnectionState, TransitionError> {
        let next = self.next_state(event)?;

        if let NextState::Close(reason) = next {
            self.reason = Some(reason);
        }

        self.state = next.state();
        Ok(self.state)
    }

    fn next_state(&self, event: ConnectionEvent) -> Result<NextState, TransitionError> {
        use ConnectionEvent as E;
        use ConnectionState as S;

        let next = match (self.state, event) {
            (S::Idle, E::Connect) => NextState::State(S::Connecting),

            (S::Connecting, E::HandshakeComplete) => NextState::State(S::VerifyingHost),
            (S::Connecting, E::Unreachable) => NextState::Close(CloseReason::Unreachable),
            (S::Connecting, E::Timeout) => NextState::Close(CloseReason::Timeout),

            (S::VerifyingHost, E::HostTrusted) => NextState::State(S::Authenticating),
            (S::VerifyingHost, E::HostTrustRequired) => NextState::State(S::TrustRequired),
            (S::VerifyingHost, E::HostKeyMismatch) => NextState::State(S::HostKeyMismatch),
            (S::VerifyingHost, E::ProtocolError) => NextState::Close(CloseReason::Protocol),

            (S::TrustRequired, E::TrustGranted) => NextState::State(S::Authenticating),
            (S::TrustRequired, E::TrustDenied) => NextState::Close(CloseReason::Cancelled),

            (S::HostKeyMismatch, E::MismatchAcknowledged) => {
                NextState::Close(CloseReason::HostKeyMismatch)
            }

            (S::Authenticating, E::Authenticated) => NextState::State(S::OpeningChannel),
            (S::Authenticating, E::AuthenticationFailed) => {
                NextState::Close(CloseReason::Authentication)
            }
            (S::Authenticating, E::Timeout) => NextState::Close(CloseReason::Timeout),

            (S::OpeningChannel, E::ChannelOpened) => NextState::State(S::Active),
            (S::OpeningChannel, E::ChannelFailed) => NextState::Close(CloseReason::Channel),

            (S::Active, E::Disconnect) => NextState::State(S::Disconnecting),
            (S::Active, E::RemoteClosed) => NextState::Close(CloseReason::RemoteClosed),
            (S::Active, E::NetworkLost) => NextState::Close(CloseReason::NetworkLost),
            (S::Active, E::SessionEnded) => NextState::Close(CloseReason::SessionEnded),

            (S::Disconnecting, E::Disconnected) => NextState::Close(CloseReason::LocalClosed),

            // Cancelling is always allowed before the terminal state. A
            // mismatch keeps its own reason so the pane does not relabel a
            // blocked connection as a user cancellation.
            (S::HostKeyMismatch, E::Cancel) => NextState::Close(CloseReason::HostKeyMismatch),
            (state, E::Cancel) if !state.is_terminal() => NextState::Close(CloseReason::Cancelled),

            (from, event) => return Err(TransitionError { from, event }),
        };

        Ok(next)
    }
}

enum NextState {
    State(ConnectionState),
    Close(CloseReason),
}

impl NextState {
    fn state(&self) -> ConnectionState {
        match self {
            Self::State(state) => *state,
            Self::Close(_) => ConnectionState::Closed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ConnectionEvent as E;
    use ConnectionState as S;

    fn machine_at(states: &[ConnectionEvent]) -> ConnectionMachine {
        let mut machine = ConnectionMachine::new();
        for event in states {
            machine.apply(*event).expect("valid transition");
        }
        machine
    }

    #[test]
    fn happy_path_reaches_active_and_closes_locally() {
        let mut machine = machine_at(&[
            E::Connect,
            E::HandshakeComplete,
            E::HostTrusted,
            E::Authenticated,
            E::ChannelOpened,
        ]);

        assert_eq!(machine.state(), S::Active);
        assert!(machine.state().is_live());
        assert_eq!(machine.close_reason(), None);

        machine.apply(E::Disconnect).unwrap();
        assert_eq!(machine.state(), S::Disconnecting);

        machine.apply(E::Disconnected).unwrap();
        assert_eq!(machine.state(), S::Closed);
        assert_eq!(machine.close_reason(), Some(CloseReason::LocalClosed));
    }

    #[test]
    fn first_use_trust_gates_authentication() {
        let mut machine = machine_at(&[E::Connect, E::HandshakeComplete, E::HostTrustRequired]);
        assert_eq!(machine.state(), S::TrustRequired);

        // Authentication cannot start before the user decides.
        assert!(machine.apply(E::Authenticated).is_err());
        assert_eq!(machine.state(), S::TrustRequired);

        machine.apply(E::TrustGranted).unwrap();
        assert_eq!(machine.state(), S::Authenticating);

        let mut rejected = ConnectionMachine::new();
        for event in [E::Connect, E::HandshakeComplete, E::HostTrustRequired] {
            rejected.apply(event).unwrap();
        }
        rejected.apply(E::TrustDenied).unwrap();
        assert_eq!(rejected.state(), S::Closed);
        assert_eq!(rejected.close_reason(), Some(CloseReason::Cancelled));
    }

    #[test]
    fn host_key_mismatch_blocks_and_closes_with_its_own_reason() {
        let mut machine = machine_at(&[E::Connect, E::HandshakeComplete, E::HostKeyMismatch]);
        assert_eq!(machine.state(), S::HostKeyMismatch);

        // A mismatch never turns into an authenticated session.
        assert!(machine.apply(E::Authenticated).is_err());
        assert!(machine.apply(E::TrustGranted).is_err());

        machine.apply(E::MismatchAcknowledged).unwrap();
        assert_eq!(machine.state(), S::Closed);
        assert_eq!(machine.close_reason(), Some(CloseReason::HostKeyMismatch));
    }

    #[test]
    fn every_failure_class_names_itself() {
        let cases = [
            (vec![E::Connect, E::Unreachable], CloseReason::Unreachable),
            (vec![E::Connect, E::Timeout], CloseReason::Timeout),
            (
                vec![E::Connect, E::HandshakeComplete, E::ProtocolError],
                CloseReason::Protocol,
            ),
            (
                vec![
                    E::Connect,
                    E::HandshakeComplete,
                    E::HostTrusted,
                    E::AuthenticationFailed,
                ],
                CloseReason::Authentication,
            ),
            (
                vec![
                    E::Connect,
                    E::HandshakeComplete,
                    E::HostTrusted,
                    E::Authenticated,
                    E::ChannelFailed,
                ],
                CloseReason::Channel,
            ),
            (
                vec![
                    E::Connect,
                    E::HandshakeComplete,
                    E::HostTrusted,
                    E::Authenticated,
                    E::ChannelOpened,
                    E::RemoteClosed,
                ],
                CloseReason::RemoteClosed,
            ),
            (
                vec![
                    E::Connect,
                    E::HandshakeComplete,
                    E::HostTrusted,
                    E::Authenticated,
                    E::ChannelOpened,
                    E::NetworkLost,
                ],
                CloseReason::NetworkLost,
            ),
            (
                vec![
                    E::Connect,
                    E::HandshakeComplete,
                    E::HostTrusted,
                    E::Authenticated,
                    E::ChannelOpened,
                    E::SessionEnded,
                ],
                CloseReason::SessionEnded,
            ),
        ];

        for (events, expected) in cases {
            let machine = machine_at(&events);
            assert_eq!(machine.state(), S::Closed, "events: {events:?}");
            assert_eq!(machine.close_reason(), Some(expected), "events: {events:?}");
        }
    }

    #[test]
    fn cancel_closes_every_open_state() {
        let paths: [&[ConnectionEvent]; 8] = [
            &[],
            &[E::Connect],
            &[E::Connect, E::HandshakeComplete],
            &[E::Connect, E::HandshakeComplete, E::HostTrustRequired],
            &[
                E::Connect,
                E::HandshakeComplete,
                E::HostTrusted,
                E::Authenticated,
            ],
            &[
                E::Connect,
                E::HandshakeComplete,
                E::HostTrusted,
                E::Authenticated,
                E::ChannelOpened,
            ],
            &[
                E::Connect,
                E::HandshakeComplete,
                E::HostTrusted,
                E::Authenticated,
                E::ChannelOpened,
                E::Disconnect,
            ],
            &[E::Connect, E::HandshakeComplete, E::HostKeyMismatch],
        ];

        for path in paths {
            let mut machine = machine_at(path);
            let before = machine.state();
            machine.apply(E::Cancel).unwrap();
            assert_eq!(machine.state(), S::Closed, "path: {path:?}");

            let expected = if before == S::HostKeyMismatch {
                CloseReason::HostKeyMismatch
            } else {
                CloseReason::Cancelled
            };
            assert_eq!(machine.close_reason(), Some(expected), "path: {path:?}");
        }
    }

    #[test]
    fn invalid_transitions_are_rejected_without_changing_state() {
        let mut machine = ConnectionMachine::new();

        // No skipping the trust decision.
        assert_eq!(
            machine.apply(E::Authenticated),
            Err(TransitionError {
                from: S::Idle,
                event: E::Authenticated
            })
        );
        assert_eq!(machine.state(), S::Idle);
        assert_eq!(machine.close_reason(), None);

        machine.apply(E::Connect).unwrap();
        assert!(machine.apply(E::ChannelOpened).is_err());
        assert_eq!(machine.state(), S::Connecting);
    }

    #[test]
    fn closed_is_terminal() {
        let mut machine = machine_at(&[E::Connect, E::Cancel]);
        assert!(machine.state().is_terminal());

        for event in [
            E::Connect,
            E::HandshakeComplete,
            E::Authenticated,
            E::Cancel,
            E::Disconnect,
        ] {
            assert!(
                machine.apply(event).is_err(),
                "event {event:?} reopened a closed session"
            );
            assert_eq!(machine.state(), S::Closed);
        }
        assert_eq!(machine.close_reason(), Some(CloseReason::Cancelled));
    }

    #[test]
    fn labels_are_stable_and_retryability_is_classified() {
        assert_eq!(S::VerifyingHost.label(), "Verifying host");
        assert_eq!(CloseReason::HostKeyMismatch.label(), "Host key changed");
        assert_eq!(CloseReason::LocalClosed.to_string(), "Disconnected");

        assert!(CloseReason::Unreachable.is_retryable());
        assert!(CloseReason::Timeout.is_retryable());
        assert!(CloseReason::NetworkLost.is_retryable());
        assert!(!CloseReason::HostKeyMismatch.is_retryable());
        assert!(!CloseReason::Authentication.is_retryable());
        assert!(!CloseReason::Cancelled.is_retryable());
    }
}
