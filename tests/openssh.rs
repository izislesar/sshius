//! Real end-to-end tests against a disposable OpenSSH server.
//!
//! These tests cover the parts of the connection actor that only a real SSH
//! peer can evidence: a live host-key prompt, key authentication, PTY
//! round-trips, resize, disconnect, cancellation and network loss.
//!
//! Every wait is bounded and every fixture is a temporary directory with
//! generated keys. When `sshd` is unavailable the tests skip with an explicit
//! reason.

mod support;

use std::time::Duration;

use sshius::core::{CloseReason, ConnectionState, TrustRecord};
use sshius::ssh::{AuthMethod, ConnectionHandle, ConnectionRequest, Event, spawn_connection};
use support::{Fixture, Observed, observe};

const CONNECT: Duration = Duration::from_secs(30);
const INTERACT: Duration = Duration::from_secs(15);

fn current_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "unknown".to_owned())
}

fn request(fixture: &Fixture, trust_records: Vec<TrustRecord>) -> ConnectionRequest {
    ConnectionRequest {
        host: "127.0.0.1".to_owned(),
        port: fixture.port(),
        username: current_user(),
        auth: AuthMethod::KeyFile {
            path: fixture.client_key().to_path_buf(),
            passphrase: None,
        },
        trust_records,
        cols: 80,
        rows: 24,
        term: ConnectionRequest::default().term,
        connect_timeout: CONNECT,
    }
}

/// Spawns a connection and drives it to `Active`, granting the first-use key.
async fn connect_active(fixture: &Fixture) -> Option<(ConnectionHandle, Observed)> {
    let mut handle = spawn_connection(request(fixture, Vec::new()));

    let prompted = observe(&mut handle, CONNECT, |seen| {
        seen.trust_prompt().is_some() || seen.closed.is_some()
    })
    .await;

    let (algorithm, fingerprint) = prompted.trust_prompt()?;
    assert!(
        algorithm.contains("ed25519"),
        "unexpected host key algorithm: {algorithm}"
    );
    assert!(
        fingerprint.starts_with("SHA256:"),
        "unexpected fingerprint format: {fingerprint}"
    );

    handle
        .trust_decision(true)
        .expect("send the host-key decision");

    let active = observe(&mut handle, CONNECT, |seen| {
        seen.reached_active() || seen.closed.is_some()
    })
    .await;

    assert!(
        active.reached_active(),
        "connection never became active: {active:?}"
    );

    Some((handle, active))
}

#[tokio::test]
async fn first_use_grant_authenticates_and_round_trips_a_pty() {
    let Some(fixture) = Fixture::start() else {
        return;
    };

    let Some((mut handle, _)) = connect_active(&fixture).await else {
        panic!("fixture server did not offer a first-use prompt");
    };
    assert!(fixture.authenticated(), "server never accepted the key");

    // Data reaches the shell and comes back.
    handle
        .input(b"printf 'SSHIUS_MARK\\n'\r".to_vec())
        .await
        .expect("write to the shell");
    let echoed = observe(&mut handle, INTERACT, |seen| {
        seen.text().contains("SSHIUS_MARK")
    })
    .await;
    assert!(
        echoed.text().contains("SSHIUS_MARK"),
        "shell output did not return: {:?}",
        echoed.text()
    );

    // The PTY starts at the requested size.
    handle
        .input(b"stty size\r".to_vec())
        .await
        .expect("ask for the pty size");
    let sized = observe(&mut handle, INTERACT, |seen| seen.text().contains("24 80")).await;
    assert!(
        sized.text().contains("24 80"),
        "pty was not created at the requested size: {:?}",
        sized.text()
    );

    // A resize reaches the remote pty.
    handle.resize(100, 40).expect("send resize");
    handle
        .input(b"stty size\r".to_vec())
        .await
        .expect("ask for the new pty size");
    let resized = observe(&mut handle, INTERACT, |seen| seen.text().contains("40 100")).await;
    assert!(
        resized.text().contains("40 100"),
        "resize did not reach the remote pty: {:?}",
        resized.text()
    );

    // An explicit disconnect closes promptly and locally.
    handle.disconnect().expect("request disconnect");
    let closed = observe(&mut handle, Duration::from_secs(5), |seen| {
        seen.closed.is_some()
    })
    .await;
    assert_eq!(
        closed.closed,
        Some(CloseReason::LocalClosed),
        "unexpected close: {closed:?}"
    );
    assert!(handle.task_finished(), "actor task did not stop");
}

#[tokio::test]
async fn first_use_denied_closes_cancelled_without_authenticating() {
    let Some(fixture) = Fixture::start() else {
        return;
    };

    let mut handle = spawn_connection(request(&fixture, Vec::new()));
    let prompted = observe(&mut handle, CONNECT, |seen| {
        seen.trust_prompt().is_some() || seen.closed.is_some()
    })
    .await;
    assert!(
        prompted.trust_prompt().is_some(),
        "no trust prompt: {prompted:?}"
    );

    handle.trust_decision(false).expect("deny the host key");
    let closed = observe(&mut handle, Duration::from_secs(10), |seen| {
        seen.closed.is_some()
    })
    .await;

    assert_eq!(closed.closed, Some(CloseReason::Cancelled), "{closed:?}");
    assert!(
        !closed.reached_active(),
        "a denied key must never reach an active session"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !fixture.authenticated(),
        "server accepted authentication after the user denied the host key"
    );
}

#[tokio::test]
async fn stored_mismatch_blocks_before_authentication() {
    let Some(fixture) = Fixture::start() else {
        return;
    };

    let record = TrustRecord {
        host: "127.0.0.1".to_owned(),
        port: fixture.port(),
        algorithm: "ssh-ed25519".to_owned(),
        fingerprint: "SHA256:this-is-not-the-presented-key".to_owned(),
        first_seen: 0,
        last_seen: 0,
    };

    let mut handle = spawn_connection(request(&fixture, vec![record]));
    let closed = observe(&mut handle, CONNECT, |seen| seen.closed.is_some()).await;

    assert_eq!(
        closed.closed,
        Some(CloseReason::HostKeyMismatch),
        "a changed host key must block the connection: {closed:?}"
    );
    assert!(
        closed
            .events
            .iter()
            .any(|event| matches!(event, Event::HostKeyMismatch { .. })),
        "no mismatch event was reported: {closed:?}"
    );
    assert!(
        !closed.reached_active(),
        "a mismatched host key must never reach an active session"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !fixture.authenticated(),
        "server accepted authentication despite a host-key mismatch"
    );
}

#[tokio::test]
async fn cancel_during_a_silent_handshake_closes_promptly() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind silent listener");
    let port = listener.local_addr().expect("listener address").port();

    let silent = tokio::spawn(async move {
        if let Ok((socket, _)) = listener.accept().await {
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(socket);
        }
    });

    let request = ConnectionRequest {
        host: "127.0.0.1".to_owned(),
        port,
        username: current_user(),
        connect_timeout: Duration::from_secs(30),
        ..ConnectionRequest::default()
    };

    let mut handle = spawn_connection(request);
    tokio::time::sleep(Duration::from_millis(300)).await;

    handle.cancel().expect("cancel the attempt");
    let closed = observe(&mut handle, Duration::from_secs(5), |seen| {
        seen.closed.is_some()
    })
    .await;

    assert_eq!(closed.closed, Some(CloseReason::Cancelled), "{closed:?}");
    assert_eq!(
        closed.state,
        Some(ConnectionState::Closed),
        "cancel must close the machine"
    );

    silent.abort();
}

#[tokio::test]
async fn losing_the_server_closes_the_session() {
    let Some(mut fixture) = Fixture::start() else {
        return;
    };

    let Some((mut handle, _)) = connect_active(&fixture).await else {
        panic!("fixture server did not offer a first-use prompt");
    };

    // Prove the shell is fully interactive before pulling the plug. Killing
    // during shell start-up would exercise the channel-setup failure path
    // instead of transport loss, which is what this test is about.
    handle
        .input(b"printf 'SSHIUS_ALIVE\\n'\r".to_vec())
        .await
        .expect("write to the shell");
    let alive = observe(&mut handle, INTERACT, |seen| {
        seen.text().contains("SSHIUS_ALIVE")
    })
    .await;
    assert!(
        alive.text().contains("SSHIUS_ALIVE"),
        "shell never became interactive: {alive:?}"
    );

    fixture.kill_server();

    let closed = observe(&mut handle, Duration::from_secs(10), |seen| {
        seen.closed.is_some()
    })
    .await;

    let reason = closed
        .closed
        .expect("session never closed after the server died");
    assert!(
        matches!(
            reason,
            CloseReason::NetworkLost | CloseReason::RemoteClosed | CloseReason::SessionEnded
        ),
        "unexpected close reason after server death: {reason:?}"
    );
}

#[tokio::test]
async fn a_burst_of_output_arrives_without_hanging() {
    let Some(fixture) = Fixture::start() else {
        return;
    };

    let Some((mut handle, _)) = connect_active(&fixture).await else {
        panic!("fixture server did not offer a first-use prompt");
    };

    handle
        .input(b"seq 1 5000\r".to_vec())
        .await
        .expect("start the output burst");

    let flooded = observe(&mut handle, Duration::from_secs(30), |seen| {
        seen.text().contains("5000") || seen.closed.is_some()
    })
    .await;

    assert!(
        flooded.text().contains("5000"),
        "end of the burst never arrived ({} bytes): {:?}",
        flooded.data.len(),
        flooded.closed
    );

    handle.shutdown().expect("shut the actor down");
}
