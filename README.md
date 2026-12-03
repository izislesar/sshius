# SSHius

A local-first desktop SSH client in Rust: GUI-managed connections and a
terminal-first workspace. No account, no cloud service, no telemetry, no remote
control plane, and nothing extra to install on the servers you connect to.

**Status:** early implementation, not release-ready. Domain model, SQLite
store, terminal core and SSH connection actor are implemented and tested. The
GUI still renders a placeholder shell, and the release gate in Beads
(`sshius-o93.7.19`) is open.

## Requirements

- Rust 1.89 or newer (edition 2024).
- Linux. Developed and tested on Linux only; other platforms are untested.
- For the SSH integration tests: a local OpenSSH `sshd` and `ssh-keygen`. The
  tests skip with an explicit message when `sshd` is unavailable.

## Commands

```bash
cargo run                                        # launch SSHius
cargo test                                       # unit and real OpenSSH integration tests
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check
```

The package is a single application crate. `cargo run` builds the `sshius`
binary; there is no workspace with separate crates to select.

## Layout

```text
sshius/
├── Cargo.toml          # application package: lib + bin "sshius"
├── src/
│   ├── main.rs         # binary entry point: creates the Iced application
│   ├── lib.rs          # module surface, used by the integration tests
│   ├── logging.rs      # the single logging setup
│   ├── core/           # domain: profiles, errors, secrets, trust policy, lifecycle
│   ├── ssh/            # russh transport, host-key verification, auth, session channel
│   ├── storage/        # SQLite persistence, migrations, per-user paths
│   └── terminal/       # alacritty_terminal ownership, snapshots, input encoding
└── tests/              # real OpenSSH integration suite and its disposable fixture
```

Module responsibilities:

| Module | Responsibility |
|---|---|
| `core` | Domain models, profile validation, host-trust policy, connection lifecycle machine, diagnostics redaction. No I/O. |
| `ssh` | russh connection actor, host-key verification before authentication, credentials, session channel and PTY. |
| `storage` | SQLite persistence, forward-only migrations, per-user data and log locations. |
| `terminal` | `alacritty_terminal` ownership, one terminal thread per pane, immutable snapshots, input encoding. |
| `logging` | Single application logging setup (local file, no byte streams or secrets). |

`src/lib.rs` exists so `tests/openssh.rs` can exercise the six real SSH
scenarios against the same code the binary runs; a binary-only package cannot
be imported by an integration test. It declares the four implementation
modules and adds no layer of its own.

Reserved, and deliberately **not** created yet because they would be empty:

- `src/app/`, `src/ui/`, `src/sessions/` — application state, Iced views and
  widgets, and session supervision. They appear when that code exists.
- `assets/fonts/` — the canonical location for bundled fonts. No font is
  bundled yet.
- `packages/` — distribution configuration (Linux packages, Windows
  installers, macOS app bundles). It is **not** a home for Rust crates.

## Dependency direction

Modules depend inward on `core`, which depends on nothing but `zeroize`:

```text
main ──> logging, app (future), ui (future), sessions (future)
             │
             ├──> ssh ──┐
             ├──> terminal ──┼──> core
             └──> storage ──┘
```

## Project tracking

Beads (`bd`) is the source of truth for requirements, architecture decisions,
tasks and verification evidence:

```bash
bd ready                                  # what can be worked on now
bd show sshius-o93.6                      # architecture proposal
bd show sshius-o93.7                      # MVP task tree
```

## Security expectations

- Passwords, passphrases, tokens and private-key contents never go to SQLite,
  logs, Beads or test fixtures. Persisted secrets belong in OS credential
  storage, and there is no plaintext fallback.
- SSH host keys are verified before authentication. Unknown keys require
  explicit user trust; a changed key blocks the connection.
- The integration fixture generates throwaway keys in a temporary directory and
  never touches the user's `~/.ssh`, SSH agent or `known_hosts`.
