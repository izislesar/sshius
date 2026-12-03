# SSHius — Agent Engineering Rules

## 1. Project principles

SSHius is an open-source, local-first desktop SSH client written in Rust.

Core product requirements:

- No mandatory account, cloud service, telemetry, or remote control plane.
- Local connection profiles and settings.
- No SSHius-specific software required on remote servers. Use standard SSH.
- Security and correctness take priority over feature count.
- GUI-first connection management with a terminal-first workspace.
- Dark-only interface, restrained graphite visual language, Geist Mono typography.
- Support ordinary OpenSSH servers and standard interactive shells.

Do not expand MVP scope without an explicit product decision.

## 2. Source of truth

Beads is the canonical source of truth for:

- Requirements.
- Architecture decisions.
- Technical investigations.
- Implementation tasks.
- Bugs and limitations.
- Acceptance criteria and progress.

Before changing code:

1. Read this file.
2. Inspect the relevant Beads issue and its dependencies.
3. Read the applicable architecture sections from the Design field of `sshius-o93.6`.
4. Check `bd ready` for available work.
5. Confirm that the task is not already implemented or tracked elsewhere.

Do not create duplicate tasks. Do not silently change approved requirements.

Do not create large standalone planning documents. Record durable project decisions and implementation findings in Beads.

## 3. Autonomous agent loop

When operating autonomously:

1. Inspect repository status and existing changes.
2. Run `bd ready`.
3. Select the highest-priority unblocked implementation task.
4. Claim the task using the supported Beads workflow.
5. Read its full description, acceptance criteria, dependencies, and relevant architecture decisions.
6. Implement only the task's scope.
7. Run formatting, tests, linting, and relevant manual checks.
8. Fix regressions before proceeding.
9. Record implementation details, test results, limitations, and follow-up tasks in Beads.
10. Close the task only when every acceptance criterion is verified.
11. Select the next ready task and repeat.

Never mark a task complete because code was generated. Completion requires evidence.

If a task is blocked:

- Record the exact blocker in Beads.
- Create a follow-up issue if needed.
- Continue with independent ready work.
- Do not repeatedly retry a failing operation without changing the approach.

Do not wait indefinitely for user input. Make conservative, reversible decisions where safe and document them. Never silently decide security-sensitive or product-defining questions.

## 4. Architecture baseline

The architecture proposal is recorded in `sshius-o93.6`.

Current implementation candidates:

- Rust.
- Iced 0.14 desktop UI.
- russh 0.65.4 SSH transport.
- alacritty_terminal 0.25.1 terminal engine.
- Tokio asynchronous runtime.
- SQLite as the working default for non-secret local structured data.
- Native OS credential storage for persisted secrets.

These are implementation baselines, not blanket production approvals. Respect the classifications and open approval points in the architecture proposal.

Do not replace a selected candidate with another framework or library without recording evidence and a decision in Beads.

Do not invent APIs. Inspect the actual installed crate versions and documentation before using unfamiliar functionality.

## 5. Security requirements

Security is not optional and must not be postponed behind UI polish.

- Never store passwords, passphrases, tokens, or private-key contents in plaintext.
- Never put secrets into SQLite, logs, debug output, panic messages, test snapshots, or Beads.
- Do not copy private keys into connection profiles.
- Prefer OS credential storage for persisted secrets.
- If secure persistence is unavailable, do not silently fall back to plaintext storage.
- Verify SSH host keys before authentication.
- Unknown host keys require explicit user approval.
- Changed host keys must block the connection by default.
- Never silently replace a trusted host key.
- Do not implement custom cryptography.
- Do not disable SSH verification to make tests pass.
- Do not use insecure defaults in production code.
- Redact sensitive connection data from errors and logs.
- Avoid unsafe Rust. Any necessary unsafe code requires a clear safety justification and focused tests.

Use disposable local SSH test fixtures. Never run experiments against the user's real servers, keys, agent, or known_hosts unless explicitly authorized.

## 6. Code quality

- Prefer small, cohesive modules with explicit responsibilities.
- Keep UI code separate from SSH transport, terminal emulation, and persistence.
- Avoid giant application modules and monolithic state handlers.
- Avoid unnecessary abstractions and premature generalization.
- Do not introduce placeholder implementations that pretend to provide real functionality.
- Do not swallow errors.
- Use typed errors and explicit state transitions.
- Keep cancellation and shutdown behavior explicit.
- Avoid blocking the UI thread with network, filesystem, or terminal work.
- Preserve responsive interaction during continuous terminal output.
- Keep dependencies minimal and justify new dependencies.
- Follow existing formatting and naming conventions.

Do not add features outside the active issue's scope.

## 7. Testing and verification

For every meaningful change:

- Run `cargo fmt --check`.
- Run relevant unit and integration tests.
- Run `cargo clippy` with warnings treated as errors where feasible.
- Build the affected targets.
- Add regression tests for fixed bugs.
- Test failure paths, not only successful paths.

For SSH and terminal functionality, prioritize tests for:

- Unknown, trusted, and changed host keys.
- Authentication success and rejection.
- PTY creation and resize.
- Input/output and disconnect handling.
- Cancellation and shutdown.
- Unicode and terminal escape sequences.
- Multiple independent sessions.
- Continuous output without UI starvation.

Do not claim platform support based only on compilation. Distinguish tested platforms from untested targets.

## 8. Repository safety

Before editing, inspect `git status`.

- Never overwrite unrelated user changes.
- Never discard uncommitted work.
- Never run destructive cleanup commands without clear necessity.
- Never rewrite Git history.
- Do not force-push.
- Do not push to remote repositories unless explicitly requested.
- Keep generated build artifacts out of commits.
- Do not commit secrets, local databases, credentials, or test private keys.

Create focused local commits at coherent milestones if the repository workflow permits it. Do not commit incomplete or failing work.

## 9. Beads discipline

Every implementation task must have:

- A clear scope.
- Verifiable acceptance criteria.
- Explicit dependencies where relevant.
- A concise implementation record.
- Actual test/build results.
- Known limitations and follow-up issues.

Update Beads as work progresses. Do not leave completed work undocumented.

Do not close parent epics while child tasks remain incomplete.

## 10. Definition of done

A feature is done only when:

- Its acceptance criteria are met.
- It builds.
- Relevant tests pass.
- Error paths are handled.
- Security requirements are respected.
- No fake or placeholder behavior is presented as complete.
- Beads records the implementation and verification evidence.

When stopping an autonomous run, report:

- Completed issues.
- In-progress issue.
- Blocked issues and reasons.
- Build and test results.
- Known limitations.
- Exact command to resume the loop.

Be honest about incomplete work. A smaller working product is better than a large collection of unverified code.
