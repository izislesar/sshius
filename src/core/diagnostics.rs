//! Safe text handling for logs, status surfaces and window titles.
//!
//! Diagnostics must stay useful without carrying secrets or remote-controlled
//! escape sequences. These helpers are pure so they can be unit-tested and
//! reused by every crate.

/// Replacement marker used wherever a value must not be shown.
pub const REDACTED: &str = "[redacted]";

/// Maximum number of characters kept from a remote-supplied window title.
pub const MAX_TITLE_CHARS: usize = 120;

/// Redacts the account from a connection target.
///
/// Host and port are kept because the local user already knows the
/// destination and needs it to identify a failing connection. The user name is
/// hidden because it often matches a local account name.
pub fn redact_target(user: &str, host: &str, port: u16) -> String {
    let host = host.trim();
    if user.trim().is_empty() {
        format!("{host}:{port}")
    } else {
        format!("{REDACTED}@{host}:{port}")
    }
}

/// Sanitizes a remote-supplied window title for display and logging.
///
/// Titles are untrusted remote input. Control characters are removed so a
/// title cannot inject terminal escape sequences into logs or the interface,
/// and the result is truncated to [`MAX_TITLE_CHARS`] characters, counting the
/// truncation marker.
pub fn sanitize_title(raw: &str) -> String {
    sanitize_text(raw, MAX_TITLE_CHARS)
}

/// Strips control characters and truncates to `max_chars` characters.
///
/// When truncation happens the last kept character is replaced by `…`, so the
/// result never exceeds `max_chars` characters and truncation stays visible.
fn sanitize_text(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }

    let mut kept = String::new();
    let mut count = 0;
    let mut truncated = false;

    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        if count == max_chars {
            truncated = true;
            break;
        }
        kept.push(ch);
        count += 1;
    }

    let trimmed = kept.trim_end();
    if truncated {
        let mut out: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_redacts_the_account_and_keeps_the_destination() {
        assert_eq!(
            redact_target("alice", "example.test", 22),
            "[redacted]@example.test:22"
        );
        assert_eq!(redact_target("", "example.test", 2222), "example.test:2222");
        assert_eq!(redact_target("  ", " example.test ", 22), "example.test:22");
    }

    #[test]
    fn title_keeps_plain_text() {
        assert_eq!(sanitize_title("deploy: production"), "deploy: production");
        assert_eq!(sanitize_title("  trailing space  "), "  trailing space");
    }

    #[test]
    fn title_strips_control_characters() {
        assert_eq!(sanitize_title("safe\u{1b}[31mred"), "safe[31mred");
        assert_eq!(sanitize_title("a\u{7}b\u{0}c"), "abc");
        assert_eq!(sanitize_title("line\nbreak"), "linebreak");
    }

    #[test]
    fn title_truncation_is_bounded_and_visible() {
        let long = "x".repeat(MAX_TITLE_CHARS + 50);
        let out = sanitize_title(&long);
        assert_eq!(out.chars().count(), MAX_TITLE_CHARS);
        assert!(out.ends_with('…'));

        let exact = "y".repeat(MAX_TITLE_CHARS);
        assert_eq!(sanitize_title(&exact), exact);
        assert!(!sanitize_title(&exact).ends_with('…'));
    }

    #[test]
    fn empty_and_zero_width_inputs_are_safe() {
        assert_eq!(sanitize_title(""), "");
        assert_eq!(sanitize_title("\u{1b}\u{7}"), "");
        assert_eq!(sanitize_text("abc", 0), "");
    }
}
