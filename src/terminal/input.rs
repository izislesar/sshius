//! Keyboard, paste and mouse encoding.
//!
//! Encoding depends on terminal modes, so it lives in the terminal crate and
//! is testable without a window.

use crate::terminal::snapshot::{ModeSummary, MouseMode};

/// Modifier state for an input event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Modifiers {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub meta: bool,
}

/// Named keys that need escape sequences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedKey {
    Enter,
    Tab,
    Backspace,
    Escape,
    Delete,
    Insert,
    Home,
    End,
    PageUp,
    PageDown,
    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,
    Space,
    F(u8),
}

/// A semantic key event.
///
/// `text` carries committed text only. Input-method preedit never reaches
/// encoding: the UI keeps composing state locally and emits the commit once,
/// so a key never produces both its text and its named sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInput {
    pub named: Option<NamedKey>,
    pub text: Option<String>,
    pub modifiers: Modifiers,
    pub repeat: bool,
}

impl KeyInput {
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            named: None,
            text: Some(text.into()),
            modifiers: Modifiers::default(),
            repeat: false,
        }
    }

    pub fn named(named: NamedKey) -> Self {
        Self {
            named: Some(named),
            text: None,
            modifiers: Modifiers::default(),
            repeat: false,
        }
    }
}

/// Encodes a key event for the PTY.
pub fn encode_key(input: &KeyInput, modes: &ModeSummary) -> Vec<u8> {
    if let Some(text) = &input.text
        && !text.is_empty()
    {
        return encode_text(text, input.modifiers);
    }

    if let Some(named) = input.named {
        return encode_named(named, input.modifiers, modes);
    }

    Vec::new()
}

fn encode_text(text: &str, modifiers: Modifiers) -> Vec<u8> {
    // Multi-character commits (IME, surrogate pairs) are sent verbatim. Ctrl
    // and Alt combinations are only meaningful for a single ASCII character.
    let mut chars = text.chars();
    let single = match (chars.next(), chars.next()) {
        (Some(character), None) => Some(character),
        _ => None,
    };

    if let Some(character) = single {
        if modifiers.ctrl
            && let Some(byte) = control_byte(character)
        {
            return vec![byte];
        }

        let mut bytes = Vec::new();
        if modifiers.alt {
            bytes.push(0x1b);
        }
        let mut buffer = [0u8; 4];
        bytes.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
        return bytes;
    }

    let mut bytes = Vec::new();
    if modifiers.alt {
        bytes.push(0x1b);
    }
    bytes.extend_from_slice(text.as_bytes());
    bytes
}

fn control_byte(character: char) -> Option<u8> {
    match character {
        'a'..='z' => Some((character as u8) & 0x1f),
        'A'..='Z' => Some((character as u8) & 0x1f),
        '@' | '[' | '\\' | ']' | '^' | '_' => Some((character as u8) & 0x1f),
        ' ' | '`' => Some(0x00),
        '?' => Some(0x7f),
        _ => None,
    }
}

fn encode_named(named: NamedKey, modifiers: Modifiers, modes: &ModeSummary) -> Vec<u8> {
    let application = modes.app_cursor;

    match named {
        NamedKey::Enter => vec![b'\r'],
        NamedKey::Tab if modifiers.shift => b"\x1b[Z".to_vec(),
        NamedKey::Tab => vec![b'\t'],
        NamedKey::Backspace => vec![0x7f],
        NamedKey::Escape => vec![0x1b],
        NamedKey::Space => vec![b' '],
        NamedKey::ArrowUp => arrow(b'A', modifiers, application),
        NamedKey::ArrowDown => arrow(b'B', modifiers, application),
        NamedKey::ArrowRight => arrow(b'C', modifiers, application),
        NamedKey::ArrowLeft => arrow(b'D', modifiers, application),
        NamedKey::Home if modifiers.ctrl || modifiers.alt || modifiers.shift => {
            modified_tilde(1, modifiers)
        }
        NamedKey::End if modifiers.ctrl || modifiers.alt || modifiers.shift => {
            modified_tilde(4, modifiers)
        }
        NamedKey::Home => {
            if application {
                b"\x1bOH".to_vec()
            } else {
                b"\x1b[H".to_vec()
            }
        }
        NamedKey::End => {
            if application {
                b"\x1bOF".to_vec()
            } else {
                b"\x1b[F".to_vec()
            }
        }
        NamedKey::Insert => modified_tilde(2, modifiers),
        NamedKey::Delete => modified_tilde(3, modifiers),
        NamedKey::PageUp => modified_tilde(5, modifiers),
        NamedKey::PageDown => modified_tilde(6, modifiers),
        NamedKey::F(number) => function_key(number, modifiers),
    }
}

fn arrow(final_byte: u8, modifiers: Modifiers, application: bool) -> Vec<u8> {
    let modifier = modifier_parameter(modifiers);
    if modifier > 1 {
        return format!("\x1b[1;{modifier}{}", final_byte as char).into_bytes();
    }
    if application {
        return vec![0x1b, b'O', final_byte];
    }
    vec![0x1b, b'[', final_byte]
}

fn modified_tilde(code: u8, modifiers: Modifiers) -> Vec<u8> {
    let modifier = modifier_parameter(modifiers);
    if modifier > 1 {
        format!("\x1b[{code};{modifier}~").into_bytes()
    } else {
        format!("\x1b[{code}~").into_bytes()
    }
}

fn function_key(number: u8, modifiers: Modifiers) -> Vec<u8> {
    let modifier = modifier_parameter(modifiers);
    let code = match number {
        1 => 1,
        2 => 1,
        3 => 1,
        4 => 1,
        5 => 15,
        6 => 17,
        7 => 18,
        8 => 19,
        9 => 20,
        10 => 21,
        11 => 23,
        12 => 24,
        _ => return Vec::new(),
    };

    if number <= 4 {
        // SS3 for unmodified F1-F4, CSI with a modifier otherwise.
        if modifier == 1 {
            return vec![0x1b, b'O', b'P' + (number - 1)];
        }
        return format!("\x1b[1;{modifier}{}", (b'P' + (number - 1)) as char).into_bytes();
    }

    if modifier == 1 {
        format!("\x1b[{code}~").into_bytes()
    } else {
        format!("\x1b[{code};{modifier}~").into_bytes()
    }
}

fn modifier_parameter(modifiers: Modifiers) -> u8 {
    let mut value = 1;
    if modifiers.shift {
        value += 1;
    }
    if modifiers.alt {
        value += 2;
    }
    if modifiers.ctrl {
        value += 4;
    }
    value
}

/// Wraps pasted text for the current mode. Newlines are normalized to CR,
/// which is what interactive applications expect from a terminal paste.
pub fn encode_paste(text: &str, modes: &ModeSummary) -> Vec<u8> {
    let normalized = text.replace("\r\n", "\r").replace('\n', "\r");
    if modes.bracketed_paste {
        let mut bytes = Vec::with_capacity(normalized.len() + 12);
        bytes.extend_from_slice(b"\x1b[200~");
        bytes.extend_from_slice(normalized.as_bytes());
        bytes.extend_from_slice(b"\x1b[201~");
        bytes
    } else {
        normalized.into_bytes()
    }
}

/// Mouse button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
}

/// A mouse report in cell coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MouseReport {
    pub button: MouseButton,
    pub row: usize,
    pub col: usize,
    pub modifiers: Modifiers,
    pub sgr: bool,
}

impl MouseReport {
    pub fn press(self) -> Vec<u8> {
        self.encode(button_code(self.button), true)
    }

    pub fn release(self) -> Vec<u8> {
        if self.sgr {
            self.encode(button_code(self.button), false)
        } else {
            self.encode(3, true)
        }
    }

    pub fn drag(self) -> Vec<u8> {
        self.encode(button_code(self.button) + 32, true)
    }

    pub fn motion(self) -> Vec<u8> {
        self.encode(35, true)
    }

    fn encode(self, code: u8, press: bool) -> Vec<u8> {
        let modifiers = if self.modifiers.shift { 4 } else { 0 }
            | if self.modifiers.alt { 8 } else { 0 }
            | if self.modifiers.ctrl { 16 } else { 0 };
        let code = code | modifiers;
        let x = self.col + 1;
        let y = self.row + 1;

        if self.sgr {
            let final_byte = if press { 'M' } else { 'm' };
            format!("\x1b[<{code};{x};{y}{final_byte}").into_bytes()
        } else if press {
            vec![0x1b, b'[', b'M', 32 + code, 32 + x as u8, 32 + y as u8]
        } else {
            vec![0x1b, b'[', b'M', 32 + 3, 32 + x as u8, 32 + y as u8]
        }
    }
}

fn button_code(button: MouseButton) -> u8 {
    match button {
        MouseButton::Left => 0,
        MouseButton::Middle => 1,
        MouseButton::Right => 2,
    }
}

/// Encodes a wheel event for a remote application.
pub fn encode_wheel(up: bool, row: usize, col: usize, sgr: bool, modifiers: Modifiers) -> Vec<u8> {
    let code = if up { 64 } else { 65 };
    MouseReport {
        button: MouseButton::Left,
        row,
        col,
        modifiers,
        sgr,
    }
    .encode(code, true)
}

/// Whether a click should be reported to the remote application.
pub fn reports_click(modes: &ModeSummary) -> bool {
    modes.mouse.is_some()
}

/// Whether motion should be reported while a button is held.
pub fn reports_drag(modes: &ModeSummary) -> bool {
    matches!(modes.mouse, Some(MouseMode::Drag | MouseMode::Motion))
}

/// Whether motion should be reported without a button.
pub fn reports_motion(modes: &ModeSummary) -> bool {
    matches!(modes.mouse, Some(MouseMode::Motion))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modifiers(ctrl: bool, alt: bool, shift: bool) -> Modifiers {
        Modifiers {
            ctrl,
            alt,
            shift,
            meta: false,
        }
    }

    fn plain() -> ModeSummary {
        ModeSummary::default()
    }

    #[test]
    fn plain_text() {
        assert_eq!(encode_key(&KeyInput::text("a"), &plain()), b"a");
    }

    #[test]
    fn control_codes() {
        let mut input = KeyInput::text("c");
        input.modifiers = modifiers(true, false, false);
        assert_eq!(encode_key(&input, &plain()), vec![0x03]);

        let mut input = KeyInput::text("[");
        input.modifiers = modifiers(true, false, false);
        assert_eq!(encode_key(&input, &plain()), vec![0x1b]);
    }

    #[test]
    fn alt_prefixes_escape() {
        let mut input = KeyInput::text("x");
        input.modifiers = modifiers(false, true, false);
        assert_eq!(encode_key(&input, &plain()), b"\x1bx");
    }

    #[test]
    fn named_keys() {
        assert_eq!(
            encode_key(&KeyInput::named(NamedKey::Enter), &plain()),
            b"\r"
        );
        assert_eq!(encode_key(&KeyInput::named(NamedKey::Tab), &plain()), b"\t");
        assert_eq!(
            encode_key(&KeyInput::named(NamedKey::Backspace), &plain()),
            vec![0x7f]
        );
        assert_eq!(
            encode_key(&KeyInput::named(NamedKey::Escape), &plain()),
            vec![0x1b]
        );
    }

    #[test]
    fn arrows_respect_application_cursor() {
        assert_eq!(
            encode_key(&KeyInput::named(NamedKey::ArrowUp), &plain()),
            b"\x1b[A"
        );
        let modes = ModeSummary {
            app_cursor: true,
            ..ModeSummary::default()
        };
        assert_eq!(
            encode_key(&KeyInput::named(NamedKey::ArrowUp), &modes),
            b"\x1bOA"
        );
    }

    #[test]
    fn empty_text_does_not_emit_bytes() {
        assert!(encode_key(&KeyInput::text(""), &plain()).is_empty());
    }

    #[test]
    fn a_key_sends_either_text_or_its_named_sequence() {
        // A committed character wins: the named key must not also be sent.
        let mut committed = KeyInput::text("x");
        committed.named = Some(NamedKey::Enter);
        assert_eq!(encode_key(&committed, &plain()), b"x");

        // An empty commit falls back to the named key exactly once.
        let mut empty_commit = KeyInput::text("");
        empty_commit.named = Some(NamedKey::Tab);
        assert_eq!(encode_key(&empty_commit, &plain()), b"\t");
    }

    #[test]
    fn shift_tab() {
        let mut input = KeyInput::named(NamedKey::Tab);
        input.modifiers = modifiers(false, false, true);
        assert_eq!(encode_key(&input, &plain()), b"\x1b[Z");
    }

    #[test]
    fn modified_arrow_uses_parameter_form() {
        let mut input = KeyInput::named(NamedKey::ArrowUp);
        input.modifiers = modifiers(true, false, false);
        assert_eq!(encode_key(&input, &plain()), b"\x1b[1;5A");
    }

    #[test]
    fn bracketed_paste_is_wrapped() {
        let modes = ModeSummary {
            bracketed_paste: true,
            ..ModeSummary::default()
        };
        assert_eq!(encode_paste("a\nb", &modes), b"\x1b[200~a\rb\x1b[201~");
        assert_eq!(encode_paste("a\nb", &plain()), b"a\rb");
    }

    #[test]
    fn sgr_mouse_press_and_release() {
        let report = MouseReport {
            button: MouseButton::Left,
            row: 1,
            col: 2,
            modifiers: Modifiers::default(),
            sgr: true,
        };
        assert_eq!(report.press(), b"\x1b[<0;3;2M");
        assert_eq!(report.release(), b"\x1b[<0;3;2m");
    }

    #[test]
    fn wheel_codes() {
        assert_eq!(
            encode_wheel(true, 0, 0, true, Modifiers::default()),
            b"\x1b[<64;1;1M"
        );
        assert_eq!(
            encode_wheel(false, 0, 0, true, Modifiers::default()),
            b"\x1b[<65;1;1M"
        );
    }
}
