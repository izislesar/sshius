//! Terminal emulation and rendering data.
//!
//! Each pane owns one terminal core thread with exclusive access to the
//! `alacritty_terminal` state. The UI observes immutable snapshots.

pub mod core;
pub mod input;
pub mod snapshot;

// `self::core` is required: a bare `core::` path would resolve to the `core`
// crate rather than this module.
pub use self::core::{
    DEFAULT_SCROLLBACK, TerminalCommand, TerminalConfig, TerminalCore, TerminalError,
    TerminalEvent, TerminalHandle, TerminalWriter, spawn_terminal,
};
pub use input::{KeyInput, Modifiers, NamedKey, encode_key, encode_paste};
pub use snapshot::{
    CellFlags, Color, CursorShape, CursorState, ModeSummary, MouseMode, Row, Run, Selection,
    Snapshot,
};
