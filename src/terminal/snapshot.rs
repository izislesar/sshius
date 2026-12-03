//! Render-ready terminal snapshots.
//!
//! Snapshots are immutable and owned by the UI once published. They contain no
//! references into the terminal engine and no terminal thread state.

/// A palette-resolved color reference.
///
/// `Default` means "use the theme foreground/background". `Indexed` covers the
/// 256-color palette (0-15 are the ANSI colors). `Rgb` is a direct color.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Color {
    #[default]
    Default,
    Indexed(u8),
    Rgb(u8, u8, u8),
}

/// Text attributes for a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CellFlags {
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub dim: bool,
    pub inverse: bool,
    pub hidden: bool,
    pub strikeout: bool,
    pub selected: bool,
}

/// A horizontal run of cells sharing one style.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// First grid column covered by the run.
    pub start_col: usize,
    /// Text content. May contain wide characters and zero-width marks.
    pub text: String,
    pub fg: Color,
    pub bg: Color,
    pub flags: CellFlags,
}

/// One visible terminal row.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Row {
    pub runs: Vec<Run>,
}

/// Cursor shape, reduced to what the renderer must draw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorShape {
    Block,
    Beam,
    Underline,
    HollowBlock,
}

/// Cursor state for the current frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorState {
    pub row: usize,
    pub col: usize,
    pub shape: CursorShape,
    pub visible: bool,
}

/// A selection reduced to visible viewport coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection {
    pub start_row: usize,
    pub start_col: usize,
    pub end_row: usize,
    pub end_col: usize,
    pub block: bool,
}

/// Mouse reporting mode requested by the remote application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseMode {
    Click,
    Drag,
    Motion,
}

/// A summary of terminal modes that affect input and chrome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ModeSummary {
    pub alt_screen: bool,
    pub app_cursor: bool,
    pub bracketed_paste: bool,
    pub mouse: Option<MouseMode>,
    pub sgr_mouse: bool,
    pub focus_events: bool,
}

/// One immutable frame of terminal state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub generation: u64,
    pub cols: usize,
    pub rows: usize,
    pub grid: Vec<Row>,
    pub cursor: CursorState,
    pub selection: Option<Selection>,
    pub modes: ModeSummary,
    pub title: Option<String>,
    /// Number of lines scrolled up from the live region.
    pub display_offset: usize,
    /// Total scrollback lines available above the visible region.
    pub history_lines: usize,
}

impl Snapshot {
    /// Cell width in columns of the run's text, used for hit-testing.
    pub fn column_at_x(&self, x: f32, cell_width: f32) -> usize {
        if cell_width <= 0.0 {
            return 0;
        }
        ((x / cell_width).floor() as usize).min(self.cols.saturating_sub(1))
    }

    /// Row index at a y position.
    pub fn row_at_y(&self, y: f32, cell_height: f32) -> usize {
        if cell_height <= 0.0 {
            return 0;
        }
        ((y / cell_height).floor() as usize).min(self.rows.saturating_sub(1))
    }
}
