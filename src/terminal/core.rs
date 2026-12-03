//! Terminal state ownership, byte feeding and snapshot publication.
//!
//! One [`TerminalCore`] owns the `alacritty_terminal` state exclusively. It is
//! moved into a dedicated thread by [`spawn_terminal`], so the UI never touches
//! the parser or the grid and never waits on a terminal lock.
//!
//! Data path: byte chunks arrive on a bounded channel, which propagates
//! backpressure to the SSH reader. Control commands (resize, scroll, selection,
//! shutdown) travel on a separate unbounded channel so they stay prompt even
//! when a flood of output is pending.
//!
//! Publication path: after a coalesced batch the core renders one immutable
//! [`Snapshot`] into a `watch` slot. The slot keeps only the latest frame, so a
//! slow or hidden consumer costs one snapshot, never a queue.

use std::sync::Arc;
use std::sync::mpsc as std_mpsc;

use crate::core::sanitize_title;
use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::term::cell::Flags as EngineFlags;
use alacritty_terminal::term::{Config, Osc52, Term, TermMode};
use alacritty_terminal::vte::ansi::{
    Color as EngineColor, CursorShape as EngineCursorShape, NamedColor, Processor,
};
use tokio::sync::{mpsc, watch};

use crate::terminal::snapshot::{
    CellFlags, Color, CursorShape, CursorState, ModeSummary, MouseMode, Row, Run, Selection,
    Snapshot,
};

/// Chunks that may wait for the terminal thread before the SSH reader is asked
/// to slow down.
const DATA_CHANNEL_CAPACITY: usize = 64;

/// Chunks consumed per batch before a snapshot is published. Larger batches
/// mean fewer, cheaper frames during continuous output.
const DRAIN_BATCH: usize = 64;

/// Default scrollback retained per pane.
pub const DEFAULT_SCROLLBACK: usize = 10_000;

/// Size and history configuration for one pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalConfig {
    pub cols: usize,
    pub rows: usize,
    pub scrollback: usize,
}

impl TerminalConfig {
    /// Creates a configuration with the default scrollback.
    pub fn new(cols: usize, rows: usize) -> Self {
        Self {
            cols,
            rows,
            scrollback: DEFAULT_SCROLLBACK,
        }
    }

    /// Creates a configuration with an explicit scrollback cap.
    pub fn with_scrollback(cols: usize, rows: usize, scrollback: usize) -> Self {
        Self {
            cols,
            rows,
            scrollback,
        }
    }
}

impl Default for TerminalConfig {
    fn default() -> Self {
        Self::new(80, 24)
    }
}

/// A control command for the terminal thread.
///
/// Byte feeding is not part of this enum: it has its own bounded channel so
/// backpressure applies to output only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalCommand {
    Resize {
        cols: usize,
        rows: usize,
    },
    /// Scroll the display by lines; positive values move into history (up),
    /// negative values move back toward the live region.
    Scroll(i32),
    ScrollToTop,
    ScrollToBottom,
    SetSelection(Option<Selection>),
    Shutdown,
}

/// An event produced by the terminal engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalEvent {
    /// Sanitized window title; `None` when the remote side reset it.
    Title(Option<String>),
    Bell,
    /// The grid was resized by a command.
    Resized {
        cols: usize,
        rows: usize,
    },
}

/// Failures of the terminal core boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalError {
    /// The terminal thread is gone.
    Closed,
    /// A non-blocking send found the data channel full.
    Backpressure,
    /// The terminal thread panicked.
    ThreadFailed,
    /// The requested grid size is unusable.
    InvalidSize,
}

impl std::fmt::Display for TerminalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => write!(f, "terminal session is closed"),
            Self::Backpressure => write!(f, "terminal output channel is full"),
            Self::ThreadFailed => write!(f, "terminal thread failed"),
            Self::InvalidSize => write!(f, "terminal size must be non-zero"),
        }
    }
}

impl std::error::Error for TerminalError {}

/// Grid dimensions handed to `alacritty_terminal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PaneSize {
    cols: usize,
    rows: usize,
}

impl PaneSize {
    fn new(cols: usize, rows: usize) -> Self {
        Self { cols, rows }
    }
}

impl Dimensions for PaneSize {
    fn total_lines(&self) -> usize {
        self.rows
    }

    fn screen_lines(&self) -> usize {
        self.rows
    }

    fn columns(&self) -> usize {
        self.cols
    }
}

/// Receives engine events from `alacritty_terminal`.
struct PaneEvents {
    events: std_mpsc::Sender<TerminalEvent>,
}

impl EventListener for PaneEvents {
    fn send_event(&self, event: Event) {
        let mapped = match event {
            Event::Title(title) => Some(TerminalEvent::Title(Some(sanitize_title(&title)))),
            Event::ResetTitle => Some(TerminalEvent::Title(None)),
            Event::Bell => Some(TerminalEvent::Bell),
            _ => None,
        };

        if let Some(event) = mapped {
            let _ = self.events.send(event);
        }
    }
}

/// A run whose row is still being filled.
struct StagedRun {
    row: usize,
    run: Run,
}

/// Terminal state owned by exactly one thread.
pub struct TerminalCore {
    term: Term<PaneEvents>,
    processor: Processor,
    size: PaneSize,
    title: Option<String>,
    selection: Option<Selection>,
    generation: u64,
    events: std_mpsc::Receiver<TerminalEvent>,
    pending: Vec<TerminalEvent>,
}

impl TerminalCore {
    /// Creates a terminal core for the given configuration.
    pub fn new(config: TerminalConfig) -> Result<Self, TerminalError> {
        if config.cols == 0 || config.rows == 0 {
            return Err(TerminalError::InvalidSize);
        }

        let (events_tx, events_rx) = std_mpsc::channel();
        let size = PaneSize::new(config.cols, config.rows);
        let engine_config = Config {
            scrolling_history: config.scrollback,
            // The architecture treats OSC 52 as untrusted remote input and
            // ignores it in the MVP.
            osc52: Osc52::Disabled,
            ..Config::default()
        };

        let term = Term::new(engine_config, &size, PaneEvents { events: events_tx });

        Ok(Self {
            term,
            processor: Processor::new(),
            size,
            title: None,
            selection: None,
            generation: 0,
            events: events_rx,
            pending: Vec::new(),
        })
    }

    /// Feeds raw pty bytes and collects the resulting engine events.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.processor.advance(&mut self.term, bytes);
        self.collect_events();
    }

    /// Resizes the grid. Returns whether the size changed.
    pub fn resize(&mut self, cols: usize, rows: usize) -> bool {
        if cols == 0 || rows == 0 {
            return false;
        }

        let size = PaneSize::new(cols, rows);
        if size == self.size {
            return false;
        }

        self.size = size;
        self.term.resize(size);
        self.collect_events();
        true
    }

    /// Scrolls the display by lines; positive values move into history.
    pub fn scroll(&mut self, delta: i32) {
        self.term.scroll_display(Scroll::Delta(delta));
    }

    /// Scrolls the display to the oldest retained line.
    pub fn scroll_to_top(&mut self) {
        self.term.scroll_display(Scroll::Top);
    }

    /// Returns the display to the live region.
    pub fn scroll_to_bottom(&mut self) {
        self.term.scroll_display(Scroll::Bottom);
    }

    /// Sets the highlighted selection, in viewport coordinates.
    pub fn set_selection(&mut self, selection: Option<Selection>) {
        self.selection = selection;
    }

    /// Drains engine events produced since the last call.
    pub fn drain_events(&mut self) -> Vec<TerminalEvent> {
        self.collect_events();
        std::mem::take(&mut self.pending)
    }

    /// Current sanitized window title.
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// Scrollback lines currently retained.
    pub fn history_lines(&self) -> usize {
        use alacritty_terminal::grid::Dimensions as _;
        self.term.grid().history_size()
    }

    /// Modes that affect input encoding and chrome.
    pub fn modes(&self) -> ModeSummary {
        mode_summary(*self.term.mode())
    }

    /// Renders the visible region into an immutable snapshot.
    pub fn snapshot(&mut self) -> Snapshot {
        self.collect_events();
        self.generation = self.generation.saturating_add(1);

        let content = self.term.renderable_content();
        let cols = self.size.cols;
        let rows = self.size.rows;
        let display_offset = content.display_offset;

        let mut grid: Vec<Row> = (0..rows).map(|_| Row::default()).collect();
        let mut staged: Option<StagedRun> = None;

        for indexed in content.display_iter {
            let line = indexed.point.line.0 + display_offset as i32;
            if line < 0 {
                // The iterator starts one line above the viewport so wide
                // characters can be resolved; that line is not visible.
                continue;
            }

            let row_index = line as usize;
            if row_index >= rows {
                break;
            }

            let cell = indexed.cell;
            let column = indexed.point.column.0;
            let selected = self
                .selection
                .is_some_and(|selection| selection_contains(&selection, row_index, column));
            let flags = CellFlags {
                selected,
                ..map_flags(cell.flags)
            };
            let fg = map_color(cell.fg);
            let bg = map_color(cell.bg);

            let same_run = staged.as_ref().is_some_and(|staged| {
                staged.row == row_index
                    && staged.run.fg == fg
                    && staged.run.bg == bg
                    && staged.run.flags == flags
            });

            if !same_run {
                if let Some(staged) = staged.take() {
                    grid[staged.row].runs.push(staged.run);
                }
                staged = Some(StagedRun {
                    row: row_index,
                    run: Run {
                        start_col: column,
                        text: String::new(),
                        fg,
                        bg,
                        flags,
                    },
                });
            }

            let run = &mut staged
                .as_mut()
                .expect("a run is staged before its cells are written")
                .run;

            // Spacers hold the second column of a wide character; the wide
            // character itself carries the glyph.
            if !cell
                .flags
                .intersects(EngineFlags::WIDE_CHAR_SPACER | EngineFlags::LEADING_WIDE_CHAR_SPACER)
            {
                run.text.push(cell.c);
                for extra in cell.zerowidth().into_iter().flatten() {
                    run.text.push(*extra);
                }
            }
        }

        if let Some(staged) = staged.take() {
            grid[staged.row].runs.push(staged.run);
        }

        let cursor = content.cursor;
        let (shape, shape_visible) = map_cursor_shape(cursor.shape);
        let cursor_row_raw = cursor.point.line.0 + display_offset as i32;
        let cursor_col = cursor.point.column.0;
        // While the display is scrolled into history the live cursor is below
        // the viewport; drawing it clamped to the last row would be a lie.
        let cursor_on_screen =
            cursor_row_raw >= 0 && (cursor_row_raw as usize) < rows && cursor_col < cols;
        let visible =
            shape_visible && content.mode.contains(TermMode::SHOW_CURSOR) && cursor_on_screen;
        let cursor_row = cursor_row_raw.max(0) as usize;

        Snapshot {
            generation: self.generation,
            cols,
            rows,
            grid,
            cursor: CursorState {
                row: cursor_row.min(rows.saturating_sub(1)),
                col: cursor_col.min(cols.saturating_sub(1)),
                shape,
                visible,
            },
            selection: self.selection,
            modes: mode_summary(content.mode),
            title: self.title.clone(),
            display_offset,
            history_lines: self.history_lines(),
        }
    }

    fn collect_events(&mut self) {
        while let Ok(event) = self.events.try_recv() {
            match &event {
                TerminalEvent::Title(title) => self.title = title.clone(),
                TerminalEvent::Bell | TerminalEvent::Resized { .. } => {}
            }
            self.pending.push(event);
        }
    }
}

fn mode_summary(mode: TermMode) -> ModeSummary {
    let mouse = if mode.contains(TermMode::MOUSE_MOTION) {
        Some(MouseMode::Motion)
    } else if mode.contains(TermMode::MOUSE_DRAG) {
        Some(MouseMode::Drag)
    } else if mode.contains(TermMode::MOUSE_REPORT_CLICK) {
        Some(MouseMode::Click)
    } else {
        None
    };

    ModeSummary {
        alt_screen: mode.contains(TermMode::ALT_SCREEN),
        app_cursor: mode.contains(TermMode::APP_CURSOR),
        bracketed_paste: mode.contains(TermMode::BRACKETED_PASTE),
        mouse,
        sgr_mouse: mode.contains(TermMode::SGR_MOUSE),
        focus_events: mode.contains(TermMode::FOCUS_IN_OUT),
    }
}

fn map_flags(flags: EngineFlags) -> CellFlags {
    CellFlags {
        bold: flags.contains(EngineFlags::BOLD),
        italic: flags.contains(EngineFlags::ITALIC),
        underline: flags.intersects(
            EngineFlags::UNDERLINE | EngineFlags::DOUBLE_UNDERLINE | EngineFlags::UNDERCURL,
        ),
        dim: flags.contains(EngineFlags::DIM),
        inverse: flags.contains(EngineFlags::INVERSE),
        hidden: flags.contains(EngineFlags::HIDDEN),
        strikeout: flags.contains(EngineFlags::STRIKEOUT),
        selected: false,
    }
}

fn map_color(color: EngineColor) -> Color {
    match color {
        EngineColor::Named(named) => match ansi_index(named) {
            Some(index) => Color::Indexed(index),
            // Foreground, background, cursor and the dim/bright default
            // variants resolve against the theme.
            None => Color::Default,
        },
        EngineColor::Indexed(index) => Color::Indexed(index),
        EngineColor::Spec(rgb) => Color::Rgb(rgb.r, rgb.g, rgb.b),
    }
}

fn ansi_index(named: NamedColor) -> Option<u8> {
    Some(match named {
        NamedColor::Black => 0,
        NamedColor::Red => 1,
        NamedColor::Green => 2,
        NamedColor::Yellow => 3,
        NamedColor::Blue => 4,
        NamedColor::Magenta => 5,
        NamedColor::Cyan => 6,
        NamedColor::White => 7,
        NamedColor::BrightBlack => 8,
        NamedColor::BrightRed => 9,
        NamedColor::BrightGreen => 10,
        NamedColor::BrightYellow => 11,
        NamedColor::BrightBlue => 12,
        NamedColor::BrightMagenta => 13,
        NamedColor::BrightCyan => 14,
        NamedColor::BrightWhite => 15,
        _ => return None,
    })
}

fn map_cursor_shape(shape: EngineCursorShape) -> (CursorShape, bool) {
    match shape {
        EngineCursorShape::Block => (CursorShape::Block, true),
        EngineCursorShape::Underline => (CursorShape::Underline, true),
        EngineCursorShape::Beam => (CursorShape::Beam, true),
        EngineCursorShape::HollowBlock => (CursorShape::HollowBlock, true),
        EngineCursorShape::Hidden => (CursorShape::Block, false),
    }
}

fn selection_contains(selection: &Selection, row: usize, column: usize) -> bool {
    if selection.block {
        let (first_row, last_row) = ordered(selection.start_row, selection.end_row);
        let (first_col, last_col) = ordered(selection.start_col, selection.end_col);
        return (first_row..=last_row).contains(&row) && (first_col..=last_col).contains(&column);
    }

    let start = (selection.start_row, selection.start_col);
    let end = (selection.end_row, selection.end_col);
    let (start, end) = if start <= end {
        (start, end)
    } else {
        (end, start)
    };
    let point = (row, column);

    point >= start && point <= end
}

fn ordered(a: usize, b: usize) -> (usize, usize) {
    if a <= b { (a, b) } else { (b, a) }
}

/// Writer half of a terminal session.
///
/// Cheap to clone: the SSH actor holds one for output and the UI holds one for
/// control commands. Byte feeding is async so a full channel is backpressure
/// instead of a blocked UI thread.
#[derive(Clone)]
pub struct TerminalWriter {
    data: mpsc::Sender<Vec<u8>>,
    commands: mpsc::UnboundedSender<TerminalCommand>,
}

impl TerminalWriter {
    /// Feeds a byte chunk, waiting for capacity.
    pub async fn feed(&self, chunk: Vec<u8>) -> Result<(), TerminalError> {
        self.data
            .send(chunk)
            .await
            .map_err(|_| TerminalError::Closed)
    }

    /// Feeds a byte chunk without waiting.
    pub fn try_feed(&self, chunk: Vec<u8>) -> Result<(), TerminalError> {
        use tokio::sync::mpsc::error::TrySendError;

        match self.data.try_send(chunk) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(TerminalError::Backpressure),
            Err(TrySendError::Closed(_)) => Err(TerminalError::Closed),
        }
    }

    /// Sends a control command.
    pub fn command(&self, command: TerminalCommand) -> Result<(), TerminalError> {
        self.commands
            .send(command)
            .map_err(|_| TerminalError::Closed)
    }

    /// Resizes the grid.
    pub fn resize(&self, cols: usize, rows: usize) -> Result<(), TerminalError> {
        self.command(TerminalCommand::Resize { cols, rows })
    }

    /// Scrolls the display by lines; positive values move into history.
    pub fn scroll(&self, delta: i32) -> Result<(), TerminalError> {
        self.command(TerminalCommand::Scroll(delta))
    }

    /// Scrolls the display to the oldest retained line.
    pub fn scroll_to_top(&self) -> Result<(), TerminalError> {
        self.command(TerminalCommand::ScrollToTop)
    }

    /// Returns to the live region.
    pub fn scroll_to_bottom(&self) -> Result<(), TerminalError> {
        self.command(TerminalCommand::ScrollToBottom)
    }

    /// Sets the highlighted selection.
    pub fn select(&self, selection: Option<Selection>) -> Result<(), TerminalError> {
        self.command(TerminalCommand::SetSelection(selection))
    }
}

/// Owner-side handle of a running terminal session.
pub struct TerminalHandle {
    writer: TerminalWriter,
    snapshots: watch::Receiver<Option<Arc<Snapshot>>>,
    events: std_mpsc::Receiver<TerminalEvent>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl TerminalHandle {
    /// A writer for this session.
    pub fn writer(&self) -> TerminalWriter {
        self.writer.clone()
    }

    /// The latest published snapshot, if any.
    pub fn snapshot(&self) -> Option<Arc<Snapshot>> {
        self.snapshots.borrow().clone()
    }

    /// Whether a snapshot was published since the last call.
    pub fn snapshot_pending(&mut self) -> bool {
        self.snapshots.has_changed().unwrap_or(false)
    }

    /// The next queued event, if any.
    pub fn try_event(&self) -> Option<TerminalEvent> {
        self.events.try_recv().ok()
    }

    /// Signals the terminal thread to stop and joins it.
    pub fn shutdown(mut self) -> Result<(), TerminalError> {
        let _ = self.writer.command(TerminalCommand::Shutdown);

        match self.join.take() {
            Some(join) => join.join().map_err(|_| TerminalError::ThreadFailed),
            None => Ok(()),
        }
    }
}

impl Drop for TerminalHandle {
    fn drop(&mut self) {
        // Detach without blocking: a dropped handle must never stall the UI.
        let _ = self.writer.command(TerminalCommand::Shutdown);
    }
}

/// Spawns the terminal thread for one pane.
pub fn spawn_terminal(config: TerminalConfig) -> Result<TerminalHandle, TerminalError> {
    let core = TerminalCore::new(config)?;

    let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(DATA_CHANNEL_CAPACITY);
    let (command_tx, command_rx) = mpsc::unbounded_channel::<TerminalCommand>();
    let (snapshot_tx, snapshot_rx) = watch::channel(None);
    let (event_tx, event_rx) = std_mpsc::channel::<TerminalEvent>();

    let join = std::thread::Builder::new()
        .name("sshius-terminal".to_owned())
        .spawn(move || run_core(core, data_rx, command_rx, snapshot_tx, event_tx))
        .map_err(|_| TerminalError::ThreadFailed)?;

    Ok(TerminalHandle {
        writer: TerminalWriter {
            data: data_tx,
            commands: command_tx,
        },
        snapshots: snapshot_rx,
        events: event_rx,
        join: Some(join),
    })
}

fn run_core(
    mut core: TerminalCore,
    mut data: mpsc::Receiver<Vec<u8>>,
    mut commands: mpsc::UnboundedReceiver<TerminalCommand>,
    snapshots: watch::Sender<Option<Arc<Snapshot>>>,
    events: std_mpsc::Sender<TerminalEvent>,
) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().build() else {
        return;
    };

    runtime.block_on(async move {
        publish(&mut core, &snapshots, &events);

        let mut commands_open = true;

        loop {
            let mut shutdown = false;

            tokio::select! {
                biased;
                command = next_command(&mut commands, &mut commands_open) => {
                    if let Some(command) = command {
                        shutdown = apply(&mut core, command, &events);
                    }
                }
                chunk = data.recv() => {
                    match chunk {
                        Some(bytes) => core.feed(&bytes),
                        // Every writer is gone; the session cannot continue.
                        None => break,
                    }
                }
            }

            // Coalesce whatever else is already queued before publishing.
            while let Ok(command) = commands.try_recv() {
                if apply(&mut core, command, &events) {
                    shutdown = true;
                    break;
                }
            }

            for _ in 0..DRAIN_BATCH {
                match data.try_recv() {
                    Ok(bytes) => core.feed(&bytes),
                    Err(_) => break,
                }
            }

            publish(&mut core, &snapshots, &events);

            if shutdown {
                break;
            }
        }
    });
}

async fn next_command(
    commands: &mut mpsc::UnboundedReceiver<TerminalCommand>,
    open: &mut bool,
) -> Option<TerminalCommand> {
    if !*open {
        return std::future::pending().await;
    }

    let command = commands.recv().await;
    if command.is_none() {
        *open = false;
    }
    command
}

fn apply(
    core: &mut TerminalCore,
    command: TerminalCommand,
    events: &std_mpsc::Sender<TerminalEvent>,
) -> bool {
    match command {
        TerminalCommand::Resize { cols, rows } => {
            if core.resize(cols, rows) {
                let _ = events.send(TerminalEvent::Resized { cols, rows });
            }
        }
        TerminalCommand::Scroll(delta) => core.scroll(delta),
        TerminalCommand::ScrollToTop => core.scroll_to_top(),
        TerminalCommand::ScrollToBottom => core.scroll_to_bottom(),
        TerminalCommand::SetSelection(selection) => core.set_selection(selection),
        TerminalCommand::Shutdown => return true,
    }

    false
}

fn publish(
    core: &mut TerminalCore,
    snapshots: &watch::Sender<Option<Arc<Snapshot>>>,
    events: &std_mpsc::Sender<TerminalEvent>,
) {
    for event in core.drain_events() {
        let _ = events.send(event);
    }

    // The watch slot keeps one frame; a slow consumer drops older ones.
    let _ = snapshots.send(Some(Arc::new(core.snapshot())));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core(cols: usize, rows: usize) -> TerminalCore {
        TerminalCore::new(TerminalConfig::new(cols, rows)).expect("terminal core")
    }

    fn row_text(snapshot: &Snapshot, row: usize) -> String {
        snapshot.grid[row]
            .runs
            .iter()
            .map(|run| run.text.as_str())
            .collect::<String>()
    }

    fn visible_text(snapshot: &Snapshot) -> String {
        snapshot
            .grid
            .iter()
            .map(|row| {
                row.runs
                    .iter()
                    .map(|run| run.text.as_str())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn ansi_colors_become_palette_indices() {
        let mut core = core(20, 3);
        core.feed(b"\x1b[31mred\x1b[0m plain");

        let snapshot = core.snapshot();
        assert_eq!(row_text(&snapshot, 0).trim_end(), "red plain");

        let runs = &snapshot.grid[0].runs;
        assert_eq!(runs[0].text, "red");
        assert_eq!(runs[0].fg, Color::Indexed(1));
        assert_eq!(runs[0].bg, Color::Default);
        assert_eq!(runs[1].fg, Color::Default);
    }

    #[test]
    fn indexed_and_truecolor_attributes_are_preserved() {
        let mut core = core(20, 3);
        core.feed(b"\x1b[38;5;196;48;5;21mx\x1b[0m\x1b[38;2;10;20;30;48;2;1;2;3my");

        let snapshot = core.snapshot();
        let runs = &snapshot.grid[0].runs;
        assert_eq!(runs[0].fg, Color::Indexed(196));
        assert_eq!(runs[0].bg, Color::Indexed(21));
        assert_eq!(runs[1].fg, Color::Rgb(10, 20, 30));
        assert_eq!(runs[1].bg, Color::Rgb(1, 2, 3));
    }

    #[test]
    fn wide_cjk_cells_keep_one_glyph_per_double_width_cell() {
        let mut core = core(10, 2);
        core.feed("你好".as_bytes());

        let snapshot = core.snapshot();
        let text = row_text(&snapshot, 0);
        assert!(text.starts_with("你好"), "unexpected row text: {text:?}");
        assert_eq!(snapshot.cursor.col, 4);
    }

    #[test]
    fn combining_marks_stay_attached_to_their_base_character() {
        let mut core = core(10, 2);
        core.feed("e\u{301}x".as_bytes());

        let snapshot = core.snapshot();
        assert!(row_text(&snapshot, 0).starts_with("e\u{301}x"));
    }

    #[test]
    fn alternate_screen_switches_and_restores_content() {
        let mut core = core(20, 3);
        core.feed(b"primary");
        assert!(!core.snapshot().modes.alt_screen);

        core.feed(b"\x1b[?1049h");
        assert!(core.snapshot().modes.alt_screen);
        assert_eq!(row_text(&core.snapshot(), 0).trim_end(), "");

        // 1049 keeps the cursor position, so start writing at column 0.
        core.feed(b"\ralternate");
        assert_eq!(row_text(&core.snapshot(), 0).trim_end(), "alternate");

        core.feed(b"\x1b[?1049l");
        let snapshot = core.snapshot();
        assert!(!snapshot.modes.alt_screen);
        assert_eq!(row_text(&snapshot, 0).trim_end(), "primary");
    }

    #[test]
    fn scrollback_accumulates_and_display_offset_moves() {
        let mut core = core(20, 4);
        for index in 0..100 {
            core.feed(format!("line{index}\r\n").as_bytes());
        }

        let live = core.snapshot();
        assert_eq!(live.display_offset, 0);
        assert_eq!(live.history_lines, 97);
        assert!(!visible_text(&live).contains("line0\n"));

        core.scroll(50);
        let scrolled = core.snapshot();
        assert_eq!(scrolled.display_offset, 50);

        core.scroll(-1000);
        assert_eq!(core.snapshot().display_offset, 0);

        core.scroll_to_top();
        let top = core.snapshot();
        assert_eq!(top.display_offset, 97);
        assert!(row_text(&top, 0).starts_with("line0"));

        core.scroll_to_bottom();
        assert_eq!(core.snapshot().display_offset, 0);
    }

    #[test]
    fn resize_changes_dimensions_and_keeps_content() {
        let mut core = core(20, 4);
        core.feed(b"hello");

        assert!(core.resize(40, 10));
        let grown = core.snapshot();
        assert_eq!((grown.cols, grown.rows), (40, 10));
        assert_eq!(row_text(&grown, 0).trim_end(), "hello");

        assert!(core.resize(10, 3));
        let shrunk = core.snapshot();
        assert_eq!((shrunk.cols, shrunk.rows), (10, 3));
        assert_eq!(row_text(&shrunk, 0).trim_end(), "hello");

        assert!(!core.resize(10, 3), "unchanged size is not a resize");
        assert!(!core.resize(0, 3), "zero columns is rejected");
    }

    #[test]
    fn ten_thousand_lines_are_retained_without_loss() {
        let mut core = TerminalCore::new(TerminalConfig::with_scrollback(80, 24, 12_000))
            .expect("terminal core");
        // 10_000 lines plus the trailing cursor line = 10_001 grid lines; with
        // 24 screen lines the 12_000-line history must hold 9_977 of them.
        for index in 0..10_000 {
            core.feed(format!("line{index}\r\n").as_bytes());
        }

        let live = core.snapshot();
        assert_eq!(live.history_lines, 10_001 - 24);
        assert!(visible_text(&live).contains("line9999"));
        assert_eq!(live.grid.len(), 24);

        core.scroll_to_top();
        let top = core.snapshot();
        assert_eq!(top.display_offset, 10_001 - 24);
        assert!(row_text(&top, 0).starts_with("line0"));
        assert!(row_text(&top, 1).starts_with("line1"));
    }

    #[test]
    fn flood_memory_is_bounded_by_the_scrollback_cap() {
        let mut core =
            TerminalCore::new(TerminalConfig::with_scrollback(20, 4, 32)).expect("terminal core");

        for index in 0..10_000 {
            core.feed(format!("line{index}\r\n").as_bytes());
        }

        let snapshot = core.snapshot();
        assert_eq!(snapshot.history_lines, 32);
        assert_eq!(snapshot.grid.len(), 4);
    }

    #[test]
    fn selection_is_reflected_in_cells_and_snapshot() {
        let mut core = core(10, 2);
        core.feed(b"abcdef");

        let selection = Selection {
            start_row: 0,
            start_col: 1,
            end_row: 0,
            end_col: 3,
            block: false,
        };
        core.set_selection(Some(selection));

        let snapshot = core.snapshot();
        assert_eq!(snapshot.selection, Some(selection));

        let selected: String = snapshot.grid[0]
            .runs
            .iter()
            .filter(|run| run.flags.selected)
            .map(|run| run.text.as_str())
            .collect();
        assert_eq!(selected, "bcd");
    }

    #[test]
    fn cursor_is_hidden_when_the_display_is_scrolled_into_history() {
        let mut core = core(20, 4);
        for index in 0..100 {
            core.feed(format!("line{index}\r\n").as_bytes());
        }

        assert!(
            core.snapshot().cursor.visible,
            "live region shows the cursor"
        );

        core.scroll(50);
        let scrolled = core.snapshot();
        assert_eq!(scrolled.display_offset, 50);
        assert!(
            !scrolled.cursor.visible,
            "cursor must not be drawn inside scrollback"
        );

        core.scroll_to_bottom();
        assert!(core.snapshot().cursor.visible);
    }

    #[tokio::test]
    async fn flood_through_the_bounded_channel_keeps_draining() {
        let handle = spawn_terminal(TerminalConfig::new(40, 8)).expect("spawn");
        let writer = handle.writer();

        for index in 0..2_000 {
            writer
                .feed(format!("line{index}\r\n").into_bytes())
                .await
                .expect("backpressured feed");
        }

        let mut seen = false;
        for _ in 0..400 {
            if let Some(snapshot) = handle.snapshot()
                && visible_text(&snapshot).contains("line1999")
            {
                seen = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        assert!(seen, "terminal never published the end of the flood");
        handle.shutdown().expect("clean shutdown");
    }

    #[test]
    fn engine_events_are_sanitized_and_drained_once() {
        let mut core = core(20, 3);
        core.feed(b"\x1b]0;tty1\x07");
        core.feed(b"\x07");

        let events = core.drain_events();
        assert!(events.contains(&TerminalEvent::Title(Some("tty1".to_owned()))));
        assert!(events.contains(&TerminalEvent::Bell));
        assert_eq!(core.title(), Some("tty1"));

        assert!(core.drain_events().is_empty(), "events are drained once");

        core.feed(b"\x1b]0;reset\x07");
        assert_eq!(core.title(), Some("reset"));
    }

    #[test]
    fn snapshots_are_safe_to_share_with_the_ui() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Snapshot>();
        assert_send_sync::<Arc<Snapshot>>();
        assert_send_sync::<TerminalError>();
        assert_send_sync::<TerminalCommand>();
        assert_send_sync::<TerminalWriter>();
    }

    #[tokio::test]
    async fn pane_close_joins_the_thread_and_closes_channels() {
        let handle = spawn_terminal(TerminalConfig::new(20, 4)).expect("spawn");
        let writer = handle.writer();

        writer.feed(b"hello".to_vec()).await.expect("feed");

        let mut published = None;
        for _ in 0..200 {
            if let Some(snapshot) = handle.snapshot()
                && row_text(&snapshot, 0).starts_with("hello")
            {
                published = Some(snapshot);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        let snapshot = published.expect("terminal published the fed bytes");
        // The thread publishes an initial empty frame, then one after the feed.
        assert_eq!(snapshot.generation, 2);

        handle.shutdown().expect("clean shutdown");
        assert_eq!(
            writer.feed(b"after".to_vec()).await,
            Err(TerminalError::Closed)
        );
    }

    #[test]
    fn invalid_sizes_are_rejected_before_a_thread_starts() {
        assert_eq!(
            TerminalCore::new(TerminalConfig::with_scrollback(0, 10, 10)).err(),
            Some(TerminalError::InvalidSize)
        );
        assert_eq!(
            spawn_terminal(TerminalConfig::with_scrollback(10, 0, 10)).err(),
            Some(TerminalError::InvalidSize)
        );
    }
}
