//! UI-independent VT terminal state wrapping `alacritty_terminal`:
//! - 10,000+ line in-memory scrollback
//! - Primary & alternate screen buffers (`DECSET 1049/1047/47`)
//! - Dual-viewport snapshot support (single 100% live or MUD-style 75/25 split scrollback)
//! - Full scrollback search (literal / regex, case-insensitive / match-case)
//! - Mouse text selection (char, word, logical wrapped line)
//! - OSC 0/2 title, OSC 7 CWD, OSC 8 hyperlinks, OSC 133 semantic prompts, plain URL detection, and BEL notifications.

mod osc133;
mod palette;
mod snapshot;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use alacritty_terminal::event::{Event, EventListener, WindowSize};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Direction, Line, Point};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::search::{RegexIter, RegexSearch};
use alacritty_terminal::term::{Config, Term, TermMode};
use alacritty_terminal::vte::ansi::{
    Color as AnsiColor, CursorShape, CursorStyle, NamedColor, Processor, Rgb,
};
use serde::{Deserialize, Serialize};

use crate::DEFAULT_SCROLLBACK_LINES;

pub use osc133::CommandBlock;
use osc133::{Osc133Scanner, Osc133State, TermTracker};
pub use palette::{
    CellLink, CellView, ColorPalette, RenderCell, RenderRow, RgbColor, TermCursorShape,
    UnderlineStyle,
};
use palette::{cell_to_view, empty_cell_view};
pub use snapshot::VtSnapshot;
use snapshot::{write_grid_as_vt_replay, write_vt_trailer};

/// Signed grid position (`Line(i32)`, `Column(usize)`), inclusive on both ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GridPos {
    pub line: i32,
    pub col: usize,
}

impl GridPos {
    pub const fn new(line: i32, col: usize) -> Self {
        Self { line, col }
    }
}

impl PartialOrd for GridPos {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for GridPos {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.line.cmp(&other.line).then(self.col.cmp(&other.col))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchMatch {
    pub start: GridPos,
    pub end: GridPos,
}

impl SearchMatch {
    pub fn contains(&self, pos: GridPos) -> bool {
        pos >= self.start && pos <= self.end
    }
}

/// Search query parameters (Section 4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchOptions {
    pub query: String,
    pub regex: bool,
    pub match_case: bool,
}

/// Results of a full scrollback search.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchResult {
    pub matches: Vec<SearchMatch>,
    pub error: Option<String>,
}

/// Selection kind (drag, double-click word, triple-click logical line).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionKind {
    Simple,
    Word,
    Line,
}

/// Active mouse text selection across viewport + scrollback.
/// Stores `anchor_start..=anchor_end` separately from `focus_start..=focus_end` so
/// dragging backward from a double- or triple-click preserves the initial word or line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextSelection {
    pub anchor_start: GridPos,
    pub anchor_end: GridPos,
    pub focus_start: GridPos,
    pub focus_end: GridPos,
    pub kind: SelectionKind,
}

impl TextSelection {
    pub fn from_span(start: GridPos, end: GridPos, kind: SelectionKind) -> Self {
        Self { anchor_start: start, anchor_end: end, focus_start: start, focus_end: end, kind }
    }

    pub fn ordered(self) -> (GridPos, GridPos) {
        (self.anchor_start.min(self.focus_start), self.anchor_end.max(self.focus_end))
    }

    pub fn contains(self, pos: GridPos) -> bool {
        let (a, b) = self.ordered();
        pos >= a && pos <= b
    }
}

/// Side-effect events collected while feeding PTY bytes into the VT engine.
#[derive(Clone, Debug, Default)]
pub struct TermEvents {
    pub bell: bool,
    pub title_changed: Option<Option<String>>,
    pub cwd_changed: Option<PathBuf>,
    pub pty_writes: Vec<Vec<u8>>,
    pub entered_alt_screen: bool,
}

#[derive(Default)]
struct SharedEventSink {
    has_events: std::sync::atomic::AtomicBool,
    events: Mutex<TermEvents>,
    palette: ColorPalette,
    cell_px: Mutex<(u16, u16)>,
    dims: Mutex<(u16, u16)>,
}

#[derive(Clone)]
struct ProxyListener(Arc<SharedEventSink>);

impl EventListener for ProxyListener {
    fn send_event(&self, event: Event) {
        let mut ev = self.0.events.lock().unwrap();
        let mut recorded = true;
        match event {
            Event::Bell => ev.bell = true,
            Event::Title(t) => ev.title_changed = Some(Some(t)),
            Event::ResetTitle => ev.title_changed = Some(None),
            Event::PtyWrite(s) => ev.pty_writes.push(s.into_bytes()),
            // OSC 52 clipboard writes are intentionally ignored.
            Event::ClipboardStore(_, _) => recorded = false,
            Event::ColorRequest(idx, fmt) => {
                let rgb = match idx {
                    0..=15 => self.0.palette.ansi[idx],
                    256 => self.0.palette.fg,
                    257 => self.0.palette.bg,
                    258 => self.0.palette.cursor,
                    _ => self.0.palette.bg,
                };
                let resp = fmt(Rgb { r: rgb.r, g: rgb.g, b: rgb.b });
                ev.pty_writes.push(resp.into_bytes());
            }
            Event::TextAreaSizeRequest(fmt) => {
                let (cols, lines) = *self.0.dims.lock().unwrap();
                let (cw, ch) = *self.0.cell_px.lock().unwrap();
                let resp = fmt(WindowSize {
                    num_lines: lines,
                    num_cols: cols,
                    cell_width: cw,
                    cell_height: ch,
                });
                ev.pty_writes.push(resp.into_bytes());
            }
            _ => recorded = false,
        }
        if recorded {
            self.0
                .has_events
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }
}

#[derive(Clone, Copy)]
struct TermDimensions {
    cols: usize,
    lines: usize,
}

impl Dimensions for TermDimensions {
    fn total_lines(&self) -> usize {
        self.lines
    }

    fn screen_lines(&self) -> usize {
        self.lines
    }

    fn columns(&self) -> usize {
        self.cols
    }
}

struct SearchCache {
    options: SearchOptions,
    regex: Result<RegexSearch, String>,
}

/// Zero-allocation borrowing view of a single terminal grid row.
pub struct RowView<'a> {
    grid_line: i32,
    row: Option<&'a alacritty_terminal::grid::Row<alacritty_terminal::term::cell::Cell>>,
    cols: usize,
    palette: &'a ColorPalette,
}

impl<'a> RowView<'a> {
    #[inline]
    pub fn grid_line(&self) -> i32 {
        self.grid_line
    }

    #[inline]
    pub fn cols(&self) -> usize {
        self.cols
    }

    #[inline]
    pub fn wraps(&self) -> bool {
        self.row.is_some_and(|row| {
            row[Column(self.cols.saturating_sub(1))]
                .flags
                .contains(Flags::WRAPLINE)
        })
    }

    #[inline]
    pub fn has_wrap_spacer(&self) -> bool {
        self.row.is_some_and(|row| {
            row[Column(self.cols.saturating_sub(1))]
                .flags
                .contains(Flags::LEADING_WIDE_CHAR_SPACER)
        })
    }

    pub fn cells(&self) -> impl Iterator<Item = CellView<'a>> + '_ {
        let row = self.row;
        let palette = self.palette;
        (0..self.cols).map(move |col| match row {
            Some(row) => cell_to_view(&row[Column(col)], palette),
            None => empty_cell_view(palette),
        })
    }
}

/// Complete UI-independent terminal emulator state for a single tab.
pub struct TerminalEngine {
    term: Term<ProxyListener>,
    processor: Processor,
    sink: Arc<SharedEventSink>,
    palette: ColorPalette,
    default_cursor_shape: TermCursorShape,
    osc7: Osc7Scanner,
    osc133_scanner: Osc133Scanner,
    osc133: Osc133State,
    title: Option<String>,
    osc7_cwd: Option<PathBuf>,
    selection: Option<TextSelection>,
    was_alt_screen: bool,
    generation: u64,
    search_cache: RefCell<Option<SearchCache>>,
}

impl TerminalEngine {
    pub fn new(cols: u16, rows: u16) -> Self {
        Self::with_scrollback(cols, rows, DEFAULT_SCROLLBACK_LINES)
    }

    pub fn with_scrollback(cols: u16, rows: u16, scrolling_history: usize) -> Self {
        Self::with_options(
            cols,
            rows,
            scrolling_history.max(DEFAULT_SCROLLBACK_LINES),
            ColorPalette::default(),
            TermCursorShape::Block,
        )
    }

    /// Construct a `TerminalEngine` with explicit scrollback history capacity, color palette,
    /// and default cursor shape.
    pub fn with_options(
        cols: u16,
        rows: u16,
        scrolling_history: usize,
        palette: ColorPalette,
        default_cursor_shape: TermCursorShape,
    ) -> Self {
        let cols = cols.max(2);
        let rows = rows.max(2);
        let sink = Arc::new(SharedEventSink {
            has_events: std::sync::atomic::AtomicBool::new(false),
            events: Mutex::new(TermEvents::default()),
            palette,
            cell_px: Mutex::new((9, 19)),
            dims: Mutex::new((cols, rows)),
        });
        let cursor_shape = match default_cursor_shape {
            TermCursorShape::Block => CursorShape::Block,
            TermCursorShape::HollowBlock => CursorShape::HollowBlock,
            TermCursorShape::Underline => CursorShape::Underline,
            TermCursorShape::Beam => CursorShape::Beam,
            TermCursorShape::Hidden => CursorShape::Hidden,
        };
        let config = Config {
            scrolling_history: scrolling_history.max(100),
            default_cursor_style: CursorStyle {
                shape: cursor_shape,
                blinking: false,
            },
            kitty_keyboard: true,
            ..Config::default()
        };
        let dims = TermDimensions { cols: usize::from(cols), lines: usize::from(rows) };
        let term = Term::new(config, &dims, ProxyListener(Arc::clone(&sink)));
        Self {
            term,
            processor: Processor::new(),
            sink,
            palette,
            default_cursor_shape,
            osc7: Osc7Scanner::default(),
            osc133_scanner: Osc133Scanner::default(),
            osc133: Osc133State::new(rows),
            title: None,
            osc7_cwd: None,
            selection: None,
            was_alt_screen: false,
            generation: 1,
            search_cache: RefCell::new(None),
        }
    }

    /// Feed raw PTY output bytes into the VT state machine.
    pub fn feed(&mut self, bytes: &[u8]) -> TermEvents {
        if bytes.is_empty() {
            return TermEvents::default();
        }
        let osc7_cwd = self.osc7.feed(bytes);
        if let Some(ref cwd) = osc7_cwd {
            self.osc7_cwd = Some(cwd.clone());
        }

        let mut offset = 0usize;
        while let Some((next_offset, osc133_ev)) = self.osc133_scanner.next_event(bytes, offset) {
            if next_offset > offset {
                let mut tracker = TermTracker {
                    term: &mut self.term,
                    osc133: &mut self.osc133,
                };
                self.processor.advance(&mut tracker, &bytes[offset..next_offset]);
            }
            if !self.is_alt_screen() {
                let pos = self.cursor_grid_pos();
                self.osc133.record_event(osc133_ev, pos);
            }
            offset = next_offset;
        }
        if offset < bytes.len() {
            let mut tracker = TermTracker {
                term: &mut self.term,
                osc133: &mut self.osc133,
            };
            self.processor.advance(&mut tracker, &bytes[offset..]);
        }
        self.generation = self.generation.wrapping_add(1);

        let mut events = if self
            .sink
            .has_events
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            std::mem::take(&mut *self.sink.events.lock().unwrap())
        } else {
            TermEvents::default()
        };
        if let Some(cwd) = osc7_cwd {
            events.cwd_changed = Some(cwd);
        }
        if let Some(ref title_opt) = events.title_changed {
            self.title = title_opt.clone();
        }

        let is_alt = self.is_alt_screen();
        if is_alt != self.was_alt_screen {
            // Section 3: entering alternate screen collapses split scrollback & resets display_offset = 0,
            // so exiting micro/less returns cleanly to 100% live view.
            self.term.scroll_display(Scroll::Bottom);
            self.selection = None;
            if is_alt {
                events.entered_alt_screen = true;
            }
        }
        self.was_alt_screen = is_alt;

        events
    }

    pub fn resize(&mut self, cols: u16, rows: u16, cell_w_px: u16, cell_h_px: u16) {
        let cols = cols.max(2);
        let rows = rows.max(2);
        *self.sink.dims.lock().unwrap() = (cols, rows);
        *self.sink.cell_px.lock().unwrap() = (cell_w_px.max(1), cell_h_px.max(1));
        if self.cols() == cols && self.rows() == rows {
            return;
        }
        let resize_anchors = if !self.is_alt_screen() {
            self.osc133.capture_resize_anchors(self.term.grid())
        } else {
            None
        };
        let dims = TermDimensions { cols: usize::from(cols), lines: usize::from(rows) };
        self.term.resize(dims);
        self.osc133.reset_scroll_region(rows);
        if let Some(anchors) = resize_anchors {
            self.osc133.apply_resize_anchors(anchors, self.term.grid());
        }
        self.selection = None;
        self.generation = self.generation.wrapping_add(1);
    }

    /// Increments only when terminal content or layout changes, to invalidate scrollback search.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Discard any partial escape/UTF-8 parser state (used when a restored replay is cut off).
    pub fn reset_input_parser(&mut self) {
        self.processor = Processor::new();
        self.osc7.reset();
        self.osc133_scanner.reset();
    }

    #[inline]
    pub fn cols(&self) -> u16 {
        self.term.columns() as u16
    }

    #[inline]
    pub fn rows(&self) -> u16 {
        self.term.screen_lines() as u16
    }

    #[inline]
    pub fn history_size(&self) -> usize {
        self.term.grid().history_size()
    }

    #[inline]
    pub fn display_offset(&self) -> usize {
        if self.is_alt_screen() { 0 } else { self.term.grid().display_offset() }
    }

    pub fn scroll_delta(&mut self, delta: i32) {
        if self.is_alt_screen() {
            return;
        }
        self.term.scroll_display(Scroll::Delta(delta));
    }

    pub fn scroll_to_offset(&mut self, offset: usize) {
        if self.is_alt_screen() {
            return;
        }
        let target = offset.min(self.history_size());
        let cur = self.term.grid().display_offset();
        let delta = target as i32 - cur as i32;
        if delta != 0 {
            self.term.scroll_display(Scroll::Delta(delta));
        }
    }

    pub fn scroll_to_bottom(&mut self) {
        if self.term.grid().display_offset() != 0 {
            self.term.scroll_display(Scroll::Bottom);
        }
    }

    #[inline]
    pub fn mode(&self) -> TermMode {
        *self.term.mode()
    }

    #[inline]
    pub fn is_alt_screen(&self) -> bool {
        self.term.mode().contains(TermMode::ALT_SCREEN)
    }

    #[inline]
    pub fn is_app_cursor(&self) -> bool {
        self.term.mode().contains(TermMode::APP_CURSOR)
    }

    #[inline]
    pub fn is_bracketed_paste(&self) -> bool {
        self.term.mode().contains(TermMode::BRACKETED_PASTE)
    }

    #[inline]
    pub fn is_mouse_reporting(&self) -> bool {
        self.term.mode().intersects(TermMode::MOUSE_MODE)
    }

    #[inline]
    pub fn is_sgr_mouse(&self) -> bool {
        self.term.mode().contains(TermMode::SGR_MOUSE)
    }

    #[inline]
    pub fn is_utf8_mouse(&self) -> bool {
        self.term.mode().contains(TermMode::UTF8_MOUSE)
    }

    #[inline]
    pub fn mouse_encoding(&self) -> crate::key_encode::MouseEncoding {
        let mode = self.term.mode();
        if mode.contains(TermMode::SGR_MOUSE) {
            crate::key_encode::MouseEncoding::Sgr
        } else if mode.contains(TermMode::UTF8_MOUSE) {
            crate::key_encode::MouseEncoding::Utf8
        } else {
            crate::key_encode::MouseEncoding::Legacy
        }
    }

    #[inline]
    pub fn is_mouse_drag_reporting(&self) -> bool {
        self.term.mode().contains(TermMode::MOUSE_DRAG)
            || self.term.mode().contains(TermMode::MOUSE_MOTION)
    }

    #[inline]
    pub fn is_mouse_motion_reporting(&self) -> bool {
        self.term.mode().contains(TermMode::MOUSE_MOTION)
    }

    #[inline]
    pub fn is_alternate_scroll(&self) -> bool {
        self.term.mode().contains(TermMode::ALTERNATE_SCROLL)
    }

    #[inline]
    pub fn is_app_keypad(&self) -> bool {
        self.term.mode().contains(TermMode::APP_KEYPAD)
    }

    #[inline]
    pub fn is_line_feed_new_line(&self) -> bool {
        self.term.mode().contains(TermMode::LINE_FEED_NEW_LINE)
    }

    #[inline]
    pub fn is_focus_reporting(&self) -> bool {
        self.term.mode().contains(TermMode::FOCUS_IN_OUT)
    }

    #[inline]
    pub fn kitty_keyboard_flags(&self) -> u8 {
        use crate::key_encode::kitty_flags;
        let mode = self.term.mode();
        let mut flags = 0u8;
        if mode.contains(TermMode::DISAMBIGUATE_ESC_CODES) {
            flags |= kitty_flags::DISAMBIGUATE_ESC_CODES;
        }
        if mode.contains(TermMode::REPORT_EVENT_TYPES) {
            flags |= kitty_flags::REPORT_EVENT_TYPES;
        }
        if mode.contains(TermMode::REPORT_ALTERNATE_KEYS) {
            flags |= kitty_flags::REPORT_ALTERNATE_KEYS;
        }
        if mode.contains(TermMode::REPORT_ALL_KEYS_AS_ESC) {
            flags |= kitty_flags::REPORT_ALL_KEYS_AS_ESC;
        }
        if mode.contains(TermMode::REPORT_ASSOCIATED_TEXT) {
            flags |= kitty_flags::REPORT_ASSOCIATED_TEXT;
        }
        flags
    }

    #[inline]
    pub fn key_encode_modes(&self) -> crate::key_encode::KeyEncodeModes {
        crate::key_encode::KeyEncodeModes {
            app_cursor: self.is_app_cursor(),
            app_keypad: self.is_app_keypad(),
            line_feed_new_line: self.is_line_feed_new_line(),
            kitty_flags: self.kitty_keyboard_flags(),
        }
    }

    #[inline]
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    pub fn set_title(&mut self, title: Option<String>) {
        self.title = title;
    }

    #[inline]
    pub fn osc7_cwd(&self) -> Option<&PathBuf> {
        self.osc7_cwd.as_ref()
    }

    pub fn set_osc7_cwd(&mut self, cwd: Option<PathBuf>) {
        self.osc7_cwd = cwd;
    }

    #[inline]
    pub fn palette(&self) -> &ColorPalette {
        &self.palette
    }

    /// Active cursor position (0-based screen col, 0-based screen row) and shape.
    pub fn cursor(&self) -> (u16, u16, TermCursorShape, bool) {
        let point = self.term.grid().cursor.point;
        let visible = self.term.mode().contains(TermMode::SHOW_CURSOR);
        let shape = TermCursorShape::from(self.term.cursor_style().shape);
        (point.column.0 as u16, point.line.0.max(0) as u16, shape, visible)
    }

    /// Zero-allocation view of a single signed grid line.
    #[inline]
    pub fn render_row(&self, grid_line: i32) -> RowView<'_> {
        let grid = self.term.grid();
        let cols = grid.columns();
        let min_line = -(grid.history_size() as i32);
        let max_line = (grid.screen_lines() as i32) - 1;
        let row = (grid_line >= min_line && grid_line <= max_line).then(|| &grid[Line(grid_line)]);
        RowView {
            grid_line,
            row,
            cols,
            palette: &self.palette,
        }
    }

    /// Zero-allocation iterator over `count` rows starting at signed grid line `start_line`.
    pub fn render_rows(
        &self,
        start_line: i32,
        count: usize,
    ) -> impl Iterator<Item = RowView<'_>> {
        (0..count).map(move |idx| self.render_row(start_line + idx as i32))
    }

    /// Snapshot `count` rows starting at signed grid line `start_line`.
    pub fn snapshot_rows(&self, start_line: i32, count: usize) -> Vec<RenderRow> {
        self.render_rows(start_line, count)
            .map(|rv| RenderRow {
                grid_line: rv.grid_line(),
                cells: rv.cells().map(CellView::to_render_cell).collect(),
                wraps: rv.wraps(),
                has_wrap_spacer: rv.has_wrap_spacer(),
            })
            .collect()
    }

    /// Compute the starting grid line (`>= 0`) for the bottom live-tail pane in split scrollback
    /// so the latest live lines AND the active cursor row remain visible without resizing the PTY.
    pub fn live_tail_start_line(&self, pane_rows: usize) -> i32 {
        let total = usize::from(self.rows());
        let pane_rows = pane_rows.clamp(1, total);
        let cursor_row = self.term.grid().cursor.point.line.0.max(0) as usize;
        let mut last_content_row = cursor_row;
        let grid = self.term.grid();
        let cols = grid.columns();
        for r in (cursor_row..total).rev() {
            let row = &grid[Line(r as i32)];
            let has_non_empty = (0..cols).any(|c| {
                let cell = &row[Column(c)];
                cell.c != ' ' || cell.bg != AnsiColor::Named(NamedColor::Background)
            });
            if has_non_empty {
                last_content_row = r;
                break;
            }
        }
        let end_row = last_content_row.max(cursor_row);
        let start = (end_row + 1).saturating_sub(pane_rows);
        let start = if cursor_row < start {
            cursor_row
        } else if cursor_row >= start + pane_rows {
            cursor_row + 1 - pane_rows
        } else {
            start
        };
        start.min(total.saturating_sub(pane_rows)) as i32
    }

    /// Execute a full-scrollback search supporting literal/regex and case-insensitive/match-case.
    pub fn search(&self, opts: &SearchOptions) -> SearchResult {
        if opts.query.is_empty() {
            return SearchResult::default();
        }
        let mut cache = self.search_cache.borrow_mut();
        if cache.as_ref().is_none_or(|entry| &entry.options != opts) {
            let core_pat =
                if opts.regex { opts.query.clone() } else { regex::escape(&opts.query) };
            let pattern = if opts.match_case {
                format!("(?-i:{core_pat})")
            } else {
                format!("(?i:{core_pat})")
            };
            let regex = RegexSearch::new(&pattern).map_err(|e| e.to_string());
            *cache = Some(SearchCache { options: opts.clone(), regex });
        }
        let entry = cache.as_mut().expect("search cache populated");
        let dfa = match &mut entry.regex {
            Ok(dfa) => dfa,
            Err(err) => return SearchResult { matches: Vec::new(), error: Some(err.clone()) },
        };

        let grid = self.term.grid();
        let top_line = -(grid.history_size() as i32);
        let bottom_line = (grid.screen_lines() as i32) - 1;
        let last_col = grid.columns().saturating_sub(1);

        let start = Point::new(Line(top_line), Column(0));
        let end = Point::new(Line(bottom_line), Column(last_col));

        let mut matches = Vec::new();
        for m in RegexIter::new(start, end, Direction::Right, &self.term, dfa) {
            let s = *m.start();
            let e = *m.end();
            matches.push(SearchMatch {
                start: GridPos::new(s.line.0, s.column.0),
                end: GridPos::new(e.line.0, e.column.0),
            });
            if matches.len() >= 100_000 {
                break;
            }
        }
        SearchResult { matches, error: None }
    }

    /// Compute the scrollback `display_offset` that brings `target_line` nicely into view
    /// within a viewport of `visible_rows` rows.
    pub fn display_offset_for_line(&self, target_line: i32, visible_rows: usize) -> usize {
        if self.is_alt_screen() || target_line >= 0 {
            return 0;
        }
        let visible_rows = visible_rows.max(1) as i32;
        let desired_top = target_line - (visible_rows / 3);
        let offset = (-desired_top).max(1) as usize;
        offset.min(self.history_size())
    }

    // --- Selection ---

    pub fn selection(&self) -> Option<TextSelection> {
        self.selection
    }

    pub fn clear_selection(&mut self) {
        self.selection = None;
    }

    pub fn start_selection(&mut self, pos: GridPos, kind: SelectionKind) {
        let clamped = self.clamp_pos(pos);
        let (start, end) = match kind {
            SelectionKind::Simple => (clamped, clamped),
            SelectionKind::Word => self.expand_word(clamped),
            SelectionKind::Line => self.expand_logical_line(clamped),
        };
        self.selection = Some(TextSelection::from_span(start, end, kind));
    }

    pub fn update_selection(&mut self, pos: GridPos) {
        let Some(mut sel) = self.selection else {
            return;
        };
        let clamped = self.clamp_pos(pos);
        let (fs, fe) = match sel.kind {
            SelectionKind::Simple => (clamped, clamped),
            SelectionKind::Word => self.expand_word(clamped),
            SelectionKind::Line => self.expand_logical_line(clamped),
        };
        sel.focus_start = fs;
        sel.focus_end = fe;
        self.selection = Some(sel);
    }

    /// Extract the currently selected text (joining soft-wrapped lines without artificial newlines).
    pub fn selected_text(&self) -> Option<String> {
        let sel = self.selection?;
        let (start, end) = sel.ordered();
        let grid = self.term.grid();
        let cols = grid.columns();
        let min_line = -(grid.history_size() as i32);
        let max_line = (grid.screen_lines() as i32) - 1;

        let mut out = String::new();
        for line_num in start.line.max(min_line)..=end.line.min(max_line) {
            let row = &grid[Line(line_num)];
            let c0 = if line_num == start.line { start.col.min(cols.saturating_sub(1)) } else { 0 };
            let c1 = if line_num == end.line {
                end.col.min(cols.saturating_sub(1))
            } else {
                cols.saturating_sub(1)
            };
            let line_start = out.len();
            for c in c0..=c1 {
                let cell = &row[Column(c)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER)
                    || cell.flags.contains(Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                out.push(cell.c);
                if let Some(zw) = cell.zerowidth() {
                    for &z in zw {
                        out.push(z);
                    }
                }
            }
            let wraps = row[Column(cols.saturating_sub(1))].flags.contains(Flags::WRAPLINE);
            if line_num < end.line {
                if !wraps {
                    let trimmed = out[line_start..].trim_end_matches(' ').len();
                    out.truncate(line_start + trimmed);
                    out.push('\n');
                }
            } else {
                let trimmed = out[line_start..].trim_end_matches(' ').len();
                out.truncate(line_start + trimmed);
            }
        }
        if out.is_empty() { None } else { Some(out) }
    }

    fn clamp_pos(&self, pos: GridPos) -> GridPos {
        let grid = self.term.grid();
        let min_line = -(grid.history_size() as i32);
        let max_line = (grid.screen_lines() as i32) - 1;
        let max_col = grid.columns().saturating_sub(1);
        GridPos::new(pos.line.clamp(min_line, max_line), pos.col.min(max_col))
    }

    fn expand_word(&self, pos: GridPos) -> (GridPos, GridPos) {
        let grid = self.term.grid();
        let cols = grid.columns();
        let row = &grid[Line(pos.line)];
        let is_word = |ch: char| {
            ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/' | ':' | '~' | '@' | '%')
        };
        let target_is_word = is_word(row[Column(pos.col)].c);
        let mut left = pos.col;
        while left > 0 && is_word(row[Column(left - 1)].c) == target_is_word {
            left -= 1;
        }
        let mut right = pos.col;
        while right + 1 < cols && is_word(row[Column(right + 1)].c) == target_is_word {
            right += 1;
        }
        (GridPos::new(pos.line, left), GridPos::new(pos.line, right))
    }

    fn expand_logical_line(&self, pos: GridPos) -> (GridPos, GridPos) {
        let grid = self.term.grid();
        let cols = grid.columns();
        let min_line = -(grid.history_size() as i32);
        let max_line = (grid.screen_lines() as i32) - 1;
        let mut start_line = pos.line;
        while start_line > min_line {
            let prev = &grid[Line(start_line - 1)];
            if prev[Column(cols.saturating_sub(1))].flags.contains(Flags::WRAPLINE) {
                start_line -= 1;
            } else {
                break;
            }
        }
        let mut end_line = pos.line;
        while end_line < max_line {
            let cur = &grid[Line(end_line)];
            if cur[Column(cols.saturating_sub(1))].flags.contains(Flags::WRAPLINE) {
                end_line += 1;
            } else {
                break;
            }
        }
        (GridPos::new(start_line, 0), GridPos::new(end_line, cols.saturating_sub(1)))
    }

    // --- Link Detection (OSC 8 + URLs) ---

    /// Detect either an OSC 8 hyperlink or a plain URL at `(grid_line, col)`.
    pub fn link_at(&self, grid_line: i32, col: usize) -> Option<String> {
        let grid = self.term.grid();
        let cols = grid.columns();
        let min_line = -(grid.history_size() as i32);
        let max_line = (grid.screen_lines() as i32) - 1;
        if grid_line < min_line || grid_line > max_line || col >= cols {
            return None;
        }
        if let Some(hl) = grid[Line(grid_line)][Column(col)].hyperlink() {
            return Some(hl.uri().to_string());
        }
        let (l_start, l_end) = self.expand_logical_line(GridPos::new(grid_line, col));
        let mut text = String::new();
        let mut target_byte = None;
        for ln in l_start.line..=l_end.line {
            let row = &grid[Line(ln)];
            for c in 0..cols {
                let cell = &row[Column(c)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER)
                    || cell.flags.contains(Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                if ln == grid_line && c == col {
                    target_byte = Some(text.len());
                }
                text.push(cell.c);
            }
        }
        let target_byte = target_byte?;

        find_url_at_byte(&text, target_byte)
    }

    // --- OSC 133 Semantic Prompt Navigation & Command/Output Extraction ---

    #[inline]
    fn cursor_grid_pos(&self) -> GridPos {
        let grid = self.term.grid();
        let line = grid.cursor.point.line.0;
        let col = if grid.cursor.input_needs_wrap {
            grid.columns()
        } else {
            grid.cursor.point.column.0
        };
        GridPos::new(line, col)
    }

    /// Whether any OSC 133 command/prompt blocks have been recorded on the primary screen.
    #[inline]
    pub fn has_osc133_prompts(&self) -> bool {
        !self.osc133.is_empty()
    }

    /// All retained OSC 133 command blocks ordered from oldest to newest.
    #[inline]
    pub fn command_blocks(&self) -> &VecDeque<CommandBlock> {
        self.osc133.blocks()
    }

    /// Largest prompt start line strictly above `from_line` still present in scrollback/viewport.
    pub fn prev_prompt_line(&self, from_line: i32) -> Option<i32> {
        let min_line = -(self.history_size() as i32);
        self.osc133.prev_prompt_line(from_line, min_line)
    }

    /// Smallest prompt start line strictly below `from_line` still present in scrollback/viewport.
    pub fn next_prompt_line(&self, from_line: i32) -> Option<i32> {
        let min_line = -(self.history_size() as i32);
        self.osc133.next_prompt_line(from_line, min_line)
    }

    /// Scroll up to the previous OSC 133 prompt above the current scrollback top line.
    /// Returns `true` if `display_offset` changed.
    pub fn jump_prev_prompt(&mut self) -> bool {
        if self.is_alt_screen() {
            return false;
        }
        let cur_offset = self.display_offset();
        let top_line = -(cur_offset as i32);
        let Some(target) = self.prev_prompt_line(top_line) else {
            return false;
        };
        if target >= 0 {
            return false;
        }
        let target_offset = (-target) as usize;
        self.scroll_to_offset(target_offset);
        self.display_offset() != cur_offset
    }

    /// Scroll down to the next OSC 133 prompt below the current scrollback top line,
    /// collapsing back to live view (`display_offset == 0`) once past the last scrollback prompt.
    /// Returns `true` if `display_offset` changed.
    pub fn jump_next_prompt(&mut self) -> bool {
        if self.is_alt_screen() {
            return false;
        }
        let cur_offset = self.display_offset();
        if cur_offset == 0 {
            return false;
        }
        let top_line = -(cur_offset as i32);
        if let Some(target) = self.next_prompt_line(top_line)
            && target < 0
        {
            self.scroll_to_offset((-target) as usize);
        } else {
            self.scroll_to_bottom();
        }
        self.display_offset() != cur_offset
    }

    /// Finalize an in-progress OSC 133 command block at the current cursor position
    /// (used when restoring a saved scrollback session before starting a fresh shell).
    pub fn finalize_open_command(&mut self) {
        if !self.is_alt_screen() {
            let pos = self.cursor_grid_pos();
            self.osc133.finalize_open_command(pos);
        }
    }

    /// Extract the command text (`OSC 133;B..C`) for the command block covering `pos`.
    pub fn command_text_at(&self, pos: GridPos) -> Option<String> {
        if self.is_alt_screen() {
            return None;
        }
        let idx = self.osc133.block_index_at(pos, self.active_block_end_line())?;
        self.extract_block_command(idx)
    }

    /// Extract the command output (`OSC 133;C..D`) for the command block covering `pos`.
    pub fn output_text_at(&self, pos: GridPos) -> Option<String> {
        if self.is_alt_screen() {
            return None;
        }
        let idx = self.osc133.block_index_at(pos, self.active_block_end_line())?;
        self.extract_block_output(idx)
    }

    /// Extract the output of the most recently executed OSC 133 command (`output_start.is_some()`).
    pub fn last_command_output(&self) -> Option<String> {
        if self.is_alt_screen() {
            return None;
        }
        let idx = self
            .osc133
            .blocks()
            .iter()
            .rposition(|b| b.output_start.is_some())?;
        self.extract_block_output(idx)
    }

    fn active_block_end_line(&self) -> i32 {
        let cur_line = self.term.grid().cursor.point.line.0;
        let (_, l_end) = self.expand_logical_line(self.clamp_pos(GridPos::new(cur_line, 0)));
        l_end.line
    }

    fn extract_block_command(&self, idx: usize) -> Option<String> {
        let blocks = self.osc133.blocks();
        let block = blocks.get(idx)?;
        let cmd_start = block.command_start?;
        let end_exclusive = if let Some(out_start) = block.output_start {
            out_start
        } else if let Some(end) = block.output_end {
            end
        } else if let Some(next) = blocks.get(idx + 1) {
            next.prompt_start
        } else {
            GridPos::new(self.active_block_end_line().saturating_add(1), 0)
        };
        let raw = self.extract_grid_range(cmd_start, end_exclusive)?;
        let trimmed = raw.trim_end();
        if trimmed.is_empty() { None } else { Some(trimmed.to_owned()) }
    }

    fn extract_block_output(&self, idx: usize) -> Option<String> {
        let blocks = self.osc133.blocks();
        let block = blocks.get(idx)?;
        let out_start = block.output_start?;
        let end_exclusive = if let Some(end) = block.output_end {
            end
        } else if let Some(next) = blocks.get(idx + 1) {
            next.prompt_start
        } else {
            self.cursor_grid_pos()
        };
        let mut text = self.extract_grid_range(out_start, end_exclusive)?;
        // When a shell emits `OSC 133;C` at the end of the command line before Enter's newline,
        // `out_start.col > 0` produces a single empty leading line before the actual output.
        if out_start.col > 0
            && let Some(stripped) = text.strip_prefix('\n')
        {
            text = stripped.to_owned();
        }
        if text.is_empty() { None } else { Some(text) }
    }

    fn extract_grid_range(&self, start: GridPos, end_exclusive: GridPos) -> Option<String> {
        if end_exclusive <= start {
            return None;
        }
        let grid = self.term.grid();
        let cols = grid.columns();
        if cols == 0 {
            return None;
        }
        let min_line = -(grid.history_size() as i32);
        let max_line = (grid.screen_lines() as i32) - 1;

        let (mut s_line, mut s_col) = (start.line, start.col);
        if s_col >= cols {
            s_line = s_line.saturating_add(1);
            s_col = 0;
        }
        if s_line < min_line {
            s_line = min_line;
            s_col = 0;
        }
        if s_line > max_line {
            return None;
        }

        let (mut e_line, mut e_col) = if end_exclusive.col == 0 {
            (end_exclusive.line.saturating_sub(1), cols - 1)
        } else {
            (end_exclusive.line, (end_exclusive.col - 1).min(cols - 1))
        };
        if e_line < min_line {
            return None;
        }
        if e_line > max_line {
            e_line = max_line;
            e_col = cols - 1;
        }
        if e_line < s_line || (e_line == s_line && e_col < s_col) {
            return None;
        }

        let mut out = String::new();
        for line_num in s_line..=e_line {
            let row = &grid[Line(line_num)];
            let c0 = if line_num == s_line { s_col } else { 0 };
            let c1 = if line_num == e_line { e_col } else { cols - 1 };
            let line_start = out.len();
            for c in c0..=c1 {
                let cell = &row[Column(c)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER)
                    || cell.flags.contains(Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                out.push(cell.c);
                if let Some(zw) = cell.zerowidth() {
                    for &z in zw {
                        out.push(z);
                    }
                }
            }
            let wraps = row[Column(cols - 1)].flags.contains(Flags::WRAPLINE);
            if line_num < e_line {
                if !wraps {
                    let trimmed = out[line_start..].trim_end_matches(' ').len();
                    out.truncate(line_start + trimmed);
                    out.push('\n');
                }
            } else {
                let trimmed = out[line_start..].trim_end_matches(' ').len();
                out.truncate(line_start + trimmed);
            }
        }
        if out.is_empty() { None } else { Some(out) }
    }

    // --- State Snapshot Export / Import (used by Linux memfd live restart) ---

    /// Export full VT state, capturing BOTH alternate and underlying primary scrollback buffers
    /// when a full-screen TUI (`micro`, `less`, etc.) is active during live restart.
    pub fn export_vt_snapshot(&mut self) -> VtSnapshot {
        let primary_active = !self.is_alt_screen();
        let (cx, cy, cursor_shape, _) = self.cursor();
        let mode_bits = self.term.mode().bits();
        let display_offset = self.display_offset();
        let cols = self.cols();
        let rows = self.rows();

        let mut vt_replay = Vec::with_capacity(65_536);
        if primary_active {
            write_grid_as_vt_replay(&mut vt_replay, self.term.grid(), &self.palette);
        } else {
            // Capture the small active alt-screen frame FIRST before calling `swap_alt()`
            // (since `alacritty_terminal::Term::swap_alt` resets the alt screen buffer).
            let mut alt_replay = Vec::with_capacity(8_192);
            write_grid_as_vt_replay(&mut alt_replay, self.term.grid(), &self.palette);
            self.term.swap_alt();
            let primary_pt = self.term.grid().cursor.point;
            let primary_row = (primary_pt.line.0.max(0) as u16).min(rows.saturating_sub(1)) + 1;
            let primary_col = (primary_pt.column.0 as u16).min(cols.saturating_sub(1)) + 1;
            write_grid_as_vt_replay(&mut vt_replay, self.term.grid(), &self.palette);
            self.term.swap_alt();
            let _ = std::io::Write::write_fmt(
                &mut vt_replay,
                format_args!("\x1b[0m\x1b[{primary_row};{primary_col}H\x1b[?1049h\x1b[H"),
            );
            vt_replay.extend_from_slice(&alt_replay);
        }
        let cursor_override = (cursor_shape != self.default_cursor_shape).then_some(cursor_shape);
        write_vt_trailer(&mut vt_replay, cols, rows, cx, cy, cursor_override, mode_bits);

        VtSnapshot {
            cols,
            rows,
            primary_active,
            display_offset,
            mode_bits,
            cursor_col: cx,
            cursor_row: cy,
            cursor_shape,
            title: self.title.clone(),
            osc7_cwd: self.osc7_cwd.clone(),
            command_blocks: self.osc133.export_blocks(),
            vt_replay,
        }
    }

    /// Restore VT state from a `VtSnapshot` (used on Linux `memfd_create` + `execve` restart).
    pub fn restore_vt_snapshot(&mut self, snap: &VtSnapshot) {
        self.resize(snap.cols, snap.rows, 9, 19);
        self.title = snap.title.clone();
        self.osc7_cwd = snap.osc7_cwd.clone();
        self.osc7.reset();
        self.osc133_scanner.reset();

        self.processor.advance(&mut self.term, &snap.vt_replay);
        self.osc133.restore_blocks(&snap.command_blocks, snap.rows);
        if snap.primary_active && snap.display_offset > 0 {
            self.scroll_to_offset(snap.display_offset);
        }
        self.was_alt_screen = !snap.primary_active;
        self.generation = self.generation.wrapping_add(1);
    }
}

#[derive(Default)]
struct Osc7Scanner {
    state: Osc7State,
    buf: Vec<u8>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Osc7State {
    #[default]
    Ground,
    Esc,
    OscStart,
    Osc7Semi,
    Osc7Payload,
    Osc7Esc,
}

impl Osc7Scanner {
    fn reset(&mut self) {
        self.state = Osc7State::Ground;
        self.buf.clear();
    }

    fn feed(&mut self, bytes: &[u8]) -> Option<PathBuf> {
        let mut latest = None;
        let mut i = 0;
        while i < bytes.len() {
            if self.state == Osc7State::Ground {
                let Some(rel) = bytes[i..].iter().position(|&b| b == 0x1b) else {
                    break;
                };
                self.state = Osc7State::Esc;
                i += rel + 1;
                continue;
            }
            let b = bytes[i];
            i += 1;
            match self.state {
                Osc7State::Ground => unreachable!("handled above"),
                Osc7State::Esc => {
                    if b == b']' {
                        self.state = Osc7State::OscStart;
                    } else if b == 0x1b {
                        self.state = Osc7State::Esc;
                    } else {
                        self.state = Osc7State::Ground;
                    }
                }
                Osc7State::OscStart => {
                    if b == b'7' {
                        self.state = Osc7State::Osc7Semi;
                    } else {
                        self.state = Osc7State::Ground;
                    }
                }
                Osc7State::Osc7Semi => {
                    if b == b';' {
                        self.buf.clear();
                        self.state = Osc7State::Osc7Payload;
                    } else {
                        self.state = Osc7State::Ground;
                    }
                }
                Osc7State::Osc7Payload => {
                    if b == 0x07 {
                        if let Some(p) = parse_osc7_uri(&self.buf) {
                            latest = Some(p);
                        }
                        self.buf.clear();
                        self.state = Osc7State::Ground;
                    } else if b == 0x1b {
                        self.state = Osc7State::Osc7Esc;
                    } else if self.buf.len() < 4096 {
                        self.buf.push(b);
                    } else {
                        self.buf.clear();
                        self.state = Osc7State::Ground;
                    }
                }
                Osc7State::Osc7Esc => {
                    if b == b'\\'
                        && let Some(p) = parse_osc7_uri(&self.buf)
                    {
                        latest = Some(p);
                    }
                    self.buf.clear();
                    self.state = Osc7State::Ground;
                }
            }
        }
        latest
    }
}

fn parse_osc7_uri(raw: &[u8]) -> Option<PathBuf> {
    let s = std::str::from_utf8(raw).ok()?.trim();
    let rest = s.strip_prefix("file://")?;
    let slash_idx = rest.find('/')?;
    let decoded = percent_decode(&rest[slash_idx..])?;
    if decoded.is_empty() { None } else { Some(PathBuf::from(decoded)) }
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn find_url_at_byte(text: &str, target_byte: usize) -> Option<String> {
    static URL_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = URL_RE.get_or_init(|| {
        regex::Regex::new(r#"(?i)\b(?:https?|ftp|file|mailto)://[^\s<>"'`{}\[\]|\\^]+"#).unwrap()
    });
    for m in re.find_iter(text) {
        let mut raw = m.as_str();
        while let Some(last) = raw.chars().last() {
            let trim = match last {
                '.' | ',' | ';' | ':' | '!' | '?' => true,
                ')' => raw.matches(')').count() > raw.matches('(').count(),
                _ => false,
            };
            if trim {
                raw = &raw[..raw.len() - last.len_utf8()];
            } else {
                break;
            }
        }
        let end = m.start() + raw.len();
        if target_byte >= m.start() && target_byte < end {
            return Some(raw.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests;
