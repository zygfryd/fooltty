//! UI-independent VT terminal state wrapping `alacritty_terminal`:
//! - 10,000+ line in-memory scrollback
//! - Primary & alternate screen buffers (`DECSET 1049/1047/47`)
//! - Dual-viewport snapshot support (single 100% live or MUD-style 75/25 split scrollback)
//! - Full scrollback search (literal / regex, case-insensitive / match-case)
//! - Mouse text selection (char, word, logical wrapped line)
//! - OSC 0/2 title, OSC 7 CWD, OSC 8 hyperlinks, plain URL detection, and BEL notifications.

mod palette;
mod snapshot;

use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use alacritty_terminal::event::{Event, EventListener, WindowSize};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Direction, Line, Point};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::search::{RegexIter, RegexSearch};
use alacritty_terminal::term::{Config, Term, TermMode};
use alacritty_terminal::vte::ansi::{Color as AnsiColor, NamedColor, Processor, Rgb};

use crate::DEFAULT_SCROLLBACK_LINES;

pub use palette::{ColorPalette, RenderCell, RenderRow, RgbColor, TermCursorShape, UnderlineStyle};
use palette::{cell_to_render, empty_render_cell};
pub use snapshot::VtSnapshot;
use snapshot::{write_grid_as_vt_replay, write_vt_trailer};

/// Signed grid position (`Line(i32)`, `Column(usize)`), inclusive on both ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
        match event {
            Event::Bell => ev.bell = true,
            Event::Title(t) => ev.title_changed = Some(Some(t)),
            Event::ResetTitle => ev.title_changed = Some(None),
            Event::PtyWrite(s) => ev.pty_writes.push(s.into_bytes()),
            // OSC 52 clipboard writes are intentionally ignored.
            Event::ClipboardStore(_, _) => {}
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
            _ => {}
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

/// Complete UI-independent terminal emulator state for a single tab.
pub struct TerminalEngine {
    term: Term<ProxyListener>,
    processor: Processor,
    sink: Arc<SharedEventSink>,
    palette: ColorPalette,
    osc7: Osc7Scanner,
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
        let cols = cols.max(2);
        let rows = rows.max(2);
        let palette = ColorPalette::default();
        let sink = Arc::new(SharedEventSink {
            events: Mutex::new(TermEvents::default()),
            palette: palette.clone(),
            cell_px: Mutex::new((9, 19)),
            dims: Mutex::new((cols, rows)),
        });
        let config = Config {
            scrolling_history: scrolling_history.max(DEFAULT_SCROLLBACK_LINES),
            ..Config::default()
        };
        let dims = TermDimensions { cols: usize::from(cols), lines: usize::from(rows) };
        let term = Term::new(config, &dims, ProxyListener(Arc::clone(&sink)));
        Self {
            term,
            processor: Processor::new(),
            sink,
            palette,
            osc7: Osc7Scanner::default(),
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
        if let Some(cwd) = self.osc7.feed(bytes) {
            self.osc7_cwd = Some(cwd.clone());
            self.sink.events.lock().unwrap().cwd_changed = Some(cwd);
        }

        self.processor.advance(&mut self.term, bytes);
        self.generation = self.generation.wrapping_add(1);

        let mut events = std::mem::take(&mut *self.sink.events.lock().unwrap());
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
        let dims = TermDimensions { cols: usize::from(cols), lines: usize::from(rows) };
        self.term.resize(dims);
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
    pub fn is_mouse_drag_reporting(&self) -> bool {
        self.term.mode().contains(TermMode::MOUSE_DRAG)
            || self.term.mode().contains(TermMode::MOUSE_MOTION)
    }

    #[inline]
    pub fn is_mouse_motion_reporting(&self) -> bool {
        self.term.mode().contains(TermMode::MOUSE_MOTION)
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

    /// Snapshot `count` rows starting at signed grid line `start_line`.
    pub fn snapshot_rows(&self, start_line: i32, count: usize) -> Vec<RenderRow> {
        let grid = self.term.grid();
        let cols = grid.columns();
        let min_line = -(grid.history_size() as i32);
        let max_line = (grid.screen_lines() as i32) - 1;
        let mut rows = Vec::with_capacity(count);

        for idx in 0..count {
            let line_num = start_line + idx as i32;
            if line_num < min_line || line_num > max_line {
                rows.push(RenderRow {
                    grid_line: line_num,
                    cells: vec![empty_render_cell(&self.palette); cols],
                    wraps: false,
                    has_wrap_spacer: false,
                });
                continue;
            }
            let row = &grid[Line(line_num)];
            let mut cells = Vec::with_capacity(cols);
            for col in 0..cols {
                cells.push(cell_to_render(&row[Column(col)], &self.palette));
            }
            let last_flags = row[Column(cols.saturating_sub(1))].flags;
            rows.push(RenderRow {
                grid_line: line_num,
                cells,
                wraps: last_flags.contains(Flags::WRAPLINE),
                has_wrap_spacer: last_flags.contains(Flags::LEADING_WIDE_CHAR_SPACER),
            });
        }
        rows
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
            let mut line_str = String::new();
            for c in c0..=c1 {
                let cell = &row[Column(c)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER)
                    || cell.flags.contains(Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                line_str.push(cell.c);
                if let Some(zw) = cell.zerowidth() {
                    for &z in zw {
                        line_str.push(z);
                    }
                }
            }
            let wraps = row[Column(cols.saturating_sub(1))].flags.contains(Flags::WRAPLINE);
            if line_num < end.line {
                if wraps {
                    out.push_str(&line_str);
                } else {
                    out.push_str(line_str.trim_end_matches(' '));
                    out.push('\n');
                }
            } else {
                out.push_str(line_str.trim_end_matches(' '));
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
        let mut col_to_byte: Vec<(i32, usize, usize, usize)> = Vec::new();
        for ln in l_start.line..=l_end.line {
            let row = &grid[Line(ln)];
            for c in 0..cols {
                let cell = &row[Column(c)];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER)
                    || cell.flags.contains(Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                let start_b = text.len();
                text.push(cell.c);
                let end_b = text.len();
                col_to_byte.push((ln, c, start_b, end_b));
            }
        }
        let target_byte = col_to_byte
            .iter()
            .find(|&&(ln, c, _, _)| ln == grid_line && c == col)
            .map(|&(_, _, sb, _)| sb)?;

        find_url_at_byte(&text, target_byte)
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
            write_grid_as_vt_replay(&mut vt_replay, self.term.grid(), &self.palette);
            self.term.swap_alt();
            vt_replay.extend_from_slice(b"\x1b[0m\x1b[?1049h\x1b[H");
            vt_replay.extend_from_slice(&alt_replay);
        }
        write_vt_trailer(&mut vt_replay, cols, rows, cx, cy, cursor_shape, mode_bits);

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
            vt_replay,
        }
    }

    /// Restore VT state from a `VtSnapshot` (used on Linux `memfd_create` + `execve` restart).
    pub fn restore_vt_snapshot(&mut self, snap: &VtSnapshot) {
        self.resize(snap.cols, snap.rows, 9, 19);
        self.title = snap.title.clone();
        self.osc7_cwd = snap.osc7_cwd.clone();

        self.processor.advance(&mut self.term, &snap.vt_replay);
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
    fn feed(&mut self, bytes: &[u8]) -> Option<PathBuf> {
        let mut latest = None;
        for &b in bytes {
            match self.state {
                Osc7State::Ground => {
                    if b == 0x1b {
                        self.state = Osc7State::Esc;
                    }
                }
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
mod tests {
    use super::*;

    #[test]
    fn scrollback_holds_at_least_10000_lines_and_anchors_offset() {
        let mut engine = TerminalEngine::new(80, 10);
        for i in 0..10_050 {
            engine.feed(format!("line-{i:05}\r\n").as_bytes());
        }
        assert!(engine.history_size() >= 10_000, "history_size={}", engine.history_size());

        engine.scroll_delta(50);
        assert_eq!(engine.display_offset(), 50);
        engine.feed(b"new-live-line\r\n");
        assert!(engine.display_offset() >= 50);

        let ev = engine.feed(b"\x1b[?1049hALT");
        assert!(ev.entered_alt_screen);
        assert!(engine.is_alt_screen());
        assert_eq!(engine.display_offset(), 0);

        engine.feed(b"\x1b[?1049l");
        assert!(!engine.is_alt_screen());
        assert_eq!(engine.display_offset(), 0);
    }

    #[test]
    fn scroll_and_selection_do_not_bump_content_generation() {
        let mut engine = TerminalEngine::new(20, 4);
        for i in 0..10 {
            engine.feed(format!("line{i}\r\n").as_bytes());
        }
        let before = engine.generation();
        engine.scroll_delta(3);
        engine.scroll_to_offset(1);
        engine.start_selection(GridPos::new(0, 0), SelectionKind::Simple);
        engine.update_selection(GridPos::new(0, 2));
        engine.clear_selection();
        engine.scroll_to_bottom();
        assert_eq!(engine.generation(), before);

        engine.feed(b"x");
        assert_eq!(engine.generation(), before.wrapping_add(1));
    }

    #[test]
    fn search_supports_literal_regex_case_toggle_and_invalid_regex() {
        let mut engine = TerminalEngine::new(40, 5);
        for i in 0..20 {
            engine.feed(format!("Row {i}: Foo.Bar foo_bar FOO.BAR\r\n").as_bytes());
        }

        let lit_ci = engine.search(&SearchOptions {
            query: "Foo.Bar".into(),
            regex: false,
            match_case: false,
        });
        assert!(lit_ci.error.is_none());
        assert_eq!(lit_ci.matches.len(), 40);

        let lit_cs = engine.search(&SearchOptions {
            query: "Foo.Bar".into(),
            regex: false,
            match_case: true,
        });
        assert_eq!(lit_cs.matches.len(), 20);

        let lit_lower_cs = engine.search(&SearchOptions {
            query: "foo_bar".into(),
            regex: false,
            match_case: true,
        });
        assert_eq!(lit_lower_cs.matches.len(), 20);

        let re_ci = engine.search(&SearchOptions {
            query: "foo.bar".into(),
            regex: true,
            match_case: false,
        });
        assert!(re_ci.error.is_none());
        assert_eq!(re_ci.matches.len(), 60);

        let invalid = engine.search(&SearchOptions {
            query: "[unclosed".into(),
            regex: true,
            match_case: false,
        });
        assert!(invalid.error.is_some());
        assert!(invalid.matches.is_empty());
    }

    #[test]
    fn detects_osc0_title_osc7_cwd_osc8_and_plain_urls_and_selection() {
        let mut engine = TerminalEngine::new(80, 10);
        let ev = engine.feed(
            b"\x1b]0;my-shell\x07\x1b]7;file://localhost/tmp/hello%20world\x07\x07visit https://example.com/a(b). and \x1b]8;;https://osc8.test/x\x1b\\click\x1b]8;;\x1b\\",
        );
        assert!(ev.bell);
        assert_eq!(engine.title(), Some("my-shell"));
        assert_eq!(engine.osc7_cwd(), Some(&PathBuf::from("/tmp/hello world")));
        assert_eq!(engine.link_at(0, 10).as_deref(), Some("https://example.com/a(b)"));
        assert_eq!(engine.link_at(0, 38).as_deref(), Some("https://osc8.test/x"));

        engine.start_selection(GridPos::new(0, 0), SelectionKind::Simple);
        engine.update_selection(GridPos::new(0, 4));
        assert_eq!(engine.selected_text().as_deref(), Some("visit"));
    }

    #[test]
    fn word_and_line_selection_preserve_anchor_span_when_dragging_backward() {
        let mut engine = TerminalEngine::new(40, 5);
        engine.feed(b"alpha beta gamma\r\nsecond line here\r\n");

        // Double-click "gamma" (cols 11..=15), then drag left onto "beta" (col 7)
        engine.start_selection(GridPos::new(0, 13), SelectionKind::Word);
        assert_eq!(engine.selected_text().as_deref(), Some("gamma"));
        engine.update_selection(GridPos::new(0, 7));
        assert_eq!(engine.selected_text().as_deref(), Some("beta gamma"));

        // Triple-click line 1, then drag up onto line 0 -> both full lines remain selected
        engine.start_selection(GridPos::new(1, 3), SelectionKind::Line);
        assert_eq!(engine.selected_text().as_deref(), Some("second line here"));
        engine.update_selection(GridPos::new(0, 2));
        assert_eq!(engine.selected_text().as_deref(), Some("alpha beta gamma\nsecond line here"));
    }

    #[test]
    fn vt_snapshot_roundtrip_preserves_scrollback_modes_cursor_and_alt_screen_primary_backup() {
        let mut engine = TerminalEngine::new(40, 6);
        for i in 0..12 {
            engine.feed(format!("\x1b[32mline-{i:02}\x1b[0m\r\n").as_bytes());
        }
        engine.feed(b"\x1b[?2004h\x1b[?1006h\x1b[?1h");
        engine.scroll_delta(3);
        let snap = engine.export_vt_snapshot();

        let mut restored = TerminalEngine::new(40, 6);
        restored.restore_vt_snapshot(&snap);
        assert!(restored.is_bracketed_paste());
        assert!(restored.is_sgr_mouse());
        assert!(restored.is_app_cursor());
        assert_eq!(restored.display_offset(), 3);
        assert!(restored.history_size() >= 6);

        // Now enter alt screen and snapshot -> exiting alt screen on restored engine must still
        // recover the underlying primary screen and scrollback!
        engine.feed(b"\x1b[?1049h\x1b[HALT_TUI_CONTENT");
        let alt_snap = engine.export_vt_snapshot();
        assert!(!alt_snap.primary_active);
        assert!(alt_snap.vt_replay.windows(8).any(|w| w == b"\x1b[?1049h"));

        let mut restored_alt = TerminalEngine::new(40, 6);
        restored_alt.restore_vt_snapshot(&alt_snap);
        assert!(restored_alt.is_alt_screen());
        let alt_row0: String =
            restored_alt.snapshot_rows(0, 1)[0].cells.iter().map(|c| c.ch).collect();
        assert!(alt_row0.contains("ALT_TUI_CONTENT"), "got: {alt_row0:?}");

        restored_alt.feed(b"\x1b[?1049l");
        assert!(!restored_alt.is_alt_screen());
        assert!(restored_alt.history_size() >= 6, "primary scrollback lost after alt-screen restart");
    }
}
