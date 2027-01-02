//! OSC 133 (FinalTerm / semantic prompt) stream scanning, grid-scroll tracking,
//! reflow remapping, and command/output range queries.
//!
//! Supported sequences (`ESC ] 133 ; <kind> [; <params>...] (BEL | ST)`):
//! - `A` — Prompt start (ignoring continuation/secondary/right prompts `k=s|c|r`)
//! - `B` — End of prompt / start of user command input
//! - `C` — Command executed / start of command output
//! - `D[;exit_code]` — Command finished with optional integer exit status

use std::collections::VecDeque;
use std::ops::Range;

use alacritty_terminal::event::EventListener;
use alacritty_terminal::grid::{Dimensions, Grid, GridCell};
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::term::{Term, TermMode};
use alacritty_terminal::vte::ansi::{
    self, Attr, CharsetIndex, ClearMode, CursorShape, CursorStyle, Handler, Hyperlink,
    KeyboardModes, KeyboardModesApplyBehavior, LineClearMode, ModifyOtherKeys, NamedPrivateMode,
    PrivateMode, Rgb, ScpCharPath, ScpUpdateMode, StandardCharset, TabulationClearMode,
};
use serde::{Deserialize, Serialize};

use super::GridPos;

/// Maximum number of retained semantic command blocks per terminal engine.
const MAX_COMMAND_BLOCKS: usize = 4096;
/// Maximum payload bytes buffered for a single OSC 133 sequence.
const MAX_OSC133_PAYLOAD_BYTES: usize = 512;

/// Recorded semantic command block from OSC 133 (`A` -> `B` -> `C` -> `D`).
///
/// All positions use `TerminalEngine`'s signed grid coordinates (`line < 0` in scrollback,
/// `line >= 0` in the live viewport).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandBlock {
    /// Start of the prompt (`OSC 133;A`).
    pub prompt_start: GridPos,
    /// End of the prompt / start of user command input (`OSC 133;B`), if seen.
    pub command_start: Option<GridPos>,
    /// Start of command output (`OSC 133;C`), if seen.
    pub output_start: Option<GridPos>,
    /// End of command output (`OSC 133;D`), if seen (exclusive position).
    pub output_end: Option<GridPos>,
    /// Optional integer exit status reported by `OSC 133;D;<exit_code>`.
    pub exit_code: Option<i32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Osc133Event {
    PromptStart,
    PromptContinuation,
    CommandStart,
    CommandExecuted,
    CommandFinished(Option<i32>),
}

#[derive(Default)]
pub(super) struct Osc133Scanner {
    state: Osc133ScanState,
    buf: Vec<u8>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Osc133ScanState {
    #[default]
    Ground,
    Esc,
    OscStart,
    Osc1,
    Osc13,
    Osc133,
    Payload,
    PayloadEsc,
}

impl Osc133Scanner {
    pub(super) fn reset(&mut self) {
        self.state = Osc133ScanState::Ground;
        self.buf.clear();
    }

    /// Scan `bytes[offset..]` until the next complete OSC 133 sequence finishes, returning
    /// `(next_offset, event)` where `next_offset` is the index immediately after the terminator
    /// (`BEL` or `ST`). Returns `None` if no complete OSC 133 sequence ends in `bytes[offset..]`.
    pub(super) fn next_event(
        &mut self,
        bytes: &[u8],
        mut offset: usize,
    ) -> Option<(usize, Osc133Event)> {
        while offset < bytes.len() {
            if self.state == Osc133ScanState::Ground {
                let rel = bytes[offset..].iter().position(|&b| b == 0x1b)?;
                self.state = Osc133ScanState::Esc;
                offset += rel + 1;
                continue;
            }
            let b = bytes[offset];
            offset += 1;
            match self.state {
                Osc133ScanState::Ground => unreachable!("handled above"),
                Osc133ScanState::Esc => {
                    if b == b']' {
                        self.state = Osc133ScanState::OscStart;
                    } else if b == 0x1b {
                        self.state = Osc133ScanState::Esc;
                    } else {
                        self.state = Osc133ScanState::Ground;
                    }
                }
                Osc133ScanState::OscStart => {
                    if b == b'1' {
                        self.state = Osc133ScanState::Osc1;
                    } else if b == 0x1b {
                        self.state = Osc133ScanState::Esc;
                    } else {
                        self.state = Osc133ScanState::Ground;
                    }
                }
                Osc133ScanState::Osc1 => {
                    if b == b'3' {
                        self.state = Osc133ScanState::Osc13;
                    } else if b == 0x1b {
                        self.state = Osc133ScanState::Esc;
                    } else {
                        self.state = Osc133ScanState::Ground;
                    }
                }
                Osc133ScanState::Osc13 => {
                    if b == b'3' {
                        self.state = Osc133ScanState::Osc133;
                    } else if b == 0x1b {
                        self.state = Osc133ScanState::Esc;
                    } else {
                        self.state = Osc133ScanState::Ground;
                    }
                }
                Osc133ScanState::Osc133 => {
                    if b == b';' {
                        self.buf.clear();
                        self.state = Osc133ScanState::Payload;
                    } else if b == 0x1b {
                        self.state = Osc133ScanState::Esc;
                    } else {
                        self.state = Osc133ScanState::Ground;
                    }
                }
                Osc133ScanState::Payload => {
                    if b == 0x07 {
                        let ev = parse_osc133_payload(&self.buf);
                        self.buf.clear();
                        self.state = Osc133ScanState::Ground;
                        if let Some(ev) = ev {
                            return Some((offset, ev));
                        }
                    } else if b == 0x1b {
                        self.state = Osc133ScanState::PayloadEsc;
                    } else if b == 0x18 || b == 0x1a {
                        // CAN / SUB aborts an in-progress OSC sequence.
                        self.buf.clear();
                        self.state = Osc133ScanState::Ground;
                    } else if self.buf.len() < MAX_OSC133_PAYLOAD_BYTES {
                        self.buf.push(b);
                    } else {
                        self.buf.clear();
                        self.state = Osc133ScanState::Ground;
                    }
                }
                Osc133ScanState::PayloadEsc => {
                    if b == b'\\' {
                        let ev = parse_osc133_payload(&self.buf);
                        self.buf.clear();
                        self.state = Osc133ScanState::Ground;
                        if let Some(ev) = ev {
                            return Some((offset, ev));
                        }
                    } else if b == 0x1b {
                        self.buf.clear();
                        self.state = Osc133ScanState::Esc;
                    } else if b == b']' {
                        self.buf.clear();
                        self.state = Osc133ScanState::OscStart;
                    } else {
                        self.buf.clear();
                        self.state = Osc133ScanState::Ground;
                    }
                }
            }
        }
        None
    }
}

fn parse_osc133_payload(raw: &[u8]) -> Option<Osc133Event> {
    let s = std::str::from_utf8(raw).ok()?;
    let mut parts = s.split(';');
    let cmd = parts.next()?.trim();
    match cmd {
        "A" => {
            for param in parts {
                if let Some(kind) = param.trim().strip_prefix("k=")
                    && !kind.is_empty()
                    && kind != "i"
                {
                    return Some(Osc133Event::PromptContinuation);
                }
            }
            Some(Osc133Event::PromptStart)
        }
        "B" => Some(Osc133Event::CommandStart),
        "C" => Some(Osc133Event::CommandExecuted),
        "D" => {
            let code = parts.next().and_then(|tok| {
                let tok = tok.trim();
                if tok.is_empty() { None } else { tok.parse::<i32>().ok() }
            });
            Some(Osc133Event::CommandFinished(code))
        }
        _ => None,
    }
}

/// Primary-screen OSC 133 state maintained in lockstep with `alacritty_terminal::Term`.
pub(super) struct Osc133State {
    blocks: VecDeque<CommandBlock>,
    scroll_region: Range<i32>,
}

impl Osc133State {
    pub(super) fn new(rows: u16) -> Self {
        Self {
            blocks: VecDeque::new(),
            scroll_region: 0..i32::from(rows),
        }
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    #[inline]
    pub(super) fn blocks(&self) -> &VecDeque<CommandBlock> {
        &self.blocks
    }

    pub(super) fn export_blocks(&self) -> Vec<CommandBlock> {
        self.blocks.iter().cloned().collect()
    }

    pub(super) fn restore_blocks(&mut self, blocks: &[CommandBlock], rows: u16) {
        self.blocks.clear();
        let skip = blocks.len().saturating_sub(MAX_COMMAND_BLOCKS);
        self.blocks.extend(blocks[skip..].iter().cloned());
        self.scroll_region = 0..i32::from(rows);
    }

    pub(super) fn reset_scroll_region(&mut self, rows: u16) {
        self.scroll_region = 0..i32::from(rows);
    }

    pub(super) fn clear(&mut self) {
        self.blocks.clear();
    }

    pub(super) fn record_event(&mut self, event: Osc133Event, pos: GridPos) {
        match event {
            Osc133Event::PromptStart => {
                if let Some(last) = self.blocks.back_mut() {
                    if last.output_start.is_some() && last.output_end.is_none() {
                        last.output_end = Some(pos);
                    } else if last.output_start.is_none() && last.prompt_start.line == pos.line {
                        // In-place prompt redraw (e.g. SIGWINCH or async git status refresh).
                        last.prompt_start = pos;
                        last.command_start = None;
                        last.output_end = None;
                        last.exit_code = None;
                        return;
                    }
                }
                if self.blocks.len() >= MAX_COMMAND_BLOCKS {
                    self.blocks.pop_front();
                }
                self.blocks.push_back(CommandBlock {
                    prompt_start: pos,
                    command_start: None,
                    output_start: None,
                    output_end: None,
                    exit_code: None,
                });
            }
            Osc133Event::PromptContinuation => {}
            Osc133Event::CommandStart => {
                if let Some(last) = self.blocks.back_mut()
                    && last.output_start.is_none()
                    && last.command_start.is_none()
                {
                    last.command_start = Some(pos);
                }
            }
            Osc133Event::CommandExecuted => {
                if let Some(last) = self.blocks.back_mut()
                    && last.output_start.is_none()
                {
                    last.output_start = Some(pos);
                } else {
                    // Fallback when a shell emits `C` without a preceding `A`.
                    if self.blocks.len() >= MAX_COMMAND_BLOCKS {
                        self.blocks.pop_front();
                    }
                    self.blocks.push_back(CommandBlock {
                        prompt_start: pos,
                        command_start: None,
                        output_start: Some(pos),
                        output_end: None,
                        exit_code: None,
                    });
                }
            }
            Osc133Event::CommandFinished(code) => {
                if let Some(last) = self.blocks.back_mut()
                    && last.output_end.is_none()
                {
                    last.output_end = Some(pos);
                    last.exit_code = code;
                }
            }
        }
    }

    pub(super) fn finalize_open_command(&mut self, pos: GridPos) {
        if let Some(last) = self.blocks.back_mut()
            && last.output_start.is_some()
            && last.output_end.is_none()
        {
            last.output_end = Some(pos);
        }
    }

    fn shift_lines_up(&mut self, positions: usize, region_end: i32, min_line: i32) {
        if positions == 0 || self.blocks.is_empty() {
            return;
        }
        let delta = positions as i32;
        let shift = |pos: &mut GridPos| {
            if pos.line < region_end {
                pos.line = pos.line.saturating_sub(delta);
            }
        };
        for block in &mut self.blocks {
            shift(&mut block.prompt_start);
            if let Some(ref mut p) = block.command_start {
                shift(p);
            }
            if let Some(ref mut p) = block.output_start {
                shift(p);
            }
            if let Some(ref mut p) = block.output_end {
                shift(p);
            }
        }
        self.prune_before(min_line);
    }

    fn on_clear_history(&mut self) {
        self.prune_before(0);
    }

    fn prune_before(&mut self, min_line: i32) {
        while let Some(front) = self.blocks.front() {
            let fully_evicted = if let Some(end) = front.output_end {
                end.line < min_line || (end.col == 0 && end.line <= min_line)
            } else if let Some(next) = self.blocks.get(1) {
                front.prompt_start.line < min_line && next.prompt_start.line <= min_line
            } else {
                front.prompt_start.line < min_line && front.output_start.is_none()
            };
            if fully_evicted {
                self.blocks.pop_front();
            } else {
                break;
            }
        }
    }

    /// Snapshot all stored mark positions as logical-line anchors before `Term::resize`.
    pub(super) fn capture_resize_anchors(&self, grid: &Grid<Cell>) -> Option<Vec<BlockAnchors>> {
        if self.blocks.is_empty() {
            return None;
        }
        let map = LogicalLineMap::from_grid(grid);
        let anchors = self
            .blocks
            .iter()
            .map(|b| BlockAnchors {
                prompt_start: map.to_anchor(b.prompt_start),
                command_start: b.command_start.map(|p| map.to_anchor(p)),
                output_start: b.output_start.map(|p| map.to_anchor(p)),
                output_end: b.output_end.map(|p| map.to_anchor(p)),
                exit_code: b.exit_code,
            })
            .collect();
        Some(anchors)
    }

    /// Remap previously captured logical-line anchors back onto the post-resize grid.
    pub(super) fn apply_resize_anchors(&mut self, anchors: Vec<BlockAnchors>, grid: &Grid<Cell>) {
        let map = LogicalLineMap::from_grid(grid);
        let min_line = -(grid.history_size() as i32);
        self.blocks.clear();
        for a in anchors {
            let prompt_start = map.resolve_anchor(a.prompt_start, min_line);
            let command_start = a.command_start.map(|p| map.resolve_anchor(p, min_line));
            let output_start = a.output_start.map(|p| map.resolve_anchor(p, min_line));
            let output_end = a.output_end.map(|p| map.resolve_anchor(p, min_line));
            self.blocks.push_back(CommandBlock {
                prompt_start,
                command_start,
                output_start,
                output_end,
                exit_code: a.exit_code,
            });
        }
        self.prune_before(min_line);
    }

    /// Return the largest prompt line strictly `< from_line` within `[min_line, max_line]`.
    pub(super) fn prev_prompt_line(&self, from_line: i32, min_line: i32) -> Option<i32> {
        self.blocks
            .iter()
            .rev()
            .map(|b| b.prompt_start.line)
            .find(|&ln| ln < from_line && ln >= min_line)
    }

    /// Return the smallest prompt line strictly `> from_line` within `[min_line, max_line]`.
    pub(super) fn next_prompt_line(&self, from_line: i32, min_line: i32) -> Option<i32> {
        self.blocks
            .iter()
            .map(|b| b.prompt_start.line)
            .find(|&ln| ln > from_line && ln >= min_line)
    }

    /// Find the command block covering `pos`, if any.
    pub(super) fn block_index_at(
        &self,
        pos: GridPos,
        active_end_line: i32,
    ) -> Option<usize> {
        if self.blocks.is_empty() {
            return None;
        }
        // `blocks` is monotonically ordered by `prompt_start`.
        let idx = self.blocks.partition_point(|b| b.prompt_start <= pos);
        let idx = idx.checked_sub(1)?;
        let block = &self.blocks[idx];

        if let Some(next) = self.blocks.get(idx + 1) {
            if pos < next.prompt_start {
                return Some(idx);
            }
            return None;
        }

        // Latest block: verify `pos` is not on blank viewport rows below its end.
        let last_line = if let Some(end) = block.output_end {
            if end.col == 0 && end.line > block.prompt_start.line {
                end.line - 1
            } else {
                end.line
            }
        } else {
            active_end_line.max(block.prompt_start.line)
        };
        (pos.line <= last_line).then_some(idx)
    }
}

#[derive(Clone, Copy)]
enum LogicalAnchor {
    InGrid { rel_logical: i32, cell_offset: usize },
    BeforeHistory,
}

pub(super) struct BlockAnchors {
    prompt_start: LogicalAnchor,
    command_start: Option<LogicalAnchor>,
    output_start: Option<LogicalAnchor>,
    output_end: Option<LogicalAnchor>,
    exit_code: Option<i32>,
}

struct LogicalLineSpan {
    /// `(physical_line, cumulative_cell_offset_start, logical_cells_in_row)`
    rows: Vec<(i32, usize, usize)>,
}

struct LogicalLineMap {
    min_line: i32,
    cols: usize,
    cursor_logical: i32,
    /// Indexed by `(phys_line - min_line) as usize` -> `(logical_idx, row_cell_offset_start)`.
    phys_to_logical: Vec<(i32, usize)>,
    logical_lines: Vec<LogicalLineSpan>,
}

impl LogicalLineMap {
    fn from_grid(grid: &Grid<Cell>) -> Self {
        let hist = grid.history_size() as i32;
        let screen = grid.screen_lines() as i32;
        let cols = grid.columns();
        let min_line = -hist;
        let total = (hist + screen) as usize;
        let cursor_line = grid.cursor.point.line.0.clamp(min_line, screen - 1);

        let mut phys_to_logical = Vec::with_capacity(total);
        let mut logical_lines: Vec<LogicalLineSpan> = Vec::new();
        let mut cursor_logical = 0i32;

        for idx in 0..total {
            let ln = min_line + idx as i32;
            let continues_prev = idx > 0
                && cols > 0
                && grid[Line(ln - 1)][Column(cols - 1)]
                    .flags
                    .contains(Flags::WRAPLINE);
            let row_cells = if cols > 0
                && grid[Line(ln)][Column(cols - 1)]
                    .flags
                    .contains(Flags::LEADING_WIDE_CHAR_SPACER)
            {
                cols - 1
            } else {
                cols
            };

            if continues_prev && !logical_lines.is_empty() {
                let logical_idx = (logical_lines.len() - 1) as i32;
                let span = logical_lines.last_mut().expect("non-empty logical_lines");
                let offset_start = span
                    .rows
                    .last()
                    .map_or(0, |&(_, off, len)| off + len);
                span.rows.push((ln, offset_start, row_cells));
                phys_to_logical.push((logical_idx, offset_start));
                if ln == cursor_line {
                    cursor_logical = logical_idx;
                }
            } else {
                let logical_idx = logical_lines.len() as i32;
                logical_lines.push(LogicalLineSpan {
                    rows: vec![(ln, 0, row_cells)],
                });
                phys_to_logical.push((logical_idx, 0));
                if ln == cursor_line {
                    cursor_logical = logical_idx;
                }
            }
        }

        Self {
            min_line,
            cols,
            cursor_logical,
            phys_to_logical,
            logical_lines,
        }
    }

    fn to_anchor(&self, pos: GridPos) -> LogicalAnchor {
        if pos.line < self.min_line {
            return LogicalAnchor::BeforeHistory;
        }
        let idx = (pos.line - self.min_line) as usize;
        let Some(&(logical_idx, row_offset)) = self.phys_to_logical.get(idx) else {
            return LogicalAnchor::BeforeHistory;
        };
        LogicalAnchor::InGrid {
            rel_logical: logical_idx - self.cursor_logical,
            cell_offset: row_offset + pos.col.min(self.cols),
        }
    }

    fn resolve_anchor(&self, anchor: LogicalAnchor, new_min_line: i32) -> GridPos {
        let LogicalAnchor::InGrid { rel_logical, cell_offset } = anchor else {
            return GridPos::new(new_min_line.saturating_sub(1), 0);
        };
        let target_logical = self.cursor_logical + rel_logical;
        if target_logical < 0 {
            return GridPos::new(new_min_line.saturating_sub(1), 0);
        }
        let Some(span) = self.logical_lines.get(target_logical as usize) else {
            let max_line = self
                .logical_lines
                .last()
                .and_then(|s| s.rows.last())
                .map_or(0, |&(ln, _, _)| ln);
            return GridPos::new(max_line, self.cols.saturating_sub(1));
        };
        for &(ln, off, len) in &span.rows {
            if cell_offset < off + len {
                return GridPos::new(ln, (cell_offset - off).min(self.cols.saturating_sub(1)));
            }
        }
        let &(last_ln, last_off, _) = span.rows.last().expect("logical line has at least one row");
        GridPos::new(
            last_ln,
            cell_offset.saturating_sub(last_off).min(self.cols),
        )
    }
}

/// Thin `vte::ansi::Handler` delegator around `alacritty_terminal::Term` that keeps
/// `Osc133State` synchronized with primary-screen scrolls, clears, and resets.
pub(super) struct TermTracker<'a, T: EventListener> {
    pub(super) term: &'a mut Term<T>,
    pub(super) osc133: &'a mut Osc133State,
}

impl<T: EventListener> TermTracker<'_, T> {
    #[inline]
    fn is_alt(&self) -> bool {
        self.term.mode().contains(TermMode::ALT_SCREEN)
    }

    #[inline]
    fn on_scroll_up(&mut self, positions: usize) {
        let min_line = -(self.term.grid().history_size() as i32);
        self.osc133
            .shift_lines_up(positions, self.osc133.scroll_region.end, min_line);
    }
}

impl<T: EventListener> Handler for TermTracker<'_, T> {
    fn set_title(&mut self, title: Option<String>) {
        self.term.set_title(title);
    }

    fn set_cursor_style(&mut self, style: Option<CursorStyle>) {
        self.term.set_cursor_style(style);
    }

    fn set_cursor_shape(&mut self, shape: CursorShape) {
        self.term.set_cursor_shape(shape);
    }

    fn input(&mut self, c: char) {
        let cols = self.term.columns();
        let cursor = &self.term.grid().cursor;
        let old_line = cursor.point.line;
        let had_wrap = cursor.input_needs_wrap;
        let maybe_scroll = !self.is_alt()
            && self.osc133.scroll_region.start == 0
            && self.term.mode().contains(TermMode::LINE_WRAP)
            && old_line.0 + 1 == self.osc133.scroll_region.end
            && cursor.point.column.0 + 1 >= cols;

        self.term.input(c);

        if maybe_scroll {
            let cursor = &self.term.grid().cursor;
            let new_col = cursor.point.column.0;
            let new_needs_wrap = cursor.input_needs_wrap;
            let scrolled = if had_wrap {
                new_col != cols - 1
                    || !new_needs_wrap
                    || (cols == 2
                        && self.term.grid()[old_line][Column(1)]
                            .flags
                            .contains(Flags::WIDE_CHAR_SPACER)
                        && self.term.grid()[old_line][Column(0)].c == c)
            } else {
                new_col != cols - 1
                    || (cols == 2
                        && new_needs_wrap
                        && self.term.grid()[old_line][Column(1)]
                            .flags
                            .contains(Flags::WIDE_CHAR_SPACER))
            };
            if scrolled {
                self.on_scroll_up(1);
            }
        }
    }

    fn goto(&mut self, line: i32, col: usize) {
        self.term.goto(line, col);
    }

    fn goto_line(&mut self, line: i32) {
        self.term.goto_line(line);
    }

    fn goto_col(&mut self, col: usize) {
        self.term.goto_col(col);
    }

    fn insert_blank(&mut self, count: usize) {
        self.term.insert_blank(count);
    }

    fn move_up(&mut self, lines: usize) {
        self.term.move_up(lines);
    }

    fn move_down(&mut self, lines: usize) {
        self.term.move_down(lines);
    }

    fn identify_terminal(&mut self, intermediate: Option<char>) {
        self.term.identify_terminal(intermediate);
    }

    fn device_status(&mut self, arg: usize) {
        self.term.device_status(arg);
    }

    fn move_forward(&mut self, cols: usize) {
        self.term.move_forward(cols);
    }

    fn move_backward(&mut self, cols: usize) {
        self.term.move_backward(cols);
    }

    fn move_down_and_cr(&mut self, lines: usize) {
        self.term.move_down_and_cr(lines);
    }

    fn move_up_and_cr(&mut self, lines: usize) {
        self.term.move_up_and_cr(lines);
    }

    fn put_tab(&mut self, count: u16) {
        self.term.put_tab(count);
    }

    fn backspace(&mut self) {
        self.term.backspace();
    }

    fn carriage_return(&mut self) {
        self.term.carriage_return();
    }

    fn linefeed(&mut self) {
        let will_scroll = !self.is_alt()
            && self.osc133.scroll_region.start == 0
            && self.term.grid().cursor.point.line.0 + 1 == self.osc133.scroll_region.end;
        self.term.linefeed();
        if will_scroll {
            self.on_scroll_up(1);
        }
    }

    fn bell(&mut self) {
        self.term.bell();
    }

    fn substitute(&mut self) {
        self.term.substitute();
    }

    fn newline(&mut self) {
        let will_scroll = !self.is_alt()
            && self.osc133.scroll_region.start == 0
            && self.term.grid().cursor.point.line.0 + 1 == self.osc133.scroll_region.end;
        self.term.newline();
        if will_scroll {
            self.on_scroll_up(1);
        }
    }

    fn set_horizontal_tabstop(&mut self) {
        self.term.set_horizontal_tabstop();
    }

    fn scroll_up(&mut self, lines: usize) {
        let region_len = (self.osc133.scroll_region.end - self.osc133.scroll_region.start)
            .max(0) as usize;
        let count = lines.min(region_len);
        let into_history = !self.is_alt() && self.osc133.scroll_region.start == 0 && count > 0;
        self.term.scroll_up(lines);
        if into_history {
            self.on_scroll_up(count);
        }
    }

    fn scroll_down(&mut self, lines: usize) {
        self.term.scroll_down(lines);
    }

    fn insert_blank_lines(&mut self, lines: usize) {
        self.term.insert_blank_lines(lines);
    }

    fn delete_lines(&mut self, lines: usize) {
        let origin = self.term.grid().cursor.point.line.0;
        let screen_lines = self.term.screen_lines();
        let region_len = (self.osc133.scroll_region.end - self.osc133.scroll_region.start)
            .max(0) as usize;
        let count = lines
            .min(screen_lines.saturating_sub(origin.max(0) as usize))
            .min(region_len);
        let into_history =
            !self.is_alt() && origin == 0 && self.osc133.scroll_region.start == 0 && count > 0;
        self.term.delete_lines(lines);
        if into_history {
            self.on_scroll_up(count);
        }
    }

    fn erase_chars(&mut self, count: usize) {
        self.term.erase_chars(count);
    }

    fn delete_chars(&mut self, count: usize) {
        self.term.delete_chars(count);
    }

    fn move_backward_tabs(&mut self, count: u16) {
        self.term.move_backward_tabs(count);
    }

    fn move_forward_tabs(&mut self, count: u16) {
        self.term.move_forward_tabs(count);
    }

    fn save_cursor_position(&mut self) {
        self.term.save_cursor_position();
    }

    fn restore_cursor_position(&mut self) {
        self.term.restore_cursor_position();
    }

    fn clear_line(&mut self, mode: LineClearMode) {
        self.term.clear_line(mode);
    }

    fn clear_screen(&mut self, mode: ClearMode) {
        match mode {
            ClearMode::All if !self.is_alt() => {
                let positions = clear_viewport_scroll_count(self.term.grid());
                let screen_lines = self.term.screen_lines() as i32;
                self.term.clear_screen(mode);
                if positions > 0 {
                    let min_line = -(self.term.grid().history_size() as i32);
                    self.osc133.shift_lines_up(positions, screen_lines, min_line);
                }
            }
            ClearMode::Saved => {
                self.term.clear_screen(mode);
                if !self.is_alt() {
                    self.osc133.on_clear_history();
                }
            }
            _ => {
                self.term.clear_screen(mode);
            }
        }
    }

    fn clear_tabs(&mut self, mode: TabulationClearMode) {
        self.term.clear_tabs(mode);
    }

    fn set_tabs(&mut self, interval: u16) {
        self.term.set_tabs(interval);
    }

    fn reset_state(&mut self) {
        self.term.reset_state();
        self.osc133.clear();
        self.osc133.reset_scroll_region(self.term.screen_lines() as u16);
    }

    fn reverse_index(&mut self) {
        self.term.reverse_index();
    }

    fn terminal_attribute(&mut self, attr: Attr) {
        self.term.terminal_attribute(attr);
    }

    fn set_mode(&mut self, mode: ansi::Mode) {
        self.term.set_mode(mode);
    }

    fn unset_mode(&mut self, mode: ansi::Mode) {
        self.term.unset_mode(mode);
    }

    fn report_mode(&mut self, mode: ansi::Mode) {
        self.term.report_mode(mode);
    }

    fn set_private_mode(&mut self, mode: PrivateMode) {
        if mode == PrivateMode::Named(NamedPrivateMode::ColumnMode) {
            self.osc133.reset_scroll_region(self.term.screen_lines() as u16);
        }
        self.term.set_private_mode(mode);
    }

    fn unset_private_mode(&mut self, mode: PrivateMode) {
        if mode == PrivateMode::Named(NamedPrivateMode::ColumnMode) {
            self.osc133.reset_scroll_region(self.term.screen_lines() as u16);
        }
        self.term.unset_private_mode(mode);
    }

    fn report_private_mode(&mut self, mode: PrivateMode) {
        self.term.report_private_mode(mode);
    }

    fn set_scrolling_region(&mut self, top: usize, bottom: Option<usize>) {
        let screen_lines = self.term.screen_lines();
        let bot = bottom.unwrap_or(screen_lines);
        if top < bot {
            let start = (top as i32 - 1).clamp(0, screen_lines as i32);
            let end = (bot as i32).clamp(0, screen_lines as i32);
            self.osc133.scroll_region = start..end;
        }
        self.term.set_scrolling_region(top, bottom);
    }

    fn set_keypad_application_mode(&mut self) {
        self.term.set_keypad_application_mode();
    }

    fn unset_keypad_application_mode(&mut self) {
        self.term.unset_keypad_application_mode();
    }

    fn set_active_charset(&mut self, index: CharsetIndex) {
        self.term.set_active_charset(index);
    }

    fn configure_charset(&mut self, index: CharsetIndex, charset: StandardCharset) {
        self.term.configure_charset(index, charset);
    }

    fn set_color(&mut self, index: usize, color: Rgb) {
        self.term.set_color(index, color);
    }

    fn dynamic_color_sequence(&mut self, prefix: String, index: usize, terminator: &str) {
        self.term.dynamic_color_sequence(prefix, index, terminator);
    }

    fn reset_color(&mut self, index: usize) {
        self.term.reset_color(index);
    }

    fn clipboard_store(&mut self, clipboard: u8, base64: &[u8]) {
        self.term.clipboard_store(clipboard, base64);
    }

    fn clipboard_load(&mut self, clipboard: u8, terminator: &str) {
        self.term.clipboard_load(clipboard, terminator);
    }

    fn decaln(&mut self) {
        self.term.decaln();
    }

    fn push_title(&mut self) {
        self.term.push_title();
    }

    fn pop_title(&mut self) {
        self.term.pop_title();
    }

    fn text_area_size_pixels(&mut self) {
        self.term.text_area_size_pixels();
    }

    fn text_area_size_chars(&mut self) {
        self.term.text_area_size_chars();
    }

    fn set_hyperlink(&mut self, hyperlink: Option<Hyperlink>) {
        self.term.set_hyperlink(hyperlink);
    }

    fn report_keyboard_mode(&mut self) {
        self.term.report_keyboard_mode();
    }

    fn push_keyboard_mode(&mut self, mode: KeyboardModes) {
        self.term.push_keyboard_mode(mode);
    }

    fn pop_keyboard_modes(&mut self, to_pop: u16) {
        self.term.pop_keyboard_modes(to_pop);
    }

    fn set_keyboard_mode(&mut self, mode: KeyboardModes, behavior: KeyboardModesApplyBehavior) {
        self.term.set_keyboard_mode(mode, behavior);
    }

    fn set_modify_other_keys(&mut self, mode: ModifyOtherKeys) {
        self.term.set_modify_other_keys(mode);
    }

    fn report_modify_other_keys(&mut self) {
        self.term.report_modify_other_keys();
    }

    fn set_scp(&mut self, char_path: ScpCharPath, update_mode: ScpUpdateMode) {
        self.term.set_scp(char_path, update_mode);
    }
}

/// Mirrors `alacritty_terminal::grid::Grid::clear_viewport`'s exact scroll-up calculation.
fn clear_viewport_scroll_count(grid: &Grid<Cell>) -> usize {
    let lines = grid.screen_lines();
    let cols = grid.columns();
    for r in (0..lines).rev() {
        let row = &grid[Line(r as i32)];
        for c in (0..cols).rev() {
            if !row[Column(c)].is_empty() {
                return r + 1;
            }
        }
    }
    0
}
