//! Per-tab [`GridRow`] cache enabling Rune's `GridRow::laid` and `GridRow::drawn` caches
//! across frames, typing, and vertical scrolling.
//!
//! Two-tier lookup:
//! 1. **Line fast path**: while `engine.generation()` and `engine.is_alt_screen()` are unchanged
//!    (scrollbar fades, hover, scrollback navigation, modal typing), visible rows resolve directly
//!    by `(grid_line, pane_slot)` + exact per-row overlay state with zero cell iteration.
//! 2. **Content reuse path**: when `engine.generation()` advances (e.g. typing on one line or
//!    scrolling one line of new output), each row's resolved cell content is hashed into a 128-bit
//!    fingerprint paired with its exact overlay state so unchanged and vertically shifted rows
//!    still hand back the exact same `Rc<GridRow>`.

use std::collections::HashMap;
use std::rc::Rc;

use rune::GridRow;
use term_core::terminal::{
    RgbColor, RowView, SearchMatch, TermCursorShape, TerminalEngine, UnderlineStyle,
};

use crate::fonts::CellMetrics;

use super::{
    GridColors, GridOverlay, build_single_row, line_col_bounds, matches_for_line, rgb_to_color,
};

const MAX_CACHED_LINES: usize = 512;
const MAX_CACHED_CONTENT: usize = 512;

/// Pane slot separating the top scrollback pane from the live / live-tail pane so a line
/// briefly visible in both panes (with different cursor overlays) hits the line fast path in both.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GridPaneSlot {
    Scrollback = 0,
    Live = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CacheConfig {
    cols: u16,
    cell_w_bits: u32,
    cell_h_bits: u32,
    scale_bits: u32,
    font_size_bits: u32,
    line_height_bits: u32,
    default_fg: RgbColor,
    cursor_rgb: RgbColor,
    colors: GridColors,
}

impl CacheConfig {
    fn from_inputs(
        engine: &TerminalEngine,
        metrics: CellMetrics,
        scale: f32,
        overlay: &GridOverlay<'_>,
    ) -> Self {
        let palette = engine.palette();
        let mut colors = overlay.colors;
        colors.default_bg = palette.bg;
        Self {
            cols: engine.cols(),
            cell_w_bits: metrics.cell_w.to_bits(),
            cell_h_bits: metrics.cell_h.to_bits(),
            scale_bits: scale.to_bits(),
            font_size_bits: overlay.base_style.size.to_bits(),
            line_height_bits: overlay.base_style.line_height.to_bits(),
            default_fg: palette.fg,
            cursor_rgb: palette.cursor,
            colors,
        }
    }
}

/// Exact per-row overlay state that affects how a single `GridRow` renders.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct RowOverlayKey {
    pub(super) selection: Option<(usize, usize)>,
    pub(super) active_match: Option<(usize, usize)>,
    pub(super) search_ranges: Option<Box<[(usize, usize)]>>,
    /// Only populated when a visible cursor actually falls on this row within `0..cols`.
    pub(super) cursor: Option<(u16, TermCursorShape, bool)>,
}

impl RowOverlayKey {
    pub(super) fn for_line(
        grid_line: i32,
        cols: usize,
        overlay: &GridOverlay<'_>,
        row_matches: &[SearchMatch],
    ) -> Self {
        let selection = overlay.selection.and_then(|sel| {
            let (a, b) = sel.ordered();
            line_col_bounds(grid_line, cols, a.line, a.col, b.line, b.col)
        });
        let active_match = overlay
            .active_match
            .and_then(|idx| overlay.search_matches.get(idx))
            .and_then(|m| {
                line_col_bounds(
                    grid_line,
                    cols,
                    m.start.line,
                    m.start.col,
                    m.end.line,
                    m.end.col,
                )
            });
        let search_ranges = collect_search_ranges(grid_line, cols, row_matches);
        let cursor = overlay.cursor.and_then(|(cline, ccol, cshape, visible)| {
            (visible && cline == grid_line && usize::from(ccol) < cols)
                .then_some((ccol, cshape, overlay.focused))
        });
        Self {
            selection,
            active_match,
            search_ranges,
            cursor,
        }
    }

    #[inline]
    pub(super) fn search_ranges_slice(&self) -> &[(usize, usize)] {
        self.search_ranges.as_deref().unwrap_or(&[])
    }
}

pub(super) fn collect_search_ranges(
    grid_line: i32,
    cols: usize,
    row_matches: &[SearchMatch],
) -> Option<Box<[(usize, usize)]>> {
    if row_matches.is_empty() || cols == 0 {
        return None;
    }
    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(row_matches.len());
    for m in row_matches {
        if let Some((c0, c1)) =
            line_col_bounds(grid_line, cols, m.start.line, m.start.col, m.end.line, m.end.col)
        {
            if let Some(last) = ranges.last_mut()
                && c0 <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(c1);
            } else {
                ranges.push((c0, c1));
            }
        }
    }
    if ranges.is_empty() {
        None
    } else {
        Some(ranges.into_boxed_slice())
    }
}

struct LineEntry {
    overlay: RowOverlayKey,
    row: Rc<GridRow>,
    last_used: u64,
}

struct ContentEntry {
    row: Rc<GridRow>,
    last_used: u64,
}

/// Bounded per-tab cache of `Rc<GridRow>` instances keyed by line and content fingerprint.
#[derive(Default)]
pub struct GridRowCache {
    config: Option<CacheConfig>,
    last_term_gen: u64,
    last_alt_screen: bool,
    tick: u64,
    by_line: HashMap<(i32, GridPaneSlot), LineEntry>,
    by_content: HashMap<(u128, RowOverlayKey), ContentEntry>,
}

impl GridRowCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.config = None;
        self.by_line.clear();
        self.by_content.clear();
    }

    /// Build or reuse `count` visible `Rc<GridRow>`s starting at `start_line`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_rows(
        &mut self,
        engine: &TerminalEngine,
        start_line: i32,
        count: usize,
        metrics: CellMetrics,
        scale: f32,
        overlay: &GridOverlay<'_>,
        pane_slot: GridPaneSlot,
    ) -> Vec<Rc<GridRow>> {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;

        let config = CacheConfig::from_inputs(engine, metrics, scale, overlay);
        if self.config != Some(config) {
            self.by_line.clear();
            self.by_content.clear();
            self.config = Some(config);
        }

        let term_gen = engine.generation();
        let alt_screen = engine.is_alt_screen();
        if term_gen != self.last_term_gen || alt_screen != self.last_alt_screen {
            self.by_line.clear();
            self.last_term_gen = term_gen;
            self.last_alt_screen = alt_screen;
        }

        let cols = usize::from(engine.cols());
        let base_style = overlay.base_style;
        let default_fg = rgb_to_color(config.default_fg);
        let cursor_rgb = config.cursor_rgb;
        let colors = config.colors;
        let mut out = Vec::with_capacity(count);

        for idx in 0..count {
            let grid_line = start_line + idx as i32;
            let row_matches = matches_for_line(overlay.search_matches, grid_line);
            let row_overlay = RowOverlayKey::for_line(grid_line, cols, overlay, row_matches);

            // Fast path: terminal content has not changed and this line's overlay matches.
            if let Some(entry) = self.by_line.get_mut(&(grid_line, pane_slot))
                && entry.overlay == row_overlay
            {
                entry.last_used = tick;
                out.push(Rc::clone(&entry.row));
                continue;
            }

            let rv = engine.render_row(grid_line);
            let content_hash = hash_row_content(&rv);
            let content_key = (content_hash, row_overlay);

            let rc_row = if let Some(entry) = self.by_content.get_mut(&content_key) {
                entry.last_used = tick;
                Rc::clone(&entry.row)
            } else {
                let built = Rc::new(build_single_row(
                    rv.cols(),
                    rv.wraps(),
                    rv.has_wrap_spacer(),
                    rv.cells(),
                    metrics,
                    scale,
                    base_style,
                    default_fg,
                    cursor_rgb,
                    colors,
                    &content_key.1,
                ));
                self.by_content.insert(
                    content_key.clone(),
                    ContentEntry {
                        row: Rc::clone(&built),
                        last_used: tick,
                    },
                );
                built
            };

            self.by_line.insert(
                (grid_line, pane_slot),
                LineEntry {
                    overlay: content_key.1,
                    row: Rc::clone(&rc_row),
                    last_used: tick,
                },
            );
            out.push(rc_row);
        }

        self.prune_if_needed();
        out
    }

    fn prune_if_needed(&mut self) {
        if self.by_line.len() > MAX_CACHED_LINES {
            let mut ticks: Vec<u64> = self.by_line.values().map(|e| e.last_used).collect();
            let keep = MAX_CACHED_LINES / 2;
            let mid = ticks.len().saturating_sub(keep);
            let (_, cutoff, _) = ticks.select_nth_unstable(mid);
            let cutoff = *cutoff;
            self.by_line.retain(|_, e| e.last_used >= cutoff);
        }
        if self.by_content.len() > MAX_CACHED_CONTENT {
            let mut ticks: Vec<u64> = self.by_content.values().map(|e| e.last_used).collect();
            let keep = MAX_CACHED_CONTENT / 2;
            let mid = ticks.len().saturating_sub(keep);
            let (_, cutoff, _) = ticks.select_nth_unstable(mid);
            let cutoff = *cutoff;
            self.by_content.retain(|_, e| e.last_used >= cutoff);
        }
    }
}

struct Hash128 {
    h1: u64,
    h2: u64,
}

impl Hash128 {
    #[inline]
    const fn new() -> Self {
        Self {
            h1: 0xcbf2_9ce4_8422_2325,
            h2: 0x9e37_79b9_7f4a_7c15,
        }
    }

    #[inline]
    fn write_u64(&mut self, v: u64) {
        self.h1 = (self.h1 ^ v).wrapping_mul(0x0000_0100_0000_01b3);
        self.h2 = (self.h2.rotate_left(13) ^ v.wrapping_mul(0xbf58_476d_1ce4_e5b9))
            .wrapping_mul(0x94d0_49bb_1331_11eb);
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_u64(bytes.len() as u64);
        let (chunks, rem) = bytes.as_chunks::<8>();
        for &chunk in chunks {
            self.write_u64(u64::from_le_bytes(chunk));
        }
        if !rem.is_empty() {
            let mut tail = [0u8; 8];
            tail[..rem.len()].copy_from_slice(rem);
            self.write_u64(u64::from_le_bytes(tail));
        }
    }

    #[inline]
    fn finish(self) -> u128 {
        let a = mix64(self.h1);
        let b = mix64(self.h2 ^ a.rotate_left(32));
        (u128::from(a) << 64) | u128::from(b)
    }
}

#[inline]
const fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[inline]
const fn underline_tag(u: UnderlineStyle) -> u64 {
    match u {
        UnderlineStyle::None => 0,
        UnderlineStyle::Single => 1,
        UnderlineStyle::Double => 2,
        UnderlineStyle::Curly => 3,
        UnderlineStyle::Dotted => 4,
        UnderlineStyle::Dashed => 5,
    }
}

/// Fast 128-bit fingerprint of every visual attribute of a terminal row.
fn hash_row_content(rv: &RowView<'_>) -> u128 {
    let mut h = Hash128::new();
    let header = ((rv.cols() as u64) << 2)
        | (u64::from(rv.wraps()) << 1)
        | u64::from(rv.has_wrap_spacer());
    h.write_u64(header);
    for cell in rv.cells() {
        let flags = u64::from(cell.bold)
            | (u64::from(cell.italic) << 1)
            | (u64::from(cell.dim) << 2)
            | (u64::from(cell.hidden) << 3)
            | (u64::from(cell.strikeout) << 4)
            | (u64::from(cell.wide) << 5)
            | (u64::from(cell.wide_spacer) << 6)
            | (u64::from(cell.leading_wide_spacer) << 7)
            | (underline_tag(cell.underline) << 8)
            | (u64::from(cell.hyperlink.is_some()) << 12);
        let word0 = u64::from(cell.ch as u32)
            | (flags << 32)
            | ((cell.zerowidth.len().min(0xffff) as u64) << 48);
        let word1 = u64::from(cell.fg.r)
            | (u64::from(cell.fg.g) << 8)
            | (u64::from(cell.fg.b) << 16)
            | (u64::from(cell.bg.r) << 24)
            | (u64::from(cell.bg.g) << 32)
            | (u64::from(cell.bg.b) << 40);
        h.write_u64(word0);
        h.write_u64(word1);
        for &zw in cell.zerowidth {
            h.write_u64(u64::from(zw as u32));
        }
        if let Some(link) = &cell.hyperlink {
            h.write_bytes(link.uri().as_bytes());
        }
    }
    h.finish()
}
