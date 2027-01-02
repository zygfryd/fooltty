//! Translates `term_core::terminal::RenderRow` slices into pixel-snapped `rune::GridRow`s
//! with coalesced background fills, selection & search match highlights, wide/combining pinned
//! cells, and cell-fitted vector glyphs delegated to `vector_glyphs`.

mod cache;
mod vector_glyphs;

use std::rc::Rc;

use rune::{Color, GridRow, Link, Shape, Span, TextDecoration, TextStyle};
use term_core::terminal::{
    CellLink, CellView, RenderRow, RgbColor, SearchMatch, TermCursorShape, TerminalEngine,
    TextSelection, UnderlineStyle,
};

use crate::config::colors::{
    ColorsConfig, DEFAULT_SEARCH_ACTIVE_BG_RGB, DEFAULT_SEARCH_MATCH_BG_RGB,
    DEFAULT_SELECTION_BG_RGB,
};
use crate::fonts::{CellMetrics, terminal_text_style};
pub use cache::{GridPaneSlot, GridRowCache};
use cache::RowOverlayKey;
use vector_glyphs::{draw_cell_vector_glyph, draw_cursor_shape};

pub const BG_BLACK: Color = Color { r: 0.0, g: 0.0, b: 0.0, a: 1.0 };

const DEFAULT_CURSOR_RGB: RgbColor = RgbColor::new(0xff, 0xff, 0xff);

/// Configurable terminal canvas & highlight colors used when building `GridRow`s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GridColors {
    pub default_bg: RgbColor,
    pub selection_bg: RgbColor,
    pub search_match_bg: RgbColor,
    pub search_active_bg: RgbColor,
}

impl Default for GridColors {
    fn default() -> Self {
        Self {
            default_bg: RgbColor::BLACK,
            selection_bg: DEFAULT_SELECTION_BG_RGB,
            search_match_bg: DEFAULT_SEARCH_MATCH_BG_RGB,
            search_active_bg: DEFAULT_SEARCH_ACTIVE_BG_RGB,
        }
    }
}

impl GridColors {
    pub fn from_colors_config(cfg: &ColorsConfig) -> Self {
        Self {
            default_bg: cfg.palette.bg,
            selection_bg: cfg.selection_bg,
            search_match_bg: cfg.search_match_bg,
            search_active_bg: cfg.search_active_bg,
        }
    }
}

#[inline]
pub fn search_active_fg_for(bg: RgbColor) -> Color {
    let lum =
        (0.2126 * f32::from(bg.r) + 0.7152 * f32::from(bg.g) + 0.0722 * f32::from(bg.b)) / 255.0;
    if lum >= 0.45 {
        BG_BLACK
    } else {
        Color::srgb_u8(255, 255, 255)
    }
}

#[cfg(test)]
#[inline]
pub fn cursor_color() -> Color {
    rgb_to_color(DEFAULT_CURSOR_RGB)
}

/// Cursor outline colour XORed with the cell background so the border stays visible
/// regardless of the underlying background colour while leaving the interior untouched.
#[inline]
pub fn cursor_xor_color_for(cursor: RgbColor, bg: RgbColor) -> Color {
    let xr = cursor.r ^ bg.r;
    let xg = cursor.g ^ bg.g;
    let xb = cursor.b ^ bg.b;
    let lum = |r: u8, g: u8, b: u8| {
        (0.2126 * f32::from(r) + 0.7152 * f32::from(g) + 0.0722 * f32::from(b)) / 255.0
    };
    let (r, g, b) = if (lum(xr, xg, xb) - lum(bg.r, bg.g, bg.b)).abs() < 0.3 {
        if lum(bg.r, bg.g, bg.b) < 0.5 {
            (255, 255, 255)
        } else {
            (0, 0, 0)
        }
    } else {
        (xr, xg, xb)
    };
    rgb_to_color(RgbColor::new(r, g, b))
}

#[inline]
pub fn rgb_to_color(c: RgbColor) -> Color {
    Color::srgb_u8(c.r, c.g, c.b)
}

/// Overlay state for rendering selection, search highlights, cursor outlines, and theme/font styling.
pub struct GridOverlay<'a> {
    pub selection: Option<TextSelection>,
    pub search_matches: &'a [SearchMatch],
    pub active_match: Option<usize>,
    /// Optional cursor inside this slice: `(grid_line, col, shape, visible)`.
    pub cursor: Option<(i32, u16, TermCursorShape, bool)>,
    pub focused: bool,
    pub colors: GridColors,
    pub base_style: TextStyle,
}

impl<'a> Default for GridOverlay<'a> {
    fn default() -> Self {
        Self {
            selection: None,
            search_matches: &[],
            active_match: None,
            cursor: None,
            focused: true,
            colors: GridColors::default(),
            base_style: terminal_text_style(),
        }
    }
}

/// Build `Vec<Rc<GridRow>>` directly from `TerminalEngine` without intermediate row/cell cloning.
#[cfg_attr(not(test), allow(dead_code))]
pub fn build_grid_rows_from_engine(
    engine: &TerminalEngine,
    start_line: i32,
    count: usize,
    metrics: CellMetrics,
    scale: f32,
    overlay: &GridOverlay<'_>,
) -> Vec<Rc<GridRow>> {
    let base_style = overlay.base_style;
    let palette = engine.palette();
    let default_fg = rgb_to_color(palette.fg);
    let cursor_rgb = palette.cursor;
    let mut colors = overlay.colors;
    colors.default_bg = palette.bg;
    let mut out = Vec::with_capacity(count);

    for row in engine.render_rows(start_line, count) {
        let grid_line = row.grid_line();
        let row_matches = matches_for_line(overlay.search_matches, grid_line);
        let row_overlay = RowOverlayKey::for_line(grid_line, row.cols(), overlay, row_matches);
        out.push(Rc::new(build_single_row(
            row.cols(),
            row.wraps(),
            row.has_wrap_spacer(),
            row.cells(),
            metrics,
            scale,
            base_style,
            default_fg,
            cursor_rgb,
            colors,
            &row_overlay,
        )));
    }
    out
}

/// Build `Vec<Rc<GridRow>>` from a slice of `RenderRow`s with exact pixel-fitted geometry.
#[cfg_attr(not(test), allow(dead_code))]
pub fn build_grid_rows(
    rows: &[RenderRow],
    metrics: CellMetrics,
    scale: f32,
    overlay: &GridOverlay<'_>,
) -> Vec<Rc<GridRow>> {
    let base_style = overlay.base_style;
    let default_fg = rgb_to_color(term_core::terminal::ColorPalette::default().fg);
    let mut out = Vec::with_capacity(rows.len());

    for row in rows {
        let row_matches = matches_for_line(overlay.search_matches, row.grid_line);
        let row_overlay =
            RowOverlayKey::for_line(row.grid_line, row.cells.len(), overlay, row_matches);
        let cells = row.cells.iter().map(|cell| CellView {
            ch: cell.ch,
            zerowidth: cell.zerowidth.as_slice(),
            fg: cell.fg,
            bg: cell.bg,
            bold: cell.bold,
            italic: cell.italic,
            dim: cell.dim,
            hidden: cell.hidden,
            strikeout: cell.strikeout,
            underline: cell.underline,
            wide: cell.wide,
            wide_spacer: cell.wide_spacer,
            leading_wide_spacer: cell.leading_wide_spacer,
            hyperlink: cell.hyperlink.as_deref().map(CellLink::Borrowed),
        });
        out.push(Rc::new(build_single_row(
            row.cells.len(),
            row.wraps,
            row.has_wrap_spacer,
            cells,
            metrics,
            scale,
            base_style,
            default_fg,
            DEFAULT_CURSOR_RGB,
            overlay.colors,
            &row_overlay,
        )));
    }
    out
}

/// Search results are non-overlapping and ordered, so both start and end lines are monotonic.
fn matches_for_line(matches: &[SearchMatch], line: i32) -> &[SearchMatch] {
    let lo = matches.partition_point(|m| m.end.line < line);
    let hi = matches.partition_point(|m| m.start.line <= line);
    if lo < hi { &matches[lo..hi] } else { &[] }
}

fn line_col_bounds(
    grid_line: i32,
    cols: usize,
    start_line: i32,
    start_col: usize,
    end_line: i32,
    end_col: usize,
) -> Option<(usize, usize)> {
    if cols == 0 || grid_line < start_line || grid_line > end_line {
        return None;
    }
    let last_col = cols - 1;
    let c0 = if grid_line == start_line { start_col } else { 0 };
    let c1 = if grid_line == end_line { end_col.min(last_col) } else { last_col };
    (c0 <= c1).then_some((c0, c1))
}

#[derive(Clone, Copy)]
struct PendingSpan {
    start: usize,
    end: usize,
    fg: Color,
    bold: bool,
    italic: bool,
}

impl PendingSpan {
    fn flush(self, out: &mut Vec<Span>) {
        let mut sp = Span::new(self.start, self.end).color(self.fg);
        if self.bold {
            sp = sp.bold();
        }
        if self.italic {
            sp = sp.italic();
        }
        out.push(sp);
    }
}

#[allow(clippy::too_many_arguments)]
fn build_single_row<'a>(
    cols: usize,
    wraps: bool,
    has_wrap_spacer: bool,
    cells: impl Iterator<Item = CellView<'a>>,
    metrics: CellMetrics,
    scale: f32,
    base_style: TextStyle,
    default_fg: Color,
    cursor_rgb: RgbColor,
    colors: GridColors,
    row_overlay: &RowOverlayKey,
) -> GridRow {
    let mut line_text = String::with_capacity(cols + 16);
    let mut reading_text: Option<String> = None;
    let mut spans: Vec<Span> = Vec::new();
    let mut decorations: Vec<TextDecoration> = Vec::new();
    let mut links: Vec<Link> = Vec::new();
    let mut fills: Vec<(u16, u16, Color)> = Vec::new();
    let mut pinned: Vec<(u16, u16, String, TextStyle, Color)> = Vec::new();
    let mut shape = Shape::new();
    let mut has_shape = false;

    let default_bg_rgb = colors.default_bg;
    let default_bg_color = rgb_to_color(default_bg_rgb);
    let sel_bg_color = rgb_to_color(colors.selection_bg);
    let match_bg_color = rgb_to_color(colors.search_match_bg);
    let active_bg_color = rgb_to_color(colors.search_active_bg);
    let active_fg_color = search_active_fg_for(colors.search_active_bg);

    let cursor_col = row_overlay.cursor.map(|(ccol, _, _)| usize::from(ccol));
    let row_sel = row_overlay.selection;
    let row_active_match = row_overlay.active_match;
    let search_ranges = row_overlay.search_ranges_slice();
    let mut match_cursor = 0usize;

    let mut cur_fill: Option<(u16, Color)> = None;
    let mut cur_span: Option<PendingSpan> = None;
    let mut active_link: Option<(usize, CellLink<'a>)> = None;
    let mut cursor_bg: Option<RgbColor> = None;

    for (col_idx, cell) in cells.enumerate() {
        let is_selected = row_sel.is_some_and(|(c0, c1)| col_idx >= c0 && col_idx <= c1);
        let is_active_match =
            row_active_match.is_some_and(|(c0, c1)| col_idx >= c0 && col_idx <= c1);
        while match_cursor < search_ranges.len() && search_ranges[match_cursor].1 < col_idx {
            match_cursor += 1;
        }
        let is_search_match = !is_active_match
            && search_ranges
                .get(match_cursor)
                .is_some_and(|&(c0, c1)| col_idx >= c0 && col_idx <= c1);

        let mut fg = rgb_to_color(cell.fg);
        let (bg, bg_rgb) = if is_active_match {
            fg = active_fg_color;
            (Some(active_bg_color), colors.search_active_bg)
        } else if is_selected {
            (Some(sel_bg_color), colors.selection_bg)
        } else if is_search_match {
            (Some(match_bg_color), colors.search_match_bg)
        } else if cell.bg != default_bg_rgb {
            (Some(rgb_to_color(cell.bg)), cell.bg)
        } else {
            (None, default_bg_rgb)
        };

        if cursor_col == Some(col_idx) {
            cursor_bg = Some(bg_rgb);
        }

        match (cur_fill, bg) {
            (Some((start, c)), Some(new_c)) if colors_eq(c, new_c) => {
                cur_fill = Some((start, c));
            }
            (Some((start, c)), Some(new_c)) => {
                fills.push((start, col_idx as u16, c));
                cur_fill = Some((col_idx as u16, new_c));
            }
            (Some((start, c)), None) => {
                fills.push((start, col_idx as u16, c));
                cur_fill = None;
            }
            (None, Some(new_c)) => {
                cur_fill = Some((col_idx as u16, new_c));
            }
            (None, None) => {}
        }

        let byte_start = line_text.len();
        if cell.hyperlink.as_ref().map(CellLink::uri) != active_link.as_ref().map(|(_, u)| u.uri())
        {
            if let Some((lstart, link)) = active_link.take()
                && byte_start > lstart
            {
                links.push(Link::new(lstart..byte_start, link.uri().to_owned()));
            }
            if let Some(link) = cell.hyperlink {
                active_link = Some((byte_start, link));
            }
        }

        if cell.wide_spacer || cell.leading_wide_spacer {
            line_text.push(' ');
            continue;
        }

        if draw_cell_vector_glyph(
            &mut shape,
            cell.ch,
            col_idx as u16,
            metrics,
            scale,
            fg,
            bg.unwrap_or(default_bg_color),
        ) {
            has_shape = true;
            reading_text
                .get_or_insert_with(|| line_text.clone())
                .push(cell.ch);
            line_text.push(' ');
            continue;
        }

        if cell.wide || !cell.zerowidth.is_empty() {
            let mut content = String::with_capacity(8);
            content.push(cell.ch);
            for &zw in cell.zerowidth {
                content.push(zw);
            }
            let width = if cell.wide { 2 } else { 1 };
            let mut st = base_style;
            if cell.bold {
                st.weight = 700.0;
            }
            if cell.italic {
                st = st.italic();
            }
            reading_text
                .get_or_insert_with(|| line_text.clone())
                .push_str(&content);
            pinned.push((col_idx as u16, width, content, st, fg));
            line_text.push(' ');
            let byte_end = line_text.len();
            push_cell_decorations(
                &mut decorations,
                cell.underline,
                cell.strikeout,
                byte_start..byte_end,
                fg,
            );
            continue;
        }

        let ch = if cell.ch == '\0' { ' ' } else { cell.ch };
        line_text.push(ch);
        if let Some(rt) = &mut reading_text {
            rt.push(ch);
        }
        let byte_end = line_text.len();

        let non_default_style = !colors_eq(fg, default_fg) || cell.bold || cell.italic;
        if ch != ' ' && non_default_style {
            match &mut cur_span {
                Some(pending)
                    if pending.end == byte_start
                        && colors_eq(pending.fg, fg)
                        && pending.bold == cell.bold
                        && pending.italic == cell.italic =>
                {
                    pending.end = byte_end;
                }
                Some(pending) => {
                    pending.flush(&mut spans);
                    *pending = PendingSpan {
                        start: byte_start,
                        end: byte_end,
                        fg,
                        bold: cell.bold,
                        italic: cell.italic,
                    };
                }
                None => {
                    cur_span = Some(PendingSpan {
                        start: byte_start,
                        end: byte_end,
                        fg,
                        bold: cell.bold,
                        italic: cell.italic,
                    });
                }
            }
        } else if let Some(pending) = cur_span.take() {
            pending.flush(&mut spans);
        }

        push_cell_decorations(
            &mut decorations,
            cell.underline,
            cell.strikeout,
            byte_start..byte_end,
            fg,
        );
    }

    if let Some(pending) = cur_span.take() {
        pending.flush(&mut spans);
    }
    if let Some((start, c)) = cur_fill {
        fills.push((start, cols as u16, c));
    }
    if let Some((lstart, link)) = active_link.take() {
        let end = line_text.len();
        if end > lstart {
            links.push(Link::new(lstart..end, link.uri().to_owned()));
        }
    }

    if let Some((ccol, cshape, focused)) = row_overlay.cursor {
        let effective_shape =
            if !focused { TermCursorShape::HollowBlock } else { cshape };
        let mut border_color =
            cursor_xor_color_for(cursor_rgb, cursor_bg.unwrap_or(default_bg_rgb));
        if !focused {
            border_color.a = 0.45;
        }
        if draw_cursor_shape(
            &mut shape,
            ccol,
            metrics,
            scale,
            effective_shape,
            border_color,
        ) {
            has_shape = true;
        }
    }

    let mut grid_row = GridRow::new(line_text, spans, base_style)
        .color(default_fg)
        .wraps(wraps)
        .byte_order(true);

    if has_wrap_spacer {
        grid_row = grid_row.wrap_spacer();
    }
    if let Some(rt) = reading_text {
        grid_row = grid_row.reading_line(rt);
    }
    for (start, end, c) in fills {
        grid_row = grid_row.fill(start, end, c);
    }
    for (col, width, content, style, color) in pinned {
        grid_row = grid_row.cell(col, width, content, style, color);
    }
    if !decorations.is_empty() {
        grid_row = grid_row.text_decorations(decorations);
    }
    for link in links {
        grid_row = grid_row.link(link);
    }
    if has_shape {
        grid_row = grid_row.shape(shape);
    }
    grid_row
}

fn push_cell_decorations(
    out: &mut Vec<TextDecoration>,
    underline: UnderlineStyle,
    strikeout: bool,
    range: std::ops::Range<usize>,
    fg: Color,
) {
    match underline {
        UnderlineStyle::None => {}
        UnderlineStyle::Single => out.push(TextDecoration::underline(range.clone()).color(fg)),
        UnderlineStyle::Double => {
            out.push(TextDecoration::underline(range.clone()).double().color(fg));
        }
        UnderlineStyle::Curly => {
            out.push(TextDecoration::underline(range.clone()).wavy().color(fg));
        }
        UnderlineStyle::Dotted => {
            out.push(TextDecoration::underline(range.clone()).dotted().color(fg));
        }
        UnderlineStyle::Dashed => {
            out.push(TextDecoration::underline(range.clone()).dashed().color(fg));
        }
    }
    if strikeout {
        out.push(TextDecoration::strikethrough(range).color(fg));
    }
}

#[inline]
fn colors_eq(a: Color, b: Color) -> bool {
    a.r.to_bits() == b.r.to_bits()
        && a.g.to_bits() == b.g.to_bits()
        && a.b.to_bits() == b.b.to_bits()
        && a.a.to_bits() == b.a.to_bits()
}

#[cfg(test)]
mod tests;
