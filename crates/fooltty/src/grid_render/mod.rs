//! Translates `term_core::terminal::RenderRow` slices into pixel-snapped `rune::GridRow`s
//! with coalesced background fills, selection & search match highlights, wide/combining pinned
//! cells, and cell-fitted vector glyphs delegated to `vector_glyphs`.

mod vector_glyphs;

use std::rc::Rc;

use rune::{Color, GridRow, Link, Shape, Span, TextDecoration, TextStyle};
use term_core::terminal::{
    GridPos, RenderCell, RenderRow, RgbColor, SearchMatch, TermCursorShape, TextSelection,
    UnderlineStyle,
};

use crate::fonts::{CellMetrics, terminal_text_style};
use vector_glyphs::{draw_cell_vector_glyph, draw_cursor_shape};

pub const BG_BLACK: Color = Color { r: 0.0, g: 0.0, b: 0.0, a: 1.0 };

const SELECTION_BG_RGB: RgbColor = RgbColor::new(38, 79, 138);
const SEARCH_MATCH_BG_RGB: RgbColor = RgbColor::new(120, 92, 22);
const SEARCH_ACTIVE_BG_RGB: RgbColor = RgbColor::new(230, 148, 24);

#[inline]
pub fn selection_bg() -> Color {
    rgb_to_color(SELECTION_BG_RGB)
}

#[inline]
pub fn search_match_bg() -> Color {
    rgb_to_color(SEARCH_MATCH_BG_RGB)
}

#[inline]
pub fn search_active_bg() -> Color {
    rgb_to_color(SEARCH_ACTIVE_BG_RGB)
}

#[inline]
pub fn search_active_fg() -> Color {
    BG_BLACK
}

#[cfg(test)]
#[inline]
pub fn cursor_color() -> Color {
    rgb_to_color(term_core::terminal::ColorPalette::default().cursor)
}

/// Cursor outline colour XORed with the cell background so the border stays visible
/// regardless of the underlying background colour while leaving the interior untouched.
#[inline]
pub fn cursor_xor_color(bg: RgbColor) -> Color {
    let cursor = term_core::terminal::ColorPalette::default().cursor;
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

/// Overlay state for rendering selection, search highlights, and cursor outlines.
pub struct GridOverlay<'a> {
    pub selection: Option<TextSelection>,
    pub search_matches: &'a [SearchMatch],
    pub active_match: Option<usize>,
    /// Optional cursor inside this slice: `(grid_line, col, shape, visible)`.
    pub cursor: Option<(i32, u16, TermCursorShape, bool)>,
    pub focused: bool,
}

impl<'a> Default for GridOverlay<'a> {
    fn default() -> Self {
        Self {
            selection: None,
            search_matches: &[],
            active_match: None,
            cursor: None,
            focused: true,
        }
    }
}

/// Build `Vec<Rc<GridRow>>` from a slice of `RenderRow`s with exact pixel-fitted geometry.
pub fn build_grid_rows(
    rows: &[RenderRow],
    metrics: CellMetrics,
    scale: f32,
    overlay: &GridOverlay<'_>,
) -> Vec<Rc<GridRow>> {
    let base_style = terminal_text_style();
    let default_fg = rgb_to_color(term_core::terminal::ColorPalette::default().fg);
    let mut out = Vec::with_capacity(rows.len());

    for row in rows {
        let row_matches = matches_for_line(overlay.search_matches, row.grid_line);
        out.push(Rc::new(build_single_row(
            row,
            metrics,
            scale,
            base_style,
            default_fg,
            overlay,
            row_matches,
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

fn build_single_row(
    row: &RenderRow,
    metrics: CellMetrics,
    scale: f32,
    base_style: TextStyle,
    default_fg: Color,
    overlay: &GridOverlay<'_>,
    row_matches: &[SearchMatch],
) -> GridRow {
    let cols = row.cells.len();
    let mut line_text = String::with_capacity(cols + 16);
    let mut reading_text: Option<String> = None;
    let mut spans: Vec<Span> = Vec::new();
    let mut decorations: Vec<TextDecoration> = Vec::new();
    let mut links: Vec<Link> = Vec::new();
    let mut fills: Vec<(u16, u16, Color)> = Vec::new();
    let mut pinned: Vec<(u16, u16, String, TextStyle, Color)> = Vec::new();
    let mut shape = Shape::new();
    let mut has_shape = false;

    let active_match_span = overlay
        .active_match
        .and_then(|idx| overlay.search_matches.get(idx))
        .copied();
    let matched_cols = if row_matches.is_empty() || cols == 0 {
        None
    } else {
        let mut matched = vec![false; cols];
        let last_col = cols - 1;
        for m in row_matches {
            let start = if row.grid_line == m.start.line { m.start.col } else { 0 };
            let end = if row.grid_line == m.end.line { m.end.col } else { last_col };
            if start <= end && start < cols {
                matched[start..=end.min(last_col)].fill(true);
            }
        }
        Some(matched)
    };

    let mut cur_fill: Option<(u16, Color)> = None;
    let mut active_link: Option<(usize, String)> = None;
    let mut cursor_bg: Option<RgbColor> = None;

    for (col_idx, cell) in row.cells.iter().enumerate() {
        let pos = GridPos::new(row.grid_line, col_idx);

        let is_selected = overlay.selection.is_some_and(|s| s.contains(pos));
        let is_active_match = active_match_span.is_some_and(|m| m.contains(pos));
        let is_search_match =
            !is_active_match && matched_cols.as_ref().is_some_and(|matched| matched[col_idx]);

        let mut fg = rgb_to_color(cell.fg);
        let (bg, bg_rgb) = if is_active_match {
            fg = search_active_fg();
            (Some(search_active_bg()), SEARCH_ACTIVE_BG_RGB)
        } else if is_selected {
            (Some(selection_bg()), SELECTION_BG_RGB)
        } else if is_search_match {
            (Some(search_match_bg()), SEARCH_MATCH_BG_RGB)
        } else if cell.bg != RgbColor::BLACK {
            (Some(rgb_to_color(cell.bg)), cell.bg)
        } else {
            (None, RgbColor::BLACK)
        };

        if overlay.cursor.is_some_and(|(cline, ccol, _, _)| {
            cline == row.grid_line && usize::from(ccol) == col_idx
        }) {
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
        if cell.hyperlink.as_deref() != active_link.as_ref().map(|(_, u)| u.as_str()) {
            if let Some((lstart, uri)) = active_link.take()
                && byte_start > lstart {
                    links.push(Link::new(lstart..byte_start, uri));
                }
            if let Some(uri) = &cell.hyperlink {
                active_link = Some((byte_start, uri.clone()));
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
            bg.unwrap_or(BG_BLACK),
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
            for &zw in &cell.zerowidth {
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
            push_cell_decorations(&mut decorations, cell, byte_start..byte_end, fg);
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
            let mut sp = Span::new(byte_start, byte_end).color(fg);
            if cell.bold {
                sp = sp.bold();
            }
            if cell.italic {
                sp = sp.italic();
            }
            spans.push(sp);
        }

        push_cell_decorations(&mut decorations, cell, byte_start..byte_end, fg);
    }

    if let Some((start, c)) = cur_fill {
        fills.push((start, cols as u16, c));
    }
    if let Some((lstart, uri)) = active_link.take() {
        let end = line_text.len();
        if end > lstart {
            links.push(Link::new(lstart..end, uri));
        }
    }

    if let Some((cline, ccol, cshape, visible)) = overlay.cursor
        && visible && cline == row.grid_line && usize::from(ccol) < cols {
            let effective_shape =
                if !overlay.focused { TermCursorShape::HollowBlock } else { cshape };
            let mut border_color = cursor_xor_color(cursor_bg.unwrap_or(RgbColor::BLACK));
            if !overlay.focused {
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
        .wraps(row.wraps)
        .byte_order(true);

    if row.has_wrap_spacer {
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
    cell: &RenderCell,
    range: std::ops::Range<usize>,
    fg: Color,
) {
    match cell.underline {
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
    if cell.strikeout {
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
mod tests {
    use super::*;
    use crate::fonts::{BUNDLED_FONTS, TERMINAL_FONT_FAMILY};
    use rune::render::cpu_boot::{CpuPainter, Scene, Target};
    use rune::text::TextSystem;
    use rune::{Cx, El, Env, Runtime, col, grid};
    use term_core::terminal::TerminalEngine;

    struct RenderTestState {
        engine: TerminalEngine,
    }

    fn test_view(s: &RenderTestState, cx: &mut Cx<RenderTestState>) -> El {
        let scale = cx.env().scale;
        let m = CellMetrics::measure(scale);
        let snap = s.engine.snapshot_rows(0, usize::from(s.engine.rows()));
        let rows = build_grid_rows(&snap, m, scale, &GridOverlay::default());
        col().w_full().h_full().fill(BG_BLACK).child(
            grid(s.engine.cols(), m.cell_w, m.cell_h, rows).key("grid"),
        )
    }

    #[test]
    fn matches_for_line_indexes_multiline_and_single_line_matches() {
        let m = |sl, sc, el, ec| SearchMatch {
            start: GridPos::new(sl, sc),
            end: GridPos::new(el, ec),
        };
        let matches = vec![
            m(-2, 1, -1, 3),
            m(0, 0, 0, 4),
            m(2, 1, 4, 2),
            m(5, 0, 5, 0),
        ];
        assert!(matches_for_line(&matches, -3).is_empty());
        assert_eq!(matches_for_line(&matches, -2), &matches[0..1]);
        assert_eq!(matches_for_line(&matches, -1), &matches[0..1]);
        assert_eq!(matches_for_line(&matches, 0), &matches[1..2]);
        assert_eq!(matches_for_line(&matches, 2), &matches[2..3]);
        assert_eq!(matches_for_line(&matches, 3), &matches[2..3]);
        assert_eq!(matches_for_line(&matches, 4), &matches[2..3]);
        assert_eq!(matches_for_line(&matches, 5), &matches[3..4]);
        assert!(matches_for_line(&matches, 6).is_empty());
    }

    #[test]
    fn seamless_solid_backgrounds_blocks_box_drawing_shades_and_powerline_across_scales() {
        for scale in [1.0_f32, 1.25_f32, 1.5_f32, 1.75_f32, 2.0_f32] {
            let mut engine = TerminalEngine::new(16, 6);
            engine.feed(
                concat!(
                    "\x1b[48;2;220;40;40m        \x1b[0m\r\n",
                    "\x1b[48;2;220;40;40m        \x1b[0m\r\n",
                    "\x1b[38;2;40;220;80m████▀▄▌▐\x1b[0m\r\n",
                    "\x1b[38;2;200;200;255m┌─┬─┐\x1b[0m\r\n",
                    "\x1b[38;2;200;200;255m├─┼─┤\x1b[0m\r\n",
                    "\x1b[38;2;255;200;40m░▒▓\u{E0B0}\x1b[0m",
                )
                .as_bytes(),
            );

            let ts = TextSystem::new(BUNDLED_FONTS, (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY));
            let m = CellMetrics::measure(scale);
            let w_pt = 16.0 * m.cell_w;
            let h_pt = 6.0 * m.cell_h;
            let px_w = (w_pt * scale).round() as u32;
            let px_h = (h_pt * scale).round() as u32;
            let col_x = |c: u32| ((c as f32 * m.cell_w) * scale).round() as u32;
            let row_y = |r: u32| ((r as f32 * m.cell_h) * scale).round() as u32;

            let mut rt = Runtime::with_text(
                RenderTestState { engine },
                test_view,
                (w_pt, h_pt),
                Env::new(true, scale),
                ts,
            );
            rt.frame(0.0);

            let mut buf = vec![0u8; (px_w * px_h * 4) as usize];
            let scene =
                Scene::new(&rt.instances, &rt.text.atlas, &rt.images, (px_w, px_h), [0.0; 4]);
            CpuPainter::new(1).paint(&scene, &mut Target::new(&mut buf, px_w, px_h)).unwrap();

            let rgba = |x: u32, y: u32| {
                let o = ((y * px_w + x) * 4) as usize;
                [buf[o + 2], buf[o + 1], buf[o], buf[o + 3]]
            };

            for y in 0..row_y(2) {
                for x in 0..col_x(8) {
                    let p = rgba(x, y);
                    assert!(
                        p[0] > 200 && p[1] < 60 && p[2] < 60,
                        "hairline seam in solid background at scale={scale} ({x},{y}): {p:?}"
                    );
                }
            }

            for y in row_y(2)..row_y(3) {
                for x in 0..col_x(4) {
                    let p = rgba(x, y);
                    assert!(
                        p[1] > 200 && p[0] < 60,
                        "hairline seam in full blocks at scale={scale} ({x},{y}): {p:?}"
                    );
                }
            }

            let row3_mid_y = (row_y(3) + row_y(4)) / 2;
            let mut h_lit_across_boundary = false;
            for dy in 0..=2 {
                let y = row3_mid_y.saturating_sub(1) + dy;
                if rgba(col_x(1), y)[2] > 180 && rgba(col_x(1) - 1, y)[2] > 180 {
                    h_lit_across_boundary = true;
                }
            }
            assert!(
                h_lit_across_boundary,
                "box-drawing horizontal junction gap between col 0 and col 1 at scale={scale}"
            );

            let col0_mid_x = col_x(1) / 2;
            let mut v_lit_across_boundary = false;
            for dx in 0..=2 {
                let x = col0_mid_x.saturating_sub(1) + dx;
                if rgba(x, row_y(4) - 1)[2] > 180 && rgba(x, row_y(4))[2] > 180 {
                    v_lit_across_boundary = true;
                }
            }
            assert!(
                v_lit_across_boundary,
                "box-drawing vertical junction gap between row 3 and row 4 at scale={scale}"
            );

            let row5_mid_y = (row_y(5) + row_y(6)) / 2;
            let s0 = rgba(col_x(1) / 2, row5_mid_y)[0];
            let s1 = rgba((col_x(1) + col_x(2)) / 2, row5_mid_y)[0];
            let s2 = rgba((col_x(2) + col_x(3)) / 2, row5_mid_y)[0];
            assert!(
                s0 > 20 && s0 < s1 && s1 < s2,
                "shades must increase smoothly at scale={scale}: {s0} < {s1} < {s2}"
            );

            let pl_left = rgba(col_x(3) + 1, row5_mid_y);
            let pl_tr = rgba(col_x(4) - 1, row_y(5) + 1);
            assert!(pl_left[0] > 180, "Powerline arrow body not lit at scale={scale}: {pl_left:?}");
            assert!(
                pl_tr[0] < 30,
                "Powerline arrow corner should be background at scale={scale}: {pl_tr:?}"
            );
        }
    }

    #[test]
    fn long_line_text_cursor_and_powerline_stay_aligned_across_scales() {
        for scale in [1.0_f32, 1.25_f32, 1.5_f32, 1.7_f32, 1.75_f32, 2.0_f32] {
            let ts = TextSystem::new(BUNDLED_FONTS, (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY));
            let m = CellMetrics::measure(scale);
            let mut engine = TerminalEngine::new(120, 3);
            let line = format!("\x1b[1m{}\x1b[0m{}\x1b[3m{}\x1b[0mM\u{E0B0}", "M".repeat(40), " ".repeat(14), "M".repeat(40));
            engine.feed(line.as_bytes());
            let mut rt = Runtime::with_text(
                RenderTestState { engine },
                |s: &RenderTestState, cx: &mut Cx<RenderTestState>| {
                    let scale = cx.env().scale;
                    let m = CellMetrics::measure(scale);
                    let snap = s.engine.snapshot_rows(0, usize::from(s.engine.rows()));
                    let overlay = GridOverlay {
                        cursor: Some((0, 96, TermCursorShape::Beam, true)),
                        focused: true,
                        ..GridOverlay::default()
                    };
                    let rows = build_grid_rows(&snap, m, scale, &overlay);
                    col().w_full().h_full().fill(BG_BLACK).child(
                        grid(s.engine.cols(), m.cell_w, m.cell_h, rows)
                            .key("grid")
                            .grid_caret(96, 0)
                            .grid_caret_color(cursor_color()),
                    )
                },
                (120.0 * m.cell_w, 3.0 * m.cell_h),
                Env::new(true, scale),
                ts,
            );
            rt.frame(0.0);

            let measured_adv =
                rune::text::measure(&"M".repeat(100), &[], terminal_text_style(), None).0 / 100.0;
            assert!(
                (m.cell_w - measured_adv).abs() < 0.005,
                "cell_w={} drifted from measured font advance {} at scale={scale}",
                m.cell_w,
                measured_adv
            );

            let glyphs: Vec<_> = rt.instances.iter().filter(|i| i.params[1] == 2.0).collect();
            let first_x = glyphs[0].rect[0];
            let col94_x = glyphs.last().unwrap().rect[0] - first_x;
            let expected_col94 = 94.0 * m.cell_w * scale;
            assert!(
                (col94_x - expected_col94).abs() < 1.5,
                "col 94 glyph drifted at scale={scale}: actual={col94_x:.2}px expected={expected_col94:.2}px"
            );

            // Solid block caret at col 96 sits right at snapped col 96 * cell_w * scale.
            let caret = rt
                .instances
                .iter()
                .find(|i| i.params[1] == 0.0 && i.rect[2] > 4.0 && i.rect[2] < 30.0 && i.rect[0] > 500.0)
                .expect("block caret instance at col 96");
            let expected_caret_x = (96.0 * m.cell_w * scale).round();
            assert!(
                (caret.rect[0] - expected_caret_x).abs() <= 1.0,
                "caret x drifted at scale={scale}: actual={:.2} expected={expected_caret_x:.2}",
                caret.rect[0]
            );
        }
    }
}
