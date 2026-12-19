//! Translates `term_core::terminal::RenderRow` slices into pixel-snapped `rune::GridRow`s
//! with coalesced background fills, selection & search match highlights, wide/combining pinned
//! cells, and cell-fitted vector rendering for block elements, shades, box-drawing characters,
//! and Powerline separators so adjacent cells meet with zero hairline seams at 1x, 1.5x, and 2x.

use std::rc::Rc;

use rune::{Color, GridRow, Link, Shape, Span, TextDecoration, TextStyle};
use term_core::terminal::{
    GridPos, RenderCell, RenderRow, RgbColor, SearchMatch, TermCursorShape, TextSelection,
    UnderlineStyle,
};

use crate::fonts::{CellMetrics, terminal_text_style};

pub const BG_BLACK: Color = Color { r: 0.0, g: 0.0, b: 0.0, a: 1.0 };

#[inline]
pub fn selection_bg() -> Color {
    Color::srgb_u8(38, 79, 138)
}

#[inline]
pub fn search_match_bg() -> Color {
    Color::srgb_u8(120, 92, 22)
}

#[inline]
pub fn search_active_bg() -> Color {
    Color::srgb_u8(230, 148, 24)
}

#[inline]
pub fn search_active_fg() -> Color {
    BG_BLACK
}

#[inline]
pub fn cursor_color() -> Color {
    Color::srgb_u8(232, 234, 237)
}

#[inline]
pub fn rgb_to_color(c: RgbColor) -> Color {
    Color::srgb_u8(c.r, c.g, c.b)
}

/// Overlay state for rendering selection, search highlights, and non-block cursor shapes.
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
    let default_fg = Color::srgb_u8(232, 234, 237);
    let mut out = Vec::with_capacity(rows.len());

    for row in rows {
        out.push(Rc::new(build_single_row(row, metrics, scale, base_style, default_fg, overlay)));
    }
    out
}

fn build_single_row(
    row: &RenderRow,
    metrics: CellMetrics,
    scale: f32,
    base_style: TextStyle,
    default_fg: Color,
    overlay: &GridOverlay<'_>,
) -> GridRow {
    let cols = row.cells.len();
    let mut line_text = String::with_capacity(cols + 16);
    let mut reading_text = String::with_capacity(cols + 16);
    let mut needs_reading_override = false;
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

    // Filter search matches that touch this grid line once per row.
    let row_matches: Vec<SearchMatch> = overlay
        .search_matches
        .iter()
        .copied()
        .filter(|m| row.grid_line >= m.start.line && row.grid_line <= m.end.line)
        .collect();

    let mut cur_fill: Option<(u16, Color)> = None;
    let mut active_link: Option<(usize, String)> = None;

    for (col_idx, cell) in row.cells.iter().enumerate() {
        let pos = GridPos::new(row.grid_line, col_idx);

        // Determine effective background & foreground (applying selection / search highlights).
        let is_selected = overlay.selection.is_some_and(|s| s.contains(pos));
        let is_active_match = active_match_span.is_some_and(|m| m.contains(pos));
        let is_search_match = !is_active_match && row_matches.iter().any(|m| m.contains(pos));

        let mut fg = rgb_to_color(cell.fg);
        let bg = if is_active_match {
            fg = search_active_fg();
            Some(search_active_bg())
        } else if is_selected {
            Some(selection_bg())
        } else if is_search_match {
            Some(search_match_bg())
        } else if cell.bg != RgbColor::BLACK {
            Some(rgb_to_color(cell.bg))
        } else {
            None
        };

        // Coalesce adjacent cells sharing the exact same background fill color.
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

        // Track OSC 8 links across UTF-8 byte ranges in `line_text`.
        let byte_start = line_text.len();
        if cell.hyperlink.as_deref() != active_link.as_ref().map(|(_, u)| u.as_str()) {
            if let Some((lstart, uri)) = active_link.take() {
                if byte_start > lstart {
                    links.push(Link::new(lstart..byte_start, uri));
                }
            }
            if let Some(uri) = &cell.hyperlink {
                active_link = Some((byte_start, uri.clone()));
            }
        }

        // Wide spacer columns: emit placeholder space in line_text.
        if cell.wide_spacer || cell.leading_wide_spacer {
            line_text.push(' ');
            reading_text.push(' ');
            continue;
        }

        // Cell-fitted vector geometry for block elements, shades, box-drawing, Powerline.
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
            needs_reading_override = true;
            line_text.push(' ');
            reading_text.push(cell.ch);
            continue;
        }

        // Wide characters or combining-mark clusters are pinned to their exact column.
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
            pinned.push((col_idx as u16, width, content, st, fg));
            line_text.push(' ');
            reading_text.push(' ');
            continue;
        }

        // Standard narrow cell goes directly into the shaped line.
        let ch = if cell.ch == '\0' { ' ' } else { cell.ch };
        line_text.push(ch);
        reading_text.push(ch);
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

    // Draw non-block cursors (Beam, Underline, HollowBlock) or unfocused hollow block via Shape.
    if let Some((cline, ccol, cshape, visible)) = overlay.cursor {
        if visible && cline == row.grid_line && usize::from(ccol) < cols {
            let effective_shape = if !overlay.focused {
                TermCursorShape::HollowBlock
            } else {
                cshape
            };
            if draw_cursor_shape(&mut shape, ccol, metrics, scale, effective_shape, cursor_color()) {
                has_shape = true;
            }
        }
    }

    let mut grid_row = GridRow::new(line_text, spans, base_style)
        .color(default_fg)
        .wraps(row.wraps)
        .byte_order(true);

    if row.has_wrap_spacer {
        grid_row = grid_row.wrap_spacer();
    }
    if needs_reading_override {
        grid_row = grid_row.reading_line(reading_text);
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

/// Snap a point coordinate to the exact device pixel grid at `scale`.
#[inline]
fn snap(v: f32, scale: f32) -> f32 {
    (v * scale).round() / scale
}

/// Draw non-solid cursor shapes cleanly on the cell boundary. Returns true if drawn via shape.
fn draw_cursor_shape(
    shape: &mut Shape,
    col: u16,
    m: CellMetrics,
    scale: f32,
    cursor_shape: TermCursorShape,
    color: Color,
) -> bool {
    let x0 = f32::from(col) * m.cell_w;
    let w = m.cell_w;
    let h = m.cell_h;
    let stroke = (1.0_f32.max((1.0 * scale).round())) / scale;
    let beam_w = (2.0_f32 * scale).round().max(1.0) / scale;
    match cursor_shape {
        TermCursorShape::Beam => {
            *shape = std::mem::take(shape).rect([x0, 0.0, beam_w, h], color);
            true
        }
        TermCursorShape::Underline => {
            *shape = std::mem::take(shape).rect([x0, h - beam_w, w, beam_w], color);
            true
        }
        TermCursorShape::HollowBlock => {
            let s = std::mem::take(shape)
                .rect([x0, 0.0, w, stroke], color)
                .rect([x0, h - stroke, w, stroke], color)
                .rect([x0, 0.0, stroke, h], color)
                .rect([x0 + w - stroke, 0.0, stroke, h], color);
            *shape = s;
            true
        }
        TermCursorShape::Block | TermCursorShape::Hidden => false,
    }
}

/// Draw cell-fitted vector geometry for block elements (`U+2580..=U+259F`),
/// box-drawing characters (`U+2500..=U+257F`), and Powerline separators (`U+E0B0..=U+E0B3`).
/// Returns `true` if the character was rendered as a crisp cell-fitted vector shape.
fn draw_cell_vector_glyph(
    shape: &mut Shape,
    ch: char,
    col: u16,
    m: CellMetrics,
    scale: f32,
    fg: Color,
    _bg: Color,
) -> bool {
    let x0 = f32::from(col) * m.cell_w;
    let cw = m.cell_w;
    let ch_h = m.cell_h;
    let x1 = x0 + cw;
    let y0 = 0.0_f32;
    let y1 = ch_h;

    let add_rect = |s: &mut Shape, rx0: f32, ry0: f32, rx1: f32, ry1: f32, color: Color| {
        if rx1 > rx0 && ry1 > ry0 {
            let cur = std::mem::take(s);
            *s = cur.rect([rx0, ry0, rx1 - rx0, ry1 - ry0], color);
        }
    };

    // 1. Block & quadrant elements (U+2580..=U+259F)
    match ch {
        '\u{2580}' => {
            // ▀ Upper half block
            let ym = snap(ch_h * 0.5, scale);
            add_rect(shape, x0, y0, x1, ym, fg);
            return true;
        }
        '\u{2581}'..='\u{2587}' => {
            // ▁..▇ Lower 1/8 .. 7/8 blocks
            let eighths = (ch as u32 - 0x2580) as f32;
            let yt = snap(ch_h * (1.0 - eighths / 8.0), scale);
            add_rect(shape, x0, yt, x1, y1, fg);
            return true;
        }
        '\u{2588}' => {
            // █ Full block
            add_rect(shape, x0, y0, x1, y1, fg);
            return true;
        }
        '\u{2589}'..='\u{258F}' => {
            // ▉..▏ Left 7/8 .. 1/8 blocks
            let eighths = (0x2590 - ch as u32) as f32;
            let xr = snap(x0 + cw * (eighths / 8.0), scale);
            add_rect(shape, x0, y0, xr, y1, fg);
            return true;
        }
        '\u{2590}' => {
            // ▐ Right half block
            let xm = snap(x0 + cw * 0.5, scale);
            add_rect(shape, xm, y0, x1, y1, fg);
            return true;
        }
        '\u{2591}' | '\u{2592}' | '\u{2593}' => {
            // ░ ▒ ▓ Light / Medium / Dark shade — seamless full-cell translucent fill
            let alpha = match ch {
                '\u{2591}' => 0.25,
                '\u{2592}' => 0.50,
                _ => 0.75,
            };
            let shade = Color { r: fg.r, g: fg.g, b: fg.b, a: fg.a * alpha };
            add_rect(shape, x0, y0, x1, y1, shade);
            return true;
        }
        '\u{2594}' => {
            // ▔ Upper one eighth block
            let yb = snap(ch_h / 8.0, scale);
            add_rect(shape, x0, y0, x1, yb, fg);
            return true;
        }
        '\u{2595}' => {
            // ▕ Right one eighth block
            let xl = snap(x1 - cw / 8.0, scale);
            add_rect(shape, xl, y0, x1, y1, fg);
            return true;
        }
        '\u{2596}'..='\u{259F}' => {
            // Quadrant blocks ▖ ▗ ▘ ▙ ▚ ▛ ▜ ▝ ▞ ▟
            let xm = snap(x0 + cw * 0.5, scale);
            let ym = snap(ch_h * 0.5, scale);
            // Bitmask: TL=1, TR=2, BL=4, BR=8
            let mask: u8 = match ch {
                '\u{2596}' => 0b0100, // ▖
                '\u{2597}' => 0b1000, // ▗
                '\u{2598}' => 0b0001, // ▘
                '\u{2599}' => 0b1101, // ▙
                '\u{259A}' => 0b1001, // ▚
                '\u{259B}' => 0b0111, // ▛
                '\u{259C}' => 0b1011, // ▜
                '\u{259D}' => 0b0010, // ▝
                '\u{259E}' => 0b0110, // ▞
                '\u{259F}' => 0b1110, // ▟
                _ => 0,
            };
            if mask & 1 != 0 {
                add_rect(shape, x0, y0, xm, ym, fg);
            }
            if mask & 2 != 0 {
                add_rect(shape, xm, y0, x1, ym, fg);
            }
            if mask & 4 != 0 {
                add_rect(shape, x0, ym, xm, y1, fg);
            }
            if mask & 8 != 0 {
                add_rect(shape, xm, ym, x1, y1, fg);
            }
            return true;
        }
        _ => {}
    }

    // 2. Powerline triangle / chevron separators (U+E0B0..=U+E0B3)
    match ch {
        '\u{E0B0}' => {
            // Solid right-pointing Powerline arrow
            let cy = snap(ch_h * 0.5, scale);
            let cur = std::mem::take(shape);
            *shape = cur.fill_crisp(vec![[x0, y0], [x1, cy], [x0, y1]], fg);
            return true;
        }
        '\u{E0B2}' => {
            // Solid left-pointing Powerline arrow
            let cy = snap(ch_h * 0.5, scale);
            let cur = std::mem::take(shape);
            *shape = cur.fill_crisp(vec![[x1, y0], [x0, cy], [x1, y1]], fg);
            return true;
        }
        '\u{E0B1}' => {
            // Thin right-pointing Powerline chevron
            let cy = snap(ch_h * 0.5, scale);
            let stroke = (1.0 * scale).round().max(1.0) / scale;
            let cur = std::mem::take(shape);
            *shape = cur.stroke(vec![[x0, y0], [x1, cy], [x0, y1]], stroke, fg);
            return true;
        }
        '\u{E0B3}' => {
            // Thin left-pointing Powerline chevron
            let cy = snap(ch_h * 0.5, scale);
            let stroke = (1.0 * scale).round().max(1.0) / scale;
            let cur = std::mem::take(shape);
            *shape = cur.stroke(vec![[x1, y0], [x0, cy], [x1, y1]], stroke, fg);
            return true;
        }
        _ => {}
    }

    // 3. Box-drawing characters (U+2500..=U+257F)
    if let Some(arms) = box_drawing_arms(ch) {
        draw_box_arms(shape, x0, y0, cw, ch_h, scale, arms, fg);
        return true;
    }

    false
}

/// Stroke style for each of the four box-drawing arms (left, right, up, down).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Arm {
    None,
    Light,
    Heavy,
    Double,
}

#[derive(Clone, Copy)]
struct BoxArms {
    left: Arm,
    right: Arm,
    up: Arm,
    down: Arm,
}

impl BoxArms {
    const fn new(left: Arm, right: Arm, up: Arm, down: Arm) -> Self {
        Self { left, right, up, down }
    }
}

fn draw_box_arms(
    shape: &mut Shape,
    x0: f32,
    y0: f32,
    cw: f32,
    ch: f32,
    scale: f32,
    arms: BoxArms,
    color: Color,
) {
    let px = 1.0 / scale;
    let light_w = (1.0 * scale).round().max(1.0) * px;
    let heavy_w = (2.0 * scale).round().max(2.0) * px;
    let dbl_gap = light_w;

    // Pixel-snapped center band so every horizontal/vertical junction aligns identically.
    let cx = snap(x0 + cw * 0.5 - light_w * 0.5, scale);
    let cy = snap(y0 + ch * 0.5 - light_w * 0.5, scale);
    let x1 = x0 + cw;
    let y1 = y0 + ch;

    let mut rect = |rx0: f32, ry0: f32, rx1: f32, ry1: f32| {
        if rx1 > rx0 && ry1 > ry0 {
            let cur = std::mem::take(shape);
            *shape = cur.rect([rx0, ry0, rx1 - rx0, ry1 - ry0], color);
        }
    };

    // Determine center hub extent so corners & T-junctions have zero corner notches.
    let hub_l = match (arms.up, arms.down) {
        (Arm::Double, _) | (_, Arm::Double) => cx - dbl_gap,
        (Arm::Heavy, _) | (_, Arm::Heavy) => snap(x0 + cw * 0.5 - heavy_w * 0.5, scale),
        _ => cx,
    };
    let hub_r = match (arms.up, arms.down) {
        (Arm::Double, _) | (_, Arm::Double) => cx + light_w + dbl_gap,
        (Arm::Heavy, _) | (_, Arm::Heavy) => snap(x0 + cw * 0.5 - heavy_w * 0.5, scale) + heavy_w,
        _ => cx + light_w,
    };
    let hub_t = match (arms.left, arms.right) {
        (Arm::Double, _) | (_, Arm::Double) => cy - dbl_gap,
        (Arm::Heavy, _) | (_, Arm::Heavy) => snap(y0 + ch * 0.5 - heavy_w * 0.5, scale),
        _ => cy,
    };
    let hub_b = match (arms.left, arms.right) {
        (Arm::Double, _) | (_, Arm::Double) => cy + light_w + dbl_gap,
        (Arm::Heavy, _) | (_, Arm::Heavy) => snap(y0 + ch * 0.5 - heavy_w * 0.5, scale) + heavy_w,
        _ => cy + light_w,
    };

    // Left arm
    match arms.left {
        Arm::None => {}
        Arm::Light => rect(x0, cy, hub_r, cy + light_w),
        Arm::Heavy => {
            let yt = snap(y0 + ch * 0.5 - heavy_w * 0.5, scale);
            rect(x0, yt, hub_r, yt + heavy_w);
        }
        Arm::Double => {
            let end_top = if arms.up == Arm::Double { hub_l + light_w } else { hub_r };
            let end_bot = if arms.down == Arm::Double { hub_l + light_w } else { hub_r };
            rect(x0, cy - dbl_gap, end_top, cy - dbl_gap + light_w);
            rect(x0, cy + dbl_gap, end_bot, cy + dbl_gap + light_w);
        }
    }

    // Right arm
    match arms.right {
        Arm::None => {}
        Arm::Light => rect(hub_l, cy, x1, cy + light_w),
        Arm::Heavy => {
            let yt = snap(y0 + ch * 0.5 - heavy_w * 0.5, scale);
            rect(hub_l, yt, x1, yt + heavy_w);
        }
        Arm::Double => {
            let start_top = if arms.up == Arm::Double { hub_r - light_w } else { hub_l };
            let start_bot = if arms.down == Arm::Double { hub_r - light_w } else { hub_l };
            rect(start_top, cy - dbl_gap, x1, cy - dbl_gap + light_w);
            rect(start_bot, cy + dbl_gap, x1, cy + dbl_gap + light_w);
        }
    }

    // Up arm
    match arms.up {
        Arm::None => {}
        Arm::Light => rect(cx, y0, cx + light_w, hub_b),
        Arm::Heavy => {
            let xl = snap(x0 + cw * 0.5 - heavy_w * 0.5, scale);
            rect(xl, y0, xl + heavy_w, hub_b);
        }
        Arm::Double => {
            let end_l = if arms.left == Arm::Double { hub_t + light_w } else { hub_b };
            let end_r = if arms.right == Arm::Double { hub_t + light_w } else { hub_b };
            rect(cx - dbl_gap, y0, cx - dbl_gap + light_w, end_l);
            rect(cx + dbl_gap, y0, cx + dbl_gap + light_w, end_r);
        }
    }

    // Down arm
    match arms.down {
        Arm::None => {}
        Arm::Light => rect(cx, hub_t, cx + light_w, y1),
        Arm::Heavy => {
            let xl = snap(x0 + cw * 0.5 - heavy_w * 0.5, scale);
            rect(xl, hub_t, xl + heavy_w, y1);
        }
        Arm::Double => {
            let start_l = if arms.left == Arm::Double { hub_b - light_w } else { hub_t };
            let start_r = if arms.right == Arm::Double { hub_b - light_w } else { hub_t };
            rect(cx - dbl_gap, start_l, cx - dbl_gap + light_w, y1);
            rect(cx + dbl_gap, start_r, cx + dbl_gap + light_w, y1);
        }
    }
}

fn box_drawing_arms(ch: char) -> Option<BoxArms> {
    use Arm::{Double as D, Heavy as H, Light as L, None as N};
    let a = match ch {
        // Horizontal & vertical lines
        '─' | '┄' | '┈' => BoxArms::new(L, L, N, N),
        '━' | '┅' | '┉' => BoxArms::new(H, H, N, N),
        '│' | '┆' | '┊' => BoxArms::new(N, N, L, L),
        '┃' | '┇' | '┋' => BoxArms::new(N, N, H, H),
        // Corners (light, heavy, rounded)
        '┌' | '╭' => BoxArms::new(N, L, N, L),
        '┍' => BoxArms::new(N, H, N, L),
        '┎' => BoxArms::new(N, L, N, H),
        '┏' => BoxArms::new(N, H, N, H),
        '┐' | '╮' => BoxArms::new(L, N, N, L),
        '┑' => BoxArms::new(H, N, N, L),
        '┒' => BoxArms::new(L, N, N, H),
        '┓' => BoxArms::new(H, N, N, H),
        '└' | '╰' => BoxArms::new(N, L, L, N),
        '┕' => BoxArms::new(N, H, L, N),
        '┖' => BoxArms::new(N, L, H, N),
        '┗' => BoxArms::new(N, H, H, N),
        '┘' | '╯' => BoxArms::new(L, N, L, N),
        '┙' => BoxArms::new(H, N, L, N),
        '┚' => BoxArms::new(L, N, H, N),
        '┛' => BoxArms::new(H, N, H, N),
        // T-junctions
        '├' => BoxArms::new(N, L, L, L),
        '┝' => BoxArms::new(N, H, L, L),
        '┞' => BoxArms::new(N, L, H, L),
        '┟' => BoxArms::new(N, L, L, H),
        '┠' => BoxArms::new(N, L, H, H),
        '┡' => BoxArms::new(N, H, H, L),
        '┢' => BoxArms::new(N, H, L, H),
        '┣' => BoxArms::new(N, H, H, H),
        '┤' => BoxArms::new(L, N, L, L),
        '┥' => BoxArms::new(H, N, L, L),
        '┦' => BoxArms::new(L, N, H, L),
        '┧' => BoxArms::new(L, N, L, H),
        '┨' => BoxArms::new(L, N, H, H),
        '┩' => BoxArms::new(H, N, H, L),
        '┪' => BoxArms::new(H, N, L, H),
        '┫' => BoxArms::new(H, N, H, H),
        '┬' => BoxArms::new(L, L, N, L),
        '┭' => BoxArms::new(H, L, N, L),
        '┮' => BoxArms::new(L, H, N, L),
        '┯' => BoxArms::new(H, H, N, L),
        '┰' => BoxArms::new(L, L, N, H),
        '┱' => BoxArms::new(H, L, N, H),
        '┲' => BoxArms::new(L, H, N, H),
        '┳' => BoxArms::new(H, H, N, H),
        '┴' => BoxArms::new(L, L, L, N),
        '┵' => BoxArms::new(H, L, L, N),
        '┶' => BoxArms::new(L, H, L, N),
        '┷' => BoxArms::new(H, H, L, N),
        '┸' => BoxArms::new(L, L, H, N),
        '┹' => BoxArms::new(H, L, H, N),
        '┺' => BoxArms::new(L, H, H, N),
        '┻' => BoxArms::new(H, H, H, N),
        // Crosses
        '┼' => BoxArms::new(L, L, L, L),
        '┽' => BoxArms::new(H, L, L, L),
        '┾' => BoxArms::new(L, H, L, L),
        '┿' => BoxArms::new(H, H, L, L),
        '╀' => BoxArms::new(L, L, H, L),
        '╁' => BoxArms::new(L, L, L, H),
        '╂' => BoxArms::new(L, L, H, H),
        '╋' => BoxArms::new(H, H, H, H),
        // Double lines & junctions
        '═' => BoxArms::new(D, D, N, N),
        '║' => BoxArms::new(N, N, D, D),
        '╒' => BoxArms::new(N, D, N, L),
        '╓' => BoxArms::new(N, L, N, D),
        '╔' => BoxArms::new(N, D, N, D),
        '╕' => BoxArms::new(D, N, N, L),
        '╖' => BoxArms::new(L, N, N, D),
        '╗' => BoxArms::new(D, N, N, D),
        '╘' => BoxArms::new(N, D, L, N),
        '╙' => BoxArms::new(N, L, D, N),
        '╚' => BoxArms::new(N, D, D, N),
        '╛' => BoxArms::new(D, N, L, N),
        '╜' => BoxArms::new(L, N, D, N),
        '╝' => BoxArms::new(D, N, D, N),
        '╞' => BoxArms::new(N, D, L, L),
        '╟' => BoxArms::new(N, L, D, D),
        '╠' => BoxArms::new(N, D, D, D),
        '╡' => BoxArms::new(D, N, L, L),
        '╢' => BoxArms::new(L, N, D, D),
        '╣' => BoxArms::new(D, N, D, D),
        '╤' => BoxArms::new(D, D, N, L),
        '╥' => BoxArms::new(L, L, N, D),
        '╦' => BoxArms::new(D, D, N, D),
        '╧' => BoxArms::new(D, D, L, N),
        '╨' => BoxArms::new(L, L, D, N),
        '╩' => BoxArms::new(D, D, D, N),
        '╪' => BoxArms::new(D, D, L, L),
        '╫' => BoxArms::new(L, L, D, D),
        '╬' => BoxArms::new(D, D, D, D),
        // Half arms
        '╴' => BoxArms::new(L, N, N, N),
        '╵' => BoxArms::new(N, N, L, N),
        '╶' => BoxArms::new(N, L, N, N),
        '╷' => BoxArms::new(N, N, N, L),
        '╸' => BoxArms::new(H, N, N, N),
        '╹' => BoxArms::new(N, N, H, N),
        '╺' => BoxArms::new(N, H, N, N),
        '╻' => BoxArms::new(N, N, N, H),
        '╼' => BoxArms::new(L, H, N, N),
        '╽' => BoxArms::new(N, N, L, H),
        '╾' => BoxArms::new(H, L, N, N),
        '╿' => BoxArms::new(N, N, H, L),
        _ => return None,
    };
    Some(a)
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
    fn seamless_solid_backgrounds_blocks_box_drawing_shades_and_powerline_across_scales() {
        for scale in [1.0_f32, 1.5_f32, 2.0_f32] {
            let mut engine = TerminalEngine::new(16, 6);
            // Row 0 & 1: Solid red background across 8 cols x 2 rows (must have ZERO black seam pixels!)
            // Row 2: Full blocks █ and half blocks ▀▄▌▐ in bright green
            // Row 3: Box-drawing table top ┌─┬─┐
            // Row 4: Box-drawing table mid ├─┼─┤
            // Row 5: Shades ░▒▓ + Powerline \u{E0B0}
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

            let m = CellMetrics::measure(scale);
            let w_pt = 16.0 * m.cell_w;
            let h_pt = 6.0 * m.cell_h;
            let px_w = (w_pt * scale).round() as u32;
            let px_h = (h_pt * scale).round() as u32;
            let cw_px = (m.cell_w * scale).round() as u32;
            let ch_px = (m.cell_h * scale).round() as u32;

            let ts = TextSystem::new(BUNDLED_FONTS, (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY));
            let mut rt = Runtime::with_text(
                RenderTestState { engine },
                test_view,
                (w_pt, h_pt),
                Env::new(true, scale),
                ts,
            );
            rt.frame(0.0);

            let mut buf = vec![0u8; (px_w * px_h * 4) as usize];
            let scene = Scene::new(&rt.instances, &rt.text.atlas, &rt.images, (px_w, px_h), [0.0; 4]);
            CpuPainter::new(1).paint(&scene, &mut Target::new(&mut buf, px_w, px_h)).unwrap();

            let rgba = |x: u32, y: u32| {
                let o = ((y * px_w + x) * 4) as usize;
                [buf[o + 2], buf[o + 1], buf[o], buf[o + 3]]
            };

            // 1. Check solid 8x2 red background block has ZERO black/dark hairline seams anywhere inside!
            for y in 0..(2 * ch_px) {
                for x in 0..(8 * cw_px) {
                    let p = rgba(x, y);
                    assert!(
                        p[0] > 200 && p[1] < 60 && p[2] < 60,
                        "hairline seam in solid background at scale={scale} ({x},{y}): {p:?}"
                    );
                }
            }

            // 2. Check 4 adjacent full blocks ████ on row 2 have ZERO vertical seams between cells!
            let row2_y = 2 * ch_px;
            for y in row2_y..(row2_y + ch_px) {
                for x in 0..(4 * cw_px) {
                    let p = rgba(x, y);
                    assert!(
                        p[1] > 200 && p[0] < 60,
                        "hairline seam in full blocks at scale={scale} ({x},{y}): {p:?}"
                    );
                }
            }

            // 3. Check box-drawing horizontal continuity on row 3 (`┌─┬─┐`) across cell boundaries!
            let row3_y = 3 * ch_px;
            let row3_mid_y = row3_y + ch_px / 2;
            let mut h_lit_across_boundary = false;
            for dy in 0..=2 {
                let y = row3_mid_y.saturating_sub(1) + dy;
                if rgba(cw_px, y)[2] > 180 && rgba(cw_px - 1, y)[2] > 180 {
                    h_lit_across_boundary = true;
                }
            }
            assert!(
                h_lit_across_boundary,
                "box-drawing horizontal junction gap between col 0 and col 1 at scale={scale}"
            );

            // 4. Check box-drawing vertical continuity between row 3 (`┌`) and row 4 (`├`)!
            let col0_mid_x = cw_px / 2;
            let mut v_lit_across_boundary = false;
            for dx in 0..=2 {
                let x = col0_mid_x.saturating_sub(1) + dx;
                if rgba(x, 4 * ch_px - 1)[2] > 180 && rgba(x, 4 * ch_px)[2] > 180 {
                    v_lit_across_boundary = true;
                }
            }
            assert!(
                v_lit_across_boundary,
                "box-drawing vertical junction gap between row 3 and row 4 at scale={scale}"
            );

            // 5. Check shades ░▒▓ have strictly increasing brightness on row 5!
            let row5_mid_y = 5 * ch_px + ch_px / 2;
            let s0 = rgba(cw_px / 2, row5_mid_y)[0];
            let s1 = rgba(cw_px + cw_px / 2, row5_mid_y)[0];
            let s2 = rgba(2 * cw_px + cw_px / 2, row5_mid_y)[0];
            assert!(
                s0 > 20 && s0 < s1 && s1 < s2,
                "shades must increase smoothly at scale={scale}: {s0} < {s1} < {s2}"
            );

            // 6. Check Powerline arrow \u{E0B0} on col 3 of row 5 is lit at left center and unlit at top-right!
            let pl_left = rgba(3 * cw_px + 1, row5_mid_y);
            let pl_tr = rgba(4 * cw_px - 1, 5 * ch_px + 1);
            assert!(pl_left[0] > 180, "Powerline arrow body not lit at scale={scale}: {pl_left:?}");
            assert!(pl_tr[0] < 30, "Powerline arrow corner should be background at scale={scale}: {pl_tr:?}");
        }
    }
}
