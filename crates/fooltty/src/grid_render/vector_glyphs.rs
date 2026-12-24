//! Pixel-snapped cell-fitted vector rendering for block elements (`U+2580..=U+259F`),
//! shades, box-drawing characters (`U+2500..=U+257F`), Powerline separators (`U+E0B0..=U+E0B3`),
//! and hollow cursor outlines so adjacent cells meet with zero hairline seams at 1x, 1.5x, and 2x.

use rune::{Color, Shape};
use term_core::terminal::TermCursorShape;

use crate::fonts::CellMetrics;

/// Snap a point coordinate to the exact device pixel grid at `scale`.
#[inline]
pub(crate) fn snap(v: f32, scale: f32) -> f32 {
    (v * scale).round() / scale
}

/// Draw cursor shapes cleanly on the cell boundary. Block and hollow cursors are outlines
/// with an empty interior so the underlying character remains visible. Returns true if drawn.
pub(crate) fn draw_cursor_shape(
    shape: &mut Shape,
    col: u16,
    m: CellMetrics,
    scale: f32,
    cursor_shape: TermCursorShape,
    color: Color,
) -> bool {
    let x0 = snap(f32::from(col) * m.cell_w, scale);
    let x1 = snap(f32::from(col.saturating_add(1)) * m.cell_w, scale);
    let w = (x1 - x0).max(1.0 / scale);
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
        TermCursorShape::Block | TermCursorShape::HollowBlock => {
            let s = std::mem::take(shape)
                .rect([x0, 0.0, w, stroke], color)
                .rect([x0, h - stroke, w, stroke], color)
                .rect([x0, 0.0, stroke, h], color)
                .rect([x0 + w - stroke, 0.0, stroke, h], color);
            *shape = s;
            true
        }
        TermCursorShape::Hidden => false,
    }
}

#[inline]
fn is_vector_glyph(ch: char) -> bool {
    matches!(ch, '\u{2500}'..='\u{259F}' | '\u{E0B0}'..='\u{E0B3}')
}

/// Draw cell-fitted vector geometry for block elements (`U+2580..=U+259F`),
/// box-drawing characters (`U+2500..=U+257F`), and Powerline separators (`U+E0B0..=U+E0B3`).
/// Returns `true` if the character was rendered as a crisp cell-fitted vector shape.
pub(crate) fn draw_cell_vector_glyph(
    shape: &mut Shape,
    ch: char,
    col: u16,
    m: CellMetrics,
    scale: f32,
    fg: Color,
    _bg: Color,
) -> bool {
    if !is_vector_glyph(ch) {
        return false;
    }
    let x0 = snap(f32::from(col) * m.cell_w, scale);
    let x1 = snap(f32::from(col.saturating_add(1)) * m.cell_w, scale);
    let cw = (x1 - x0).max(1.0 / scale);
    let ch_h = m.cell_h;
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
            let ym = snap(ch_h * 0.5, scale);
            add_rect(shape, x0, y0, x1, ym, fg);
            return true;
        }
        '\u{2581}'..='\u{2587}' => {
            let eighths = (ch as u32 - 0x2580) as f32;
            let yt = snap(ch_h * (1.0 - eighths / 8.0), scale);
            add_rect(shape, x0, yt, x1, y1, fg);
            return true;
        }
        '\u{2588}' => {
            add_rect(shape, x0, y0, x1, y1, fg);
            return true;
        }
        '\u{2589}'..='\u{258F}' => {
            let eighths = (0x2590 - ch as u32) as f32;
            let xr = snap(x0 + cw * (eighths / 8.0), scale);
            add_rect(shape, x0, y0, xr, y1, fg);
            return true;
        }
        '\u{2590}' => {
            let xm = snap(x0 + cw * 0.5, scale);
            add_rect(shape, xm, y0, x1, y1, fg);
            return true;
        }
        '\u{2591}' | '\u{2592}' | '\u{2593}' => {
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
            let yb = snap(ch_h / 8.0, scale);
            add_rect(shape, x0, y0, x1, yb, fg);
            return true;
        }
        '\u{2595}' => {
            let xl = snap(x1 - cw / 8.0, scale);
            add_rect(shape, xl, y0, x1, y1, fg);
            return true;
        }
        '\u{2596}'..='\u{259F}' => {
            let xm = snap(x0 + cw * 0.5, scale);
            let ym = snap(ch_h * 0.5, scale);
            let mask: u8 = match ch {
                '\u{2596}' => 0b0100,
                '\u{2597}' => 0b1000,
                '\u{2598}' => 0b0001,
                '\u{2599}' => 0b1101,
                '\u{259A}' => 0b1001,
                '\u{259B}' => 0b0111,
                '\u{259C}' => 0b1011,
                '\u{259D}' => 0b0010,
                '\u{259E}' => 0b0110,
                '\u{259F}' => 0b1110,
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
            let cy = snap(ch_h * 0.5, scale);
            let cur = std::mem::take(shape);
            *shape = cur.fill_crisp(vec![[x0, y0], [x1, cy], [x0, y1]], fg);
            return true;
        }
        '\u{E0B2}' => {
            let cy = snap(ch_h * 0.5, scale);
            let cur = std::mem::take(shape);
            *shape = cur.fill_crisp(vec![[x1, y0], [x0, cy], [x1, y1]], fg);
            return true;
        }
        '\u{E0B1}' => {
            let cy = snap(ch_h * 0.5, scale);
            let stroke = (1.0 * scale).round().max(1.0) / scale;
            let cur = std::mem::take(shape);
            *shape = cur.stroke(vec![[x0, y0], [x1, cy], [x0, y1]], stroke, fg);
            return true;
        }
        '\u{E0B3}' => {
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
        draw_box_arms(shape, [x0, y0, cw, ch_h], scale, arms, fg);
        return true;
    }

    false
}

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
    [x0, y0, cw, ch]: [f32; 4],
    scale: f32,
    arms: BoxArms,
    color: Color,
) {
    let px = 1.0 / scale;
    let light_w = (1.0 * scale).round().max(1.0) * px;
    let heavy_w = (2.0 * scale).round().max(2.0) * px;
    let dbl_gap = light_w;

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
        '─' | '┄' | '┈' => BoxArms::new(L, L, N, N),
        '━' | '┅' | '┉' => BoxArms::new(H, H, N, N),
        '│' | '┆' | '┊' => BoxArms::new(N, N, L, L),
        '┃' | '┇' | '┋' => BoxArms::new(N, N, H, H),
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
        '┼' => BoxArms::new(L, L, L, L),
        '┽' => BoxArms::new(H, L, L, L),
        '┾' => BoxArms::new(L, H, L, L),
        '┿' => BoxArms::new(H, H, L, L),
        '╀' => BoxArms::new(L, L, H, L),
        '╁' => BoxArms::new(L, L, L, H),
        '╂' => BoxArms::new(L, L, H, H),
        '╋' => BoxArms::new(H, H, H, H),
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
