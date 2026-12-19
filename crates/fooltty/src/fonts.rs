//! Embedded Fantasque Sans Mono Nerd Font (Regular, Bold, Italic, Bold Italic)
//! and monospace cell metrics.

use rune::{Family, TextStyle};

pub const FANTASQUE_REGULAR: &[u8] =
    include_bytes!("../../../assets/fonts/FantasqueSansMNerdFontMono-Regular.ttf");
pub const FANTASQUE_BOLD: &[u8] =
    include_bytes!("../../../assets/fonts/FantasqueSansMNerdFontMono-Bold.ttf");
pub const FANTASQUE_ITALIC: &[u8] =
    include_bytes!("../../../assets/fonts/FantasqueSansMNerdFontMono-Italic.ttf");
pub const FANTASQUE_BOLD_ITALIC: &[u8] =
    include_bytes!("../../../assets/fonts/FantasqueSansMNerdFontMono-BoldItalic.ttf");

/// All four embedded faces of FantasqueSansM Nerd Font Mono (SIL OFL 1.1).
pub const BUNDLED_FONTS: &[&[u8]] = &[
    FANTASQUE_REGULAR,
    FANTASQUE_BOLD,
    FANTASQUE_ITALIC,
    FANTASQUE_BOLD_ITALIC,
];

/// Primary family name declared in the bundled TTF name tables.
pub const TERMINAL_FONT_FAMILY: &str = "FantasqueSansM Nerd Font Mono";
pub const TERMINAL_FONT_SIZE: f32 = 15.0;
pub const TERMINAL_LINE_HEIGHT: f32 = 19.0;
/// Exact monospace advance width in em units shared across all 4 bundled faces
/// (`hmtx` advance `1060` / `head.unitsPerEm` `2048`).
pub const FANTASQUE_ADVANCE_EM: f32 = 1060.0 / 2048.0;

/// Base terminal monospace text style.
pub const fn terminal_text_style() -> TextStyle {
    TextStyle::new(TERMINAL_FONT_SIZE, 400.0)
        .lh(TERMINAL_LINE_HEIGHT)
        .family(Family::Mono)
}

/// Terminal cell dimensions in logical points.
///
/// `cell_w` stays at the font's exact unrounded glyph advance so Rune's `GridRow` text
/// shaping, cell fills, vector glyphs, and cursor never drift apart on long lines across
/// integer or fractional HiDPI scales. `cell_h` is snapped to integer device pixels because
/// each row is placed independently by `GridRow`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CellMetrics {
    pub cell_w: f32,
    pub cell_h: f32,
}

impl CellMetrics {
    pub fn measure(scale: f32) -> Self {
        let scale = if scale.is_finite() && scale > 0.0 { scale } else { 1.0 };
        let cell_w = FANTASQUE_ADVANCE_EM * TERMINAL_FONT_SIZE;
        let cell_h = (TERMINAL_LINE_HEIGHT * scale).round().max(1.0) / scale;
        Self { cell_w, cell_h }
    }
}
