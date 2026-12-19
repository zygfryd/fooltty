//! Embedded Fantasque Sans Mono Nerd Font (Regular, Bold, Italic, Bold Italic)
//! and monospace cell metrics.

use rune::text::measure;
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

/// Base terminal monospace text style.
pub const fn terminal_text_style() -> TextStyle {
    TextStyle::new(TERMINAL_FONT_SIZE, 400.0)
        .lh(TERMINAL_LINE_HEIGHT)
        .family(Family::Mono)
}

/// Measured cell dimensions snapped to integer device pixels at `scale`
/// so adjacent cells and rows share exact pixel boundaries without hairline seams.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CellMetrics {
    pub cell_w: f32,
    pub cell_h: f32,
}

impl CellMetrics {
    pub fn measure(scale: f32) -> Self {
        let scale = if scale.is_finite() && scale > 0.0 { scale } else { 1.0 };
        let style = terminal_text_style();
        let (ten_w, _) = measure("MMMMMMMMMM", &[], style, None);
        let raw_w = if ten_w.is_finite() && ten_w > 10.0 { ten_w / 10.0 } else { 8.0 };
        let raw_h = TERMINAL_LINE_HEIGHT;
        let cell_w = (raw_w * scale).round().max(1.0) / scale;
        let cell_h = (raw_h * scale).round().max(1.0) / scale;
        Self { cell_w, cell_h }
    }
}
