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
pub const TERMINAL_FONT_SIZE: f32 = 16.0;
pub const TERMINAL_LINE_HEIGHT: f32 = 20.0;
/// Exact monospace advance width in em units shared across all 4 bundled faces
/// (`hmtx` advance `1060` / `head.unitsPerEm` `2048`).
pub const FANTASQUE_ADVANCE_EM: f32 = 1060.0 / 2048.0;

/// Resolved terminal monospace font metrics used for grid layout and `GridRow` text styles.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TerminalFontSpec {
    pub size: f32,
    pub line_height: f32,
    pub advance_em: f32,
}

impl Default for TerminalFontSpec {
    fn default() -> Self {
        Self {
            size: TERMINAL_FONT_SIZE,
            line_height: TERMINAL_LINE_HEIGHT,
            advance_em: FANTASQUE_ADVANCE_EM,
        }
    }
}

impl TerminalFontSpec {
    pub fn from_config(
        cfg: &crate::config::TerminalFontConfig,
        ui_family: &str,
        mono_family: &str,
    ) -> Self {
        let size = cfg.size;
        let line_height = cfg.effective_line_height();
        let advance_em = if cfg.is_builtin() {
            FANTASQUE_ADVANCE_EM
        } else {
            measure_mono_advance_em(ui_family, mono_family, size)
        };
        Self {
            size,
            line_height,
            advance_em,
        }
    }

    pub const fn text_style(self) -> TextStyle {
        TextStyle::new(self.size, 400.0)
            .lh(self.line_height)
            .family(Family::Mono)
    }
}

/// Measure the exact monospace advance width in em units for a configured system font family
/// using Rune's own text shaper so cell geometry matches rendered glyphs with zero drift.
pub fn measure_mono_advance_em(ui_family: &str, mono_family: &str, size: f32) -> f32 {
    const SAMPLE_LEN: usize = 64;
    let sample = "M".repeat(SAMPLE_LEN);
    let mut ts = rune::text::TextSystem::for_window(BUNDLED_FONTS, (ui_family, mono_family));
    let style = TextStyle::new(size, 400.0).family(Family::Mono);
    let (w, _) = ts.measure(&sample, style, 1.0);
    let adv_em = w / (SAMPLE_LEN as f32 * size);
    if adv_em.is_finite() && (0.25..=1.5).contains(&adv_em) {
        adv_em
    } else {
        FANTASQUE_ADVANCE_EM
    }
}

/// Base terminal monospace text style (built-in default).
pub const fn terminal_text_style() -> TextStyle {
    TextStyle::new(TERMINAL_FONT_SIZE, 400.0)
        .lh(TERMINAL_LINE_HEIGHT)
        .family(Family::Mono)
}

/// Terminal cell dimensions in logical pixels.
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
    #[cfg(test)]
    pub fn measure(scale: f32) -> Self {
        Self::measure_with(TerminalFontSpec::default(), scale)
    }

    pub fn measure_with(spec: TerminalFontSpec, scale: f32) -> Self {
        let scale = if scale.is_finite() && scale > 0.0 { scale } else { 1.0 };
        let cell_w = spec.advance_em * spec.size;
        let cell_h = (spec.line_height * scale).round().max(1.0) / scale;
        Self { cell_w, cell_h }
    }
}
