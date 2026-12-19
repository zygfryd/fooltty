//! Pure-black `#000000` ANSI/256/truecolor palette and UI-independent rendered cell types.

use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::vte::ansi::{Color as AnsiColor, CursorShape, NamedColor, Rgb};
use serde::{Deserialize, Serialize};

/// sRGB color triple.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RgbColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl RgbColor {
    pub const BLACK: Self = Self { r: 0, g: 0, b: 0 };
    pub const WHITE: Self = Self { r: 235, g: 235, b: 235 };

    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }
}

/// Pure-black `#000000` background with crisp, high-contrast dark ANSI palette.
#[derive(Clone, Debug)]
pub struct ColorPalette {
    pub fg: RgbColor,
    pub bg: RgbColor,
    pub cursor: RgbColor,
    pub ansi: [RgbColor; 16],
}

impl Default for ColorPalette {
    fn default() -> Self {
        Self {
            fg: RgbColor::new(232, 234, 237),
            bg: RgbColor::BLACK,
            cursor: RgbColor::new(232, 234, 237),
            ansi: [
                // Normal 0..7
                RgbColor::new(24, 24, 28),    // Black
                RgbColor::new(231, 76, 60),   // Red
                RgbColor::new(82, 209, 124),  // Green
                RgbColor::new(241, 196, 83),  // Yellow
                RgbColor::new(92, 162, 255),  // Blue
                RgbColor::new(199, 125, 255), // Magenta
                RgbColor::new(72, 219, 226),  // Cyan
                RgbColor::new(210, 214, 220), // White
                // Bright 8..15
                RgbColor::new(108, 114, 126), // Bright Black
                RgbColor::new(255, 112, 102), // Bright Red
                RgbColor::new(122, 237, 158), // Bright Green
                RgbColor::new(255, 221, 122), // Bright Yellow
                RgbColor::new(138, 190, 255), // Bright Blue
                RgbColor::new(222, 162, 255), // Bright Magenta
                RgbColor::new(122, 240, 246), // Bright Cyan
                RgbColor::new(255, 255, 255), // Bright White
            ],
        }
    }
}

impl ColorPalette {
    pub fn resolve(&self, color: AnsiColor, is_fg: bool, dim: bool) -> RgbColor {
        let base = match color {
            AnsiColor::Spec(Rgb { r, g, b }) => RgbColor::new(r, g, b),
            AnsiColor::Indexed(idx) => self.resolve_indexed(idx),
            AnsiColor::Named(named) => match named {
                NamedColor::Black => self.ansi[0],
                NamedColor::Red => self.ansi[1],
                NamedColor::Green => self.ansi[2],
                NamedColor::Yellow => self.ansi[3],
                NamedColor::Blue => self.ansi[4],
                NamedColor::Magenta => self.ansi[5],
                NamedColor::Cyan => self.ansi[6],
                NamedColor::White => self.ansi[7],
                NamedColor::BrightBlack => self.ansi[8],
                NamedColor::BrightRed => self.ansi[9],
                NamedColor::BrightGreen => self.ansi[10],
                NamedColor::BrightYellow => self.ansi[11],
                NamedColor::BrightBlue => self.ansi[12],
                NamedColor::BrightMagenta => self.ansi[13],
                NamedColor::BrightCyan => self.ansi[14],
                NamedColor::BrightWhite => self.ansi[15],
                NamedColor::Foreground | NamedColor::BrightForeground => self.fg,
                NamedColor::DimForeground => dim_rgb(self.fg),
                NamedColor::Background => self.bg,
                NamedColor::Cursor => self.cursor,
                NamedColor::DimBlack => dim_rgb(self.ansi[0]),
                NamedColor::DimRed => dim_rgb(self.ansi[1]),
                NamedColor::DimGreen => dim_rgb(self.ansi[2]),
                NamedColor::DimYellow => dim_rgb(self.ansi[3]),
                NamedColor::DimBlue => dim_rgb(self.ansi[4]),
                NamedColor::DimMagenta => dim_rgb(self.ansi[5]),
                NamedColor::DimCyan => dim_rgb(self.ansi[6]),
                NamedColor::DimWhite => dim_rgb(self.ansi[7]),
            },
        };
        if is_fg && dim { dim_rgb(base) } else { base }
    }

    fn resolve_indexed(&self, idx: u8) -> RgbColor {
        match idx {
            0..=15 => self.ansi[idx as usize],
            16..=231 => {
                let v = idx - 16;
                let r = v / 36;
                let g = (v % 36) / 6;
                let b = v % 6;
                let lut = [0u8, 95, 135, 175, 215, 255];
                RgbColor::new(lut[r as usize], lut[g as usize], lut[b as usize])
            }
            232..=255 => {
                let gray = 8 + (idx - 232) * 10;
                RgbColor::new(gray, gray, gray)
            }
        }
    }
}

#[inline]
fn dim_rgb(c: RgbColor) -> RgbColor {
    RgbColor::new(
        ((u16::from(c.r) * 2) / 3) as u8,
        ((u16::from(c.g) * 2) / 3) as u8,
        ((u16::from(c.b) * 2) / 3) as u8,
    )
}

/// Cursor rendering shape mapped from `DECSCUSR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TermCursorShape {
    Block,
    Underline,
    Beam,
    HollowBlock,
    Hidden,
}

impl From<CursorShape> for TermCursorShape {
    fn from(s: CursorShape) -> Self {
        match s {
            CursorShape::Block => Self::Block,
            CursorShape::Underline => Self::Underline,
            CursorShape::Beam => Self::Beam,
            CursorShape::HollowBlock => Self::HollowBlock,
            CursorShape::Hidden => Self::Hidden,
        }
    }
}

/// Underline style for a cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnderlineStyle {
    None,
    Single,
    Double,
    Curly,
    Dotted,
    Dashed,
}

/// Snapshot of a single rendered terminal cell.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderCell {
    pub ch: char,
    pub zerowidth: Vec<char>,
    pub fg: RgbColor,
    pub bg: RgbColor,
    pub bold: bool,
    pub italic: bool,
    pub dim: bool,
    pub hidden: bool,
    pub strikeout: bool,
    pub underline: UnderlineStyle,
    pub wide: bool,
    pub wide_spacer: bool,
    pub leading_wide_spacer: bool,
    pub hyperlink: Option<String>,
}

/// Snapshot of a single row (identified by its signed grid line index).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderRow {
    pub grid_line: i32,
    pub cells: Vec<RenderCell>,
    pub wraps: bool,
    pub has_wrap_spacer: bool,
}

pub(crate) fn empty_render_cell(palette: &ColorPalette) -> RenderCell {
    RenderCell {
        ch: ' ',
        zerowidth: Vec::new(),
        fg: palette.fg,
        bg: palette.bg,
        bold: false,
        italic: false,
        dim: false,
        hidden: false,
        strikeout: false,
        underline: UnderlineStyle::None,
        wide: false,
        wide_spacer: false,
        leading_wide_spacer: false,
        hyperlink: None,
    }
}

pub(crate) fn cell_to_render(cell: &Cell, palette: &ColorPalette) -> RenderCell {
    let flags = cell.flags;
    let dim = flags.contains(Flags::DIM);
    let mut fg = palette.resolve(cell.fg, true, dim);
    let mut bg = palette.resolve(cell.bg, false, false);
    if flags.contains(Flags::INVERSE) {
        std::mem::swap(&mut fg, &mut bg);
    }
    if flags.contains(Flags::HIDDEN) {
        fg = bg;
    }
    let underline = if flags.contains(Flags::UNDERCURL) {
        UnderlineStyle::Curly
    } else if flags.contains(Flags::DOUBLE_UNDERLINE) {
        UnderlineStyle::Double
    } else if flags.contains(Flags::DOTTED_UNDERLINE) {
        UnderlineStyle::Dotted
    } else if flags.contains(Flags::DASHED_UNDERLINE) {
        UnderlineStyle::Dashed
    } else if flags.contains(Flags::UNDERLINE) {
        UnderlineStyle::Single
    } else {
        UnderlineStyle::None
    };

    RenderCell {
        ch: cell.c,
        zerowidth: cell.zerowidth().map(|s| s.to_vec()).unwrap_or_default(),
        fg,
        bg,
        bold: flags.contains(Flags::BOLD),
        italic: flags.contains(Flags::ITALIC),
        dim,
        hidden: flags.contains(Flags::HIDDEN),
        strikeout: flags.contains(Flags::STRIKEOUT),
        underline,
        wide: flags.contains(Flags::WIDE_CHAR),
        wide_spacer: flags.contains(Flags::WIDE_CHAR_SPACER),
        leading_wide_spacer: flags.contains(Flags::LEADING_WIDE_CHAR_SPACER),
        hyperlink: cell.hyperlink().map(|h| h.uri().to_string()),
    }
}
