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

/// Pure-black `#000000` Konsole-matched palette with explicit normal, bright, and faint/dim colors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColorPalette {
    pub fg: RgbColor,
    pub dim_fg: RgbColor,
    pub bg: RgbColor,
    pub cursor: RgbColor,
    pub ansi: [RgbColor; 16],
    pub dim_ansi: [RgbColor; 8],
}

impl Default for ColorPalette {
    fn default() -> Self {
        Self {
            fg: RgbColor::new(0xff, 0xff, 0xff),     // #ffffff
            dim_fg: RgbColor::new(0xff, 0xff, 0xff), // #ffffff
            bg: RgbColor::BLACK,                     // #000000
            cursor: RgbColor::new(0xff, 0xff, 0xff), // #ffffff
            ansi: [
                // Normal 0..7
                RgbColor::new(0x00, 0x00, 0x00), // Black   #000000
                RgbColor::new(0xb2, 0x18, 0x18), // Red     #b21818
                RgbColor::new(0x18, 0xb2, 0x18), // Green   #18b218
                RgbColor::new(0xb2, 0x68, 0x18), // Yellow  #b26818
                RgbColor::new(0x3a, 0x3d, 0xff), // Blue    #3a3dff
                RgbColor::new(0xb2, 0x18, 0xb2), // Magenta #b218b2
                RgbColor::new(0x18, 0xb2, 0xb2), // Cyan    #18b2b2
                RgbColor::new(0xb2, 0xb2, 0xb2), // White   #b2b2b2
                // Bright 8..15
                RgbColor::new(0x68, 0x68, 0x68), // Bright Black   #686868
                RgbColor::new(0xff, 0x54, 0x54), // Bright Red     #ff5454
                RgbColor::new(0x54, 0xff, 0x54), // Bright Green   #54ff54
                RgbColor::new(0xff, 0xff, 0x54), // Bright Yellow  #ffff54
                RgbColor::new(0x6c, 0x76, 0xff), // Bright Blue    #6c76ff
                RgbColor::new(0xff, 0x54, 0xff), // Bright Magenta #ff54ff
                RgbColor::new(0x54, 0xff, 0xff), // Bright Cyan    #54ffff
                RgbColor::new(0xff, 0xff, 0xff), // Bright White   #ffffff
            ],
            dim_ansi: [
                RgbColor::new(0x18, 0x18, 0x18), // Faint Black   #181818
                RgbColor::new(0x65, 0x00, 0x00), // Faint Red     #650000
                RgbColor::new(0x00, 0x65, 0x00), // Faint Green   #006500
                RgbColor::new(0x65, 0x4a, 0x00), // Faint Yellow  #654a00
                RgbColor::new(0x00, 0x00, 0x65), // Faint Blue    #000065
                RgbColor::new(0x5f, 0x05, 0x5f), // Faint Magenta #5f055f
                RgbColor::new(0x18, 0xb2, 0xb2), // Faint Cyan    #18b2b2
                RgbColor::new(0x65, 0x65, 0x65), // Faint White   #656565
            ],
        }
    }
}

impl ColorPalette {
    pub fn resolve(&self, color: AnsiColor, is_fg: bool, bold: bool, dim: bool) -> RgbColor {
        if is_fg && dim {
            match ansi_index(color) {
                Some(idx @ 0..=7) => return self.dim_ansi[idx],
                None if matches!(
                    color,
                    AnsiColor::Named(NamedColor::Foreground | NamedColor::BrightForeground)
                ) =>
                {
                    return self.dim_fg;
                }
                _ => {}
            }
        } else if is_fg && bold
            && let Some(idx @ 0..=7) = ansi_index(color)
        {
            return self.ansi[idx + 8];
        }
        let already_dim = matches!(
            color,
            AnsiColor::Named(
                NamedColor::DimForeground
                    | NamedColor::DimBlack
                    | NamedColor::DimRed
                    | NamedColor::DimGreen
                    | NamedColor::DimYellow
                    | NamedColor::DimBlue
                    | NamedColor::DimMagenta
                    | NamedColor::DimCyan
                    | NamedColor::DimWhite
            )
        );
        let base = if let Some(idx) = ansi_index(color) {
            self.ansi[idx]
        } else {
            match color {
                AnsiColor::Spec(Rgb { r, g, b }) => RgbColor::new(r, g, b),
                AnsiColor::Indexed(idx) => self.resolve_indexed(idx),
                AnsiColor::Named(named) => match named {
                    NamedColor::Foreground | NamedColor::BrightForeground => self.fg,
                    NamedColor::DimForeground => self.dim_fg,
                    NamedColor::Background => self.bg,
                    NamedColor::Cursor => self.cursor,
                    NamedColor::DimBlack => self.dim_ansi[0],
                    NamedColor::DimRed => self.dim_ansi[1],
                    NamedColor::DimGreen => self.dim_ansi[2],
                    NamedColor::DimYellow => self.dim_ansi[3],
                    NamedColor::DimBlue => self.dim_ansi[4],
                    NamedColor::DimMagenta => self.dim_ansi[5],
                    NamedColor::DimCyan => self.dim_ansi[6],
                    NamedColor::DimWhite => self.dim_ansi[7],
                    _ => unreachable!("handled by ansi_index"),
                },
            }
        };
        if is_fg && dim && !already_dim { dim_rgb(base) } else { base }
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
pub(crate) fn ansi_index(color: AnsiColor) -> Option<usize> {
    match color {
        AnsiColor::Indexed(idx @ 0..=15) => Some(idx as usize),
        AnsiColor::Named(named) => match named {
            NamedColor::Black => Some(0),
            NamedColor::Red => Some(1),
            NamedColor::Green => Some(2),
            NamedColor::Yellow => Some(3),
            NamedColor::Blue => Some(4),
            NamedColor::Magenta => Some(5),
            NamedColor::Cyan => Some(6),
            NamedColor::White => Some(7),
            NamedColor::BrightBlack => Some(8),
            NamedColor::BrightRed => Some(9),
            NamedColor::BrightGreen => Some(10),
            NamedColor::BrightYellow => Some(11),
            NamedColor::BrightBlue => Some(12),
            NamedColor::BrightMagenta => Some(13),
            NamedColor::BrightCyan => Some(14),
            NamedColor::BrightWhite => Some(15),
            _ => None,
        },
        _ => None,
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

/// Hyperlink URI carried by a [`CellView`] without allocating a new `String`.
#[derive(Clone, Debug)]
pub enum CellLink<'a> {
    Borrowed(&'a str),
    Shared(alacritty_terminal::term::cell::Hyperlink),
}

impl CellLink<'_> {
    #[inline]
    pub fn uri(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Shared(h) => h.uri(),
        }
    }
}

impl PartialEq for CellLink<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.uri() == other.uri()
    }
}

impl Eq for CellLink<'_> {}

/// Borrowing zero-allocation view of a single rendered terminal cell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellView<'a> {
    pub ch: char,
    pub zerowidth: &'a [char],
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
    pub hyperlink: Option<CellLink<'a>>,
}

impl CellView<'_> {
    pub fn to_render_cell(self) -> RenderCell {
        RenderCell {
            ch: self.ch,
            zerowidth: self.zerowidth.to_vec(),
            fg: self.fg,
            bg: self.bg,
            bold: self.bold,
            italic: self.italic,
            dim: self.dim,
            hidden: self.hidden,
            strikeout: self.strikeout,
            underline: self.underline,
            wide: self.wide,
            wide_spacer: self.wide_spacer,
            leading_wide_spacer: self.leading_wide_spacer,
            hyperlink: self.hyperlink.as_ref().map(|h| h.uri().to_owned()),
        }
    }
}

/// Snapshot of a single row (identified by its signed grid line index).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderRow {
    pub grid_line: i32,
    pub cells: Vec<RenderCell>,
    pub wraps: bool,
    pub has_wrap_spacer: bool,
}

#[inline]
pub(crate) fn empty_cell_view(palette: &ColorPalette) -> CellView<'static> {
    CellView {
        ch: ' ',
        zerowidth: &[],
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

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn empty_render_cell(palette: &ColorPalette) -> RenderCell {
    empty_cell_view(palette).to_render_cell()
}

/// Palette-resolved visual attributes shared by grid snapshots and VT replay export.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResolvedCellStyle {
    pub fg: RgbColor,
    pub bg: RgbColor,
    pub bold: bool,
    pub italic: bool,
    pub dim: bool,
    pub strikeout: bool,
    pub underline: UnderlineStyle,
}

impl ResolvedCellStyle {
    pub(crate) fn default_for(palette: &ColorPalette) -> Self {
        Self {
            fg: palette.fg,
            bg: palette.bg,
            bold: false,
            dim: false,
            italic: false,
            strikeout: false,
            underline: UnderlineStyle::None,
        }
    }

    pub(crate) fn is_default(&self, palette: &ColorPalette) -> bool {
        *self == Self::default_for(palette)
    }
}

pub(crate) fn resolve_cell_style(cell: &Cell, palette: &ColorPalette) -> ResolvedCellStyle {
    let flags = cell.flags;
    let bold = flags.contains(Flags::BOLD);
    let dim = flags.contains(Flags::DIM);
    let mut fg = palette.resolve(cell.fg, true, bold, dim);
    let mut bg = palette.resolve(cell.bg, false, false, false);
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
    ResolvedCellStyle {
        fg,
        bg,
        // Bold promotes ANSI 0..7 to bright 8..15; bright ANSI colors render without bold weight.
        bold: bold && (dim || ansi_index(cell.fg).is_none()),
        italic: flags.contains(Flags::ITALIC),
        dim,
        strikeout: flags.contains(Flags::STRIKEOUT),
        underline,
    }
}

#[inline]
pub(crate) fn cell_to_view<'a>(cell: &'a Cell, palette: &ColorPalette) -> CellView<'a> {
    let flags = cell.flags;
    let style = resolve_cell_style(cell, palette);
    CellView {
        ch: cell.c,
        zerowidth: cell.zerowidth().unwrap_or(&[]),
        fg: style.fg,
        bg: style.bg,
        bold: style.bold,
        italic: style.italic,
        dim: style.dim,
        hidden: flags.contains(Flags::HIDDEN),
        strikeout: style.strikeout,
        underline: style.underline,
        wide: flags.contains(Flags::WIDE_CHAR),
        wide_spacer: flags.contains(Flags::WIDE_CHAR_SPACER),
        leading_wide_spacer: flags.contains(Flags::LEADING_WIDE_CHAR_SPACER),
        hyperlink: cell.hyperlink().map(CellLink::Shared),
    }
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn cell_to_render(cell: &Cell, palette: &ColorPalette) -> RenderCell {
    cell_to_view(cell, palette).to_render_cell()
}

#[cfg(test)]
mod tests;
