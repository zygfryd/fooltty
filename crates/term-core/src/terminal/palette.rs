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
#[derive(Clone, Debug)]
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
    let bold = flags.contains(Flags::BOLD);
    let dim = flags.contains(Flags::DIM);
    // Bold promotes ANSI 0..7 to bright 8..15; bright ANSI colors render without bold weight.
    let render_bold = bold && (dim || ansi_index(cell.fg).is_none());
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

    RenderCell {
        ch: cell.c,
        zerowidth: cell.zerowidth().map(|s| s.to_vec()).unwrap_or_default(),
        fg,
        bg,
        bold: render_bold,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_palette_matches_konsole_scheme() {
        let p = ColorPalette::default();
        assert_eq!(p.fg, RgbColor::new(0xff, 0xff, 0xff));
        assert_eq!(p.dim_fg, RgbColor::new(0xff, 0xff, 0xff));
        assert_eq!(p.bg, RgbColor::BLACK);
        assert_eq!(p.cursor, RgbColor::new(0xff, 0xff, 0xff));

        assert_eq!(p.ansi[0], RgbColor::new(0x00, 0x00, 0x00));
        assert_eq!(p.ansi[1], RgbColor::new(0xb2, 0x18, 0x18));
        assert_eq!(p.ansi[2], RgbColor::new(0x18, 0xb2, 0x18));
        assert_eq!(p.ansi[3], RgbColor::new(0xb2, 0x68, 0x18));
        assert_eq!(p.ansi[4], RgbColor::new(0x3a, 0x3d, 0xff));
        assert_eq!(p.ansi[5], RgbColor::new(0xb2, 0x18, 0xb2));
        assert_eq!(p.ansi[6], RgbColor::new(0x18, 0xb2, 0xb2));
        assert_eq!(p.ansi[7], RgbColor::new(0xb2, 0xb2, 0xb2));

        assert_eq!(p.ansi[8], RgbColor::new(0x68, 0x68, 0x68));
        assert_eq!(p.ansi[9], RgbColor::new(0xff, 0x54, 0x54));
        assert_eq!(p.ansi[10], RgbColor::new(0x54, 0xff, 0x54));
        assert_eq!(p.ansi[11], RgbColor::new(0xff, 0xff, 0x54));
        assert_eq!(p.ansi[12], RgbColor::new(0x6c, 0x76, 0xff));
        assert_eq!(p.ansi[13], RgbColor::new(0xff, 0x54, 0xff));
        assert_eq!(p.ansi[14], RgbColor::new(0x54, 0xff, 0xff));
        assert_eq!(p.ansi[15], RgbColor::new(0xff, 0xff, 0xff));

        assert_eq!(p.dim_ansi[0], RgbColor::new(0x18, 0x18, 0x18));
        assert_eq!(p.dim_ansi[1], RgbColor::new(0x65, 0x00, 0x00));
        assert_eq!(p.dim_ansi[2], RgbColor::new(0x00, 0x65, 0x00));
        assert_eq!(p.dim_ansi[3], RgbColor::new(0x65, 0x4a, 0x00));
        assert_eq!(p.dim_ansi[4], RgbColor::new(0x00, 0x00, 0x65));
        assert_eq!(p.dim_ansi[5], RgbColor::new(0x5f, 0x05, 0x5f));
        assert_eq!(p.dim_ansi[6], RgbColor::new(0x18, 0xb2, 0xb2));
        assert_eq!(p.dim_ansi[7], RgbColor::new(0x65, 0x65, 0x65));
    }

    #[test]
    fn resolve_uses_explicit_dim_without_double_dimming() {
        let p = ColorPalette::default();

        // Explicit faint colors for ANSI 0..7 and foreground/bright foreground.
        assert_eq!(p.resolve(AnsiColor::Named(NamedColor::Red), true, false, true), p.dim_ansi[1]);
        assert_eq!(p.resolve(AnsiColor::Indexed(4), true, false, true), p.dim_ansi[4]);
        assert_eq!(p.resolve(AnsiColor::Named(NamedColor::Black), true, false, true), p.dim_ansi[0]);
        assert_eq!(p.resolve(AnsiColor::Named(NamedColor::Cyan), true, false, true), p.dim_ansi[6]);
        assert_eq!(p.resolve(AnsiColor::Named(NamedColor::Foreground), true, false, true), p.dim_fg);
        assert_eq!(
            p.resolve(AnsiColor::Named(NamedColor::BrightForeground), true, false, true),
            p.dim_fg
        );

        // Background is never dimmed or brightened.
        assert_eq!(p.resolve(AnsiColor::Named(NamedColor::Red), false, false, true), p.ansi[1]);
        assert_eq!(p.resolve(AnsiColor::Named(NamedColor::Red), false, true, false), p.ansi[1]);

        // Named Dim* colors must not be dimmed a second time even if Flags::DIM is set.
        assert_eq!(p.resolve(AnsiColor::Named(NamedColor::DimRed), true, false, false), p.dim_ansi[1]);
        assert_eq!(p.resolve(AnsiColor::Named(NamedColor::DimRed), true, false, true), p.dim_ansi[1]);
        assert_eq!(
            p.resolve(AnsiColor::Named(NamedColor::DimForeground), true, false, true),
            p.dim_fg
        );

        // Truecolor / extended indexed colors still fall back to dim_rgb().
        let spec = Rgb { r: 150, g: 90, b: 30 };
        assert_eq!(
            p.resolve(AnsiColor::Spec(spec), true, false, true),
            RgbColor::new(100, 60, 20)
        );
    }

    #[test]
    fn bold_promotes_ansi_to_bright_without_bold_weight() {
        let p = ColorPalette::default();
        let make_cell = |fg: AnsiColor, flags: Flags| Cell { c: 'x', fg, flags, ..Cell::default() };

        // Normal ANSI 0..7 + BOLD -> bright 8..15, bold weight disabled.
        let green_bold = cell_to_render(&make_cell(AnsiColor::Named(NamedColor::Green), Flags::BOLD), &p);
        assert_eq!(green_bold.fg, p.ansi[10]);
        assert!(!green_bold.bold);

        let idx_blue_bold = cell_to_render(&make_cell(AnsiColor::Indexed(4), Flags::BOLD), &p);
        assert_eq!(idx_blue_bold.fg, p.ansi[12]);
        assert!(!idx_blue_bold.bold);

        // Already-bright ANSI 8..15 + BOLD -> stays bright, bold weight disabled.
        let bright_cyan_bold =
            cell_to_render(&make_cell(AnsiColor::Named(NamedColor::BrightCyan), Flags::BOLD), &p);
        assert_eq!(bright_cyan_bold.fg, p.ansi[14]);
        assert!(!bright_cyan_bold.bold);

        let idx_bright_red_bold = cell_to_render(&make_cell(AnsiColor::Indexed(9), Flags::BOLD), &p);
        assert_eq!(idx_bright_red_bold.fg, p.ansi[9]);
        assert!(!idx_bright_red_bold.bold);

        // BOLD + DIM keeps dim color (not promoted to bright) and preserves bold flag.
        let red_bold_dim =
            cell_to_render(&make_cell(AnsiColor::Named(NamedColor::Red), Flags::BOLD | Flags::DIM), &p);
        assert_eq!(red_bold_dim.fg, p.dim_ansi[1]);
        assert!(red_bold_dim.bold);

        // Non-ANSI foreground (default Foreground, truecolor, 256-color) keeps bold weight.
        let fg_bold = cell_to_render(&make_cell(AnsiColor::Named(NamedColor::Foreground), Flags::BOLD), &p);
        assert_eq!(fg_bold.fg, p.fg);
        assert!(fg_bold.bold);

        let spec = Rgb { r: 200, g: 120, b: 40 };
        let spec_bold = cell_to_render(&make_cell(AnsiColor::Spec(spec), Flags::BOLD), &p);
        assert_eq!(spec_bold.fg, RgbColor::new(200, 120, 40));
        assert!(spec_bold.bold);

        let idx200_bold = cell_to_render(&make_cell(AnsiColor::Indexed(200), Flags::BOLD), &p);
        assert!(idx200_bold.bold);
    }
}

