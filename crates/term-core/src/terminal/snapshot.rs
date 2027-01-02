//! Compact VT replay snapshot encoding for Linux `memfd_create` live restart.
//!
//! Encodes both primary (including 10k+ scrollback) and alternate screen buffers directly
//! from `&Grid<Cell>` into a minimal VT escape stream (`vt_replay`), avoiding per-cell heap
//! allocations and JSON bloat (hundreds of times smaller and faster than per-cell JSON).

use std::io::Write;
use std::path::PathBuf;

use alacritty_terminal::grid::{Dimensions, Grid};
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::TermMode;
use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::vte::ansi::{Color as AnsiColor, NamedColor, Rgb};
use serde::{Deserialize, Serialize};

use super::osc133::CommandBlock;
use super::palette::{ColorPalette, TermCursorShape, UnderlineStyle};

/// Compact serializable VT state snapshot for Linux live restart (`memfd_create`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VtSnapshot {
    pub cols: u16,
    pub rows: u16,
    pub primary_active: bool,
    pub display_offset: usize,
    pub mode_bits: u32,
    pub cursor_col: u16,
    pub cursor_row: u16,
    pub cursor_shape: TermCursorShape,
    pub title: Option<String>,
    pub osc7_cwd: Option<PathBuf>,
    #[serde(default)]
    pub command_blocks: Vec<CommandBlock>,
    /// Compact VT replay stream (raw bytes, stored outside JSON in the `memfd` binary envelope).
    #[serde(skip)]
    pub vt_replay: Vec<u8>,
}

pub(crate) fn write_grid_as_vt_replay(out: &mut Vec<u8>, grid: &Grid<Cell>, palette: &ColorPalette) {
    let cols = grid.columns();
    let hist = grid.history_size();
    let screen = grid.screen_lines();
    let total_lines = hist + screen;

    let mut prev_sgr: Option<RawCellSgr> = None;
    let mut prev_hl: Option<String> = None;
    let mut utf8_buf = [0u8; 4];

    for (idx, ln) in ((-(hist as i32))..(screen as i32)).enumerate() {
        let row = &grid[Line(ln)];
        let wraps = cols > 0 && row[Column(cols - 1)].flags.contains(Flags::WRAPLINE);

        let end = if wraps {
            cols
        } else {
            let mut last = 0;
            for c in (0..cols).rev() {
                let cell = &row[Column(c)];
                if cell.c != ' '
                    || !is_default_bg(cell)
                    || cell.flags.intersects(
                        Flags::UNDERLINE
                            | Flags::DOUBLE_UNDERLINE
                            | Flags::UNDERCURL
                            | Flags::DOTTED_UNDERLINE
                            | Flags::DASHED_UNDERLINE
                            | Flags::STRIKEOUT,
                    )
                    || cell.hyperlink().is_some()
                {
                    last = c + 1;
                    break;
                }
            }
            last
        };

        for c in 0..end {
            let cell = &row[Column(c)];
            let flags = cell.flags;
            if flags.intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER) {
                continue;
            }

            let hl_obj = cell.hyperlink();
            let hl = hl_obj.as_ref().map(|h| h.uri());
            if hl != prev_hl.as_deref() {
                if prev_hl.is_some() {
                    out.extend_from_slice(b"\x1b]8;;\x1b\\");
                }
                if let Some(uri) = hl {
                    out.extend_from_slice(b"\x1b]8;;");
                    out.extend_from_slice(uri.as_bytes());
                    out.extend_from_slice(b"\x1b\\");
                }
                prev_hl = hl.map(str::to_owned);
            }

            let cur = RawCellSgr::from_cell(cell);
            if prev_sgr != Some(cur) {
                write_sgr(out, cur, palette);
                prev_sgr = Some(cur);
            }

            out.extend_from_slice(cell.c.encode_utf8(&mut utf8_buf).as_bytes());
            if let Some(zws) = cell.zerowidth() {
                for &z in zws {
                    out.extend_from_slice(z.encode_utf8(&mut utf8_buf).as_bytes());
                }
            }
        }

        if prev_hl.is_some() {
            out.extend_from_slice(b"\x1b]8;;\x1b\\");
            prev_hl = None;
        }
        if idx + 1 < total_lines && !wraps {
            if prev_sgr.is_some_and(|s| !s.is_default()) {
                out.extend_from_slice(b"\x1b[0m");
                prev_sgr = Some(RawCellSgr::DEFAULT);
            }
            out.extend_from_slice(b"\r\n");
        }
    }
}

pub(crate) fn write_vt_trailer(
    out: &mut Vec<u8>,
    cols: u16,
    rows: u16,
    cursor_col: u16,
    cursor_row: u16,
    cursor_override: Option<TermCursorShape>,
    mode_bits: u32,
) {
    out.extend_from_slice(b"\x1b[0m");
    let r = cursor_row.min(rows.saturating_sub(1)) + 1;
    let c = cursor_col.min(cols.saturating_sub(1)) + 1;
    let _ = write!(out, "\x1b[{r};{c}H");

    if let Some(cursor_shape) = cursor_override {
        let decscusr = match cursor_shape {
            TermCursorShape::Block | TermCursorShape::HollowBlock => 2,
            TermCursorShape::Underline => 4,
            TermCursorShape::Beam => 6,
            TermCursorShape::Hidden => 2,
        };
        let _ = write!(out, "\x1b[{decscusr} q");
    }

    let modes = TermMode::from_bits_truncate(mode_bits);
    if !modes.contains(TermMode::SHOW_CURSOR) {
        out.extend_from_slice(b"\x1b[?25l");
    }
    if modes.contains(TermMode::APP_CURSOR) {
        out.extend_from_slice(b"\x1b[?1h");
    }
    if modes.contains(TermMode::APP_KEYPAD) {
        out.extend_from_slice(b"\x1b=");
    }
    if modes.contains(TermMode::LINE_FEED_NEW_LINE) {
        out.extend_from_slice(b"\x1b[20h");
    }
    if modes.contains(TermMode::BRACKETED_PASTE) {
        out.extend_from_slice(b"\x1b[?2004h");
    }
    if modes.contains(TermMode::MOUSE_REPORT_CLICK) {
        out.extend_from_slice(b"\x1b[?1000h");
    }
    if modes.contains(TermMode::MOUSE_DRAG) {
        out.extend_from_slice(b"\x1b[?1002h");
    }
    if modes.contains(TermMode::MOUSE_MOTION) {
        out.extend_from_slice(b"\x1b[?1003h");
    }
    if modes.contains(TermMode::UTF8_MOUSE) {
        out.extend_from_slice(b"\x1b[?1005h");
    }
    if modes.contains(TermMode::SGR_MOUSE) {
        out.extend_from_slice(b"\x1b[?1006h");
    }
    if !modes.contains(TermMode::ALTERNATE_SCROLL) {
        out.extend_from_slice(b"\x1b[?1007l");
    }
    if modes.contains(TermMode::FOCUS_IN_OUT) {
        out.extend_from_slice(b"\x1b[?1004h");
    }
    let mut kitty_flags = 0u8;
    if modes.contains(TermMode::DISAMBIGUATE_ESC_CODES) {
        kitty_flags |= 1 << 0;
    }
    if modes.contains(TermMode::REPORT_EVENT_TYPES) {
        kitty_flags |= 1 << 1;
    }
    if modes.contains(TermMode::REPORT_ALTERNATE_KEYS) {
        kitty_flags |= 1 << 2;
    }
    if modes.contains(TermMode::REPORT_ALL_KEYS_AS_ESC) {
        kitty_flags |= 1 << 3;
    }
    if modes.contains(TermMode::REPORT_ASSOCIATED_TEXT) {
        kitty_flags |= 1 << 4;
    }
    if kitty_flags != 0 {
        let _ = write!(out, "\x1b[>{kitty_flags}u");
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RawCellSgr {
    fg: AnsiColor,
    bg: AnsiColor,
    bold: bool,
    dim: bool,
    italic: bool,
    inverse: bool,
    hidden: bool,
    strikeout: bool,
    underline: UnderlineStyle,
}

impl RawCellSgr {
    const DEFAULT: Self = Self {
        fg: AnsiColor::Named(NamedColor::Foreground),
        bg: AnsiColor::Named(NamedColor::Background),
        bold: false,
        dim: false,
        italic: false,
        inverse: false,
        hidden: false,
        strikeout: false,
        underline: UnderlineStyle::None,
    };

    #[inline]
    fn from_cell(cell: &Cell) -> Self {
        let flags = cell.flags;
        let underline = if flags.contains(Flags::DOUBLE_UNDERLINE) {
            UnderlineStyle::Double
        } else if flags.contains(Flags::UNDERCURL) {
            UnderlineStyle::Curly
        } else if flags.contains(Flags::DOTTED_UNDERLINE) {
            UnderlineStyle::Dotted
        } else if flags.contains(Flags::DASHED_UNDERLINE) {
            UnderlineStyle::Dashed
        } else if flags.contains(Flags::UNDERLINE) {
            UnderlineStyle::Single
        } else {
            UnderlineStyle::None
        };
        Self {
            fg: cell.fg,
            bg: cell.bg,
            bold: flags.contains(Flags::BOLD),
            dim: flags.contains(Flags::DIM),
            italic: flags.contains(Flags::ITALIC),
            inverse: flags.contains(Flags::INVERSE),
            hidden: flags.contains(Flags::HIDDEN),
            strikeout: flags.contains(Flags::STRIKEOUT),
            underline,
        }
    }

    #[inline]
    fn is_default(self) -> bool {
        self == Self::DEFAULT
    }
}

#[inline]
fn is_default_bg(cell: &Cell) -> bool {
    !cell.flags.contains(Flags::INVERSE) && cell.bg == AnsiColor::Named(NamedColor::Background)
}

#[inline]
fn is_dim_named_fg(color: AnsiColor) -> bool {
    matches!(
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
    )
}

fn write_sgr(out: &mut Vec<u8>, cur: RawCellSgr, palette: &ColorPalette) {
    out.extend_from_slice(b"\x1b[0");
    if cur.bold {
        out.extend_from_slice(b";1");
    }
    if cur.dim || is_dim_named_fg(cur.fg) {
        out.extend_from_slice(b";2");
    }
    if cur.italic {
        out.extend_from_slice(b";3");
    }
    match cur.underline {
        UnderlineStyle::None => {}
        UnderlineStyle::Single => out.extend_from_slice(b";4"),
        UnderlineStyle::Double => out.extend_from_slice(b";4:2"),
        UnderlineStyle::Curly => out.extend_from_slice(b";4:3"),
        UnderlineStyle::Dotted => out.extend_from_slice(b";4:4"),
        UnderlineStyle::Dashed => out.extend_from_slice(b";4:5"),
    }
    if cur.inverse {
        out.extend_from_slice(b";7");
    }
    if cur.hidden {
        out.extend_from_slice(b";8");
    }
    if cur.strikeout {
        out.extend_from_slice(b";9");
    }
    match cur.fg {
        AnsiColor::Named(
            NamedColor::Foreground
            | NamedColor::BrightForeground
            | NamedColor::Cursor
            | NamedColor::DimForeground,
        ) => {}
        AnsiColor::Named(NamedColor::Black | NamedColor::DimBlack) => out.extend_from_slice(b";30"),
        AnsiColor::Named(NamedColor::Red | NamedColor::DimRed) => out.extend_from_slice(b";31"),
        AnsiColor::Named(NamedColor::Green | NamedColor::DimGreen) => out.extend_from_slice(b";32"),
        AnsiColor::Named(NamedColor::Yellow | NamedColor::DimYellow) => {
            out.extend_from_slice(b";33")
        }
        AnsiColor::Named(NamedColor::Blue | NamedColor::DimBlue) => out.extend_from_slice(b";34"),
        AnsiColor::Named(NamedColor::Magenta | NamedColor::DimMagenta) => {
            out.extend_from_slice(b";35")
        }
        AnsiColor::Named(NamedColor::Cyan | NamedColor::DimCyan) => out.extend_from_slice(b";36"),
        AnsiColor::Named(NamedColor::White | NamedColor::DimWhite) => out.extend_from_slice(b";37"),
        AnsiColor::Named(NamedColor::BrightBlack) => out.extend_from_slice(b";90"),
        AnsiColor::Named(NamedColor::BrightRed) => out.extend_from_slice(b";91"),
        AnsiColor::Named(NamedColor::BrightGreen) => out.extend_from_slice(b";92"),
        AnsiColor::Named(NamedColor::BrightYellow) => out.extend_from_slice(b";93"),
        AnsiColor::Named(NamedColor::BrightBlue) => out.extend_from_slice(b";94"),
        AnsiColor::Named(NamedColor::BrightMagenta) => out.extend_from_slice(b";95"),
        AnsiColor::Named(NamedColor::BrightCyan) => out.extend_from_slice(b";96"),
        AnsiColor::Named(NamedColor::BrightWhite) => out.extend_from_slice(b";97"),
        AnsiColor::Named(NamedColor::Background) => {
            out.extend_from_slice(b";38;2;");
            push_u8(out, palette.bg.r);
            out.push(b';');
            push_u8(out, palette.bg.g);
            out.push(b';');
            push_u8(out, palette.bg.b);
        }
        AnsiColor::Indexed(idx) => {
            out.extend_from_slice(b";38;5;");
            push_u8(out, idx);
        }
        AnsiColor::Spec(Rgb { r, g, b }) => {
            out.extend_from_slice(b";38;2;");
            push_u8(out, r);
            out.push(b';');
            push_u8(out, g);
            out.push(b';');
            push_u8(out, b);
        }
    }
    match cur.bg {
        AnsiColor::Named(NamedColor::Background) => {}
        AnsiColor::Named(NamedColor::Black | NamedColor::DimBlack) => out.extend_from_slice(b";40"),
        AnsiColor::Named(NamedColor::Red | NamedColor::DimRed) => out.extend_from_slice(b";41"),
        AnsiColor::Named(NamedColor::Green | NamedColor::DimGreen) => out.extend_from_slice(b";42"),
        AnsiColor::Named(NamedColor::Yellow | NamedColor::DimYellow) => {
            out.extend_from_slice(b";43")
        }
        AnsiColor::Named(NamedColor::Blue | NamedColor::DimBlue) => out.extend_from_slice(b";44"),
        AnsiColor::Named(NamedColor::Magenta | NamedColor::DimMagenta) => {
            out.extend_from_slice(b";45")
        }
        AnsiColor::Named(NamedColor::Cyan | NamedColor::DimCyan) => out.extend_from_slice(b";46"),
        AnsiColor::Named(NamedColor::White | NamedColor::DimWhite) => out.extend_from_slice(b";47"),
        AnsiColor::Named(NamedColor::BrightBlack) => out.extend_from_slice(b";100"),
        AnsiColor::Named(NamedColor::BrightRed) => out.extend_from_slice(b";101"),
        AnsiColor::Named(NamedColor::BrightGreen) => out.extend_from_slice(b";102"),
        AnsiColor::Named(NamedColor::BrightYellow) => out.extend_from_slice(b";103"),
        AnsiColor::Named(NamedColor::BrightBlue) => out.extend_from_slice(b";104"),
        AnsiColor::Named(NamedColor::BrightMagenta) => out.extend_from_slice(b";105"),
        AnsiColor::Named(NamedColor::BrightCyan) => out.extend_from_slice(b";106"),
        AnsiColor::Named(NamedColor::BrightWhite) => out.extend_from_slice(b";107"),
        AnsiColor::Named(
            NamedColor::Foreground
            | NamedColor::BrightForeground
            | NamedColor::DimForeground
            | NamedColor::Cursor,
        ) => {
            out.extend_from_slice(b";48;2;");
            push_u8(out, palette.fg.r);
            out.push(b';');
            push_u8(out, palette.fg.g);
            out.push(b';');
            push_u8(out, palette.fg.b);
        }
        AnsiColor::Indexed(idx) => {
            out.extend_from_slice(b";48;5;");
            push_u8(out, idx);
        }
        AnsiColor::Spec(Rgb { r, g, b }) => {
            out.extend_from_slice(b";48;2;");
            push_u8(out, r);
            out.push(b';');
            push_u8(out, g);
            out.push(b';');
            push_u8(out, b);
        }
    }
    out.push(b'm');
}

#[inline]
fn push_u8(out: &mut Vec<u8>, mut v: u8) {
    if v >= 100 {
        out.push(b'0' + v / 100);
        v %= 100;
        out.push(b'0' + v / 10);
        out.push(b'0' + v % 10);
    } else if v >= 10 {
        out.push(b'0' + v / 10);
        out.push(b'0' + v % 10);
    } else {
        out.push(b'0' + v);
    }
}
