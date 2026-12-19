//! Serializable VT state snapshot & VT replay encoding for Linux `memfd_create` live restart.
//! Preserves BOTH primary (including 10k+ scrollback) and alternate screen buffers, full SGR
//! attributes (bold, dim, italic, underline styles, strikeout, truecolor, OSC 8 links), cursor
//! position/shape, and active terminal modes.

use std::path::PathBuf;

use alacritty_terminal::grid::{Dimensions, Grid};
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::TermMode;
use alacritty_terminal::term::cell::{Cell, Flags};
use serde::{Deserialize, Serialize};

use super::palette::{
    ColorPalette, RenderCell, RgbColor, TermCursorShape, UnderlineStyle, cell_to_render,
};

/// Serializable VT grid + modes snapshot for Linux live restart (`memfd_create`).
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
    pub active_grid: GridSnapshot,
    /// When `primary_active == false` (tab is inside `micro`/`less`/TUI), this holds the
    /// underlying primary screen + scrollback so exiting the TUI after restart restores it!
    #[serde(default)]
    pub primary_grid_backup: Option<GridSnapshot>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GridSnapshot {
    pub history_lines: Vec<SnapshotLine>,
    pub screen_lines: Vec<SnapshotLine>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotLine {
    pub cells: Vec<RenderCell>,
    pub wraps: bool,
}

pub(crate) fn export_grid_snapshot(grid: &Grid<Cell>, palette: &ColorPalette) -> GridSnapshot {
    let cols = grid.columns();
    let hist = grid.history_size();
    let screen = grid.screen_lines();

    let mut history_lines = Vec::with_capacity(hist);
    for ln in (-(hist as i32))..0 {
        history_lines.push(export_line(&grid[Line(ln)], cols, palette));
    }
    let mut screen_lines = Vec::with_capacity(screen);
    for ln in 0..(screen as i32) {
        screen_lines.push(export_line(&grid[Line(ln)], cols, palette));
    }
    GridSnapshot { history_lines, screen_lines }
}

fn export_line(
    row: &alacritty_terminal::grid::Row<Cell>,
    cols: usize,
    palette: &ColorPalette,
) -> SnapshotLine {
    let mut cells = Vec::with_capacity(cols);
    for c in 0..cols {
        cells.push(cell_to_render(&row[Column(c)], palette));
    }
    let wraps = row[Column(cols.saturating_sub(1))].flags.contains(Flags::WRAPLINE);
    SnapshotLine { cells, wraps }
}

pub(crate) fn encode_snapshot_as_vt_replay(snap: &VtSnapshot) -> Vec<u8> {
    let mut out = Vec::with_capacity(65536);

    if snap.primary_active {
        write_grid_lines(&mut out, &snap.active_grid);
    } else {
        // Replay underlying primary screen + scrollback FIRST, then enter alternate screen
        // and replay the live TUI frame so exiting the TUI after restart restores scrollback!
        if let Some(ref primary) = snap.primary_grid_backup {
            write_grid_lines(&mut out, primary);
            out.extend_from_slice(b"\x1b[0m");
        }
        out.extend_from_slice(b"\x1b[?1049h\x1b[H");
        write_grid_lines(&mut out, &snap.active_grid);
    }

    // Reset SGR and restore cursor position
    out.extend_from_slice(b"\x1b[0m");
    let r = snap.cursor_row.min(snap.rows.saturating_sub(1)) + 1;
    let c = snap.cursor_col.min(snap.cols.saturating_sub(1)) + 1;
    out.extend_from_slice(format!("\x1b[{r};{c}H").as_bytes());

    // Restore cursor shape (DECSCUSR)
    let decscusr = match snap.cursor_shape {
        TermCursorShape::Block | TermCursorShape::HollowBlock => 2,
        TermCursorShape::Underline => 4,
        TermCursorShape::Beam => 6,
        TermCursorShape::Hidden => 2,
    };
    out.extend_from_slice(format!("\x1b[{decscusr} q").as_bytes());

    // Restore active terminal modes
    let modes = TermMode::from_bits_truncate(snap.mode_bits);
    if !modes.contains(TermMode::SHOW_CURSOR) {
        out.extend_from_slice(b"\x1b[?25l");
    }
    if modes.contains(TermMode::APP_CURSOR) {
        out.extend_from_slice(b"\x1b[?1h");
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
    if modes.contains(TermMode::SGR_MOUSE) {
        out.extend_from_slice(b"\x1b[?1006h");
    }
    if modes.contains(TermMode::FOCUS_IN_OUT) {
        out.extend_from_slice(b"\x1b[?1004h");
    }
    out
}

fn write_grid_lines(out: &mut Vec<u8>, grid: &GridSnapshot) {
    let total_lines = grid.history_lines.len() + grid.screen_lines.len();
    for (idx, line) in grid.history_lines.iter().chain(grid.screen_lines.iter()).enumerate() {
        write_snapshot_line(out, line);
        if idx + 1 < total_lines && !line.wraps {
            out.extend_from_slice(b"\r\n");
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SgrState {
    fg: RgbColor,
    bg: RgbColor,
    bold: bool,
    dim: bool,
    italic: bool,
    strikeout: bool,
    ul: UnderlineStyle,
}

fn write_snapshot_line(out: &mut Vec<u8>, line: &SnapshotLine) {
    let end = if line.wraps {
        line.cells.len()
    } else {
        line.cells
            .iter()
            .rposition(|c| {
                c.ch != ' '
                    || c.bg != RgbColor::BLACK
                    || c.underline != UnderlineStyle::None
                    || c.strikeout
                    || c.hyperlink.is_some()
            })
            .map_or(0, |i| i + 1)
    };

    let mut prev_sgr: Option<SgrState> = None;
    let mut prev_hl: Option<&str> = None;

    for cell in &line.cells[..end] {
        if cell.wide_spacer || cell.leading_wide_spacer {
            continue;
        }
        let hl = cell.hyperlink.as_deref();
        if hl != prev_hl {
            if prev_hl.is_some() {
                out.extend_from_slice(b"\x1b]8;;\x1b\\");
            }
            if let Some(uri) = hl {
                out.extend_from_slice(format!("\x1b]8;;{uri}\x1b\\").as_bytes());
            }
            prev_hl = hl;
        }

        let cur = SgrState {
            fg: cell.fg,
            bg: cell.bg,
            bold: cell.bold,
            dim: cell.dim,
            italic: cell.italic,
            strikeout: cell.strikeout,
            ul: cell.underline,
        };
        if prev_sgr != Some(cur) {
            out.extend_from_slice(b"\x1b[0");
            if cur.bold {
                out.extend_from_slice(b";1");
            }
            if cur.dim {
                out.extend_from_slice(b";2");
            }
            if cur.italic {
                out.extend_from_slice(b";3");
            }
            match cur.ul {
                UnderlineStyle::None => {}
                UnderlineStyle::Single => out.extend_from_slice(b";4"),
                UnderlineStyle::Double => out.extend_from_slice(b";4:2"),
                UnderlineStyle::Curly => out.extend_from_slice(b";4:3"),
                UnderlineStyle::Dotted => out.extend_from_slice(b";4:4"),
                UnderlineStyle::Dashed => out.extend_from_slice(b";4:5"),
            }
            if cur.strikeout {
                out.extend_from_slice(b";9");
            }
            out.extend_from_slice(
                format!(
                    ";38;2;{};{};{};48;2;{};{};{}m",
                    cur.fg.r, cur.fg.g, cur.fg.b, cur.bg.r, cur.bg.g, cur.bg.b
                )
                .as_bytes(),
            );
            prev_sgr = Some(cur);
        }

        let mut buf = [0u8; 4];
        out.extend_from_slice(cell.ch.encode_utf8(&mut buf).as_bytes());
        for &z in &cell.zerowidth {
            out.extend_from_slice(z.encode_utf8(&mut buf).as_bytes());
        }
    }
    if prev_hl.is_some() {
        out.extend_from_slice(b"\x1b]8;;\x1b\\");
    }
}
