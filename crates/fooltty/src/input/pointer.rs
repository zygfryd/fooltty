//! Terminal wheel, mouse selection, link context menu, and SGR mouse reporting handlers.

use rune::{Drag, Phase, PointerPress, PopupItem, PopupMenu, Tx, WheelEvent};
use term_core::key_encode::{
    KeyMods, MouseAction, MouseButton, TermKey, encode_key, encode_mouse, encode_paste,
};

use crate::state::{
    AppState, ContextMenuState, click_count_to_selection_kind, local_xy_to_grid_pos,
};

use super::TERMINAL_FOCUS_KEY;

/// Paste plain text into the active tab, respecting bracketed paste mode (`DECSET 2004`).
pub fn paste_into_active_tab(state: &mut AppState, text: &str) {
    if let Some(tab) = state.active_tab_mut() {
        let bytes = encode_paste(text, tab.engine.is_bracketed_paste());
        tab.write_pty_owned(bytes);
    }
}

/// Handle mouse wheel scrolling over a terminal grid pane.
pub fn on_terminal_wheel(state: &mut AppState, ev: WheelEvent, is_bottom_live_pane: bool) -> bool {
    let (_, _, metrics) = state.compute_grid_dims();
    let Some(tab) = state.active_tab_mut() else {
        return false;
    };

    // If foreground app requested mouse reporting (e.g. `micro`), forward SGR wheel events!
    if tab.engine.is_mouse_reporting() && !ev.mods.shift {
        let col = (ev.x / metrics.cell_w).floor().max(0.0) as u16;
        let row = (ev.y / metrics.cell_h).floor().max(0.0) as u16;
        let btn = if ev.dy > 0.0 { MouseButton::WheelUp } else { MouseButton::WheelDown };
        let steps = (ev.dy.abs() / metrics.cell_h).ceil().clamp(1.0, 5.0) as usize;
        let mods = KeyMods { shift: ev.mods.shift, alt: ev.mods.alt, ctrl: ev.mods.ctrl };
        let sgr = tab.engine.is_sgr_mouse();
        let seq = encode_mouse(btn, MouseAction::Press, col, row, mods, sgr);
        tab.write_pty_owned(repeat_bytes(seq, steps));
        return true;
    }

    // In alternate screen buffer without mouse reporting, forward Up/Down arrows (standard alternate scroll).
    if tab.engine.is_alt_screen() {
        let key = if ev.dy > 0.0 { TermKey::Up } else { TermKey::Down };
        let steps = (ev.dy.abs() / metrics.cell_h).ceil().clamp(1.0, 5.0) as usize;
        let seq = encode_key(key, KeyMods::NONE, tab.engine.is_app_cursor());
        tab.write_pty_owned(repeat_bytes(seq, steps));
        return true;
    }

    // Primary buffer: scroll scrollback smoothly (positive dy scrolls up into history).
    // Even if wheeled over the bottom live pane while split is open, scrolling up smoothly
    // moves the scrollback pane.
    let _ = is_bottom_live_pane;
    state.wheel_accum_px += ev.dy;
    let lines = (state.wheel_accum_px / (metrics.cell_h * 0.7)).trunc() as i32;
    if lines != 0 {
        state.wheel_accum_px -= (lines as f32) * (metrics.cell_h * 0.7);
        if let Some(tab) = state.active_tab_mut() {
            tab.engine.scroll_delta(lines);
        }
        state.poke_scrollbar();
    }
    true
}

/// Handle left-button press/drag/release on a terminal grid pane (both SGR mouse reporting and text selection).
pub fn on_terminal_drag(
    state: &mut AppState,
    drag: &mut Drag,
    tx: &mut Tx,
    start_grid_line: i32,
    pane_rows: usize,
    is_live_pane: bool,
) {
    state.context_menu = None;
    tx.focus(TERMINAL_FOCUS_KEY, false);

    let (cols, _, metrics) = state.compute_grid_dims();
    let pos = local_xy_to_grid_pos(drag.x, drag.y, metrics, cols, pane_rows, start_grid_line);

    let Some(tab) = state.active_tab_mut() else {
        return;
    };

    // Forward SGR/X10 mouse events to TUI apps (`micro`, `htop`, `tmux`) when enabled and Shift is NOT held.
    if is_live_pane && tab.engine.is_mouse_reporting() && !drag.press_mods.shift {
        let col = pos.col as u16;
        let row = pos.line.max(0) as u16;
        let mods = KeyMods {
            shift: drag.press_mods.shift,
            alt: drag.press_mods.alt,
            ctrl: drag.press_mods.ctrl,
        };
        let sgr = tab.engine.is_sgr_mouse();
        match drag.phase {
            Phase::Down => {
                let seq = encode_mouse(MouseButton::Left, MouseAction::Press, col, row, mods, sgr);
                tab.write_pty_owned(seq);
            }
            Phase::Move if tab.engine.is_mouse_drag_reporting() => {
                let seq = encode_mouse(MouseButton::Left, MouseAction::Motion, col, row, mods, sgr);
                tab.write_pty_owned(seq);
            }
            Phase::Up => {
                let seq = encode_mouse(MouseButton::Left, MouseAction::Release, col, row, mods, sgr);
                tab.write_pty_owned(seq);
            }
            _ => {}
        }
        return;
    }

    // Standard terminal text selection (supports drag, double-click word, triple-click line across scrollback).
    match drag.phase {
        Phase::Down => {
            let kind = click_count_to_selection_kind(drag.clicks);
            tab.engine.start_selection(pos, kind);
        }
        Phase::Move => {
            tab.engine.update_selection(pos);
        }
        Phase::Up => {
            let moved = (drag.dx * drag.dx + drag.dy * drag.dy).sqrt() > 3.0;
            if drag.clicks <= 1 && !moved {
                tab.engine.clear_selection();
            } else {
                tab.engine.update_selection(pos);
                // Offer selection to Linux X11/Wayland PRIMARY selection for middle-click paste (Section 6).
                tx.offer_primary_selection(|s: &AppState| {
                    s.active_tab()
                        .and_then(|t| t.engine.selected_text())
                        .unwrap_or_default()
                });
            }
        }
    }
}

/// Handle right-click on a terminal grid pane (Copy selected text and/or Copy Link, Section 6).
pub fn on_terminal_secondary_press(
    state: &mut AppState,
    press: PointerPress,
    local_x: f32,
    local_y: f32,
    tx: &mut Tx,
    start_grid_line: i32,
    pane_rows: usize,
) {
    let (cols, _, metrics) = state.compute_grid_dims();
    let pos = local_xy_to_grid_pos(local_x, local_y, metrics, cols, pane_rows, start_grid_line);

    let (selected_text, link_url) = match state.active_tab() {
        Some(tab) => (
            tab.engine.selected_text(),
            tab.engine.link_at(pos.line, pos.col),
        ),
        None => return,
    };

    if selected_text.is_none() && link_url.is_none() {
        state.context_menu = None;
        return;
    }

    // Use native popup menu on platforms that support it (macOS), or crisp dark in-window menu (Linux).
    if rune::popup_menu_supported() {
        let mut items = Vec::new();
        if selected_text.is_some() {
            items.push(PopupItem::new("copy", "Copy"));
        }
        if link_url.is_some() {
            items.push(PopupItem::new("copy_link", "Copy Link"));
        }
        let menu = PopupMenu::new().items(items);
        let sel_clone = selected_text.clone();
        let link_clone = link_url.clone();
        tx.popup_menu(menu, press, move |_s: &mut AppState, picked, tx| match picked {
            Some("copy") => {
                if let Some(txt) = sel_clone {
                    tx.copy(txt);
                }
            }
            Some("copy_link") => {
                if let Some(url) = link_clone {
                    tx.copy(url);
                }
            }
            _ => {}
        });
    } else {
        state.context_menu = Some(ContextMenuState {
            x: press.x,
            y: press.y,
            selected_text,
            link_url,
        });
    }
}

/// Handle middle-click paste from Linux primary selection (Section 6).
pub fn on_terminal_middle_press(_state: &mut AppState, tx: &mut Tx) {
    tx.read_primary_selection(|s: &mut AppState, text, _| {
        if let Some(text) = text
            && !text.is_empty() {
                paste_into_active_tab(s, &text);
            }
    });
}

fn repeat_bytes(seq: Vec<u8>, count: usize) -> Vec<u8> {
    if count <= 1 || seq.is_empty() {
        return seq;
    }
    let mut out = Vec::with_capacity(seq.len() * count);
    for _ in 0..count {
        out.extend_from_slice(&seq);
    }
    out
}
