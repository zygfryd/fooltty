//! Terminal wheel, mouse selection, link context menu, and SGR/UTF-8/X10 mouse reporting handlers.

use rune::{
    Drag, GesturePhase, Mods, Phase, PointerButton, PointerEvent, PopupItem, PopupMenu, Tx,
    WheelEvent,
};
use term_core::key_encode::{
    KeyMods, MouseAction, MouseButton, TermKey, encode_key, encode_mouse_with_encoding,
    encode_paste,
};

use crate::state::{
    AppState, ContextMenuState, click_count_to_selection_kind, local_xy_to_grid_pos,
};

use super::TERMINAL_FOCUS_KEY;

/// Paste plain text into the active tab, respecting bracketed paste mode (`DECSET 2004`).
pub fn paste_into_active_tab(state: &mut AppState, text: &str) {
    let snap_on_input = state.split_ratio >= 0.9999;
    if let Some(tab) = state.active_tab_mut() {
        if snap_on_input && !tab.engine.is_alt_screen() && tab.engine.display_offset() > 0 {
            tab.engine.scroll_to_bottom();
        }
        let bytes = encode_paste(text, tab.engine.is_bracketed_paste());
        tab.write_pty_owned(bytes);
    }
}

fn mouse_mods(mods: Mods, tx: &Tx, right_alt_held: bool) -> KeyMods {
    let is_alt_gr = tx.key_modifier_state().alt_graph() || right_alt_held;
    KeyMods {
        shift: mods.shift,
        alt: mods.alt && !is_alt_gr,
        ctrl: mods.ctrl,
    }
}

fn pointer_button_to_mouse(button: PointerButton) -> Option<MouseButton> {
    match button {
        PointerButton::Primary => Some(MouseButton::Left),
        PointerButton::Middle => Some(MouseButton::Middle),
        PointerButton::Secondary => Some(MouseButton::Right),
        PointerButton::Back => Some(MouseButton::Back),
        PointerButton::Forward => Some(MouseButton::Forward),
        _ => None,
    }
}

fn consume_wheel_steps(accum: &mut f32, delta: f32, step_px: f32, max_steps: i32) -> i32 {
    if delta == 0.0 || !delta.is_finite() {
        return 0;
    }
    if *accum * delta < 0.0 {
        *accum = 0.0;
    }
    *accum += delta;
    let raw = (*accum / step_px).trunc() as i32;
    if raw == 0 {
        return 0;
    }
    *accum -= (raw as f32) * step_px;
    raw.clamp(-max_steps, max_steps)
}

/// Handle vertical & horizontal mouse wheel scrolling over a terminal grid pane.
pub fn on_terminal_wheel(
    state: &mut AppState,
    ev: WheelEvent,
    tx: &mut Tx,
    start_grid_line: i32,
    pane_rows: usize,
    is_live_pane: bool,
) -> bool {
    if ev.cancelled {
        state.wheel_accum_px = 0.0;
        state.wheel_accum_x_px = 0.0;
        tx.live_only();
        return true;
    }
    if ev.phase == GesturePhase::Began {
        state.wheel_accum_px = 0.0;
        state.wheel_accum_x_px = 0.0;
    }

    let (cols, _, metrics) = state.compute_grid_dims();
    let step_px = (metrics.cell_h * 0.7).max(1.0);
    let pos = local_xy_to_grid_pos(ev.x, ev.y, metrics, cols, pane_rows, start_grid_line);
    let col = pos.col as u16;
    let row = pos.line.max(0) as u16;
    let right_alt_held = state.right_alt_held;

    let Some((mouse_reporting, alt_screen, alt_scroll, encoding, app_cursor)) =
        state.active_tab().map(|tab| {
            (
                tab.engine.is_mouse_reporting(),
                tab.engine.is_alt_screen(),
                tab.engine.is_alternate_scroll(),
                tab.engine.mouse_encoding(),
                tab.engine.is_app_cursor(),
            )
        })
    else {
        return false;
    };

    // If foreground app requested mouse reporting (e.g. `micro`, `tmux`, `vim`), forward wheel
    // events (vertical + horizontal) unless Shift is held to override for local scrolling.
    if is_live_pane && mouse_reporting && !ev.mods.shift {
        let v_steps = consume_wheel_steps(&mut state.wheel_accum_px, ev.dy, step_px, 5);
        let h_steps = consume_wheel_steps(&mut state.wheel_accum_x_px, ev.dx, step_px, 5);
        if ev.phase == GesturePhase::Ended {
            state.wheel_accum_px = 0.0;
            state.wheel_accum_x_px = 0.0;
        }
        let mods = mouse_mods(ev.mods, tx, right_alt_held);
        let mut payload = Vec::new();
        if v_steps != 0 {
            let btn = if v_steps > 0 { MouseButton::WheelUp } else { MouseButton::WheelDown };
            let seq = encode_mouse_with_encoding(btn, MouseAction::Press, col, row, mods, encoding);
            append_repeated(&mut payload, &seq, v_steps.unsigned_abs() as usize);
        }
        if h_steps != 0 {
            let btn = if h_steps > 0 { MouseButton::WheelLeft } else { MouseButton::WheelRight };
            let seq = encode_mouse_with_encoding(btn, MouseAction::Press, col, row, mods, encoding);
            append_repeated(&mut payload, &seq, h_steps.unsigned_abs() as usize);
        }
        if !payload.is_empty()
            && let Some(tab) = state.active_tab_mut()
        {
            tab.write_pty_owned(payload);
        }
        tx.live_only();
        return true;
    }

    // In alternate screen buffer without mouse reporting, forward Up/Down arrows when
    // `ALTERNATE_SCROLL` (`DECSET 1007`) is enabled.
    if is_live_pane && alt_screen {
        if alt_scroll {
            let v_steps = consume_wheel_steps(&mut state.wheel_accum_px, ev.dy, step_px, 5);
            if v_steps != 0 {
                let key = if v_steps > 0 { TermKey::Up } else { TermKey::Down };
                let seq = encode_key(key, KeyMods::NONE, app_cursor);
                let mut payload = Vec::with_capacity(seq.len() * v_steps.unsigned_abs() as usize);
                append_repeated(&mut payload, &seq, v_steps.unsigned_abs() as usize);
                if let Some(tab) = state.active_tab_mut() {
                    tab.write_pty_owned(payload);
                }
            }
        }
        if ev.phase == GesturePhase::Ended {
            state.wheel_accum_px = 0.0;
            state.wheel_accum_x_px = 0.0;
        }
        tx.live_only();
        return true;
    }

    // Primary buffer: scroll scrollback smoothly (positive dy scrolls up into history).
    // Even if wheeled over the bottom live pane while split is open, scrolling up smoothly
    // moves the scrollback pane.
    let scroll_lines = state.config.terminal.mouse_scroll_lines.max(1) as f32;
    let scroll_step_px = (step_px * (3.0 / scroll_lines)).max(1.0);
    let lines = consume_wheel_steps(&mut state.wheel_accum_px, ev.dy, scroll_step_px, i32::MAX);
    if ev.phase == GesturePhase::Ended {
        state.wheel_accum_px = 0.0;
        state.wheel_accum_x_px = 0.0;
    }
    if lines != 0 {
        if let Some(tab) = state.active_tab_mut() {
            tab.engine.scroll_delta(lines);
        }
        state.poke_scrollbar();
    } else {
        tx.live_only();
    }
    true
}

/// Handle press/drag/release on a terminal grid pane:
/// - In mouse-reporting mode (when Shift is not held on `Phase::Down`), forwards Left, Middle,
///   Right, Back, and Forward Press/Motion/Release events with cell-level motion deduplication
///   and guaranteed paired Press/Release delivery.
/// - Otherwise handles primary text selection (char/word/line) and middle-click primary paste.
pub fn on_terminal_drag(
    state: &mut AppState,
    drag: &mut Drag,
    tx: &mut Tx,
    start_grid_line: i32,
    pane_rows: usize,
    is_live_pane: bool,
) {
    if drag.phase == Phase::Down {
        state.context_menu = None;
        tx.focus(TERMINAL_FOCUS_KEY, false);
    }

    let button = tx.button();
    let (cols, _, metrics) = state.compute_grid_dims();
    let pos = local_xy_to_grid_pos(drag.x, drag.y, metrics, cols, pane_rows, start_grid_line);
    let right_alt_held = state.right_alt_held;
    let copy_on_select = state.config.terminal.copy_on_select;

    let Some(tab) = state.active_tab_mut() else {
        return;
    };

    // Latch on `Phase::Down` whether this gesture is owned by terminal mouse reporting so Press
    // and Release always stay paired even if Shift or mouse mode toggles mid-drag.
    let mouse_btn = pointer_button_to_mouse(button);
    if drag.phase == Phase::Down {
        let forward = is_live_pane
            && tab.engine.is_mouse_reporting()
            && !drag.press_mods.shift
            && mouse_btn.is_some();
        drag.data = if forward { 1.0 } else { 0.0 };
    }

    if drag.data > 0.5
        && let Some(mouse_btn) = mouse_btn
    {
        let col = pos.col as u16;
        let row = pos.line.max(0) as u16;
        let raw_mods = if drag.phase == Phase::Down { drag.press_mods } else { tx.mods() };
        let mods = mouse_mods(raw_mods, tx, right_alt_held);
        let encoding = tab.engine.mouse_encoding();
        match drag.phase {
            Phase::Down => {
                tab.last_mouse_cell = Some((col, row));
                let seq =
                    encode_mouse_with_encoding(mouse_btn, MouseAction::Press, col, row, mods, encoding);
                if !seq.is_empty() {
                    tab.write_pty_owned(seq);
                }
            }
            Phase::Move => {
                if tab.engine.is_mouse_drag_reporting() && tab.last_mouse_cell != Some((col, row)) {
                    tab.last_mouse_cell = Some((col, row));
                    let seq = encode_mouse_with_encoding(
                        mouse_btn,
                        MouseAction::Motion,
                        col,
                        row,
                        mods,
                        encoding,
                    );
                    if !seq.is_empty() {
                        tab.write_pty_owned(seq);
                    }
                }
                tx.live_only();
            }
            Phase::Up => {
                tab.last_mouse_cell = None;
                let seq = encode_mouse_with_encoding(
                    mouse_btn,
                    MouseAction::Release,
                    col,
                    row,
                    mods,
                    encoding,
                );
                if !seq.is_empty() {
                    tab.write_pty_owned(seq);
                }
            }
        }
        return;
    }

    match button {
        PointerButton::Primary => {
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
                    if drag.cancelled() {
                        return;
                    }
                    let moved = (drag.dx * drag.dx + drag.dy * drag.dy).sqrt() > 3.0;
                    if drag.clicks <= 1 && !moved {
                        tab.engine.clear_selection();
                    } else {
                        tab.engine.update_selection(pos);
                        if copy_on_select
                            && let Some(sel) = tab.engine.selected_text()
                            && !sel.is_empty()
                        {
                            tx.copy(sel);
                        }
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
        PointerButton::Middle
            if drag.phase == Phase::Up
                && !drag.cancelled()
                && drag.x >= 0.0
                && drag.x <= drag.w
                && drag.y >= 0.0
                && drag.y <= drag.h =>
        {
            on_terminal_middle_press(state, tx);
        }
        _ => {}
    }
}

/// Handle bare pointer motion over the live terminal grid for `DECSET 1003` (any-event motion
/// tracking). Deduplicates by cell coordinate and uses `tx.live_only()` to avoid view rebuilds.
pub fn on_terminal_pointer_move(
    state: &mut AppState,
    ev: PointerEvent,
    tx: &mut Tx,
    start_grid_line: i32,
    pane_rows: usize,
) {
    tx.live_only();
    if ev.pressing {
        return;
    }

    let (cols, _, metrics) = state.compute_grid_dims();
    let pos = local_xy_to_grid_pos(ev.x, ev.y, metrics, cols, pane_rows, start_grid_line);
    let col = pos.col as u16;
    let row = pos.line.max(0) as u16;
    let right_alt_held = state.right_alt_held;
    let raw_mods = tx.mods();

    let Some(tab) = state.active_tab_mut() else {
        return;
    };
    if !tab.engine.is_mouse_motion_reporting() || raw_mods.shift {
        tab.last_mouse_cell = None;
        return;
    }
    if tab.last_mouse_cell == Some((col, row)) {
        return;
    }
    tab.last_mouse_cell = Some((col, row));

    let mods = mouse_mods(raw_mods, tx, right_alt_held);
    let encoding = tab.engine.mouse_encoding();
    let seq = encode_mouse_with_encoding(
        MouseButton::None,
        MouseAction::Motion,
        col,
        row,
        mods,
        encoding,
    );
    if !seq.is_empty() {
        tab.write_pty_owned(seq);
    }
}

/// Handle right-click on a terminal grid pane (Copy selected text and/or Copy Link, Section 6).
/// Suppressed when the live pane is in mouse-reporting mode unless Shift is held.
pub fn on_terminal_secondary_press(
    state: &mut AppState,
    ev: PointerEvent,
    tx: &mut Tx,
    start_grid_line: i32,
    pane_rows: usize,
    is_live_pane: bool,
) {
    if is_live_pane
        && !tx.mods().shift
        && state
            .active_tab()
            .is_some_and(|tab| tab.engine.is_mouse_reporting())
    {
        return;
    }

    let (cols, _, metrics) = state.compute_grid_dims();
    let pos = local_xy_to_grid_pos(ev.x, ev.y, metrics, cols, pane_rows, start_grid_line);

    let (selected_text, link_url, command_text, output_text) = match state.active_tab() {
        Some(tab) => (
            tab.engine.selected_text(),
            tab.engine.link_at(pos.line, pos.col),
            tab.engine.command_text_at(pos),
            tab.engine.output_text_at(pos),
        ),
        None => return,
    };

    if selected_text.is_none()
        && link_url.is_none()
        && command_text.is_none()
        && output_text.is_none()
    {
        state.context_menu = None;
        return;
    }

    let press = ev.window();
    // Use native popup menu on platforms that support it (macOS), or crisp dark in-window menu (Linux).
    if rune::popup_menu_supported() {
        let mut items = Vec::new();
        if selected_text.is_some() {
            items.push(PopupItem::new("copy", "Copy"));
        }
        if link_url.is_some() {
            items.push(PopupItem::new("copy_link", "Copy Link"));
        }
        if command_text.is_some() {
            items.push(PopupItem::new("copy_command", "Copy Command"));
        }
        if output_text.is_some() {
            items.push(PopupItem::new("copy_output", "Copy Output"));
        }
        let menu = PopupMenu::new().items(items);
        let sel_clone = selected_text.clone();
        let link_clone = link_url.clone();
        let cmd_clone = command_text.clone();
        let out_clone = output_text.clone();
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
            Some("copy_command") => {
                if let Some(cmd) = cmd_clone {
                    tx.copy(cmd);
                }
            }
            Some("copy_output") => {
                if let Some(out) = out_clone {
                    tx.copy(out);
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
            command_text,
            output_text,
        });
    }
}

/// Handle middle-click paste from Linux primary selection (Section 6).
pub fn on_terminal_middle_press(_state: &mut AppState, tx: &mut Tx) {
    tx.read_primary_selection(|s: &mut AppState, text, _| {
        if let Some(text) = text
            && !text.is_empty()
        {
            paste_into_active_tab(s, &text);
        }
    });
}

fn append_repeated(out: &mut Vec<u8>, seq: &[u8], count: usize) {
    if seq.is_empty() || count == 0 {
        return;
    }
    out.reserve(seq.len() * count);
    for _ in 0..count {
        out.extend_from_slice(seq);
    }
}
