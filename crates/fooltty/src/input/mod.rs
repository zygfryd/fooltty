//! Keyboard, Alt/AltGr disambiguation, clipboard/primary selection, scrollback wheel,
//! mouse selection, link right-click context menus, and SGR mouse reporting handlers.

use rune::{Key, KeyEvent, KeyPlatform, Modifier, Tx};
use term_core::key_encode::{KeyMods, TermKey, encode_key};
use term_core::pty::spawn_new_window_process;

use crate::state::{ActiveModalId, AppState, SecureModalFocus, StartupModalFocus};

mod modals;
mod pointer;

use modals::{handle_secure_modal_key, handle_ssh_modal_key, handle_startup_password_key};
use pointer::paste_into_active_tab;
pub use pointer::{
    on_terminal_drag, on_terminal_middle_press, on_terminal_secondary_press, on_terminal_wheel,
};

pub const TERMINAL_FOCUS_KEY: &str = "terminal-viewport";
pub const SEARCH_INPUT_KEY: &str = "search-input";
pub const SECURE_INPUT_KEY: &str = "secure-input";
pub const STARTUP_PASSWORD_KEY: &str = "startup-password-input";
pub const STARTUP_CONFIRM_PASSWORD_KEY: &str = "startup-confirm-password-input";

/// Keep keyboard focus synchronized with the active tab's overlay state so macOS
/// `EnableSecureEventInput` activates ONLY while the Secure Input field itself is focused
/// (after its 0.5s grace period) and releases immediately on tab switch, button focus, or dismiss.
pub fn sync_focus_for_active_tab(state: &AppState, tx: &mut Tx) {
    state.schedule_modal_grace_wake(tx);
    if let Some(unlock) = &state.startup_unlock {
        if unlock.restore_stage.is_some() {
            if tx.focused().is_some() {
                tx.blur();
            }
            return;
        }
        let want = match unlock.focus {
            StartupModalFocus::Input => Some(STARTUP_PASSWORD_KEY),
            StartupModalFocus::ConfirmInput if unlock.requires_confirmation => {
                Some(STARTUP_CONFIRM_PASSWORD_KEY)
            }
            _ => None,
        };
        if !state.is_modal_in_grace()
            && let Some(key) = want
        {
            if tx.focused() != Some(key) {
                tx.focus(key, false);
            }
        } else if matches!(
            tx.focused(),
            Some(STARTUP_PASSWORD_KEY | STARTUP_CONFIRM_PASSWORD_KEY)
        ) {
            tx.blur();
        }
        return;
    }
    let want_secure_field = !state.is_modal_in_grace()
        && state.secure_modal_focus == SecureModalFocus::Input
        && state
            .active_tab()
            .is_some_and(|t| t.has_secure_input_overlay() && !t.has_ssh_sign_modal());
    if want_secure_field {
        if tx.focused() != Some(SECURE_INPUT_KEY) {
            tx.focus(SECURE_INPUT_KEY, false);
        }
    } else if tx.focused() == Some(SECURE_INPUT_KEY)
        || (!state.search.open && tx.focused() != Some(TERMINAL_FOCUS_KEY))
    {
        tx.focus(TERMINAL_FOCUS_KEY, false);
    }
}

/// Handles `Key::Modifier` transitions routed via `AppSpec::on_key` (Rune routes
/// `Key::Modifier` through `route_modifier` before `App::on_key_capture`).
pub fn on_modifier_key(state: &mut AppState, ev: &KeyEvent, _tx: &mut Tx) -> bool {
    if let Key::Modifier { modifier, pressed } = ev.key {
        match modifier {
            Modifier::AltLeft => state.left_alt_held = pressed,
            Modifier::AltRight | Modifier::AltGraph => state.right_alt_held = pressed,
            _ => {}
        }
        return true;
    }
    false
}

/// Global capture-phase key handler: runs before focused text fields and elements so
/// modal grace guards, modal widget navigation, window/tab shortcuts, Left Alt vs Right Alt/AltGr
/// search toggles, and terminal key routing work cleanly while preserving standard OS
/// text-input selection & clipboard shortcuts inside focused text fields.
pub fn on_key_capture(state: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    // 1. Track Left Alt vs Right Alt / AltGraph state continuously.
    if let Key::Modifier { modifier, pressed } = ev.key {
        match modifier {
            Modifier::AltLeft => state.left_alt_held = pressed,
            Modifier::AltRight | Modifier::AltGraph => state.right_alt_held = pressed,
            _ => {}
        }
        return false;
    }

    // 2. The startup password prompt blocks all shortcuts and terminal input until unlocked.
    if state.is_startup_locked() {
        state.sync_modal_transition();
        sync_focus_for_active_tab(state, tx);
        return handle_startup_password_key(state, ev, tx);
    }

    // 3. Enforce 0.5-second input grace period whenever a modal overlay has just stolen focus.
    state.sync_modal_transition();
    if state.is_modal_in_grace() {
        sync_focus_for_active_tab(state, tx);
        return true;
    }

    let is_mac = matches!(tx.key_platform(), KeyPlatform::Mac);
    let is_alt_gr = tx.key_modifier_state().alt_graph() || state.right_alt_held;
    let is_left_alt_only = ev.mods.alt && !is_alt_gr && !ev.mods.ctrl && !ev.mods.logo;

    // Close open in-window context menu on Escape.
    if ev.key == Key::Escape && state.context_menu.is_some() {
        state.context_menu = None;
        return true;
    }

    // 3. Global tab & window shortcuts (work regardless of focus, except Right Alt / AltGr).
    if !is_alt_gr {
        // Ctrl+Tab / Ctrl+Shift+Tab -> switch active tab down / up (wrapping)
        if ev.key == Key::Tab && ev.mods.ctrl && !ev.mods.alt && !ev.mods.logo {
            let delta = if ev.mods.shift { -1 } else { 1 };
            if let Some(new_id) = state.cycle_tab(delta) {
                tx.scroll_into_view_in("sidebar-scroll", format!("tab-row-{new_id}"));
                sync_focus_for_active_tab(state, tx);
            }
            return true;
        }

        // New tab: Ctrl+Shift+T (all platforms, including macOS)
        if is_ctrl_shift_char(ev, tx, 't') {
            if let Ok(new_id) = state.spawn_tab_below_active(None) {
                tx.scroll_into_view_in("sidebar-scroll", format!("tab-row-{new_id}"));
                tx.focus(TERMINAL_FOCUS_KEY, false);
            }
            return true;
        }

        // Close active tab immediately: Ctrl+Shift+W (all platforms, including macOS)
        if is_ctrl_shift_char(ev, tx, 'w') {
            let id = state.active_tab_id;
            state.close_tab(id);
            if state.should_close_window {
                tx.close_window();
            } else {
                sync_focus_for_active_tab(state, tx);
            }
            return true;
        }

        // New independent window process: Ctrl+Shift+N or Cmd+N on macOS (Section 1)
        if is_shortcut_char(ev, tx, 'n', is_mac, true) {
            let _ = spawn_new_window_process();
            return true;
        }

        // Open scrollback search bar: Ctrl+Shift+F (Linux) or Cmd+F (macOS) (Section 4)
        if is_shortcut_char(ev, tx, 'f', is_mac, true) {
            state.search.open = true;
            state.refresh_search(false);
            tx.focus(SEARCH_INPUT_KEY, false);
            return true;
        }

        // Live restart (Linux only): Ctrl+Shift+R (Section 9)
        // Do NOT call `tx.close_window()` here: let `poll()` serialize state into
        // `PENDING_RESTART_PAYLOAD` first, then close the window cleanly!
        #[cfg(target_os = "linux")]
        if !is_mac && ev.mods.ctrl && ev.mods.shift && !ev.mods.alt && key_ascii_char(ev, tx) == Some('r') {
            state.pending_live_restart = true;
            state.wake();
            return true;
        }
    }

    // 4. SSH Signature Request modal navigation & actions (scoped strictly to active tab).
    if state.active_tab().is_some_and(crate::state::TabState::has_ssh_sign_modal) {
        return handle_ssh_modal_key(state, ev, tx);
    }

    // 5. Centered Secure Input overlay navigation & actions (askpass or local PTY termios).
    if state.active_tab().is_some_and(crate::state::TabState::has_secure_input_overlay) {
        return handle_secure_modal_key(state, ev, tx);
    }

    // 6. Scrollback Search bar shortcuts when search bar is open (Section 4).
    if state.search.open {
        if ev.key == Key::Escape {
            state.close_search();
            tx.focus(TERMINAL_FOCUS_KEY, false);
            return true;
        }
        if ev.key == Key::Function(3) && !ev.mods.ctrl && !ev.mods.alt {
            jump_search_result(state, tx, !ev.mods.shift);
            return true;
        }
        if is_left_alt_only
            && let Some(c) = key_ascii_char(ev, tx)
        {
            if c == 'x' {
                state.search.regex = !state.search.regex;
                state.refresh_search(true);
                state.schedule_scrollbar_wake(tx);
                return true;
            }
            if c == 'c' {
                state.search.match_case = !state.search.match_case;
                state.refresh_search(true);
                state.schedule_scrollbar_wake(tx);
                return true;
            }
        }
        if is_mac && ev.mods.cmd && !ev.mods.ctrl && !ev.mods.alt && key_ascii_char(ev, tx) == Some('g') {
            jump_search_result(state, tx, !ev.mods.shift);
            return true;
        }
        if tx.focused() == Some(SEARCH_INPUT_KEY) {
            let plain = !ev.mods.ctrl && !ev.mods.alt && !ev.mods.cmd;
            match ev.key {
                Key::Enter if plain => {
                    jump_search_result(state, tx, !ev.mods.shift);
                    return true;
                }
                Key::Down if plain && !ev.mods.shift => {
                    jump_search_result(state, tx, true);
                    return true;
                }
                Key::Up if plain && !ev.mods.shift => {
                    jump_search_result(state, tx, false);
                    return true;
                }
                // Let Rune's text_input handle all typing, selection, and OS clipboard shortcuts!
                _ => return false,
            }
        }
    }

    // 6. Clipboard shortcuts for terminal viewport (Section 6).
    if !tx.text_focused() && !is_alt_gr {
        // Copy: Ctrl+Shift+C (Linux) or Cmd+C (macOS when selection exists)
        if is_terminal_shortcut(ev, tx, 'c', is_mac) {
            if let Some(sel) = state.active_tab().and_then(|t| t.engine.selected_text()) {
                tx.copy(sel);
            }
            // Consume the shortcut even when there is no selection so it never falls
            // through to handle_terminal_key() and becomes a literal Ctrl+C (0x03).
            return true;
        }

        // Paste: Ctrl+Shift+V (Linux) or Cmd+V (macOS)
        if is_terminal_shortcut(ev, tx, 'v', is_mac) {
            tx.read_clipboard(|s: &mut AppState, content, _| {
                if !content.text().is_empty() {
                    paste_into_active_tab(s, content.text());
                }
            });
            return true;
        }
    }

    // 7. Route remaining keys to the active terminal PTY if no text field has focus.
    if !tx.text_focused() {
        return handle_terminal_key(state, ev, tx);
    }

    false
}

/// Fallback key handler for keys delivered directly to the terminal viewport.
pub fn handle_terminal_key(state: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let is_alt_gr = tx.key_modifier_state().alt_graph() || state.right_alt_held;
    let alt_for_term = ev.mods.alt && !is_alt_gr;

    // Shift+End collapses split scrollback back to 100% live view (leaving plain End free for Readline).
    if ev.key == Key::End && ev.mods.shift && !ev.mods.ctrl && !alt_for_term
        && let Some(tab) = state.active_tab_mut()
            && !tab.engine.is_alt_screen() && tab.engine.display_offset() > 0 {
                tab.engine.scroll_to_bottom();
                state.poke_scrollbar();
                state.schedule_scrollbar_wake(tx);
                return true;
            }

    // PageUp / PageDown routing (Section 5):
    // - Primary buffer: scroll scrollback & show overlay scrollbar
    // - Alternate screen buffer: forward directly to foreground app
    if matches!(ev.key, Key::PageUp | Key::PageDown) && !ev.mods.ctrl && !alt_for_term {
        let is_alt = state.active_tab().is_some_and(|t| t.engine.is_alt_screen());
        if !is_alt {
            let (_, total_rows, metrics) = state.compute_grid_dims();
            let (top_rows, _) = state.compute_split_rows(total_rows, metrics.cell_h);
            let page = (top_rows.saturating_sub(1)).max(1) as i32;
            let delta = if ev.key == Key::PageUp { page } else { -page };
            if let Some(tab) = state.active_tab_mut() {
                tab.engine.scroll_delta(delta);
            }
            state.poke_scrollbar();
            state.schedule_scrollbar_wake(tx);
            return true;
        }
    }

    let Some(tab) = state.active_tab_mut() else {
        return false;
    };

    // Convert Rune KeyEvent -> TermKey + KeyMods.
    let term_mods = KeyMods {
        shift: ev.mods.shift,
        alt: alt_for_term,
        ctrl: ev.mods.ctrl,
    };

    // Note: when Right Alt / AltGr produces a composed character (e.g. Polish ą/ć/ź or German @),
    // `ev.key` is `Key::Text(s)` and `alt_for_term` is false, so we write the UTF-8 string verbatim!
    if let Key::Text(text) = &ev.key {
        if !ev.mods.ctrl && !alt_for_term {
            tab.write_user_input(text.as_bytes());
            return true;
        }
        // Left Alt + character or Ctrl + character
        let ch = if alt_for_term || ev.mods.ctrl {
            tx.key_base().or_else(|| text.chars().next())
        } else {
            text.chars().next()
        };
        if let Some(c) = ch {
            let seq = encode_key(TermKey::Char(c), term_mods, tab.engine.is_app_cursor());
            tab.write_user_input(&seq);
            return true;
        }
        return false;
    }

    let term_key = match ev.key {
        Key::Enter => TermKey::Enter,
        Key::Tab => TermKey::Tab,
        Key::Backspace => TermKey::Backspace,
        Key::Escape => TermKey::Escape,
        Key::Delete => TermKey::Delete,
        Key::Insert => TermKey::Insert,
        Key::Home => TermKey::Home,
        Key::End => TermKey::End,
        Key::PageUp => TermKey::PageUp,
        Key::PageDown => TermKey::PageDown,
        Key::Up => TermKey::Up,
        Key::Down => TermKey::Down,
        Key::Left => TermKey::Left,
        Key::Right => TermKey::Right,
        Key::Function(n) => TermKey::Function(n),
        Key::Command(c) => {
            // Ctrl+<char> and Left Alt+<char> chords may arrive as Key::Command(c).
            if ev.mods.ctrl || alt_for_term {
                TermKey::Char(c)
            } else {
                return false;
            }
        }
        _ => return false,
    };

    let seq = encode_key(term_key, term_mods, tab.engine.is_app_cursor());
    if !seq.is_empty() {
        tab.write_user_input(&seq);
        return true;
    }
    false
}

/// Handle `App::on_ime` composition commits (dead keys, CJK, emoji picker) on the terminal.
/// Blocks IME commits during modal grace periods and avoids writing to the PTY when a modal
/// or text input holds focus.
pub fn on_ime(state: &mut AppState, ev: &rune::Ime, tx: &mut Tx) -> bool {
    state.sync_modal_transition();
    if state.is_modal_in_grace() {
        return true;
    }
    if state.active_modal_id() != ActiveModalId::None || tx.text_focused() {
        return false;
    }
    if let rune::Ime::Commit(text) = ev
        && !text.is_empty()
        && let Some(tab) = state.active_tab_mut()
    {
        tab.write_user_input(text.as_bytes());
        return true;
    }
    false
}

fn jump_search_result(state: &mut AppState, tx: &mut Tx, forward: bool) {
    state.refresh_and_jump_search(forward);
    state.schedule_scrollbar_wake(tx);
}

fn is_terminal_shortcut(ev: &KeyEvent, tx: &Tx, target: char, is_mac: bool) -> bool {
    key_ascii_char(ev, tx) == Some(target)
        && if is_mac {
            ev.mods.cmd && !ev.mods.ctrl && !ev.mods.alt && !ev.mods.shift
        } else {
            ev.mods.ctrl && ev.mods.shift && !ev.mods.alt
        }
}

fn key_ascii_char(ev: &KeyEvent, tx: &Tx) -> Option<char> {
    if let Some(base) = tx.key_base() {
        return Some(base.to_ascii_lowercase());
    }
    match &ev.key {
        Key::Command(c) => Some(c.to_ascii_lowercase()),
        Key::Text(t) => t.chars().next().map(|c| c.to_ascii_lowercase()),
        _ => None,
    }
}

fn is_ctrl_shift_char(ev: &KeyEvent, tx: &Tx, target: char) -> bool {
    key_ascii_char(ev, tx) == Some(target)
        && ev.mods.ctrl
        && ev.mods.shift
        && !ev.mods.alt
        && !ev.mods.logo
}

fn is_shortcut_char(ev: &KeyEvent, tx: &Tx, target: char, is_mac: bool, linux_needs_shift: bool) -> bool {
    let Some(c) = key_ascii_char(ev, tx) else {
        return false;
    };
    if c != target {
        return false;
    }
    if is_mac {
        ev.mods.cmd && !ev.mods.ctrl && !ev.mods.alt && !ev.mods.shift
    } else {
        ev.mods.ctrl && (ev.mods.shift == linux_needs_shift) && !ev.mods.alt && !ev.mods.logo
    }
}
