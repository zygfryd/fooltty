//! Keyboard, Alt/AltGr disambiguation, clipboard/primary selection, scrollback wheel,
//! mouse selection, link right-click context menus, and SGR mouse reporting handlers.

use rune::{Key, KeyEvent, KeyPlatform, Modifier, PhysicalKeyCode, Tx};
use term_core::key_encode::{
    KeyEncodeInput, KeyEncodeModes, KeyEncodeMods, KeyEventKind, TermKey, TermModifierKey,
    encode_key_ex, kitty_flags,
};

use crate::state::{ActiveModalId, AppState, SecureModalFocus, StartupModalFocus};

mod modals;
mod pointer;

use modals::{
    handle_close_confirm_key, handle_secure_modal_key, handle_ssh_modal_key,
    handle_startup_password_key,
};
use pointer::paste_into_active_tab;
pub use pointer::{
    on_terminal_drag, on_terminal_middle_press, on_terminal_pointer_move,
    on_terminal_secondary_press, on_terminal_wheel,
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
    if state.close_confirm.is_some() {
        if tx.focused().is_some() {
            tx.blur();
        }
        return;
    }
    if state.status_open {
        if tx.focused().is_some() {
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
pub fn on_modifier_key(state: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if let Key::Modifier { modifier, pressed } = ev.key {
        match modifier {
            Modifier::AltLeft => state.left_alt_held = pressed,
            Modifier::AltRight | Modifier::AltGraph => state.right_alt_held = pressed,
            _ => {}
        }
        if !state.is_startup_locked()
            && !state.status_open
            && !state.is_modal_in_grace()
            && state.active_modal_id() == ActiveModalId::None
            && !tx.text_focused()
            && let Some(term_mod) = rune_modifier_to_term(modifier)
        {
            let mods = build_key_encode_mods(state, ev, tx);
            if let Some(tab) = state.active_tab_mut() {
                let modes = tab.engine.key_encode_modes();
                if (modes.kitty_flags & kitty_flags::REPORT_ALL_KEYS_AS_ESC) != 0 {
                    let event = if pressed { KeyEventKind::Press } else { KeyEventKind::Release };
                    let input = KeyEncodeInput {
                        key: TermKey::Modifier(term_mod),
                        mods,
                        event,
                        shifted_key: None,
                        base_layout_key: None,
                        text: None,
                    };
                    let seq = encode_key_ex(&input, modes);
                    if !seq.is_empty() {
                        tab.write_user_input(&seq);
                    }
                }
            }
        }
        return true;
    }
    false
}

/// Global capture-phase key-up handler for Kitty Keyboard Protocol `REPORT_EVENT_TYPES` (`:3`).
pub fn on_key_up_capture(state: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if matches!(ev.key, Key::Modifier { .. })
        || state.is_startup_locked()
        || state.status_open
        || state.is_modal_in_grace()
        || state.active_modal_id() != ActiveModalId::None
        || tx.text_focused()
    {
        return false;
    }
    let wants_releases = state
        .active_tab()
        .is_some_and(|t| (t.engine.kitty_keyboard_flags() & kitty_flags::REPORT_EVENT_TYPES) != 0);
    if !wants_releases {
        return false;
    }
    encode_and_write_terminal_key(state, ev, tx, KeyEventKind::Release)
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

    // Window-wide close confirmation modal blocks global shortcuts and terminal input.
    if state.close_confirm.is_some() {
        return handle_close_confirm_key(state, ev, tx);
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
        // Ctrl+Tab / Ctrl+Shift+Tab -> switch active tab down / up (wrapping through Status at slot 0)
        if ev.key == Key::Tab && ev.mods.ctrl && !ev.mods.alt && !ev.mods.logo {
            let delta = if ev.mods.shift { -1 } else { 1 };
            if let Some(new_id) = state.cycle_tab(delta) {
                tx.scroll_into_view_in("sidebar-scroll", format!("tab-row-{new_id}"));
            }
            sync_focus_for_active_tab(state, tx);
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

        // Close active tab immediately: Ctrl+Shift+W (all platforms, including macOS).
        // When viewing the status tab, close it back to the terminal instead of killing a shell.
        if is_ctrl_shift_char(ev, tx, 'w') {
            if state.status_open {
                state.close_status_tab();
                sync_focus_for_active_tab(state, tx);
                return true;
            }
            let id = state.active_tab_id;
            state.close_tab(id);
            if state.should_close_window {
                tx.close_window();
            } else {
                sync_focus_for_active_tab(state, tx);
            }
            return true;
        }

        // Open scrollback search bar: Ctrl+Shift+F (Linux) or Cmd+F (macOS) (Section 4)
        if !state.status_open && is_shortcut_char(ev, tx, 'f', is_mac, true) {
            state.search.open = true;
            if state.search_refresh_pending() {
                state.refresh_search(false);
            }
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

    // While viewing the internal status log tab, Escape returns to the active terminal tab and
    // other keys must never leak into the hidden terminal PTY or tab-scoped modals.
    if state.status_open {
        if ev.key == Key::Escape {
            state.close_status_tab();
            sync_focus_for_active_tab(state, tx);
            return true;
        }
        return false;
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
        // Copy: Ctrl+Shift+C / Ctrl+Insert (Linux/non-macOS) or Cmd+C (macOS)
        let is_ctrl_insert = !is_mac
            && ev.key == Key::Insert
            && ev.mods.ctrl
            && !ev.mods.shift
            && !ev.mods.alt
            && !ev.mods.logo;
        if is_terminal_shortcut(ev, tx, 'c', is_mac) || is_ctrl_insert {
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

        // Shift+Insert (Linux/non-macOS): paste PRIMARY selection, falling back to clipboard.
        if !is_mac
            && ev.key == Key::Insert
            && ev.mods.shift
            && !ev.mods.ctrl
            && !ev.mods.alt
            && !ev.mods.logo
        {
            tx.read_primary_selection(|s: &mut AppState, text, tx| {
                if let Some(text) = text
                    && !text.is_empty()
                {
                    paste_into_active_tab(s, &text);
                } else {
                    tx.read_clipboard(|s: &mut AppState, content, _| {
                        if !content.text().is_empty() {
                            paste_into_active_tab(s, content.text());
                        }
                    });
                }
            });
            return true;
        }
        // Copy last OSC 133 command output: Ctrl+Shift+O (Linux) or Cmd+Shift+O (macOS)
        let is_copy_last_output = key_ascii_char(ev, tx) == Some('o')
            && if is_mac {
                ev.mods.cmd && ev.mods.shift && !ev.mods.ctrl && !ev.mods.alt
            } else {
                ev.mods.ctrl && ev.mods.shift && !ev.mods.alt && !ev.mods.logo
            };
        if is_copy_last_output
            && state
                .active_tab()
                .is_some_and(|t| !t.engine.is_alt_screen() && t.engine.has_osc133_prompts())
        {
            if let Some(output) = state.active_tab().and_then(|t| t.engine.last_command_output()) {
                tx.copy(output);
            }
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
    let is_mac = matches!(tx.key_platform(), KeyPlatform::Mac);
    let is_alt_gr = tx.key_modifier_state().alt_graph() || state.right_alt_held;
    let alt_for_term = ev.mods.alt && !is_alt_gr;

    // OSC 133 prompt-to-prompt scrollback jump:
    // Ctrl+Shift+Up / Ctrl+Shift+Down (Linux) or Cmd+Up / Cmd+Down (macOS) on primary screen.
    if matches!(ev.key, Key::Up | Key::Down) && !is_alt_gr && !alt_for_term {
        let is_prompt_jump = if is_mac {
            ev.mods.cmd && !ev.mods.ctrl && !ev.mods.shift
        } else {
            ev.mods.ctrl && ev.mods.shift && !ev.mods.logo
        };
        if is_prompt_jump
            && state
                .active_tab()
                .is_some_and(|t| !t.engine.is_alt_screen() && t.engine.has_osc133_prompts())
        {
            let jumped = if let Some(tab) = state.active_tab_mut() {
                if ev.key == Key::Up {
                    tab.engine.jump_prev_prompt()
                } else {
                    tab.engine.jump_next_prompt()
                }
            } else {
                false
            };
            if jumped {
                state.poke_scrollbar();
                state.schedule_scrollbar_wake(tx);
            }
            return true;
        }
    }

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

    let event = if tx.key_repeat() { KeyEventKind::Repeat } else { KeyEventKind::Press };
    encode_and_write_terminal_key(state, ev, tx, event)
}

fn build_key_encode_mods(state: &AppState, ev: &KeyEvent, tx: &Tx) -> KeyEncodeMods {
    let kms = tx.key_modifier_state();
    let is_alt_gr = kms.alt_graph() || state.right_alt_held;
    KeyEncodeMods {
        shift: ev.mods.shift,
        alt: ev.mods.alt && !is_alt_gr,
        ctrl: ev.mods.ctrl,
        super_key: ev.mods.logo,
        hyper: kms.hyper(),
        meta: kms.xkb_meta(),
        caps_lock: kms.caps_lock(),
        num_lock: kms.num_lock(),
    }
}

fn encode_and_write_terminal_key(
    state: &mut AppState,
    ev: &KeyEvent,
    tx: &Tx,
    event: KeyEventKind,
) -> bool {
    let term_mods = build_key_encode_mods(state, ev, tx);
    let key_base = tx.key_base();
    let phys_key = tx.physical_key();

    let Some(tab) = state.active_tab_mut() else {
        return false;
    };
    let modes = tab.engine.key_encode_modes();
    let Some(seq) = encode_rune_key(ev, term_mods, key_base, phys_key, event, modes) else {
        return false;
    };
    if !seq.is_empty() {
        tab.write_user_input(&seq);
        return true;
    }
    false
}

fn encode_rune_key(
    ev: &KeyEvent,
    mods: KeyEncodeMods,
    key_base: Option<char>,
    phys_key: Option<PhysicalKeyCode>,
    event: KeyEventKind,
    modes: KeyEncodeModes,
) -> Option<Vec<u8>> {
    let phys_us = phys_key.and_then(physical_key_to_us_char);

    // Detect physical numpad keys when the OS delivers them as text, Enter, or Command.
    if matches!(ev.key, Key::Text(_) | Key::Enter | Key::Command(_))
        && let Some(np_key) = phys_key.and_then(physical_key_to_numpad)
    {
        let text = match &ev.key {
            Key::Text(t) if !mods.has_non_shift_mod() => Some(t.as_str()),
            _ => None,
        };
        let input = KeyEncodeInput {
            key: np_key,
            mods,
            event,
            shifted_key: None,
            base_layout_key: None,
            text,
        };
        return Some(encode_key_ex(&input, modes));
    }

    match &ev.key {
        Key::Text(text) => {
            let text_ch = text.chars().next();
            if modes.kitty_flags == 0 {
                // Legacy mode: Right Alt / AltGr composed UTF-8 text (e.g. Polish ą/ć/ź) arrives
                // with `mods.alt == false` and is written verbatim.
                if !mods.ctrl && !mods.alt {
                    return if event == KeyEventKind::Release {
                        None
                    } else {
                        Some(text.as_bytes().to_vec())
                    };
                }
                let ch = if mods.ctrl {
                    key_base.or(text_ch)?
                } else {
                    resolve_alt_char(text_ch, key_base, mods.shift)?
                };
                let input = KeyEncodeInput {
                    key: TermKey::Char(ch),
                    mods,
                    event,
                    shifted_key: None,
                    base_layout_key: None,
                    text: None,
                };
                return Some(encode_key_ex(&input, modes));
            }

            // Kitty Keyboard Protocol mode: separate unshifted codepoint, shifted alternate,
            // US base-layout alternate, and associated text.
            let unshifted = key_base
                .or(text_ch)
                .or(phys_us)?;
            let shifted_key = if mods.shift {
                text_ch.filter(|&c| c != unshifted)
            } else {
                None
            };
            let base_layout_key = phys_us.filter(|&b| b != unshifted);
            let assoc_text = if !mods.has_non_shift_mod() {
                Some(text.as_str())
            } else {
                None
            };
            let input = KeyEncodeInput {
                key: TermKey::Char(unshifted),
                mods,
                event,
                shifted_key,
                base_layout_key,
                text: assoc_text,
            };
            Some(encode_key_ex(&input, modes))
        }
        Key::Command(c) => {
            let allow = mods.ctrl
                || mods.alt
                || (modes.kitty_flags != 0 && (mods.super_key || mods.hyper || mods.meta));
            if !allow {
                return None;
            }
            if modes.kitty_flags == 0 {
                let input = KeyEncodeInput {
                    key: TermKey::Char(*c),
                    mods,
                    event,
                    shifted_key: None,
                    base_layout_key: None,
                    text: None,
                };
                return Some(encode_key_ex(&input, modes));
            }
            let unshifted = key_base.unwrap_or(*c);
            let base_layout_key = phys_us.or(Some(*c)).filter(|&b| b != unshifted);
            let input = KeyEncodeInput {
                key: TermKey::Char(unshifted),
                mods,
                event,
                shifted_key: None,
                base_layout_key,
                text: None,
            };
            Some(encode_key_ex(&input, modes))
        }
        other => {
            let term_key = match other {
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
                Key::Function(n) => TermKey::Function(*n),
                Key::CapsLock => TermKey::CapsLock,
                Key::ScrollLock => TermKey::ScrollLock,
                Key::NumLock => TermKey::NumLock,
                Key::PrintScreen => TermKey::PrintScreen,
                Key::Pause => TermKey::Pause,
                Key::ContextMenu => TermKey::Menu,
                _ => return None,
            };
            let input = KeyEncodeInput {
                key: term_key,
                mods,
                event,
                shifted_key: None,
                base_layout_key: None,
                text: None,
            };
            Some(encode_key_ex(&input, modes))
        }
    }
}

/// Choose the character for a legacy `Left Alt + <key>` chord:
/// - Keep shifted/typed ASCII characters (so `Alt+Shift+.` sends `\x1b>` and `Alt+Shift+a` sends `\x1bA`).
/// - Recover ASCII `key_base` when macOS Option composed a non-ASCII symbol (e.g. `Option+a` -> `å`).
/// - Preserve non-ASCII layout keys (e.g. Russian/Greek `Alt+ф`) when both are non-ASCII.
fn resolve_alt_char(text_ch: Option<char>, key_base: Option<char>, shift: bool) -> Option<char> {
    if let Some(c) = text_ch {
        if c.is_ascii() {
            return Some(c);
        }
        if let Some(base) = key_base
            && base.is_ascii()
        {
            return Some(if shift { base.to_ascii_uppercase() } else { base });
        }
        return Some(c);
    }
    key_base.map(|base| if shift { base.to_ascii_uppercase() } else { base })
}

fn rune_modifier_to_term(modifier: Modifier) -> Option<TermModifierKey> {
    match modifier {
        Modifier::ShiftLeft => Some(TermModifierKey::ShiftLeft),
        Modifier::ControlLeft => Some(TermModifierKey::ControlLeft),
        Modifier::AltLeft => Some(TermModifierKey::AltLeft),
        Modifier::SuperLeft => Some(TermModifierKey::SuperLeft),
        Modifier::HyperLeft => Some(TermModifierKey::HyperLeft),
        Modifier::MetaLeft => Some(TermModifierKey::MetaLeft),
        Modifier::ShiftRight => Some(TermModifierKey::ShiftRight),
        Modifier::ControlRight => Some(TermModifierKey::ControlRight),
        Modifier::AltRight => Some(TermModifierKey::AltRight),
        Modifier::SuperRight => Some(TermModifierKey::SuperRight),
        Modifier::HyperRight => Some(TermModifierKey::HyperRight),
        Modifier::MetaRight => Some(TermModifierKey::MetaRight),
        _ => None,
    }
}

fn physical_key_to_numpad(code: PhysicalKeyCode) -> Option<TermKey> {
    match code {
        PhysicalKeyCode::Numpad0 => Some(TermKey::NumpadDigit(0)),
        PhysicalKeyCode::Numpad1 => Some(TermKey::NumpadDigit(1)),
        PhysicalKeyCode::Numpad2 => Some(TermKey::NumpadDigit(2)),
        PhysicalKeyCode::Numpad3 => Some(TermKey::NumpadDigit(3)),
        PhysicalKeyCode::Numpad4 => Some(TermKey::NumpadDigit(4)),
        PhysicalKeyCode::Numpad5 => Some(TermKey::NumpadDigit(5)),
        PhysicalKeyCode::Numpad6 => Some(TermKey::NumpadDigit(6)),
        PhysicalKeyCode::Numpad7 => Some(TermKey::NumpadDigit(7)),
        PhysicalKeyCode::Numpad8 => Some(TermKey::NumpadDigit(8)),
        PhysicalKeyCode::Numpad9 => Some(TermKey::NumpadDigit(9)),
        PhysicalKeyCode::NumpadDecimal => Some(TermKey::NumpadDecimal),
        PhysicalKeyCode::NumpadDivide => Some(TermKey::NumpadDivide),
        PhysicalKeyCode::NumpadMultiply => Some(TermKey::NumpadMultiply),
        PhysicalKeyCode::NumpadSubtract => Some(TermKey::NumpadSubtract),
        PhysicalKeyCode::NumpadAdd => Some(TermKey::NumpadAdd),
        PhysicalKeyCode::NumpadEnter => Some(TermKey::NumpadEnter),
        PhysicalKeyCode::NumpadEqual => Some(TermKey::NumpadEqual),
        PhysicalKeyCode::NumpadComma => Some(TermKey::NumpadComma),
        _ => None,
    }
}

fn physical_key_to_us_char(code: PhysicalKeyCode) -> Option<char> {
    match code {
        PhysicalKeyCode::KeyA => Some('a'),
        PhysicalKeyCode::KeyB => Some('b'),
        PhysicalKeyCode::KeyC => Some('c'),
        PhysicalKeyCode::KeyD => Some('d'),
        PhysicalKeyCode::KeyE => Some('e'),
        PhysicalKeyCode::KeyF => Some('f'),
        PhysicalKeyCode::KeyG => Some('g'),
        PhysicalKeyCode::KeyH => Some('h'),
        PhysicalKeyCode::KeyI => Some('i'),
        PhysicalKeyCode::KeyJ => Some('j'),
        PhysicalKeyCode::KeyK => Some('k'),
        PhysicalKeyCode::KeyL => Some('l'),
        PhysicalKeyCode::KeyM => Some('m'),
        PhysicalKeyCode::KeyN => Some('n'),
        PhysicalKeyCode::KeyO => Some('o'),
        PhysicalKeyCode::KeyP => Some('p'),
        PhysicalKeyCode::KeyQ => Some('q'),
        PhysicalKeyCode::KeyR => Some('r'),
        PhysicalKeyCode::KeyS => Some('s'),
        PhysicalKeyCode::KeyT => Some('t'),
        PhysicalKeyCode::KeyU => Some('u'),
        PhysicalKeyCode::KeyV => Some('v'),
        PhysicalKeyCode::KeyW => Some('w'),
        PhysicalKeyCode::KeyX => Some('x'),
        PhysicalKeyCode::KeyY => Some('y'),
        PhysicalKeyCode::KeyZ => Some('z'),
        PhysicalKeyCode::Digit0 => Some('0'),
        PhysicalKeyCode::Digit1 => Some('1'),
        PhysicalKeyCode::Digit2 => Some('2'),
        PhysicalKeyCode::Digit3 => Some('3'),
        PhysicalKeyCode::Digit4 => Some('4'),
        PhysicalKeyCode::Digit5 => Some('5'),
        PhysicalKeyCode::Digit6 => Some('6'),
        PhysicalKeyCode::Digit7 => Some('7'),
        PhysicalKeyCode::Digit8 => Some('8'),
        PhysicalKeyCode::Digit9 => Some('9'),
        PhysicalKeyCode::Minus => Some('-'),
        PhysicalKeyCode::Equal => Some('='),
        PhysicalKeyCode::BracketLeft => Some('['),
        PhysicalKeyCode::BracketRight => Some(']'),
        PhysicalKeyCode::Backslash => Some('\\'),
        PhysicalKeyCode::Semicolon => Some(';'),
        PhysicalKeyCode::Quote => Some('\''),
        PhysicalKeyCode::Backquote => Some('`'),
        PhysicalKeyCode::Comma => Some(','),
        PhysicalKeyCode::Period => Some('.'),
        PhysicalKeyCode::Slash => Some('/'),
        PhysicalKeyCode::Space => Some(' '),
        _ => None,
    }
}

/// Handle `App::on_ime` composition commits (dead keys, CJK, emoji picker) on the terminal.
/// Blocks IME commits during modal grace periods and avoids writing to the PTY when a modal
/// or text input holds focus.
pub fn on_ime(state: &mut AppState, ev: &rune::Ime, tx: &mut Tx) -> bool {
    state.sync_modal_transition();
    if state.is_modal_in_grace() {
        return true;
    }
    if state.status_open || state.active_modal_id() != ActiveModalId::None || tx.text_focused() {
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
