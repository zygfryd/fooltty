//! Keyboard, Alt/AltGr disambiguation, clipboard/primary selection, scrollback wheel,
//! mouse selection, link right-click context menus, and SGR mouse reporting handlers.

use rune::{
    Drag, Key, KeyEvent, KeyPlatform, Modifier, Phase, PointerPress, PopupItem, PopupMenu, Tx,
    WheelEvent,
};
use term_core::key_encode::{
    KeyMods, MouseAction, MouseButton, TermKey, encode_key, encode_mouse, encode_paste,
};
use term_core::pty::spawn_new_window_process;
use term_core::ssh_agent::RememberDuration;

use crate::state::{
    ActiveModalId, AppState, ContextMenuState, SecureModalFocus, SshModalFocus,
    StartupModalFocus, click_count_to_selection_kind, local_xy_to_grid_pos,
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
            state.search.open = false;
            state.search.matches.clear();
            state.search.active_match = None;
            state.search.error = None;
            tx.focus(TERMINAL_FOCUS_KEY, false);
            return true;
        }
        if ev.key == Key::Function(3) && !ev.mods.ctrl && !ev.mods.alt {
            state.refresh_search(false);
            state.jump_search_match(!ev.mods.shift);
            state.schedule_scrollbar_wake(tx);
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
            state.refresh_search(false);
            state.jump_search_match(!ev.mods.shift);
            state.schedule_scrollbar_wake(tx);
            return true;
        }
        if tx.focused() == Some(SEARCH_INPUT_KEY) {
            let plain = !ev.mods.ctrl && !ev.mods.alt && !ev.mods.cmd;
            match ev.key {
                Key::Enter if plain => {
                    state.refresh_search(false);
                    state.jump_search_match(!ev.mods.shift);
                    state.schedule_scrollbar_wake(tx);
                    return true;
                }
                Key::Down if plain && !ev.mods.shift => {
                    state.refresh_search(false);
                    state.jump_search_match(true);
                    state.schedule_scrollbar_wake(tx);
                    return true;
                }
                Key::Up if plain && !ev.mods.shift => {
                    state.refresh_search(false);
                    state.jump_search_match(false);
                    state.schedule_scrollbar_wake(tx);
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
        let is_copy = if is_mac {
            ev.mods.cmd
                && !ev.mods.ctrl
                && !ev.mods.alt
                && !ev.mods.shift
                && key_ascii_char(ev, tx) == Some('c')
        } else {
            ev.mods.ctrl
                && ev.mods.shift
                && !ev.mods.alt
                && key_ascii_char(ev, tx) == Some('c')
        };
        if is_copy {
            if let Some(sel) = state.active_tab().and_then(|t| t.engine.selected_text()) {
                tx.copy(sel);
            }
            // Consume the shortcut even when there is no selection so it never falls
            // through to handle_terminal_key() and becomes a literal Ctrl+C (0x03).
            return true;
        }

        // Paste: Ctrl+Shift+V (Linux) or Cmd+V (macOS)
        let is_paste = if is_mac {
            ev.mods.cmd
                && !ev.mods.ctrl
                && !ev.mods.alt
                && !ev.mods.shift
                && key_ascii_char(ev, tx) == Some('v')
        } else {
            ev.mods.ctrl
                && ev.mods.shift
                && !ev.mods.alt
                && key_ascii_char(ev, tx) == Some('v')
        };
        if is_paste {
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
            tab.write_pty(text.as_bytes());
            tab.refresh_termios_state();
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
            tab.write_pty(&seq);
            tab.refresh_termios_state();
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
        tab.write_pty(&seq);
        tab.refresh_termios_state();
        return true;
    }
    false
}

/// Keyboard navigation & activation inside the SSH Signature Request modal:
/// - `Tab` / `Shift+Tab`: cycles Remember-for selector -> Deny -> Accept
/// - `Left` / `Right`: steps Remember-for chips when focused, or toggles Deny <-> Accept
/// - `Up` / `Down`: moves between Remember-for selector and the action buttons
/// - `Space`: activates focused button (`Deny` or `Accept`)
/// - `Enter`: activates focused button, or default submit (`Accept`) when on Remember-for
/// - `Esc`: denies once (never caches a permanent deny) and closes modal.
fn handle_ssh_modal_key(state: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let plain = !ev.mods.ctrl && !ev.mods.alt && !ev.mods.cmd;
    let selected_dur = state
        .active_tab()
        .map_or(RememberDuration::Once, |t| t.ssh_remember);

    match &ev.key {
        Key::Escape => {
            state.resolve_ssh_sign_request(false, RememberDuration::Once);
            sync_focus_for_active_tab(state, tx);
            true
        }
        Key::Tab if plain => {
            state.ssh_modal_focus = state.ssh_modal_focus.cycle(if ev.mods.shift { -1 } else { 1 });
            true
        }
        Key::Left if plain => {
            match state.ssh_modal_focus {
                SshModalFocus::RememberGroup => {
                    if let Some(tab) = state.active_tab_mut() {
                        tab.ssh_remember = tab.ssh_remember.step(-1);
                    }
                }
                SshModalFocus::AcceptButton | SshModalFocus::DenyButton => {
                    state.ssh_modal_focus = SshModalFocus::DenyButton;
                }
            }
            true
        }
        Key::Right if plain => {
            match state.ssh_modal_focus {
                SshModalFocus::RememberGroup => {
                    if let Some(tab) = state.active_tab_mut() {
                        tab.ssh_remember = tab.ssh_remember.step(1);
                    }
                }
                SshModalFocus::DenyButton | SshModalFocus::AcceptButton => {
                    state.ssh_modal_focus = SshModalFocus::AcceptButton;
                }
            }
            true
        }
        Key::Down if plain => {
            if state.ssh_modal_focus == SshModalFocus::RememberGroup {
                state.ssh_modal_focus = SshModalFocus::AcceptButton;
            }
            true
        }
        Key::Up if plain => {
            if matches!(state.ssh_modal_focus, SshModalFocus::DenyButton | SshModalFocus::AcceptButton)
            {
                state.ssh_modal_focus = SshModalFocus::RememberGroup;
            }
            true
        }
        Key::Enter if plain => {
            let allow = !matches!(state.ssh_modal_focus, SshModalFocus::DenyButton);
            state.resolve_ssh_sign_request(allow, selected_dur);
            sync_focus_for_active_tab(state, tx);
            true
        }
        Key::Text(s) if plain && s == " " => {
            match state.ssh_modal_focus {
                SshModalFocus::DenyButton => {
                    state.resolve_ssh_sign_request(false, selected_dur);
                    sync_focus_for_active_tab(state, tx);
                }
                SshModalFocus::AcceptButton => {
                    state.resolve_ssh_sign_request(true, selected_dur);
                    sync_focus_for_active_tab(state, tx);
                }
                SshModalFocus::RememberGroup => {}
            }
            true
        }
        _ => true,
    }
}

/// Keyboard navigation & activation inside the startup password prompt:
/// - `Tab` / `Shift+Tab`: cycles Input (-> Confirm for new sessions) -> Show/Hide -> Quit -> Unlock
/// - `Esc`: quits without deriving a key
/// - `Enter`: submits from Confirm/Unlock; advances Input to Confirm for new sessions, or
///   submits existing sessions directly; activates other focused buttons
/// - While Input or Confirm is focused, all other keys pass through so Rune's text_input
///   handles typing.
fn handle_startup_password_key(state: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if state
        .startup_unlock
        .as_ref()
        .is_some_and(|unlock| unlock.restore_stage.is_some())
    {
        if matches!(ev.key, Key::Escape) {
            state.quit_from_startup_prompt();
            tx.close_window();
        }
        return true;
    }
    if let Some(unlock) = state.startup_unlock.as_mut() {
        if tx.focused() == Some(STARTUP_PASSWORD_KEY) {
            unlock.focus = StartupModalFocus::Input;
        } else if tx.focused() == Some(STARTUP_CONFIRM_PASSWORD_KEY) {
            unlock.focus = StartupModalFocus::ConfirmInput;
        }
    }
    let plain = !ev.mods.ctrl && !ev.mods.alt && !ev.mods.cmd;
    let focus = state
        .startup_unlock
        .as_ref()
        .map_or(StartupModalFocus::Input, |u| u.focus);

    match &ev.key {
        Key::Escape => {
            state.quit_from_startup_prompt();
            tx.close_window();
            return true;
        }
        Key::Tab if plain => {
            if let Some(unlock) = state.startup_unlock.as_mut() {
                unlock.focus = unlock
                    .focus
                    .cycle(if ev.mods.shift { -1 } else { 1 }, unlock.requires_confirmation);
            }
            sync_focus_for_active_tab(state, tx);
            return true;
        }
        Key::Enter if plain => {
            match focus {
                StartupModalFocus::ToggleVisibility => state.toggle_startup_password_visibility(),
                StartupModalFocus::QuitButton => {
                    state.quit_from_startup_prompt();
                    tx.close_window();
                }
                StartupModalFocus::Input => state.submit_startup_password_from_input(),
                StartupModalFocus::ConfirmInput | StartupModalFocus::UnlockButton => {
                    state.submit_startup_password();
                }
            }
            sync_focus_for_active_tab(state, tx);
            return true;
        }
        _ => {}
    }

    if matches!(
        focus,
        StartupModalFocus::Input | StartupModalFocus::ConfirmInput
    ) {
        return false;
    }

    match &ev.key {
        Key::Text(s) if plain && s == " " => {
            match focus {
                StartupModalFocus::ToggleVisibility => state.toggle_startup_password_visibility(),
                StartupModalFocus::QuitButton => {
                    state.quit_from_startup_prompt();
                    tx.close_window();
                }
                StartupModalFocus::UnlockButton => state.submit_startup_password(),
                StartupModalFocus::Input | StartupModalFocus::ConfirmInput => {}
            }
            sync_focus_for_active_tab(state, tx);
            true
        }
        Key::Left if plain => {
            if let Some(unlock) = state.startup_unlock.as_mut() {
                unlock.focus = match unlock.focus {
                    StartupModalFocus::Input
                    | StartupModalFocus::ToggleVisibility => StartupModalFocus::UnlockButton,
                    StartupModalFocus::ConfirmInput => StartupModalFocus::Input,
                    StartupModalFocus::QuitButton => StartupModalFocus::ToggleVisibility,
                    StartupModalFocus::UnlockButton => StartupModalFocus::QuitButton,
                };
            }
            sync_focus_for_active_tab(state, tx);
            true
        }
        Key::Right if plain => {
            if let Some(unlock) = state.startup_unlock.as_mut() {
                unlock.focus = match unlock.focus {
                    StartupModalFocus::Input
                    | StartupModalFocus::ConfirmInput
                    | StartupModalFocus::ToggleVisibility => StartupModalFocus::QuitButton,
                    StartupModalFocus::QuitButton => StartupModalFocus::UnlockButton,
                    StartupModalFocus::UnlockButton => StartupModalFocus::Input,
                };
            }
            sync_focus_for_active_tab(state, tx);
            true
        }
        Key::Up if plain => {
            if let Some(unlock) = state.startup_unlock.as_mut() {
                unlock.focus = StartupModalFocus::Input;
            }
            sync_focus_for_active_tab(state, tx);
            true
        }
        Key::Down if plain => {
            if let Some(unlock) = state.startup_unlock.as_mut() {
                unlock.focus = StartupModalFocus::UnlockButton;
            }
            sync_focus_for_active_tab(state, tx);
            true
        }
        _ => true,
    }
}

/// Keyboard navigation & activation inside the Secure Input overlay (`termios` / `askpass`):
/// - `Tab` / `Shift+Tab`: cycles Input -> Show/Hide -> Cancel/Dismiss -> Submit
/// - `Esc`: cancels askpass / dismisses termios overlay cleanly
/// - `Enter`: activates focused button, or default submit when on Input
/// - `Space` & `Left`/`Right`/`Up`/`Down`: operate on focused buttons
/// - When `Input` is focused, all other keys return `false` so Rune's `text_input` handles
///   all standard OS typing, selection, and clipboard shortcuts natively.
fn handle_secure_modal_key(state: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if tx.focused() == Some(SECURE_INPUT_KEY) {
        state.secure_modal_focus = SecureModalFocus::Input;
    }
    let plain = !ev.mods.ctrl && !ev.mods.alt && !ev.mods.cmd;

    match &ev.key {
        Key::Escape => {
            state.cancel_secure_input();
            sync_focus_for_active_tab(state, tx);
            return true;
        }
        Key::Tab if plain => {
            state.secure_modal_focus = state
                .secure_modal_focus
                .cycle(if ev.mods.shift { -1 } else { 1 });
            sync_focus_for_active_tab(state, tx);
            return true;
        }
        Key::Enter if plain => {
            match state.secure_modal_focus {
                SecureModalFocus::ToggleVisibility => {
                    if let Some(tab) = state.active_tab_mut() {
                        tab.secure_show_plain = !tab.secure_show_plain;
                    }
                }
                SecureModalFocus::InterruptButton => {
                    state.interrupt_secure_input();
                    sync_focus_for_active_tab(state, tx);
                }
                SecureModalFocus::CancelButton => {
                    state.cancel_secure_input();
                    sync_focus_for_active_tab(state, tx);
                }
                SecureModalFocus::SubmitButton | SecureModalFocus::Input => {
                    state.submit_secure_input();
                    sync_focus_for_active_tab(state, tx);
                }
            }
            return true;
        }
        _ => {}
    }

    // While the text input has modal focus, let Rune's `text_input` handle all standard OS
    // editing, selection (Shift+Arrows, Ctrl/Cmd+A, word jumps), and clipboard actions.
    if state.secure_modal_focus == SecureModalFocus::Input {
        return false;
    }

    // Focused on a modal button (`ToggleVisibility`, `InterruptButton`, `CancelButton`, `SubmitButton`).
    match &ev.key {
        Key::Text(s) if plain && s == " " => {
            match state.secure_modal_focus {
                SecureModalFocus::ToggleVisibility => {
                    if let Some(tab) = state.active_tab_mut() {
                        tab.secure_show_plain = !tab.secure_show_plain;
                    }
                }
                SecureModalFocus::InterruptButton => {
                    state.interrupt_secure_input();
                    sync_focus_for_active_tab(state, tx);
                }
                SecureModalFocus::CancelButton => {
                    state.cancel_secure_input();
                    sync_focus_for_active_tab(state, tx);
                }
                SecureModalFocus::SubmitButton => {
                    state.submit_secure_input();
                    sync_focus_for_active_tab(state, tx);
                }
                SecureModalFocus::Input => {}
            }
            true
        }
        Key::Left if plain => {
            state.secure_modal_focus = match state.secure_modal_focus {
                SecureModalFocus::SubmitButton => SecureModalFocus::CancelButton,
                SecureModalFocus::CancelButton => SecureModalFocus::InterruptButton,
                SecureModalFocus::InterruptButton => SecureModalFocus::ToggleVisibility,
                SecureModalFocus::ToggleVisibility | SecureModalFocus::Input => {
                    SecureModalFocus::Input
                }
            };
            sync_focus_for_active_tab(state, tx);
            true
        }
        Key::Right if plain => {
            state.secure_modal_focus = match state.secure_modal_focus {
                SecureModalFocus::ToggleVisibility => SecureModalFocus::InterruptButton,
                SecureModalFocus::InterruptButton => SecureModalFocus::CancelButton,
                SecureModalFocus::CancelButton => SecureModalFocus::SubmitButton,
                other => other,
            };
            sync_focus_for_active_tab(state, tx);
            true
        }
        Key::Up if plain => {
            state.secure_modal_focus = SecureModalFocus::Input;
            sync_focus_for_active_tab(state, tx);
            true
        }
        Key::Down if plain => {
            if state.secure_modal_focus == SecureModalFocus::ToggleVisibility {
                state.secure_modal_focus = SecureModalFocus::SubmitButton;
                sync_focus_for_active_tab(state, tx);
            }
            true
        }
        _ => true,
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
    if state.active_modal_id() != ActiveModalId::None || tx.text_focused() {
        return false;
    }
    if let rune::Ime::Commit(text) = ev
        && !text.is_empty()
        && let Some(tab) = state.active_tab_mut()
    {
        tab.write_pty(text.as_bytes());
        return true;
    }
    false
}

/// Paste plain text into the active tab, respecting bracketed paste mode (`DECSET 2004`).
pub fn paste_into_active_tab(state: &mut AppState, text: &str) {
    if let Some(tab) = state.active_tab_mut() {
        let bytes = encode_paste(text, tab.engine.is_bracketed_paste());
        tab.write_pty(&bytes);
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
        for _ in 0..steps {
            let seq = encode_mouse(btn, MouseAction::Press, col, row, mods, sgr);
            tab.write_pty(&seq);
        }
        return true;
    }

    // In alternate screen buffer without mouse reporting, forward Up/Down arrows (standard alternate scroll).
    if tab.engine.is_alt_screen() {
        let key = if ev.dy > 0.0 { TermKey::Up } else { TermKey::Down };
        let steps = (ev.dy.abs() / metrics.cell_h).ceil().clamp(1.0, 5.0) as usize;
        let seq = encode_key(key, KeyMods::NONE, tab.engine.is_app_cursor());
        for _ in 0..steps {
            tab.write_pty(&seq);
        }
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
                tab.write_pty(&seq);
            }
            Phase::Move if tab.engine.is_mouse_drag_reporting() => {
                let seq = encode_mouse(MouseButton::Left, MouseAction::Motion, col, row, mods, sgr);
                tab.write_pty(&seq);
            }
            Phase::Up => {
                let seq = encode_mouse(MouseButton::Left, MouseAction::Release, col, row, mods, sgr);
                tab.write_pty(&seq);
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
