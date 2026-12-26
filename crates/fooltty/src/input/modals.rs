//! Keyboard navigation and activation for startup, SSH signature, and secure-input modals.

use rune::{Key, KeyEvent, Tx};
use ssh_agent::RememberDuration;

use crate::state::{
    AppState, CloseConfirmFocus, SecureModalFocus, SshModalFocus, StartupModalFocus,
};

use super::{
    SECURE_INPUT_KEY, STARTUP_CONFIRM_PASSWORD_KEY, STARTUP_PASSWORD_KEY,
    sync_focus_for_active_tab,
};

/// Keyboard navigation & activation inside the SSH Signature Request modal:
/// - `Tab` / `Shift+Tab`: cycles Remember-for selector -> Deny -> Accept
/// - `Left` / `Right`: steps Remember-for chips when focused, or toggles Deny <-> Accept
/// - `Up` / `Down`: moves between Remember-for selector and the action buttons
/// - `Space`: activates focused button (`Deny` or `Accept`)
/// - `Enter`: activates focused button, or default submit (`Accept`) when on Remember-for
/// - `Esc`: denies once (never caches a permanent deny) and closes modal.
pub(super) fn handle_ssh_modal_key(state: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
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
pub(super) fn handle_startup_password_key(state: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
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
            activate_startup_focus(state, tx, focus);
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
            if matches!(
                focus,
                StartupModalFocus::ToggleVisibility
                    | StartupModalFocus::QuitButton
                    | StartupModalFocus::UnlockButton
            ) {
                activate_startup_focus(state, tx, focus);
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
pub(super) fn handle_secure_modal_key(state: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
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
            activate_secure_focus(state, tx, state.secure_modal_focus);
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
            activate_secure_focus(state, tx, state.secure_modal_focus);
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


fn activate_startup_focus(state: &mut AppState, tx: &mut Tx, focus: StartupModalFocus) {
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
}

fn activate_secure_focus(state: &mut AppState, tx: &mut Tx, focus: SecureModalFocus) {
    match focus {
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
}

/// Keyboard navigation & activation inside the window close confirmation modal:
/// - `Esc`: cancels closing the window and returns to the active view
/// - `Tab` / `Shift+Tab` / `Left` / `Right` / `Up` / `Down`: toggles Cancel <-> Close Window
/// - `Enter` / `Space`: activates the currently focused button (defaults safely to Cancel)
/// - All other keys are swallowed so nothing leaks to hidden terminals or shortcuts.
pub(super) fn handle_close_confirm_key(state: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let Some(focus) = state.close_confirm else {
        return false;
    };
    let plain = !ev.mods.ctrl && !ev.mods.alt && !ev.mods.cmd;
    match &ev.key {
        Key::Escape => {
            state.cancel_close_confirm(tx);
            sync_focus_for_active_tab(state, tx);
            true
        }
        Key::Tab if plain => {
            state.close_confirm = Some(focus.cycle(if ev.mods.shift { -1 } else { 1 }));
            true
        }
        Key::Left | Key::Up if plain => {
            state.close_confirm = Some(CloseConfirmFocus::CancelButton);
            true
        }
        Key::Right | Key::Down if plain => {
            state.close_confirm = Some(CloseConfirmFocus::CloseButton);
            true
        }
        Key::Enter if plain => {
            match focus {
                CloseConfirmFocus::CancelButton => {
                    state.cancel_close_confirm(tx);
                    sync_focus_for_active_tab(state, tx);
                }
                CloseConfirmFocus::CloseButton => {
                    state.confirm_close_window(tx);
                }
            }
            true
        }
        Key::Text(s) if plain && s == " " => {
            match focus {
                CloseConfirmFocus::CancelButton => {
                    state.cancel_close_confirm(tx);
                    sync_focus_for_active_tab(state, tx);
                }
                CloseConfirmFocus::CloseButton => {
                    state.confirm_close_window(tx);
                }
            }
            true
        }
        _ => true,
    }
}
