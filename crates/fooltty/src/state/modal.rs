//! Modal overlay state, focus navigation, grace-period handling, and prompt actions.

use rune::{TextEdit, Tx};
use ssh_agent::{RememberDuration, SignDecision};
use zeroize::Zeroizing;

use super::{AppState, MODAL_GRACE_WAKE_KEY};

/// Identity of the currently displayed modal on the active tab, used to detect transitions
/// and arm the 0.5s anti-focus-stealing input grace period.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ActiveModalId {
    #[default]
    None,
    StartupPassword,
    CloseConfirm,
    SshSign { tab_id: u64, req_id: u64 },
    Askpass { tab_id: u64, req_id: u64 },
    Termios { tab_id: u64 },
}

/// Focused interactive button inside the window close confirmation modal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CloseConfirmFocus {
    #[default]
    CancelButton,
    CloseButton,
}

impl CloseConfirmFocus {
    const ORDER: [Self; 2] = [Self::CancelButton, Self::CloseButton];

    pub fn cycle(self, delta: isize) -> Self {
        let idx = Self::ORDER.iter().position(|&f| f == self).unwrap_or(0) as isize;
        let next = (idx + delta).rem_euclid(Self::ORDER.len() as isize) as usize;
        Self::ORDER[next]
    }
}

/// Focused interactive widget inside the startup password modal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StartupModalFocus {
    #[default]
    Input,
    ConfirmInput,
    ToggleVisibility,
    QuitButton,
    UnlockButton,
}

impl StartupModalFocus {
    const ORDER_SINGLE: &[Self] = &[
        Self::Input,
        Self::ToggleVisibility,
        Self::QuitButton,
        Self::UnlockButton,
    ];
    const ORDER_CONFIRM: &[Self] = &[
        Self::Input,
        Self::ConfirmInput,
        Self::ToggleVisibility,
        Self::QuitButton,
        Self::UnlockButton,
    ];

    pub fn cycle(self, delta: isize, confirm_required: bool) -> Self {
        let order = if confirm_required { Self::ORDER_CONFIRM } else { Self::ORDER_SINGLE };
        let idx = order.iter().position(|&f| f == self).unwrap_or(0) as isize;
        let next = (idx + delta).rem_euclid(order.len() as isize) as usize;
        order[next]
    }
}

/// Background unlock/restore phase shown in the startup modal throbber.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupRestoreStage {
    Unlocking,
    Restoring,
}

impl StartupRestoreStage {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unlocking => "Unlocking session…",
            Self::Restoring => "Restoring scrollback…",
        }
    }
}

/// Startup password modal state; present until the master key has been derived.
pub struct StartupUnlockState {
    pub password: TextEdit,
    pub confirm_password: TextEdit,
    pub requires_confirmation: bool,
    pub show_plain: bool,
    pub focus: StartupModalFocus,
    pub error: Option<&'static str>,
    pub restore_stage: Option<StartupRestoreStage>,
}

impl Default for StartupUnlockState {
    fn default() -> Self {
        Self {
            password: TextEdit::new(""),
            confirm_password: TextEdit::new(""),
            requires_confirmation: false,
            show_plain: false,
            focus: StartupModalFocus::Input,
            error: None,
            restore_stage: None,
        }
    }
}

/// Focused interactive widget inside the SSH Signature Request modal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SshModalFocus {
    #[default]
    RememberGroup,
    DenyButton,
    AcceptButton,
}

impl SshModalFocus {
    const ORDER: [Self; 3] = [Self::RememberGroup, Self::DenyButton, Self::AcceptButton];

    pub fn cycle(self, delta: isize) -> Self {
        let idx = Self::ORDER.iter().position(|&f| f == self).unwrap_or(0) as isize;
        let next = (idx + delta).rem_euclid(Self::ORDER.len() as isize) as usize;
        Self::ORDER[next]
    }
}

/// Focused interactive widget inside the Secure Input overlay (`termios` / `askpass`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SecureModalFocus {
    #[default]
    Input,
    ToggleVisibility,
    InterruptButton,
    CancelButton,
    SubmitButton,
}

impl SecureModalFocus {
    const ORDER: [Self; 5] = [
        Self::Input,
        Self::ToggleVisibility,
        Self::InterruptButton,
        Self::CancelButton,
        Self::SubmitButton,
    ];

    pub fn cycle(self, delta: isize) -> Self {
        let idx = Self::ORDER.iter().position(|&f| f == self).unwrap_or(0) as isize;
        let next = (idx + delta).rem_euclid(Self::ORDER.len() as isize) as usize;
        Self::ORDER[next]
    }
}

impl AppState {
    /// Whether the startup password prompt is still blocking the app.
    pub fn is_startup_locked(&self) -> bool {
        self.startup_unlock.is_some()
    }

    /// Identity of the highest-priority modal overlay currently visible.
    pub fn active_modal_id(&self) -> ActiveModalId {
        if self.startup_unlock.is_some() {
            return ActiveModalId::StartupPassword;
        }
        if self.close_confirm.is_some() {
            return ActiveModalId::CloseConfirm;
        }
        if self.status_open {
            return ActiveModalId::None;
        }
        let Some(tab) = self.active_tab() else {
            return ActiveModalId::None;
        };
        if let Some(req) = tab.ssh_sign_queue.front() {
            ActiveModalId::SshSign { tab_id: tab.id, req_id: req.id }
        } else if let Some(req) = tab.askpass_queue.front() {
            ActiveModalId::Askpass { tab_id: tab.id, req_id: req.id }
        } else if tab.has_secure_input_overlay() {
            ActiveModalId::Termios { tab_id: tab.id }
        } else {
            ActiveModalId::None
        }
    }

    /// Open the window close confirmation modal (defaults focus to Cancel and arms the input grace guard).
    pub fn open_close_confirm(&mut self) {
        if self.close_confirm.is_none() {
            self.close_confirm = Some(CloseConfirmFocus::CancelButton);
        }
        self.context_menu = None;
        self.sync_modal_transition();
    }

    /// Dismiss the window close confirmation modal and cancel any pending OS quit request.
    pub fn cancel_close_confirm(&mut self, tx: &mut Tx) {
        self.close_confirm = None;
        self.sync_modal_transition();
        tx.cancel_quit();
    }

    /// Confirm closing the window and exit the application cleanly.
    pub fn confirm_close_window(&mut self, tx: &mut Tx) {
        self.close_confirm = None;
        self.should_close_window = true;
        tx.quit();
    }

    /// True while a freshly opened modal is within its 0.5-second input grace period.
    pub fn is_modal_in_grace(&self) -> bool {
        self.active_modal_id() != ActiveModalId::None && self.clock_secs < self.modal_grace_until
    }

    /// Detect when a modal overlay opens, changes request, or closes on the active tab.
    /// Arms a fresh 0.5s input grace period and resets widget focus whenever a new modal
    /// steals focus from the terminal. Returns `true` if a transition occurred.
    pub fn sync_modal_transition(&mut self) -> bool {
        let current = self.active_modal_id();
        if current == self.modal_last_id {
            return false;
        }
        self.modal_last_id = current;
        if current == ActiveModalId::StartupPassword {
            if let Some(unlock) = self.startup_unlock.as_mut() {
                unlock.focus = StartupModalFocus::Input;
            }
            // The app starts on this prompt; do not delay the first keystrokes.
            self.modal_grace_until = 0.0;
        } else if current == ActiveModalId::None {
            self.modal_grace_until = 0.0;
        } else {
            self.ssh_modal_focus = SshModalFocus::RememberGroup;
            self.secure_modal_focus = SecureModalFocus::Input;
            self.modal_grace_until = self.clock_secs + self.config.security.modal_grace_secs();
        }
        true
    }

    /// Schedule (or cancel) a timer wake just after an active modal grace period ends.
    pub fn schedule_modal_grace_wake(&self, tx: &mut Tx) {
        if self.is_modal_in_grace() {
            tx.wake_at_key(MODAL_GRACE_WAKE_KEY, self.modal_grace_until + 0.005);
        } else {
            tx.cancel_wake(MODAL_GRACE_WAKE_KEY);
        }
    }

    /// Toggle plaintext visibility of the startup password field.
    pub fn toggle_startup_password_visibility(&mut self) {
        if let Some(unlock) = self.startup_unlock.as_mut()
            && unlock.restore_stage.is_none()
        {
            unlock.show_plain = !unlock.show_plain;
        }
    }

    /// Validate the startup password fields and start unlocking/restoring the named session on a
    /// background thread. Progress is shown with a throbber and pumped by `poll_background`.
    /// Empty passwords and mismatched confirmations are rejected immediately.
    pub fn submit_startup_password(&mut self) {
        if self.session_name.is_none() {
            self.startup_unlock = None;
            return;
        }
        let Some(unlock) = self.startup_unlock.as_mut() else {
            return;
        };
        if unlock.restore_stage.is_some() {
            return;
        }
        if unlock.password.text.is_empty() {
            unlock.error = Some("Enter a password to continue");
            unlock.focus = StartupModalFocus::Input;
            return;
        }
        if unlock.requires_confirmation && unlock.confirm_password.text != unlock.password.text {
            unlock.error = Some("Passwords do not match");
            unlock.focus = StartupModalFocus::ConfirmInput;
            return;
        }
        let password = Zeroizing::new(unlock.password.text.clone());
        unlock.password.replace_text("");
        unlock.confirm_password.replace_text("");
        unlock.error = None;
        unlock.restore_stage = Some(StartupRestoreStage::Unlocking);
        if let Err(err) = self.start_session_restore(password) {
            term_core::log::log_error(format!("failed to start session restore: {err}"));
            if let Some(unlock) = self.startup_unlock.as_mut() {
                unlock.restore_stage = None;
                unlock.error = Some("Failed to start session restore");
                unlock.focus = StartupModalFocus::Input;
            }
        }
    }

    /// Submit from the primary password field. For a new session whose confirmation field is
    /// still empty, move focus to the confirmation field instead of reporting a mismatch.
    pub fn submit_startup_password_from_input(&mut self) {
        let advance = self.startup_unlock.as_ref().is_some_and(|unlock| {
            unlock.restore_stage.is_none()
                && unlock.requires_confirmation
                && !unlock.password.text.is_empty()
                && unlock.confirm_password.text.is_empty()
        });
        if advance {
            if let Some(unlock) = self.startup_unlock.as_mut() {
                unlock.focus = StartupModalFocus::ConfirmInput;
                unlock.error = None;
            }
            return;
        }
        self.submit_startup_password();
    }

    /// Dismiss the startup prompt and request window close without deriving a key.
    pub fn quit_from_startup_prompt(&mut self) {
        self.session_restore = None;
        if let Some(unlock) = self.startup_unlock.as_mut() {
            unlock.restore_stage = None;
        }
        self.should_close_window = true;
    }

    /// Submit active tab's Secure Input overlay (either front queued askpass or local PTY termios).
    pub fn submit_secure_input(&mut self) {
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        let mut secret = Zeroizing::new(tab.secure_edit.text.clone());
        tab.wipe_secure_edit();

        if let Some(req) = tab.askpass_queue.pop_front() {
            req.submit(secret);
            tab.reset_secure_input_for_current_prompt();
        } else if tab.termios_password_active {
            let mut payload = Zeroizing::new(std::mem::take(&mut *secret).into_bytes());
            payload.push(b'\r');
            tab.write_pty_owned(payload);
            tab.termios_dismissed = true;
        }
        self.sync_modal_transition();
    }

    /// Cancel or dismiss active tab's Secure Input overlay (`Esc` or Cancel button).
    pub fn cancel_secure_input(&mut self) {
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        tab.wipe_secure_edit();
        if let Some(req) = tab.askpass_queue.pop_front() {
            req.cancel();
            tab.reset_secure_input_for_current_prompt();
        } else if tab.termios_password_active {
            tab.termios_dismissed = true;
        }
        self.sync_modal_transition();
    }

    /// Abort a password/askpass prompt by wiping the buffer, cancelling queued askpass requests,
    /// dismissing any active termios overlay, and writing `^C` (`0x03`) to the PTY master so
    /// `ssh`/`sudo`/`su`/`passwd` receives `SIGINT` instead of re-prompting.
    pub fn interrupt_secure_input(&mut self) {
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        let had_askpass = !tab.askpass_queue.is_empty();
        let had_termios = tab.termios_password_active;
        tab.wipe_secure_edit();
        if had_askpass {
            tab.askpass_queue.cancel_all();
            tab.reset_secure_input_for_current_prompt();
        }
        if had_termios {
            tab.termios_dismissed = true;
        }
        if had_askpass || had_termios {
            tab.write_pty(&[0x03]);
        }
        self.sync_modal_transition();
    }

    /// Resolve front SSH signature request on active tab (Accept or Deny with selected RememberDuration)
    /// and immediately auto-resolve any queued requests on that same tab that now match its policy.
    pub fn resolve_ssh_sign_request(&mut self, allow: bool, remember: RememberDuration) {
        let stale_front = {
            let Some(tab) = self.active_tab_mut() else {
                return;
            };
            let Some(front) = tab.ssh_sign_queue.front() else {
                return;
            };
            if front.is_client_disconnected() {
                // The request the user was looking at is stale; consume the stale queue entries
                // but do not apply this decision to the next unseen request.
                tab.ssh_sign_queue.prune_disconnected();
                true
            } else {
                false
            }
        };
        if stale_front {
            self.sync_modal_transition();
            return;
        }
        let default_remember = self.config.security.ssh_default_remember;
        let req = {
            let Some(tab) = self.active_tab_mut() else {
                return;
            };
            let Some(req) = tab.ssh_sign_queue.pop_front() else {
                return;
            };
            tab.ssh_remember = default_remember;
            req
        };
        let tab_id = req.tab_id;
        let key_blob = req.key.key_blob.clone();
        if !req.try_claim_decision() {
            req.respond(false);
            self.sync_modal_transition();
            return;
        }
        // Deliver the decision before policy bookkeeping so a claimed decision can never stall
        // the worker or get out of sync with a timeout.
        req.respond(allow);
        if let Some(hub) = &self.ssh_hub {
            hub.record_decision(tab_id, key_blob, SignDecision { allow, remember });
            if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                tab.ssh_sign_queue.resolve_cached(hub);
            }
        }
        self.sync_modal_transition();
    }
}
