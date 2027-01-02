//! Per-tab state (`TabState`) and FD-safe `AskpassTabBinding` construction.

use std::cell::RefCell;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rune::TextEdit;
use term_core::askpass::{AskpassTabBinding, TabAskpassQueue};
use term_core::process_info::{CallerAttribution, inspect_termios_foreground_caller};
use term_core::pty::PtySession;
use term_core::pty_io::{PtyIo, PtyMsg};
use ssh_agent::{RememberDuration, TabSignQueue, TabSshAgentProxy};
use term_core::terminal::TerminalEngine;
use zeroize::Zeroizing;

use crate::grid_render::GridRowCache;

/// OS/process resources attached to a tab when it is created or restored.
pub struct TabRuntime {
    pub pty: Option<PtySession>,
    pub pty_io: Option<PtyIo>,
    pub ssh_proxy: Option<TabSshAgentProxy>,
    pub askpass_token: String,
    pub fallback_title: String,
}

impl Default for TabRuntime {
    fn default() -> Self {
        Self {
            pty: None,
            pty_io: None,
            ssh_proxy: None,
            askpass_token: String::new(),
            fallback_title: "shell".into(),
        }
    }
}

/// Complete state of one terminal tab.
pub struct TabState {
    pub id: u64,
    pub engine: TerminalEngine,
    pub grid_cache: RefCell<GridRowCache>,
    pub pty: Option<PtySession>,
    pub pty_io: Option<PtyIo>,
    pub pty_write_stall_active: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub ssh_proxy: Option<TabSshAgentProxy>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub askpass_token: String,
    pub fallback_title: String,
    pub(crate) last_fallback_pgrp: Option<i32>,
    pub(crate) last_fallback_title_secs: f64,
    pub(crate) last_persisted_cwd: Option<PathBuf>,
    pub(crate) last_cwd_probe_secs: f64,
    pub(crate) last_cell_px: (u16, u16),
    pub(crate) last_mouse_cell: Option<(u16, u16)>,
    pub bell_unread: bool,
    pub termios_overlay_enabled: bool,
    pub termios_password_active: bool,
    pub termios_dismissed: bool,
    pub termios_caller: Option<CallerAttribution>,
    pub askpass_queue: TabAskpassQueue,
    pub secure_edit: TextEdit,
    pub secure_show_plain: bool,
    pub ssh_sign_queue: TabSignQueue,
    pub ssh_remember: RememberDuration,
    pub exited: bool,
    pub scrollback_registered: bool,
    pub scrollback_pending_prefix: Zeroizing<Vec<u8>>,
    pub shell_history: Option<term_core::shell_history::TabShellHistory>,
    pub shell_history_initial_sync: Option<term_core::shell_history::InitialHistorySync>,
    #[cfg(test)]
    pub(crate) test_pty_writes: RefCell<Vec<Vec<u8>>>,
}

impl TabState {
    pub fn new(id: u64, engine: TerminalEngine, runtime: TabRuntime) -> Self {
        Self {
            id,
            engine,
            grid_cache: RefCell::new(GridRowCache::new()),
            pty: runtime.pty,
            pty_io: runtime.pty_io,
            pty_write_stall_active: false,
            ssh_proxy: runtime.ssh_proxy,
            askpass_token: runtime.askpass_token,
            fallback_title: runtime.fallback_title,
            last_fallback_pgrp: None,
            last_fallback_title_secs: f64::NEG_INFINITY,
            last_persisted_cwd: None,
            last_cwd_probe_secs: f64::NEG_INFINITY,
            last_cell_px: (0, 0),
            last_mouse_cell: None,
            bell_unread: false,
            termios_overlay_enabled: true,
            termios_password_active: false,
            termios_dismissed: false,
            termios_caller: None,
            askpass_queue: TabAskpassQueue::default(),
            secure_edit: TextEdit::new(""),
            secure_show_plain: false,
            ssh_sign_queue: TabSignQueue::default(),
            ssh_remember: RememberDuration::Once,
            exited: false,
            scrollback_registered: false,
            scrollback_pending_prefix: Zeroizing::new(Vec::new()),
            shell_history: None,
            shell_history_initial_sync: None,
            #[cfg(test)]
            test_pty_writes: RefCell::new(Vec::new()),
        }
    }

    /// Display title: OSC 0/2 title, falling back to foreground/shell process name.
    pub fn display_title(&self) -> &str {
        if let Some(t) = self.engine.title() {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
        if !self.fallback_title.is_empty() {
            return &self.fallback_title;
        }
        "shell"
    }

    /// Whether the tab currently displays the key status icon in the sidebar (Sections 2, 7, 8).
    pub fn has_key_icon(&self) -> bool {
        self.has_secure_input_overlay() || !self.ssh_sign_queue.is_empty()
    }

    /// Whether the centered Secure Input overlay should be displayed for this tab.
    pub fn has_secure_input_overlay(&self) -> bool {
        !self.askpass_queue.is_empty()
            || (self.termios_overlay_enabled
                && self.termios_password_active
                && !self.termios_dismissed
                && !self.engine.is_alt_screen())
    }

    /// Whether the centered SSH Signature Request modal is active on this tab.
    pub fn has_ssh_sign_modal(&self) -> bool {
        !self.ssh_sign_queue.is_empty()
    }

    /// Queue raw bytes for this tab's PTY master without blocking the UI thread.
    pub fn write_pty(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        #[cfg(test)]
        self.test_pty_writes.borrow_mut().push(bytes.to_vec());
        if let (Some(pty), Some(io)) = (&self.pty, &self.pty_io) {
            let _ = io.send(pty, bytes);
        }
    }

    /// Queue an owned byte buffer for this tab's PTY master without copying when buffered.
    pub fn write_pty_owned(&self, bytes: impl Into<Zeroizing<Vec<u8>>>) {
        let bytes = bytes.into();
        if bytes.is_empty() {
            return;
        }
        #[cfg(test)]
        self.test_pty_writes.borrow_mut().push(bytes.to_vec());
        if let (Some(pty), Some(io)) = (&self.pty, &self.pty_io) {
            let _ = io.send_owned(pty, bytes);
        }
    }

    #[cfg(test)]
    pub(crate) fn take_test_pty_writes(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.test_pty_writes.borrow_mut())
    }

    /// Send keyboard/IME input and refresh local password-prompt state.
    pub fn write_user_input(&mut self, bytes: &[u8]) {
        self.write_pty(bytes);
        self.refresh_termios_state();
    }

    pub fn pty_write_stalled(&self, threshold: Duration) -> bool {
        self.pty_io.as_ref().is_some_and(|io| {
            io.pending_elapsed().is_some_and(|elapsed| elapsed >= threshold)
        })
    }

    pub fn pty_write_stall_remaining(&self, threshold: Duration) -> Option<Duration> {
        self.pty_io
            .as_ref()
            .and_then(|io| io.pending_remaining(threshold))
    }

    #[cfg(target_os = "linux")]
    pub fn take_pending_pty_writes(&self) -> Vec<u8> {
        self.pty_io
            .as_ref()
            .map_or_else(Vec::new, PtyIo::take_pending_bytes)
    }

    /// Reactively probe PTY `termios` state (`!ECHO && ICANON` in primary buffer) for local
    /// password prompts, updating `termios_password_active` and `termios_caller`.
    pub fn refresh_termios_state(&mut self) -> bool {
        if !self.termios_overlay_enabled {
            if self.termios_password_active {
                self.clear_termios_overlay();
                return true;
            }
            return false;
        }
        let Some(pty) = &self.pty else {
            return false;
        };
        if self.engine.is_alt_screen() {
            if self.termios_password_active {
                self.clear_termios_overlay();
                return true;
            }
            return false;
        }
        let active = pty.is_termios_password_prompt();
        if active && !self.termios_password_active {
            self.termios_password_active = true;
            self.termios_dismissed = false;
            let fg = pty.foreground_pgrp().unwrap_or(pty.child_pid());
            self.termios_caller = Some(inspect_termios_foreground_caller(fg, pty.child_pid()));
            if self.askpass_queue.is_empty() {
                self.secure_show_plain = false;
                self.wipe_secure_edit();
            }
            true
        } else if !active && self.termios_password_active {
            self.clear_termios_overlay();
            true
        } else {
            false
        }
    }

    fn clear_termios_overlay(&mut self) {
        self.termios_password_active = false;
        self.termios_dismissed = false;
        self.termios_caller = None;
        if self.askpass_queue.is_empty() {
            self.wipe_secure_edit();
        }
    }

    /// Prune any disconnected askpass clients (`POLLHUP`/EOF) from the FIFO queue.
    pub fn prune_disconnected_askpass(&mut self) -> bool {
        let (pruned, front_changed) = self.askpass_queue.prune_disconnected();
        if front_changed {
            self.reset_secure_input_for_current_prompt();
        }
        pruned
    }

    /// Reset visibility mode and wipe the secure input buffer for whichever prompt is now active.
    pub fn reset_secure_input_for_current_prompt(&mut self) {
        self.secure_show_plain = self.askpass_queue.front().is_some_and(|r| r.non_secret);
        self.wipe_secure_edit();
    }

    /// Zeroize the in-memory secure input field text cleanly.
    pub fn wipe_secure_edit(&mut self) {
        self.secure_edit.replace_text("");
    }

    /// Live working directory detected from OSC 7 or OS process inspection, without `$HOME` fallback.
    pub fn detected_cwd(&self) -> Option<PathBuf> {
        if let Some(p) = self.engine.osc7_cwd()
            && p.is_dir()
        {
            return Some(p.clone());
        }
        if let Some(pty) = &self.pty
            && let Some(p) = pty.current_cwd()
            && p.is_dir()
        {
            return Some(p);
        }
        if self.pty.is_none()
            && let Some(p) = &self.last_persisted_cwd
            && p.is_dir()
        {
            return Some(p.clone());
        }
        None
    }

    /// Current working directory for inheriting into new tabs (OSC 7 -> OS proc CWD -> $HOME).
    pub fn current_cwd(&self) -> Option<PathBuf> {
        self.detected_cwd()
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
    }

    /// Stop the PTY reader thread cleanly without closing the underlying PTY master FD
    /// or dropping pending writes (used prior to Linux `execve` live restart).
    pub fn stop_reader_thread(&mut self) -> Vec<Zeroizing<Vec<u8>>> {
        let mut drained = Vec::new();
        let mut pty_writes = Vec::new();
        let mut had_io = false;
        if let Some(io) = &mut self.pty_io {
            had_io = true;
            io.stop();
            if let Some(pty) = &self.pty {
                io.flush_nonblocking(pty);
            }
            while let Some(msg) = io.try_recv() {
                if let PtyMsg::Output(chunk) = msg {
                    let events = self.engine.feed(&chunk);
                    if !events.pty_writes.is_empty() {
                        pty_writes.extend(events.pty_writes);
                    }
                    drained.push(chunk);
                }
            }
        }
        if had_io {
            for reply in pty_writes {
                self.write_pty_owned(reply);
            }
            self.refresh_termios_state();
            self.flush_pending_pty_writes();
        }
        drained
    }

    fn flush_pending_pty_writes(&self) {
        if let (Some(pty), Some(io)) = (&self.pty, &self.pty_io) {
            io.flush_nonblocking(pty);
        }
    }

    /// Cancel any in-flight askpass / SSH signature modals cleanly (Section 9).
    pub fn cancel_inflight_modals(&mut self) {
        self.askpass_queue.cancel_all();
        self.wipe_secure_edit();
        self.ssh_sign_queue.cancel_all();
    }
}

impl Drop for TabState {
    fn drop(&mut self) {
        self.cancel_inflight_modals();
        let _ = self.stop_reader_thread();
    }
}

/// Build an FD-safe `AskpassTabBinding` holding a dup'd `FD_CLOEXEC` `OwnedFd` of the PTY master
/// so concurrent askpass verification threads can never call `tcgetpgrp` on a closed/reused FD.
pub fn make_askpass_binding(tab_id: u64, token: String, pty: &PtySession) -> AskpassTabBinding {
    let dup_master = pty.try_clone_master().ok().map(Arc::new);
    AskpassTabBinding {
        tab_id,
        token,
        shell_pid: pty.child_pid(),
        slave_path: pty.slave_path().map(str::to_owned),
        fg_pgrp_fn: Arc::new(move || {
            let owned = dup_master.as_ref()?;
            let pg = unsafe { libc::tcgetpgrp(owned.as_raw_fd()) };
            if pg > 0 { Some(pg) } else { None }
        }),
        skip_tty_pgrp_check: false,
    }
}
