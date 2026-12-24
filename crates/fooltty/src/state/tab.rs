//! Per-tab state (`TabState`) and FD-safe `AskpassTabBinding` construction.

use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use rune::TextEdit;
use term_core::askpass::{AskpassTabBinding, TabAskpassQueue};
use term_core::process_info::{CallerAttribution, inspect_termios_foreground_caller};
use term_core::pty::PtySession;
use term_core::pty_io::{PtyMsg, PtyWriter};
use term_core::ssh_agent::{RememberDuration, TabSignQueue, TabSshAgentProxy};
use term_core::terminal::TerminalEngine;
use zeroize::{Zeroize, Zeroizing};

/// OS/process resources attached to a tab when it is created or restored.
pub struct TabRuntime {
    pub pty: Option<PtySession>,
    pub pty_rx: Option<mpsc::Receiver<PtyMsg>>,
    pub pty_stop: Option<Arc<AtomicBool>>,
    pub pty_thread: Option<JoinHandle<()>>,
    pub pty_writer: Option<PtyWriter>,
    pub ssh_proxy: Option<TabSshAgentProxy>,
    pub askpass_token: String,
    pub fallback_title: String,
}

impl Default for TabRuntime {
    fn default() -> Self {
        Self {
            pty: None,
            pty_rx: None,
            pty_stop: None,
            pty_thread: None,
            pty_writer: None,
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
    pub pty: Option<PtySession>,
    pub pty_rx: Option<mpsc::Receiver<PtyMsg>>,
    pub pty_stop: Option<Arc<AtomicBool>>,
    pub pty_thread: Option<JoinHandle<()>>,
    pub(crate) pty_writer: Option<PtyWriter>,
    pub pty_write_stall_active: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub ssh_proxy: Option<TabSshAgentProxy>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub askpass_token: String,
    pub fallback_title: String,
    pub bell_unread: bool,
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
}

impl TabState {
    pub fn new(id: u64, engine: TerminalEngine, runtime: TabRuntime) -> Self {
        Self {
            id,
            engine,
            pty: runtime.pty,
            pty_rx: runtime.pty_rx,
            pty_stop: runtime.pty_stop,
            pty_thread: runtime.pty_thread,
            pty_writer: runtime.pty_writer,
            pty_write_stall_active: false,
            ssh_proxy: runtime.ssh_proxy,
            askpass_token: runtime.askpass_token,
            fallback_title: runtime.fallback_title,
            bell_unread: false,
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
        }
    }

    /// Display title: OSC 0/2 title, falling back to foreground/shell process name.
    pub fn display_title(&self) -> String {
        if let Some(t) = self.engine.title() {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        if !self.fallback_title.is_empty() {
            return self.fallback_title.clone();
        }
        "shell".to_string()
    }

    /// Whether the tab currently displays the key status icon in the sidebar (Sections 2, 7, 8).
    pub fn has_key_icon(&self) -> bool {
        self.has_secure_input_overlay() || !self.ssh_sign_queue.is_empty()
    }

    /// Whether the centered Secure Input overlay should be displayed for this tab.
    pub fn has_secure_input_overlay(&self) -> bool {
        !self.askpass_queue.is_empty()
            || (self.termios_password_active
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
        if let (Some(pty), Some(writer)) = (&self.pty, &self.pty_writer) {
            let _ = writer.send(pty, bytes);
        }
    }

    /// Send keyboard/IME input and refresh local password-prompt state.
    pub fn write_user_input(&mut self, bytes: &[u8]) {
        self.write_pty(bytes);
        self.refresh_termios_state();
    }

    pub fn pty_write_stalled(&self, threshold: Duration) -> bool {
        self.pty_writer.as_ref().is_some_and(|writer| {
            writer.pending_elapsed().is_some_and(|elapsed| elapsed >= threshold)
        })
    }

    pub fn pty_write_stall_remaining(&self, threshold: Duration) -> Option<Duration> {
        self.pty_writer
            .as_ref()
            .and_then(|writer| writer.pending_remaining(threshold))
    }

    pub fn take_pending_pty_writes(&self) -> Vec<u8> {
        self.pty_writer
            .as_ref()
            .map_or_else(Vec::new, PtyWriter::take_pending_bytes)
    }

    /// Reactively probe PTY `termios` state (`!ECHO && ICANON` in primary buffer) for local
    /// password prompts, updating `termios_password_active` and `termios_caller`.
    pub fn refresh_termios_state(&mut self) -> bool {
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

    /// Current working directory for inheriting into new tabs (OSC 7 -> OS proc CWD -> $HOME).
    pub fn current_cwd(&self) -> Option<PathBuf> {
        if let Some(p) = self.engine.osc7_cwd()
            && p.is_dir() {
                return Some(p.clone());
            }
        if let Some(pty) = &self.pty
            && let Some(p) = pty.current_cwd()
                && p.is_dir() {
                    return Some(p);
                }
        std::env::var_os("HOME").map(PathBuf::from)
    }

    /// Stop the PTY reader thread cleanly without closing the underlying PTY master FD
    /// (used prior to Linux `execve` live restart).
    /// Stop the PTY reader thread, draining any already-queued output chunks into the engine.
    pub fn stop_reader_thread(&mut self) -> Vec<Vec<u8>> {
        if let Some(stop) = self.pty_stop.take() {
            stop.store(true, Ordering::SeqCst);
        }
        if let Some(h) = self.pty_thread.take() {
            let _ = h.join();
        }
        self.flush_pending_pty_writes();
        let mut drained = Vec::new();
        if let Some(rx) = self.pty_rx.take() {
            while let Ok(msg) = rx.try_recv() {
                if let PtyMsg::Output(chunk) = msg {
                    let events = self.engine.feed(&chunk);
                    for reply in events.pty_writes {
                        self.write_pty(&reply);
                    }
                    drained.push(chunk);
                }
            }
            self.refresh_termios_state();
        }
        self.flush_pending_pty_writes();
        drained
    }

    fn flush_pending_pty_writes(&self) {
        if let (Some(pty), Some(writer)) = (&self.pty, &self.pty_writer) {
            writer.flush_nonblocking(pty);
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
        let mut drained = self.stop_reader_thread();
        for chunk in &mut drained {
            chunk.zeroize();
        }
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
