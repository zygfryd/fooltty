//! Per-tab state (`TabState`), background PTY reader thread (with idle `termios` `!ECHO && ICANON`
//! detection), and FD-safe `AskpassTabBinding` construction.

use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};

use rune::TextEdit;
use zeroize::{Zeroize, Zeroizing};
use term_core::askpass::{AskpassTabBinding, TabAskpassQueue};
use term_core::process_info::{CallerAttribution, inspect_termios_foreground_caller};
use term_core::pty::{PtySession, is_fd_termios_password_prompt};
use term_core::ssh_agent::{RememberDuration, TabSignQueue, TabSshAgentProxy};
use term_core::terminal::TerminalEngine;

/// Events delivered from a tab's background PTY reader thread to the UI poll loop.
pub enum PtyMsg {
    Output(Vec<u8>),
    /// Emitted when PTY `termios` `!ECHO && ICANON` transitions even without new stdout bytes.
    TermiosChanged,
    Exited,
}

/// Complete state of one terminal tab.
pub struct TabState {
    pub id: u64,
    pub engine: TerminalEngine,
    pub pty: Option<PtySession>,
    pub pty_rx: Option<mpsc::Receiver<PtyMsg>>,
    pub pty_stop: Option<Arc<AtomicBool>>,
    pub pty_thread: Option<JoinHandle<()>>,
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

    /// Write raw bytes to this tab's PTY master.
    pub fn write_pty(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if let Some(pty) = &self.pty {
            let _ = pty.write_all(bytes);
        }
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
        drained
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

/// Spawn a dedicated PTY reader thread that streams bytes to the UI and proactively detects
/// `termios` `!ECHO && ICANON` transitions even when the child disables echo after printing its prompt.
pub fn spawn_pty_reader(
    pty: &PtySession,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> (mpsc::Receiver<PtyMsg>, Arc<AtomicBool>, JoinHandle<()>) {
    let (tx, rx) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let dup_fd = pty.try_clone_master().ok();

    let handle = thread::Builder::new()
        .name(format!("fooltty-pty-{}", pty.child_pid()))
        .spawn(move || {
            let Some(owned) = dup_fd else {
                let _ = tx.send(PtyMsg::Exited);
                wake();
                return;
            };
            let fd = owned.as_raw_fd();
            let mut buf = [0u8; 64 * 1024];
            let mut last_noecho = is_fd_termios_password_prompt(owned.as_fd());

            while !stop_c.load(Ordering::SeqCst) {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if rc == 0 {
                    let now_noecho = is_fd_termios_password_prompt(owned.as_fd());
                    if now_noecho != last_noecho {
                        last_noecho = now_noecho;
                        if tx.send(PtyMsg::TermiosChanged).is_err() {
                            return;
                        }
                        wake();
                    }
                    continue;
                }
                if (pfd.revents & libc::POLLIN) != 0 {
                    let mut sent_any = false;
                    // Drain immediately available bytes in one burst before waking the UI thread.
                    for _ in 0..8 {
                        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                        if n > 0 {
                            if tx.send(PtyMsg::Output(buf[..n as usize].to_vec())).is_err() {
                                return;
                            }
                            sent_any = true;
                            let mut check = libc::pollfd {
                                fd,
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            if unsafe { libc::poll(&mut check, 1, 0) } <= 0
                                || (check.revents & libc::POLLIN) == 0
                            {
                                break;
                            }
                        } else if n == 0 {
                            if sent_any {
                                wake();
                            }
                            let _ = tx.send(PtyMsg::Exited);
                            wake();
                            return;
                        } else {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            if err.kind() == io::ErrorKind::WouldBlock {
                                break;
                            }
                            if sent_any {
                                wake();
                            }
                            let _ = tx.send(PtyMsg::Exited);
                            wake();
                            return;
                        }
                    }
                    if sent_any {
                        wake();
                    }
                } else if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                    let _ = tx.send(PtyMsg::Exited);
                    wake();
                    return;
                }
            }
        })
        .expect("spawn PTY reader thread");

    (rx, stop, handle)
}
