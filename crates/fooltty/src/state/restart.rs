//! Linux `memfd_create` + `execve` live restart serialization and restoration (Section 9).
//! Isolates all inherited-FD `unsafe` handoff logic cleanly away from general UI state.

use std::sync::Arc;

use rune::TextEdit;
use term_core::askpass::{AskpassServer, TabAskpassQueue, ensure_askpass_helper_script};
use term_core::live_restart::LiveRestartState;
use term_core::scrollback_store::{
    SCROLLBACK_RESTORE_MAX_BYTES, list_session_tab_ids_in, load_tab_history_within_limit,
};
use term_core::pty::PtySession;
use term_core::ssh_agent::{BackingSshAgent, RememberDuration, SshAgentHub, TabSignQueue};
use term_core::terminal::TerminalEngine;
use zeroize::Zeroizing;
#[cfg(target_os = "linux")]
use zeroize::Zeroize;

use super::tab::{TabState, make_askpass_binding, spawn_pty_reader};
use super::{
    AppState, MAX_SIDEBAR_WIDTH, MAX_SPLIT_RATIO, MIN_SIDEBAR_WIDTH, MIN_SPLIT_RATIO,
};

#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use term_core::live_restart::{LIVE_RESTART_FORMAT_VERSION, SavedTabState};

impl AppState {
    pub(super) fn restore_from_live_restart(
        &mut self,
        mut saved: LiveRestartState,
        wake_fn: Arc<dyn Fn() + Send + Sync>,
    ) {
        self.session_name = saved.session_name.clone();
        if self.session_name.is_some() {
            let requires_confirmation = self
                .session_name
                .as_deref()
                .zip(self.history_state_home().ok())
                .is_some_and(|(session, home)| {
                    term_core::scrollback_store::session_requires_new_password_confirmation(
                        &home, session,
                    )
                });
            if let Some(key) = saved.master_key.take() {
                let mut locked = true;
                if let Some(session) = self.session_name.clone()
                    && let Ok(state_home) = self.history_state_home()
                {
                    match term_core::scrollback_store::acquire_session_lock(&state_home, &session) {
                        Ok(lock) => self.session_lock = Some(lock),
                        Err(err) => {
                            eprintln!("fooltty: failed to lock session: {err}");
                            locked = false;
                        }
                    }
                }
                if locked {
                    self.master_key = Some(key);
                    self.startup_unlock = None;
                    self.modal_last_id = super::ActiveModalId::None;
                } else {
                    self.master_key = None;
                    self.startup_unlock = Some(super::StartupUnlockState {
                        requires_confirmation,
                        error: Some("Session is already open in another window"),
                        ..super::StartupUnlockState::default()
                    });
                }
            } else {
                self.master_key = None;
                self.startup_unlock = Some(super::StartupUnlockState {
                    requires_confirmation,
                    ..super::StartupUnlockState::default()
                });
            }
        } else {
            self.master_key = None;
            self.startup_unlock = None;
        }
        self.window_size = saved.window_size;
        self.sidebar_width = saved.sidebar_width.clamp(MIN_SIDEBAR_WIDTH, MAX_SIDEBAR_WIDTH);
        self.split_ratio = saved.split_ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
        let saved_active_tab_id = saved.active_tab_id;
        self.active_tab_id = saved.active_tab_id;
        self.next_tab_id = saved.next_tab_id;
        self.runtime_dir = Some(saved.runtime_dir.clone());
        self.askpass_helper_path = ensure_askpass_helper_script(&saved.runtime_dir).ok();

        if let Some(fd) = saved.askpass_listener_fd {
            self.askpass_server = unsafe {
                AskpassServer::from_inherited(
                    fd,
                    saved.askpass_socket_path.clone(),
                    Arc::clone(&wake_fn),
                )
            }
            .ok();
        } else {
            self.askpass_server = AskpassServer::bind(&saved.runtime_dir, Arc::clone(&wake_fn)).ok();
        }

        let backing =
            BackingSshAgent::from_inherited(saved.backing_agent_socket, saved.managed_agent_pid);
        self.ssh_hub = Some(SshAgentHub::new(backing, Arc::clone(&wake_fn)));

        for st in saved.tabs {
            let mut engine = TerminalEngine::new(st.vt.cols, st.vt.rows);
            engine.restore_vt_snapshot(&st.vt);
            let pty = unsafe { PtySession::from_inherited(st.pty_master_fd, st.shell_pid) }.ok();
            let ssh_proxy = match (self.ssh_hub.as_ref(), st.ssh_proxy_listener_fd) {
                (Some(hub), Some(fd)) => unsafe {
                    hub.reattach_tab_proxy(fd, st.ssh_proxy_socket_path, st.tab_id, st.shell_pid)
                }
                .ok(),
                (Some(hub), None) => hub
                    .spawn_tab_proxy(&saved.runtime_dir, st.tab_id, st.shell_pid, false)
                    .ok(),
                _ => None,
            };

            let (pty_rx, pty_stop, pty_thread, fallback_title) = if let Some(ref p) = pty {
                let fb = p.fallback_title();
                let (rx, stop, handle) = spawn_pty_reader(p, Arc::clone(&wake_fn));
                // Send SIGWINCH so full-screen TUIs like micro/less redraw cleanly after restore.
                let _ = p.resize(engine.cols(), engine.rows(), 0, 0);
                (Some(rx), Some(stop), Some(handle), fb)
            } else {
                (None, None, None, "shell".into())
            };

            if let (Some(askpass), Some(p)) = (&self.askpass_server, &pty) {
                askpass.register_tab(make_askpass_binding(
                    st.tab_id,
                    st.askpass_token.clone(),
                    p,
                ));
            }

            self.tabs.push(TabState {
                id: st.tab_id,
                engine,
                pty,
                pty_rx,
                pty_stop,
                pty_thread,
                ssh_proxy,
                askpass_token: st.askpass_token,
                fallback_title,
                bell_unread: st.bell_unread,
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
                scrollback_pending_prefix: Zeroizing::new(st.scrollback_prefix),
            });
        }

        if self.tabs.is_empty()
            && (self.session_name.is_none() || self.master_key.is_some())
        {
            let _ = self.spawn_tab_below_active(None);
        }
        if self.tabs.iter().any(|t| t.id == saved_active_tab_id) {
            self.active_tab_id = saved_active_tab_id;
        } else if !self.tabs.is_empty() {
            self.active_tab_id = self.tabs[0].id;
        }
        self.attach_persistence_to_tabs();
    }

    /// Restore named-session tabs from encrypted scrollback chunks after the master key becomes
    /// available. Loads at most 10 MB of uncompressed history per tab and opens a fresh chunk
    /// for new scrollback so restored history is never re-logged.
    pub(super) fn restore_named_session_tabs(&mut self) {
        let Some(session) = self.session_name.clone() else {
            return;
        };
        if !self.tabs.is_empty() {
            return;
        }
        let Ok(state_home) = self.history_state_home() else {
            let _ = self.spawn_tab_below_active(None);
            return;
        };
        let tab_ids = list_session_tab_ids_in(&state_home, &session);
        if tab_ids.is_empty() {
            let _ = self.spawn_tab_below_active(None);
            return;
        }
        let Some(master) = self.master_key.as_ref().cloned() else {
            return;
        };
        let mut registrations = Vec::new();
        for tab_id in tab_ids {
            let id = match self.spawn_tab_inner(None, Some(tab_id), false) {
                Ok(id) => id,
                Err(err) => {
                    eprintln!("fooltty: failed to restore tab {tab_id}: {err}");
                    continue;
                }
            };
            let loaded = load_tab_history_within_limit(
                &state_home,
                &session,
                tab_id,
                &master,
                SCROLLBACK_RESTORE_MAX_BYTES,
            );
            if !loaded.failed_chunk_ids.is_empty() {
                eprintln!(
                    "fooltty: skipped unreadable scrollback chunks for tab {tab_id}: {:?}",
                    loaded.failed_chunk_ids
                );
            }
            let mut transition = Zeroizing::new(Vec::new());
            if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == id) {
                if !loaded.bytes.is_empty() {
                    let _ = tab.engine.feed(loaded.bytes.as_slice());
                }
                let alt_text = tab
                    .engine
                    .is_alt_screen()
                    .then(|| Zeroizing::new(snapshot_screen_text(&tab.engine)));
                if alt_text.is_some() || !loaded.bytes.is_empty() {
                    tab.engine.reset_input_parser();
                    let mut reset = String::from(
                        "\x1b[0m\x1b]8;;\x1b\\\x1b[?1049l\x1b[r\x1b[?6l\x1b[4l\x1b[?7h\x1b[?1l\x1b[?2004l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1005l\x1b[?1007l\x1b[?1004l\x1b[?12l\x1b[?25h\x1b[20l\x1b>\x1b(B\x1b)B\x0f\x1b[2 q\x1b[3g",
                    );
                    let cols = tab.engine.cols();
                    for col in (9..=cols).step_by(8) {
                        reset.push_str(&format!("\x1b[{col}G\x1bH"));
                    }
                    transition.extend_from_slice(reset.as_bytes());
                    let _ = tab.engine.feed(reset.as_bytes());
                    if let Some(text) = alt_text {
                        // Preserve the last visible alternate-screen frame instead of dropping it.
                        transition.extend_from_slice(b"\x1b[2J\x1b[H");
                        transition.extend_from_slice(text.as_bytes());
                        let _ = tab.engine.feed(b"\x1b[2J\x1b[H");
                        let _ = tab.engine.feed(text.as_bytes());
                    }
                    tab.engine.set_title(None);
                    tab.engine.set_osc7_cwd(None);
                }
                // Leave restored content visible; start the new shell on a fresh bottom line.
                let rows = tab.engine.rows();
                let ready = if bottom_row_has_content(&tab.engine, rows) {
                    format!("\x1b[{rows};1H\r\n")
                } else {
                    format!("\x1b[{rows};1H")
                };
                transition.extend_from_slice(ready.as_bytes());
                let _ = tab.engine.feed(ready.as_bytes());
            }
            match loaded.max_chunk_id.checked_add(1) {
                Some(next_id) => registrations.push((tab_id, next_id, transition)),
                None => {
                    eprintln!("fooltty: scrollback chunk id space exhausted for tab {tab_id}");
                }
            }
        }
        for (tab_id, next_id, transition) in registrations {
            self.register_tab_for_persistence(tab_id, Some(next_id), transition);
        }
        if self.tabs.is_empty() {
            let _ = self.spawn_tab_below_active(None);
        } else {
            self.active_tab_id = self.tabs[0].id;
        }
    }

    /// Serialize living sessions into a Linux `memfd_create` state snapshot and prepare FDs
    /// for in-place `execve` (Section 9).
    #[cfg(target_os = "linux")]
    pub fn prepare_live_restart_state(&mut self) -> io::Result<LiveRestartState> {
        let runtime_dir = self
            .runtime_dir
            .clone()
            .ok_or_else(|| io::Error::other("runtime_dir unavailable"))?;

        // 1. Cancel all in-flight askpass & SSH signature modals cleanly, stop reader threads,
        //    and drain any remaining queued PTY output into the terminal engines and writer.
        let sender = if self.session_name.is_some() && self.master_key.is_some() {
            self.ensure_scrollback_sender()
        } else {
            None
        };
        let session_name = self.session_name.clone();
        for tab in &mut self.tabs {
            tab.cancel_inflight_modals();
            let mut drained = tab.stop_reader_thread();
            if let (Some(sender), Some(session)) = (&sender, &session_name)
                && !drained.is_empty()
            {
                let total: usize = drained.iter().map(Vec::len).sum();
                let mut combined = Vec::with_capacity(total);
                for mut chunk in drained {
                    combined.extend_from_slice(&chunk);
                    chunk.zeroize();
                }
                if sender.append_owned(session, tab.id, combined) {
                    tab.scrollback_pending_prefix.zeroize();
                    tab.scrollback_pending_prefix.clear();
                }
            } else {
                for chunk in &mut drained {
                    chunk.zeroize();
                }
            }
        }
        if let Some(writer) = &self.scrollback_writer
            && !writer.sender().flush_sync()
        {
            eprintln!(
                "fooltty: warning: failed to flush scrollback before live restart; continuing"
            );
        }

        // 2. Release askpass listener FD & backing SSH agent handoff
        let (askpass_listener_fd, askpass_socket_path) = match self.askpass_server.take() {
            Some(srv) => {
                let (fd, p) = srv.release_for_exec()?;
                (Some(fd), p)
            }
            None => (None, runtime_dir.join("a")),
        };

        let (backing_agent_socket, managed_agent_pid) = match self.ssh_hub.take() {
            Some(hub) => hub.backing.release_for_exec(),
            None => (runtime_dir.join("agent"), None),
        };

        // 3. Release per-tab PTY master FDs & SSH proxy listener FDs + export full VT snapshots
        let mut saved_tabs = Vec::with_capacity(self.tabs.len());
        let old_tabs = std::mem::take(&mut self.tabs);
        for mut tab in old_tabs {
            let Some(pty) = tab.pty.take() else {
                continue;
            };
            let shell_pid = pty.child_pid();
            let pty_master_fd = pty.release_for_exec()?;
            let (ssh_proxy_listener_fd, ssh_proxy_socket_path) = match tab.ssh_proxy.take() {
                Some(pr) => {
                    let (fd, p) = pr.release_for_exec()?;
                    (Some(fd), p)
                }
                None => (None, runtime_dir.join(format!("s{}", tab.id))),
            };
            saved_tabs.push(SavedTabState {
                tab_id: tab.id,
                shell_pid,
                pty_master_fd,
                askpass_token: tab.askpass_token.clone(),
                ssh_proxy_listener_fd,
                ssh_proxy_socket_path,
                bell_unread: tab.bell_unread,
                scrollback_prefix: tab.scrollback_pending_prefix.to_vec(),
                vt: tab.engine.export_vt_snapshot(),
            });
        }

        Ok(LiveRestartState {
            version: LIVE_RESTART_FORMAT_VERSION,
            window_size: self.window_size,
            sidebar_width: self.sidebar_width,
            split_ratio: self.split_ratio,
            active_tab_id: self.active_tab_id,
            next_tab_id: self.next_tab_id,
            session_name: self.session_name.clone(),
            runtime_dir,
            backing_agent_socket,
            managed_agent_pid,
            askpass_listener_fd,
            askpass_socket_path,
            master_key: self.master_key.as_ref().cloned(),
            tabs: saved_tabs,
        })
    }
}

fn snapshot_screen_text(engine: &TerminalEngine) -> String {
    let rows = engine.rows();
    let mut lines: Vec<String> = engine
        .snapshot_rows(0, usize::from(rows))
        .into_iter()
        .map(|row| {
            let mut line = String::new();
            for cell in &row.cells {
                if cell.wide_spacer || cell.leading_wide_spacer {
                    continue;
                }
                line.push(cell.ch);
                for &zw in &cell.zerowidth {
                    line.push(zw);
                }
            }
            line.trim_end().to_string()
        })
        .collect();
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    lines.join("\r\n")
}

fn bottom_row_has_content(engine: &TerminalEngine, rows: u16) -> bool {
    let last_line = i32::from(rows.saturating_sub(1));
    engine.snapshot_rows(last_line, 1).first().is_some_and(|row| {
        row.cells
            .iter()
            .any(|c| c.ch != ' ' || !c.zerowidth.is_empty())
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use term_core::live_restart::LIVE_RESTART_FORMAT_VERSION;
    use term_core::master_key::MasterKey;

    use super::*;

    #[test]
    fn live_restart_restores_master_key_and_skips_startup_prompt() {
        let mut state = AppState::new_headless_session(80, 24, "work");
        state.scrollback_state_home = Some(std::env::temp_dir().join(format!(
            "fooltty-restart-state-test-{}",
            std::process::id()
        )));
        assert!(state.is_startup_locked());

        let saved = LiveRestartState {
            version: LIVE_RESTART_FORMAT_VERSION,
            window_size: (800.0, 600.0),
            sidebar_width: 216.0,
            split_ratio: 0.75,
            active_tab_id: 1,
            next_tab_id: 2,
            session_name: Some("work".into()),
            runtime_dir: PathBuf::from(format!(
                "/tmp/fooltty-restart-test-{}",
                std::process::id()
            )),
            backing_agent_socket: PathBuf::from("/tmp/fooltty-restart-test-agent"),
            managed_agent_pid: None,
            askpass_listener_fd: None,
            askpass_socket_path: PathBuf::from("/tmp/fooltty-restart-test-askpass"),
            master_key: Some(MasterKey::from_bytes([0x42; 32])),
            tabs: Vec::new(),
        };
        state.restore_from_live_restart(saved, Arc::new(|| {}));

        assert!(!state.is_startup_locked());
        assert!(state.startup_unlock.is_none());
        assert_eq!(state.session_name.as_deref(), Some("work"));
        assert_eq!(state.window_app_name(), "work");
        assert_eq!(state.window_title("bash"), "bash — work");
        assert_eq!(
            state.master_key.as_ref().map(MasterKey::as_bytes),
            Some(&[0x42; 32])
        );
        let _ = std::fs::remove_dir_all(format!(
            "/tmp/fooltty-restart-state-test-{}",
            std::process::id()
        ));
    }
}
