//! Linux `memfd_create` + `execve` live restart serialization and restoration (Section 9).
//! Isolates all inherited-FD `unsafe` handoff logic cleanly away from general UI state.

use std::sync::Arc;

use rune::TextEdit;
use term_core::askpass::{AskpassServer, TabAskpassQueue, ensure_askpass_helper_script};
use term_core::live_restart::LiveRestartState;
use term_core::pty::PtySession;
use term_core::ssh_agent::{BackingSshAgent, RememberDuration, SshAgentHub, TabSignQueue};
use term_core::terminal::TerminalEngine;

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
            if let Some(key) = saved.master_key.take() {
                self.master_key = Some(key);
                self.startup_unlock = None;
                self.modal_last_id = super::ActiveModalId::None;
            } else {
                self.master_key = None;
                self.startup_unlock = Some(super::StartupUnlockState::default());
            }
        } else {
            self.master_key = None;
            self.startup_unlock = None;
        }
        self.window_size = saved.window_size;
        self.sidebar_width = saved.sidebar_width.clamp(MIN_SIDEBAR_WIDTH, MAX_SIDEBAR_WIDTH);
        self.split_ratio = saved.split_ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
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
            });
        }

        if self.tabs.is_empty() {
            let _ = self.spawn_tab_below_active(None);
        } else if !self.tabs.iter().any(|t| t.id == self.active_tab_id) {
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

        // 1. Cancel all in-flight askpass & SSH signature modals cleanly and stop reader threads.
        for tab in &mut self.tabs {
            tab.cancel_inflight_modals();
            tab.stop_reader_thread();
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use term_core::live_restart::LIVE_RESTART_FORMAT_VERSION;
    use term_core::master_key::MasterKey;

    use super::*;

    #[test]
    fn live_restart_restores_master_key_and_skips_startup_prompt() {
        let mut state = AppState::new_headless_session(80, 24, "work");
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
    }
}
