//! Background named-session unlock/restore and Linux `memfd_create` + `execve` live restart
//! serialization/restoration (Section 9). Keeps inherited-FD `unsafe` handoff logic out of the
//! general UI state module.

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;

use term_core::askpass::AskpassServer;
use term_core::runtime::ensure_askpass_helper_script;
use term_core::live_restart::LiveRestartState;
use term_core::master_key::MasterKey;
use term_core::pty::PtySession;
use term_core::pty_io::PtyIo;
use term_core::scrollback_store::{
    SCROLLBACK_RESTORE_MAX_BYTES, acquire_session_lock, adopt_inherited_session_lock,
    ensure_or_verify_session_verifier, list_ordered_session_tab_ids_in, load_tab_cwd_in,
    load_tab_history_within_limit,
};
#[cfg(target_os = "linux")]
use term_core::scrollback_store::release_session_lock_for_exec;
use ssh_agent::{BackingSshAgent, SshAgentHub};
use term_core::terminal::{ColorPalette, TermCursorShape, TerminalEngine};
use zeroize::Zeroizing;

use super::tab::{TabState, TabRuntime, make_askpass_binding};
use super::{
    AppState, MAX_SIDEBAR_WIDTH, MIN_SIDEBAR_WIDTH, StartupModalFocus, StartupRestoreStage,
    clamp_split_ratio,
};

#[cfg(target_os = "linux")]
use term_core::live_restart::{LIVE_RESTART_FORMAT_VERSION, SavedTabState};

/// Channel receiver for a background named-session unlock/restore job.
pub(super) struct SessionRestoreHandle {
    rx: mpsc::Receiver<SessionRestoreMsg>,
    cancel: Arc<AtomicBool>,
}

impl Drop for SessionRestoreHandle {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

/// Messages delivered from the background session-restore thread to the UI thread.
enum SessionRestoreMsg {
    Stage(StartupRestoreStage),
    Done(Result<RestoredSession, &'static str>),
}

/// A fully decrypted and replayed tab awaiting installation on the UI thread.
struct RestoredTab {
    tab_id: u64,
    engine: TerminalEngine,
    next_chunk_id: Option<u64>,
    transition: Zeroizing<Vec<u8>>,
    cwd: Option<PathBuf>,
}

/// Result of a successful background unlock/restore.
struct RestoredSession {
    master_key: MasterKey,
    session_lock: Option<std::fs::File>,
    tabs: Vec<RestoredTab>,
    active_tab_id: Option<u64>,
}

struct SessionRestoreJob {
    session: String,
    state_home: PathBuf,
    restore_existing_tabs: bool,
    password: Zeroizing<String>,
    cols: u16,
    rows: u16,
    scrollback_lines: usize,
    palette: ColorPalette,
    cursor_shape: TermCursorShape,
}

fn spawn_session_restore(
    job: SessionRestoreJob,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> io::Result<SessionRestoreHandle> {
    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let worker_cancel = Arc::clone(&cancel);
    std::thread::Builder::new()
        .name("fooltty-session-restore".into())
        .spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                perform_session_restore(job, &tx, &wake, &worker_cancel)
            }))
            .unwrap_or_else(|_| {
                term_core::log::log_error("panic during session restore");
                Err("Session restore failed")
            });
            let _ = tx.send(SessionRestoreMsg::Done(result));
            wake();
        })?;
    Ok(SessionRestoreHandle { rx, cancel })
}

fn perform_session_restore(
    job: SessionRestoreJob,
    tx: &Sender<SessionRestoreMsg>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    cancel: &AtomicBool,
) -> Result<RestoredSession, &'static str> {
    let SessionRestoreJob {
        session,
        state_home,
        restore_existing_tabs,
        password,
        cols,
        rows,
        scrollback_lines,
        palette,
        cursor_shape,
    } = job;
    let session = session.as_str();
    let key = MasterKey::derive(&password);
    drop(password);
    if cancel.load(Ordering::Relaxed) {
        return Err("Session restore cancelled");
    }

    let mut tabs = Vec::new();
    let mut restored_active_tab_id = None;
    let session_lock = match acquire_session_lock(&state_home, session) {
        Ok(lock) => Some(lock),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
            return Err("Session is already open in another window");
        }
        Err(err) => {
            term_core::log::log_error(format!("could not acquire session lock: {err}"));
            return Err("Could not lock named session");
        }
    };
    if cancel.load(Ordering::Relaxed) {
        return Err("Session restore cancelled");
    }
    if let Err(err) = ensure_or_verify_session_verifier(&state_home, session, &key) {
        term_core::log::log_error(err);
        return Err("Incorrect password or corrupted scrollback history");
    }
    if cancel.load(Ordering::Relaxed) {
        return Err("Session restore cancelled");
    }
    if restore_existing_tabs {
        if tx
            .send(SessionRestoreMsg::Stage(StartupRestoreStage::Restoring))
            .is_err()
        {
            return Err("Session restore cancelled");
        }
        wake();
        let saved_order = list_ordered_session_tab_ids_in(&state_home, session);
        restored_active_tab_id = saved_order.active_tab_id;
        for tab_id in saved_order.tab_ids {
            if cancel.load(Ordering::Relaxed) {
                return Err("Session restore cancelled");
            }
            let loaded = load_tab_history_within_limit(
                &state_home,
                session,
                tab_id,
                &key,
                SCROLLBACK_RESTORE_MAX_BYTES,
            );
            if cancel.load(Ordering::Relaxed) {
                return Err("Session restore cancelled");
            }
            if loaded.listing_failed {
                term_core::log::log_warn(format!(
                    "skipped unreadable scrollback directory for tab {tab_id}"
                ));
            } else if !loaded.failed_chunk_ids.is_empty() {
                term_core::log::log_warn(format!(
                    "skipped unreadable scrollback chunks for tab {tab_id}: {:?}",
                    loaded.failed_chunk_ids
                ));
            }
            let mut engine = TerminalEngine::with_options(
                cols,
                rows,
                scrollback_lines,
                palette,
                cursor_shape,
            );
            let mut transition = Zeroizing::new(Vec::new());
            if !loaded.bytes.is_empty() {
                let _ = engine.feed(loaded.bytes.as_slice());
            }
            let replayed_osc7_cwd = engine.osc7_cwd().cloned();
            let saved_cwd = load_tab_cwd_in(&state_home, session, tab_id, &key);
            let cwd = saved_cwd
                .filter(|p| p.is_dir())
                .or_else(|| replayed_osc7_cwd.filter(|p| p.is_dir()));
            let alt_text = engine
                .is_alt_screen()
                .then(|| Zeroizing::new(snapshot_screen_text(&engine)));
            if alt_text.is_some() || !loaded.bytes.is_empty() {
                engine.reset_input_parser();
                // Exit alternate screen first so `finalize_open_command` runs on the primary
                // screen at its restored cursor position before `\x1b[r` and tabstop resets move it.
                let exit_alt = b"\x1b[0m\x1b]8;;\x1b\\\x1b[?1049l";
                transition.extend_from_slice(exit_alt);
                let _ = engine.feed(exit_alt);
                engine.finalize_open_command();
                let mut reset = String::from(
                    "\x1b[r\x1b[?6l\x1b[4l\x1b[?7h\x1b[?1l\x1b[?2004l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1005l\x1b[?1007l\x1b[?1004l\x1b[?12l\x1b[?25h\x1b[20l\x1b>\x1b(B\x1b)B\x0f\x1b[0 q\x1b[3g",
                );
                let cols = engine.cols();
                for col in (9..=cols).step_by(8) {
                    reset.push_str(&format!("\x1b[{col}G\x1bH"));
                }
                transition.extend_from_slice(reset.as_bytes());
                let _ = engine.feed(reset.as_bytes());
                if let Some(text) = alt_text {
                    // Preserve the last visible alternate-screen frame instead of dropping it.
                    transition.extend_from_slice(b"\x1b[2J\x1b[H");
                    transition.extend_from_slice(text.as_bytes());
                    let _ = engine.feed(b"\x1b[2J\x1b[H");
                    let _ = engine.feed(text.as_bytes());
                }
                engine.set_title(None);
                engine.set_osc7_cwd(None);
            }
            // Leave restored content visible; start the new shell on a fresh bottom line.
            let rows = engine.rows();
            let ready = if bottom_row_has_content(&engine, rows) {
                format!("\x1b[{rows};1H\r\n")
            } else {
                format!("\x1b[{rows};1H")
            };
            transition.extend_from_slice(ready.as_bytes());
            let _ = engine.feed(ready.as_bytes());
            if loaded.listing_failed || !loaded.failed_chunk_ids.is_empty() {
                // Show the diagnostic in the restored terminal without persisting it into the
                // scrollback stream, so repeated restores don't accumulate warning copies.
                let warning = if loaded.listing_failed {
                    "\x1b[0m\x1b[33mfooltty: warning: scrollback history for this tab could not be read\x1b[0m\r\n"
                        .to_string()
                } else {
                    format!(
                        "\x1b[0m\x1b[33mfooltty: warning: skipped {} unreadable scrollback chunk(s)\x1b[0m\r\n",
                        loaded.failed_chunk_ids.len()
                    )
                };
                let _ = engine.feed(warning.as_bytes());
            }
            if cancel.load(Ordering::Relaxed) {
                return Err("Session restore cancelled");
            }
            let next_chunk_id = match loaded.max_chunk_id.checked_add(1) {
                Some(next_id) => Some(next_id),
                None => {
                    term_core::log::log_warn(format!(
                        "scrollback chunk id space exhausted for tab {tab_id}"
                    ));
                    None
                }
            };
            tabs.push(RestoredTab {
                tab_id,
                engine,
                next_chunk_id,
                transition,
                cwd,
            });
        }
    }
    Ok(RestoredSession {
        master_key: key,
        session_lock,
        tabs,
        active_tab_id: restored_active_tab_id,
    })
}

impl AppState {
    pub(crate) fn restore_from_live_restart(
        &mut self,
        mut saved: LiveRestartState,
        wake_fn: Arc<dyn Fn() + Send + Sync>,
    ) {
        self.session_name = saved.session_name.clone();
        let mut inherited_lock = match saved.session_lock_fd.take() {
            Some(fd) => match unsafe { adopt_inherited_session_lock(fd) } {
                Ok(lock) => Some(lock),
                Err(err) => {
                    term_core::log::log_warn(format!(
                        "failed to adopt inherited session lock: {err}"
                    ));
                    None
                }
            },
            None => None,
        };
        if self.session_name.is_some() {
            let requires_confirmation = self.session_requires_new_password_confirmation();
            if let Some(key) = saved.master_key.take() {
                if let Some(lock) = inherited_lock.take() {
                    self.session_lock = Some(lock);
                    self.master_key = Some(key);
                    self.startup_unlock = None;
                    self.modal_last_id = super::ActiveModalId::None;
                } else {
                    term_core::log::log_warn(
                        "live restart did not inherit the session lock; keeping session locked",
                    );
                    self.master_key = None;
                    self.startup_unlock = Some(super::StartupUnlockState {
                        requires_confirmation,
                        error: Some("Session lock was not inherited from the previous process"),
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
        self.observed_window
            .set((self.window_size.0, self.window_size.1, self.scale));
        self.sidebar_width = saved.sidebar_width.clamp(MIN_SIDEBAR_WIDTH, MAX_SIDEBAR_WIDTH);
        self.split_ratio = clamp_split_ratio(saved.split_ratio);
        let saved_active_tab_id = saved.active_tab_id;
        self.active_tab_id = saved.active_tab_id;
        self.next_tab_id = saved.next_tab_id;
        if self.runtime_dir != saved.runtime_dir {
            let _ = std::fs::remove_dir_all(&self.runtime_dir);
        }
        let saved_runtime_dir = saved.runtime_dir.clone();
        self.runtime_dir = saved_runtime_dir.clone();
        if self.config.security.askpass || saved.askpass_listener_fd.is_some() {
            self.askpass_helper_path = ensure_askpass_helper_script(&saved_runtime_dir).ok();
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
                self.askpass_server =
                    AskpassServer::bind(&saved_runtime_dir, Arc::clone(&wake_fn)).ok();
            }
        }

        if self.config.security.ssh_agent
            || saved.managed_agent_pid.is_some()
            || saved.tabs.iter().any(|t| t.ssh_proxy_listener_fd.is_some())
        {
            if !saved.backing_agent_socket.as_os_str().is_empty() || saved.managed_agent_pid.is_some()
            {
                let backing = BackingSshAgent::from_inherited(
                    saved.backing_agent_socket,
                    saved.managed_agent_pid,
                );
                super::log_backing_ssh_agent(&backing, true);
                self.ssh_hub = Some(SshAgentHub::new(backing, Arc::clone(&wake_fn)));
            } else {
                match BackingSshAgent::discover_or_spawn(&saved_runtime_dir) {
                    Ok(backing) => {
                        super::log_backing_ssh_agent(&backing, false);
                        self.ssh_hub = Some(SshAgentHub::new(backing, Arc::clone(&wake_fn)));
                    }
                    Err(err) => term_core::log::log_warn(format!(
                        "SSH agent proxy unavailable: {err}"
                    )),
                }
            }
        }

        let resolved_active_tab_id = saved
            .tabs
            .iter()
            .any(|t| t.tab_id == saved_active_tab_id)
            .then_some(saved_active_tab_id)
            .or_else(|| saved.tabs.first().map(|t| t.tab_id))
            .unwrap_or(0);

        let (grid_cols, grid_rows, m) = self.compute_grid_dims();
        let cw_px = (m.cell_w * self.scale).round().max(1.0) as u16;
        let ch_px = (m.cell_h * self.scale).round().max(1.0) as u16;
        let pw = grid_cols.saturating_mul(cw_px);
        let ph = grid_rows.saturating_mul(ch_px);

        for st in saved.tabs {
            let is_active = st.tab_id == resolved_active_tab_id;
            let mut engine = self.new_terminal_engine(st.vt.cols, st.vt.rows);
            engine.restore_vt_snapshot(&st.vt);
            if is_active {
                engine.resize(grid_cols, grid_rows, cw_px, ch_px);
            }
            let pty = unsafe { PtySession::from_inherited(st.pty_master_fd, st.shell_pid) }.ok();
            let ssh_proxy = match (self.ssh_hub.as_ref(), st.ssh_proxy_listener_fd) {
                (Some(hub), Some(fd)) => unsafe {
                    hub.reattach_tab_proxy(fd, st.ssh_proxy_socket_path, st.tab_id, st.shell_pid)
                }
                .ok(),
                (Some(hub), None) if self.config.security.ssh_agent => hub
                    .spawn_tab_proxy(&saved_runtime_dir, st.tab_id, st.shell_pid, false)
                    .ok(),
                _ => None,
            };

            let (pty_io, fallback_title) = if let Some(ref p) = pty {
                let fb = p.fallback_title();
                let io = PtyIo::spawn(p, Arc::clone(&wake_fn));
                // Send SIGWINCH with real pixel dimensions so TUIs redraw cleanly and
                // TIOCGWINSZ / CSI 14 t report accurate geometry right after reload.
                // Inactive tabs keep their inherited PTY geometry and resize lazily on focus.
                if is_active {
                    let _ = p.resize(grid_cols, grid_rows, pw, ph);
                }
                (Some(io), fb)
            } else {
                (None, "shell".into())
            };

            if let (Some(askpass), Some(p)) = (&self.askpass_server, &pty) {
                askpass.register_tab(make_askpass_binding(
                    st.tab_id,
                    st.askpass_token.clone(),
                    p,
                ));
            }

            let pending_writes = st.pending_writes;
            let mut tab = TabState::new(
                st.tab_id,
                engine,
                TabRuntime {
                    pty,
                    pty_io,
                    ssh_proxy,
                    askpass_token: st.askpass_token,
                    fallback_title,
                },
            );
            tab.ssh_remember = self.config.security.ssh_default_remember;
            tab.termios_overlay_enabled = self.config.security.termios_password_overlay;
            tab.last_cell_px = if is_active { (cw_px, ch_px) } else { (0, 0) };
            tab.bell_unread = st.bell_unread;
            tab.shell_history = st.shell_history;
            tab.shell_history_initial_sync = None;
            tab.scrollback_pending_prefix = Zeroizing::new(st.scrollback_prefix);
            tab.refresh_termios_state();
            if !pending_writes.is_empty() {
                tab.write_pty_owned(pending_writes);
            }
            self.tabs.push(tab);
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
        self.pending_scroll_active_tab = !self.tabs.is_empty();
        self.attach_persistence_to_tabs();
    }

    /// Start the password unlock, verifier check, and scrollback restore on a background thread.
    /// Returns immediately; progress and the result are pumped by [`Self::poll_session_restore`].
    pub(super) fn start_session_restore(&mut self, password: Zeroizing<String>) -> io::Result<()> {
        let Some(session) = self.session_name.clone() else {
            return Ok(());
        };
        let state_home = self.history_state_home()?;
        let restore_existing_tabs = self.tabs.is_empty();
        let (cols, rows, _) = self.compute_grid_dims();
        let wake = self.wake_callback();
        let job = SessionRestoreJob {
            session,
            state_home,
            restore_existing_tabs,
            password,
            cols,
            rows,
            scrollback_lines: self.config.scrollback.lines,
            palette: self.config.colors.palette,
            cursor_shape: self.config.terminal.cursor_shape,
        };
        self.session_restore = Some(spawn_session_restore(job, wake)?);
        Ok(())
    }

    /// Drain progress/completion messages from the background unlock/restore thread.
    pub(crate) fn poll_session_restore(&mut self) -> bool {
        let mut messages = Vec::new();
        let mut disconnected = false;
        if let Some(handle) = &self.session_restore {
            loop {
                match handle.rx.try_recv() {
                    Ok(msg) => messages.push(msg),
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        let mut changed = false;
        for msg in messages {
            match msg {
                SessionRestoreMsg::Stage(stage) => {
                    if let Some(unlock) = self.startup_unlock.as_mut()
                        && unlock.restore_stage.is_some()
                    {
                        unlock.restore_stage = Some(stage);
                        changed = true;
                    }
                }
                SessionRestoreMsg::Done(result) => {
                    self.session_restore = None;
                    changed |= self.complete_session_restore(result);
                    break;
                }
            }
        }
        if disconnected && self.session_restore.is_some() {
            self.session_restore = None;
            if let Some(unlock) = self.startup_unlock.as_mut()
                && unlock.restore_stage.is_some()
            {
                unlock.restore_stage = None;
                unlock.error = Some("Session restore failed");
                unlock.focus = StartupModalFocus::Input;
                changed = true;
            }
        }
        changed
    }

    fn complete_session_restore(&mut self, result: Result<RestoredSession, &'static str>) -> bool {
        let active = self
            .startup_unlock
            .as_ref()
            .is_some_and(|u| u.restore_stage.is_some());
        if !active {
            return false;
        }
        match result {
            Err(message) => {
                if let Some(unlock) = self.startup_unlock.as_mut() {
                    unlock.restore_stage = None;
                    unlock.error = Some(message);
                    unlock.focus = StartupModalFocus::Input;
                }
                true
            }
            Ok(restored) => {
                self.install_restored_session(restored);
                true
            }
        }
    }

    fn install_restored_session(&mut self, restored: RestoredSession) {
        let had_existing_tabs = !self.tabs.is_empty();
        self.master_key = Some(restored.master_key);
        self.session_lock = restored.session_lock;
        self.startup_unlock = None;
        self.modal_last_id = super::ActiveModalId::None;
        self.modal_grace_until = 0.0;

        let mut registrations = Vec::new();
        for RestoredTab {
            tab_id,
            engine,
            next_chunk_id,
            transition,
            cwd,
        } in restored.tabs
        {
            match self.spawn_tab_inner(cwd.clone(), Some(tab_id), false, Some(engine)) {
                Ok(id) => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == id) {
                        tab.last_persisted_cwd = cwd;
                        tab.grid_cache.borrow_mut().clear();
                    }
                    registrations.push((id, next_chunk_id, transition));
                }
                Err(err) => {
                    term_core::log::log_error(format!("failed to restore tab {tab_id}: {err}"));
                    drop(transition);
                }
            }
        }

        if self.tabs.is_empty() {
            let _ = self.spawn_tab_below_active(None);
        } else if !had_existing_tabs {
            self.active_tab_id = restored
                .active_tab_id
                .filter(|id| self.tabs.iter().any(|t| t.id == *id))
                .unwrap_or(self.tabs[0].id);
            self.sync_pty_dimensions();
        }
        self.pending_scroll_active_tab = !self.tabs.is_empty();
        let restored_count = registrations.len();
        for (tab_id, next_id, transition) in registrations {
            if let Some(next_id) = next_id {
                self.register_tab_for_persistence(tab_id, Some(next_id), transition);
            } else {
                drop(transition);
            }
        }
        self.attach_persistence_to_tabs();
        if let Some(session) = self.session_name.as_deref() {
            term_core::log::log_info(format!(
                "unlocked session '{session}' ({restored_count} restored tab(s), {} total)",
                self.tabs.len()
            ));
        }
    }

    /// Serialize living sessions into a Linux `memfd_create` state snapshot and prepare FDs
    /// for in-place `execve` (Section 9).
    ///
    /// Live restart is unstoppable: this handoff is infallible and always produces a state
    /// snapshot for either `execve` or the in-process window-reopen fallback.
    #[cfg(target_os = "linux")]
    pub fn prepare_live_restart_state(&mut self) -> LiveRestartState {
        let runtime_dir = self.runtime_dir.clone();

        // 1. Cancel all in-flight askpass & SSH signature modals cleanly, stop reader threads,
        //    and drain any remaining queued PTY output into the terminal engines and writer.
        self.stop_tab_readers_to_writer(true);
        if let Some(writer) = &self.scrollback_writer
            && !writer.sender().flush_sync()
        {
            term_core::log::log_warn(
                "failed to flush scrollback before live restart; continuing",
            );
        }

        // 2. Release askpass listener FD & backing SSH agent handoff
        let (askpass_listener_fd, askpass_socket_path) = match self.askpass_server.take() {
            Some(srv) => srv.release_for_exec(),
            None => (None, runtime_dir.join("a")),
        };

        let (backing_agent_socket, managed_agent_pid) = match self.ssh_hub.take() {
            Some(hub) => hub.backing.release_for_exec(),
            None => (PathBuf::new(), None),
        };

        // 3. Release per-tab PTY master FDs & SSH proxy listener FDs + export full VT snapshots
        let mut saved_tabs = Vec::with_capacity(self.tabs.len());
        let old_tabs = std::mem::take(&mut self.tabs);
        for mut tab in old_tabs {
            let pending_writes = tab.take_pending_pty_writes();
            let Some(pty) = tab.pty.take() else {
                continue;
            };
            let shell_pid = pty.child_pid();
            let pty_master_fd = pty.release_for_exec();
            let (ssh_proxy_listener_fd, ssh_proxy_socket_path) = match tab.ssh_proxy.take() {
                Some(pr) => pr.release_for_exec(),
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
                shell_history: tab.shell_history.clone(),
                scrollback_prefix: tab.scrollback_pending_prefix.to_vec(),
                pending_writes,
                vt: tab.engine.export_vt_snapshot(),
            });
        }

        let session_lock_fd = release_session_lock_for_exec(&mut self.session_lock);
        LiveRestartState {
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
            session_lock_fd,
            master_key: self.master_key.as_ref().cloned(),
            tabs: saved_tabs,
        }
    }
}

fn snapshot_screen_text(engine: &TerminalEngine) -> String {
    let rows = engine.rows();
    let mut lines: Vec<String> = engine
        .render_rows(0, usize::from(rows))
        .map(|row| {
            let mut line = String::new();
            for cell in row.cells() {
                if cell.wide_spacer || cell.leading_wide_spacer {
                    continue;
                }
                line.push(cell.ch);
                for &zw in cell.zerowidth {
                    line.push(zw);
                }
            }
            let trimmed = line.trim_end().len();
            line.truncate(trimmed);
            line
        })
        .collect();
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    lines.join("\r\n")
}

fn bottom_row_has_content(engine: &TerminalEngine, rows: u16) -> bool {
    let last_line = i32::from(rows.saturating_sub(1));
    engine
        .render_rows(last_line, 1)
        .next()
        .is_some_and(|row| {
            row.cells()
                .any(|c| c.ch != ' ' || !c.zerowidth.is_empty())
        })
}

#[cfg(test)]
mod tests;
