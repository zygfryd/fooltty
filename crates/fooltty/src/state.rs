//! Window and per-tab application state for `fooltty`.

use std::collections::HashMap;
use std::io;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};

use rune::{TextEdit, Waker};
use term_core::askpass::{
    AskpassServer, AskpassTabBinding, ENV_ASKPASS_SOCK, ENV_ASKPASS_TOKEN, PendingAskpass,
    ensure_askpass_helper_script, generate_tab_token, window_runtime_dir,
};
use term_core::live_restart::{LIVE_RESTART_FORMAT_VERSION, LiveRestartState, SavedTabState};
use term_core::process_info::{CallerAttribution, inspect_termios_foreground_caller};
use term_core::pty::{PtySession, PtySpawnConfig};
use term_core::ssh_agent::{
    BackingSshAgent, RememberDuration, SignDecision, SshAgentHub, TabSignQueue, TabSshAgentProxy,
};
use term_core::terminal::{
    GridPos, SearchMatch, SearchOptions, SelectionKind, TerminalEngine,
};
use zeroize::Zeroizing;

use crate::fonts::CellMetrics;

pub const DEFAULT_SIDEBAR_WIDTH: f32 = 216.0;
pub const MIN_SIDEBAR_WIDTH: f32 = 120.0;
pub const MAX_SIDEBAR_WIDTH: f32 = 420.0;
pub const SIDEBAR_DIVIDER_W: f32 = 4.0;
pub const SPLIT_DIVIDER_H: f32 = 6.0;
pub const DEFAULT_SPLIT_RATIO: f32 = 0.75;
pub const SCROLLBAR_IDLE_SECS: f64 = 1.2;

/// Events delivered from a tab's background PTY reader thread to the UI poll loop.
pub enum PtyMsg {
    Output(Vec<u8>),
    Exited,
}

/// Active context menu item list (in-window menu on Linux/headless; native `Tx::popup_menu` on macOS).
#[derive(Clone, Debug)]
pub struct ContextMenuState {
    pub x: f32,
    pub y: f32,
    pub selected_text: Option<String>,
    pub link_url: Option<String>,
}

/// Search bar UI state (Section 4).
pub struct SearchUi {
    pub open: bool,
    pub edit: TextEdit,
    pub regex: bool,
    pub match_case: bool,
    pub matches: Vec<SearchMatch>,
    pub active_match: Option<usize>,
    pub error: Option<String>,
    pub last_query: String,
    pub last_regex: bool,
    pub last_match_case: bool,
    pub last_term_gen: u64,
    pub last_tab_id: u64,
}

impl Default for SearchUi {
    fn default() -> Self {
        Self {
            open: false,
            edit: TextEdit::new(""),
            regex: false,
            match_case: false,
            matches: Vec::new(),
            active_match: None,
            error: None,
            last_query: String::new(),
            last_regex: false,
            last_match_case: false,
            last_term_gen: 0,
            last_tab_id: 0,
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
    pub ssh_proxy: Option<TabSshAgentProxy>,
    pub askpass_token: String,
    pub fallback_title: String,
    pub bell_unread: bool,
    pub termios_password_active: bool,
    pub termios_dismissed: bool,
    pub termios_caller: Option<CallerAttribution>,
    pub pending_askpass: Option<PendingAskpass>,
    pub secure_edit: TextEdit,
    pub secure_show_plain: bool,
    pub ssh_sign_queue: TabSignQueue,
    pub ssh_remember: RememberDuration,
    pub exited: bool,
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

    /// Whether the tab currently displays the key status icon in the sidebar (Section 2, 7, 8).
    pub fn has_key_icon(&self) -> bool {
        self.has_secure_input_overlay() || !self.ssh_sign_queue.is_empty()
    }

    /// Whether the centered Secure Input overlay should be displayed for this tab.
    pub fn has_secure_input_overlay(&self) -> bool {
        self.pending_askpass.is_some()
            || (self.termios_password_active && !self.termios_dismissed && !self.engine.is_alt_screen())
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
    pub fn refresh_termios_state(&mut self) {
        let Some(pty) = &self.pty else {
            self.termios_password_active = false;
            return;
        };
        if self.engine.is_alt_screen() {
            if self.termios_password_active {
                self.clear_termios_overlay();
            }
            return;
        }
        let active = pty.is_termios_password_prompt();
        if active && !self.termios_password_active {
            self.termios_password_active = true;
            self.termios_dismissed = false;
            let fg = pty.foreground_pgrp().unwrap_or(pty.child_pid());
            self.termios_caller = Some(inspect_termios_foreground_caller(fg, pty.child_pid()));
            self.secure_show_plain = false;
            self.wipe_secure_edit();
        } else if !active && self.termios_password_active {
            self.clear_termios_overlay();
        }
    }

    fn clear_termios_overlay(&mut self) {
        self.termios_password_active = false;
        self.termios_dismissed = false;
        self.termios_caller = None;
        if self.pending_askpass.is_none() {
            self.wipe_secure_edit();
        }
    }

    /// Zeroize the in-memory secure input field text cleanly.
    pub fn wipe_secure_edit(&mut self) {
        self.secure_edit.replace_text("");
    }

    /// Current working directory for inheriting into new tabs (OSC 7 -> OS proc CWD -> $HOME).
    pub fn current_cwd(&self) -> Option<PathBuf> {
        if let Some(p) = self.engine.osc7_cwd() {
            if p.is_dir() {
                return Some(p.clone());
            }
        }
        if let Some(pty) = &self.pty {
            if let Some(p) = pty.current_cwd() {
                if p.is_dir() {
                    return Some(p);
                }
            }
        }
        std::env::var_os("HOME").map(PathBuf::from)
    }

    /// Stop the PTY reader thread cleanly without closing the underlying PTY master FD
    /// (used prior to Linux `execve` live restart).
    pub fn stop_reader_thread(&mut self) {
        if let Some(stop) = self.pty_stop.take() {
            stop.store(true, Ordering::SeqCst);
        }
        if let Some(h) = self.pty_thread.take() {
            let _ = h.join();
        }
        self.pty_rx = None;
    }

    /// Cancel any in-flight askpass / SSH signature modals cleanly (Section 9).
    pub fn cancel_inflight_modals(&mut self) {
        if let Some(req) = self.pending_askpass.take() {
            req.cancel();
        }
        self.wipe_secure_edit();
        self.ssh_sign_queue.cancel_all();
    }
}

impl Drop for TabState {
    fn drop(&mut self) {
        self.cancel_inflight_modals();
        self.stop_reader_thread();
    }
}

/// Top-level single-window state for `fooltty`.
pub struct AppState {
    pub tabs: Vec<TabState>,
    pub active_tab_id: u64,
    pub next_tab_id: u64,

    pub window_size: (f32, f32),
    pub scale: f32,
    pub observed_window: std::cell::Cell<(f32, f32, f32)>,
    pub window_focused: bool,
    pub clock_secs: f64,

    // Sidebar state (Section 2)
    pub sidebar_width: f32,
    pub hovered_tab_id: Option<u64>,
    pub hovered_tab_y: f32,
    pub dragging_tab_id: Option<u64>,
    pub drag_target_index: Option<usize>,

    // Split scrollback & overlay scrollbar state (Section 3)
    pub split_ratio: f32,
    pub scrollbar_hovered: bool,
    pub scrollbar_dragging: bool,
    pub scrollbar_visible_until: f64,
    pub wheel_accum_px: f32,

    // Scrollback search UI (Section 4)
    pub search: SearchUi,

    // Alt-key disambiguation (Left Alt vs Right Alt / AltGr)
    pub left_alt_held: bool,
    pub right_alt_held: bool,

    // Context menu (in-window fallback on Linux; macOS uses native Tx::popup_menu)
    pub context_menu: Option<ContextMenuState>,

    // Per-window background services
    pub runtime_dir: Option<PathBuf>,
    pub askpass_helper_path: Option<PathBuf>,
    pub askpass_server: Option<AskpassServer>,
    pub ssh_hub: Option<SshAgentHub>,
    pub waker: Option<Waker>,

    // Live restart coordination (Linux)
    pub pending_live_restart: bool,
    pub should_close_window: bool,
    pub headless_no_pty: bool,
}

impl AppState {
    /// Construct a fresh production `AppState` (called by `AppSpec::init`).
    pub fn new_live() -> Self {
        Self::new_empty(false)
    }

    /// Construct a headless/test `AppState` with no OS PTYs or Unix sockets.
    #[cfg(test)]
    pub fn new_headless(cols: u16, rows: u16) -> Self {
        let mut s = Self::new_empty(true);
        let tab = TabState {
            id: 1,
            engine: TerminalEngine::new(cols, rows),
            pty: None,
            pty_rx: None,
            pty_stop: None,
            pty_thread: None,
            ssh_proxy: None,
            askpass_token: "test-token".into(),
            fallback_title: "bash".into(),
            bell_unread: false,
            termios_password_active: false,
            termios_dismissed: false,
            termios_caller: None,
            pending_askpass: None,
            secure_edit: TextEdit::new(""),
            secure_show_plain: false,
            ssh_sign_queue: TabSignQueue::default(),
            ssh_remember: RememberDuration::Once,
            exited: false,
        };
        s.tabs.push(tab);
        s.active_tab_id = 1;
        s.next_tab_id = 2;
        s
    }

    fn new_empty(headless_no_pty: bool) -> Self {
        Self {
            tabs: Vec::new(),
            active_tab_id: 0,
            next_tab_id: 1,
            window_size: (1160.0, 760.0),
            scale: 1.0,
            observed_window: std::cell::Cell::new((1160.0, 760.0, 1.0)),
            window_focused: true,
            clock_secs: 0.0,
            sidebar_width: DEFAULT_SIDEBAR_WIDTH,
            hovered_tab_id: None,
            hovered_tab_y: 0.0,
            dragging_tab_id: None,
            drag_target_index: None,
            split_ratio: DEFAULT_SPLIT_RATIO,
            scrollbar_hovered: false,
            scrollbar_dragging: false,
            scrollbar_visible_until: 0.0,
            wheel_accum_px: 0.0,
            search: SearchUi::default(),
            left_alt_held: false,
            right_alt_held: false,
            context_menu: None,
            runtime_dir: None,
            askpass_helper_path: None,
            askpass_server: None,
            ssh_hub: None,
            waker: None,
            pending_live_restart: false,
            should_close_window: false,
            headless_no_pty,
        }
    }

    /// Initialize runtime directory, askpass socket, SSH agent hub, and spawn first tab
    /// (or restore tabs from a Linux `memfd` live restart snapshot).
    pub fn setup_live(&mut self, waker: Waker, restored: Option<LiveRestartState>) {
        self.waker = Some(waker.clone());
        let wake_fn: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            waker();
        });

        if let Some(saved) = restored {
            self.restore_from_live_restart(saved, wake_fn);
            return;
        }

        let dir = match window_runtime_dir() {
            Ok(d) => d,
            Err(_) => return,
        };
        self.askpass_helper_path = ensure_askpass_helper_script(&dir).ok();
        self.askpass_server = AskpassServer::bind(&dir, Arc::clone(&wake_fn)).ok();
        if let Ok(backing) = BackingSshAgent::discover_or_spawn(&dir) {
            self.ssh_hub = Some(SshAgentHub::new(backing, Arc::clone(&wake_fn)));
        }
        self.runtime_dir = Some(dir);

        if self.tabs.is_empty() && !self.headless_no_pty {
            let _ = self.spawn_tab_below_active(None);
        }
    }

    fn restore_from_live_restart(
        &mut self,
        saved: LiveRestartState,
        wake_fn: Arc<dyn Fn() + Send + Sync>,
    ) {
        self.window_size = saved.window_size;
        self.sidebar_width = saved.sidebar_width.clamp(MIN_SIDEBAR_WIDTH, MAX_SIDEBAR_WIDTH);
        self.split_ratio = saved.split_ratio.clamp(0.25, 0.88);
        self.active_tab_id = saved.active_tab_id;
        self.next_tab_id = saved.next_tab_id;
        self.runtime_dir = Some(saved.runtime_dir.clone());
        self.askpass_helper_path = ensure_askpass_helper_script(&saved.runtime_dir).ok();

        if let Some(fd) = saved.askpass_listener_fd {
            self.askpass_server = unsafe {
                AskpassServer::from_inherited(fd, saved.askpass_socket_path.clone(), Arc::clone(&wake_fn))
            }
            .ok();
        } else {
            self.askpass_server = AskpassServer::bind(&saved.runtime_dir, Arc::clone(&wake_fn)).ok();
        }

        let backing = BackingSshAgent::from_inherited(saved.backing_agent_socket, saved.managed_agent_pid);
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
                let master_fd = p.master_raw_fd();
                askpass.register_tab(AskpassTabBinding {
                    tab_id: st.tab_id,
                    token: st.askpass_token.clone(),
                    shell_pid: p.child_pid(),
                    slave_path: p.slave_path().map(str::to_owned),
                    fg_pgrp_fn: Arc::new(move || {
                        let pg = unsafe { libc::tcgetpgrp(master_fd) };
                        if pg > 0 { Some(pg) } else { None }
                    }),
                    skip_tty_pgrp_check: false,
                });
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
                pending_askpass: None,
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

    /// Compute current viewport width & height in logical points (excluding sidebar + divider).
    pub fn viewport_rect_size(&self) -> (f32, f32) {
        let vw = (self.window_size.0 - self.sidebar_width - SIDEBAR_DIVIDER_W).max(80.0);
        let vh = self.window_size.1.max(60.0);
        (vw, vh)
    }

    /// Compute terminal `(cols, rows)` for the current viewport size and display scale.
    pub fn compute_grid_dims(&self) -> (u16, u16, CellMetrics) {
        let m = CellMetrics::measure(self.scale);
        let (vw, vh) = self.viewport_rect_size();
        let cols = (vw / m.cell_w).floor().max(2.0) as u16;
        let rows = (vh / m.cell_h).floor().max(2.0) as u16;
        (cols, rows, m)
    }

    /// Compute row counts `(top_rows, bottom_rows)` for 75/25 split scrollback without resizing PTY.
    pub fn compute_split_rows(&self, total_rows: u16, cell_h: f32) -> (usize, usize) {
        let total = usize::from(total_rows).max(4);
        let (_, vh) = self.viewport_rect_size();
        let usable_h = (vh - SPLIT_DIVIDER_H).max(cell_h * 4.0);
        let usable_rows = (usable_h / cell_h).floor().max(4.0) as usize;
        let capped = usable_rows.min(total);
        let min_each = 2usize.min(capped / 2);
        let top = ((capped as f32 * self.split_ratio).round() as usize)
            .clamp(min_each, capped.saturating_sub(min_each));
        let bottom = capped.saturating_sub(top).max(1);
        (top, bottom)
    }

    pub fn active_tab_index(&self) -> Option<usize> {
        self.tabs.iter().position(|t| t.id == self.active_tab_id)
    }

    pub fn active_tab(&self) -> Option<&TabState> {
        self.tabs.iter().find(|t| t.id == self.active_tab_id)
    }

    pub fn active_tab_mut(&mut self) -> Option<&mut TabState> {
        let id = self.active_tab_id;
        self.tabs.iter_mut().find(|t| t.id == id)
    }

    /// Switch focus to `tab_id`, automatically clearing its unread bell icon (Section 2).
    pub fn focus_tab(&mut self, tab_id: u64) {
        if self.tabs.iter().any(|t| t.id == tab_id) {
            self.active_tab_id = tab_id;
            if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                tab.bell_unread = false;
                tab.refresh_termios_state();
            }
            self.context_menu = None;
            if self.search.open {
                self.refresh_search(false);
            }
        }
    }

    /// Switch to next/previous tab wrapping around (Ctrl+Tab / Ctrl+Shift+Tab).
    pub fn cycle_tab(&mut self, delta: isize) -> Option<u64> {
        let len = self.tabs.len();
        if len <= 1 {
            return None;
        }
        let cur = self.active_tab_index().unwrap_or(0) as isize;
        let next = (cur + delta).rem_euclid(len as isize) as usize;
        let id = self.tabs[next].id;
        self.focus_tab(id);
        Some(id)
    }

    /// Spawn a new tab **directly below** the currently active tab, inheriting its CWD (Section 6).
    pub fn spawn_tab_below_active(&mut self, explicit_cwd: Option<PathBuf>) -> io::Result<u64> {
        let cwd = explicit_cwd.or_else(|| self.active_tab().and_then(TabState::current_cwd));
        let (cols, rows, m) = self.compute_grid_dims();
        let tab_id = self.next_tab_id;
        self.next_tab_id += 1;
        let token = generate_tab_token();

        let (pty, pty_rx, pty_stop, pty_thread, ssh_proxy, fallback_title) = if self.headless_no_pty {
            (None, None, None, None, None, format!("tab-{tab_id}"))
        } else {
            let mut env = HashMap::new();
            if let (Some(askpass), Some(helper)) = (&self.askpass_server, &self.askpass_helper_path) {
                let h = helper.to_string_lossy().into_owned();
                env.insert("SSH_ASKPASS".into(), h.clone());
                env.insert("GIT_ASKPASS".into(), h.clone());
                env.insert("SUDO_ASKPASS".into(), h);
                env.insert("SSH_ASKPASS_REQUIRE".into(), "force".into());
                env.insert(
                    ENV_ASKPASS_SOCK.into(),
                    askpass.socket_path().to_string_lossy().into_owned(),
                );
                env.insert(ENV_ASKPASS_TOKEN.into(), token.clone());
            }

            let proxy = match (&self.ssh_hub, &self.runtime_dir) {
                (Some(hub), Some(dir)) => hub.spawn_tab_proxy(dir, tab_id, 0, false).ok(),
                _ => None,
            };
            if let Some(ref p) = proxy {
                env.insert(
                    "SSH_AUTH_SOCK".into(),
                    p.socket_path().to_string_lossy().into_owned(),
                );
            }

            let cfg = PtySpawnConfig {
                cwd,
                cols,
                rows,
                pixel_width: (f32::from(cols) * m.cell_w * self.scale).round() as u16,
                pixel_height: (f32::from(rows) * m.cell_h * self.scale).round() as u16,
                env,
                ..PtySpawnConfig::default()
            };
            let pty = PtySession::spawn(&cfg)
                .map_err(|e| io::Error::other(e.to_string()))?;
            if let Some(ref pr) = proxy {
                pr.set_shell_pid(pty.child_pid());
            }
            if let Some(askpass) = &self.askpass_server {
                let master_fd = pty.master_raw_fd();
                askpass.register_tab(AskpassTabBinding {
                    tab_id,
                    token: token.clone(),
                    shell_pid: pty.child_pid(),
                    slave_path: pty.slave_path().map(str::to_owned),
                    fg_pgrp_fn: Arc::new(move || {
                        let pg = unsafe { libc::tcgetpgrp(master_fd) };
                        if pg > 0 { Some(pg) } else { None }
                    }),
                    skip_tty_pgrp_check: false,
                });
            }
            let fb = pty.fallback_title();
            let wake_fn: Arc<dyn Fn() + Send + Sync> = match &self.waker {
                Some(w) => {
                    let wc = w.clone();
                    Arc::new(move || wc())
                }
                None => Arc::new(|| {}),
            };
            let (rx, stop, handle) = spawn_pty_reader(&pty, wake_fn);
            (Some(pty), Some(rx), Some(stop), Some(handle), proxy, fb)
        };

        let tab = TabState {
            id: tab_id,
            engine: TerminalEngine::new(cols, rows),
            pty,
            pty_rx,
            pty_stop,
            pty_thread,
            ssh_proxy,
            askpass_token: token,
            fallback_title,
            bell_unread: false,
            termios_password_active: false,
            termios_dismissed: false,
            termios_caller: None,
            pending_askpass: None,
            secure_edit: TextEdit::new(""),
            secure_show_plain: false,
            ssh_sign_queue: TabSignQueue::default(),
            ssh_remember: RememberDuration::Once,
            exited: false,
        };

        let insert_idx = self.active_tab_index().map_or(self.tabs.len(), |i| i + 1);
        self.tabs.insert(insert_idx, tab);
        self.active_tab_id = tab_id;
        self.context_menu = None;
        Ok(tab_id)
    }

    /// Close a tab immediately with no confirmation prompt (Section 2 & 6).
    /// Closing the last tab sets `should_close_window = true` (Section 1).
    pub fn close_tab(&mut self, tab_id: u64) {
        let Some(idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        if let Some(askpass) = &self.askpass_server {
            askpass.unregister_tab(tab_id);
        }
        let mut removed = self.tabs.remove(idx);
        removed.cancel_inflight_modals();
        drop(removed);

        if self.tabs.is_empty() {
            self.active_tab_id = 0;
            self.should_close_window = true;
            return;
        }
        if self.active_tab_id == tab_id {
            let next_idx = idx.min(self.tabs.len() - 1);
            let next_id = self.tabs[next_idx].id;
            self.focus_tab(next_id);
        }
    }

    /// Reorder a tab during vertical drag-and-drop in the sidebar (Section 2).
    pub fn move_tab(&mut self, tab_id: u64, target_idx: usize) {
        let Some(from) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        let to = target_idx.min(self.tabs.len().saturating_sub(1));
        if from == to {
            return;
        }
        let tab = self.tabs.remove(from);
        self.tabs.insert(to, tab);
    }

    /// Resize all tabs' VT engines & PTYs when the window or sidebar width changes (`SIGWINCH`).
    /// Never called when opening/resizing/closing split scrollback!
    pub fn sync_pty_dimensions(&mut self) {
        let (cols, rows, m) = self.compute_grid_dims();
        let cw_px = (m.cell_w * self.scale).round().max(1.0) as u16;
        let ch_px = (m.cell_h * self.scale).round().max(1.0) as u16;
        let pw = cols.saturating_mul(cw_px);
        let ph = rows.saturating_mul(ch_px);

        for tab in &mut self.tabs {
            if tab.engine.cols() != cols || tab.engine.rows() != rows {
                tab.engine.resize(cols, rows, cw_px, ch_px);
                if let Some(pty) = &tab.pty {
                    let _ = pty.resize(cols, rows, pw, ph);
                }
            }
        }
    }

    /// Trigger overlay scrollbar visibility timer (Section 3).
    pub fn poke_scrollbar(&mut self) {
        self.scrollbar_visible_until = self.clock_secs + SCROLLBAR_IDLE_SECS;
    }

    pub fn is_scrollbar_visible(&self) -> bool {
        let Some(tab) = self.active_tab() else {
            return false;
        };
        if tab.engine.is_alt_screen() || tab.engine.history_size() == 0 {
            return false;
        }
        self.scrollbar_hovered
            || self.scrollbar_dragging
            || self.clock_secs < self.scrollbar_visible_until
    }

    /// Drain incoming PTY bytes, askpass requests, SSH agent sign requests, and child exits.
    /// Returns `true` if any visible state changed.
    pub fn poll_background(&mut self, now_secs: f64) -> bool {
        let mut changed = false;
        let (ow, oh, os) = self.observed_window.get();
        if (ow - self.window_size.0).abs() > 0.5
            || (oh - self.window_size.1).abs() > 0.5
            || (os - self.scale).abs() > 0.01
        {
            self.window_size = (ow.max(320.0), oh.max(200.0));
            self.scale = if os.is_finite() && os > 0.0 { os } else { 1.0 };
            self.sync_pty_dimensions();
            changed = true;
        }
        let was_sb = self.is_scrollbar_visible();
        self.clock_secs = now_secs;
        if was_sb != self.is_scrollbar_visible() {
            changed = true;
        }

        // 1. Drain PTY output across all tabs
        let active_id = self.active_tab_id;
        let mut exited_ids = Vec::new();
        for tab in &mut self.tabs {
            let mut got_output = false;
            let mut pty_writes = Vec::new();
            if let Some(rx) = &tab.pty_rx {
                let mut budget = 64usize;
                while budget > 0 {
                    match rx.try_recv() {
                        Ok(PtyMsg::Output(chunk)) => {
                            let ev = tab.engine.feed(&chunk);
                            if ev.bell && tab.id != active_id {
                                tab.bell_unread = true;
                            }
                            if !ev.pty_writes.is_empty() {
                                pty_writes.extend(ev.pty_writes);
                            }
                            got_output = true;
                            budget -= 1;
                        }
                        Ok(PtyMsg::Exited) => {
                            tab.exited = true;
                            exited_ids.push(tab.id);
                            changed = true;
                            break;
                        }
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => {
                            tab.exited = true;
                            exited_ids.push(tab.id);
                            changed = true;
                            break;
                        }
                    }
                }
            }
            for w in pty_writes {
                tab.write_pty(&w);
            }
            if got_output {
                tab.refresh_termios_state();
                if let Some(pty) = &tab.pty {
                    tab.fallback_title = pty.fallback_title();
                }
                changed = true;
            } else if let Some(pty) = &mut tab.pty {
                if pty.try_wait_exited().is_some() {
                    tab.exited = true;
                    exited_ids.push(tab.id);
                    changed = true;
                }
            }
            if tab.ssh_sign_queue.prune_disconnected() {
                changed = true;
            }
        }

        for id in exited_ids {
            self.close_tab(id);
        }

        // 2. Drain verified askpass requests
        if let Some(askpass) = &self.askpass_server {
            while let Some(req) = askpass.try_recv() {
                if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == req.tab_id) {
                    if let Some(prev) = tab.pending_askpass.take() {
                        prev.cancel();
                    }
                    tab.secure_show_plain = req.non_secret;
                    tab.wipe_secure_edit();
                    tab.pending_askpass = Some(req);
                    changed = true;
                } else {
                    req.cancel();
                }
            }
        }

        // 3. Drain intercepted SSH signature requests into per-tab FIFO queues
        if let Some(hub) = &self.ssh_hub {
            while let Some(req) = hub.try_recv() {
                if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == req.tab_id) {
                    tab.ssh_sign_queue.push(req);
                    changed = true;
                } else {
                    req.respond(false);
                }
            }
        }

        // 4. Refresh search results if active tab content changed while search bar is open
        if self.search.open {
            if let Some(tab) = self.active_tab() {
                let term_gen = tab.engine.generation();
                let q = self.search.edit.text.clone();
                if term_gen != self.search.last_term_gen
                    || tab.id != self.search.last_tab_id
                    || q != self.search.last_query
                    || self.search.regex != self.search.last_regex
                    || self.search.match_case != self.search.last_match_case
                {
                    self.refresh_search(false);
                    changed = true;
                }
            }
        }

        changed
    }

    /// Re-run full scrollback search for the active tab and optionally scroll to the active match.
    pub fn refresh_search(&mut self, scroll_to_match: bool) {
        let query = self.search.edit.text.clone();
        let opts = SearchOptions {
            query: query.clone(),
            regex: self.search.regex,
            match_case: self.search.match_case,
        };
        let (tab_id, term_gen, res) = match self.active_tab() {
            Some(t) => (t.id, t.engine.generation(), t.engine.search(&opts)),
            None => return,
        };
        self.search.last_query = query;
        self.search.last_regex = self.search.regex;
        self.search.last_match_case = self.search.match_case;
        self.search.last_term_gen = term_gen;
        self.search.last_tab_id = tab_id;
        self.search.error = res.error;
        self.search.matches = res.matches;

        if self.search.matches.is_empty() {
            self.search.active_match = None;
        } else {
            let idx = self
                .search
                .active_match
                .map_or(self.search.matches.len() - 1, |i| i.min(self.search.matches.len() - 1));
            self.search.active_match = Some(idx);
            if scroll_to_match {
                self.scroll_to_active_match();
            }
        }
    }

    pub fn jump_search_match(&mut self, forward: bool) {
        if self.search.matches.is_empty() {
            return;
        }
        let len = self.search.matches.len();
        let next = match self.search.active_match {
            None => if forward { 0 } else { len - 1 },
            Some(cur) => {
                if forward {
                    (cur + 1) % len
                } else {
                    (cur + len - 1) % len
                }
            }
        };
        self.search.active_match = Some(next);
        self.scroll_to_active_match();
    }

    pub fn scroll_to_active_match(&mut self) {
        let Some(idx) = self.search.active_match else {
            return;
        };
        let Some(m) = self.search.matches.get(idx).copied() else {
            return;
        };
        let (_, total_rows, metrics) = self.compute_grid_dims();
        let (top_rows, _) = self.compute_split_rows(total_rows, metrics.cell_h);
        if let Some(tab) = self.active_tab_mut() {
            let offset = tab.engine.display_offset_for_line(m.start.line, top_rows);
            tab.engine.scroll_to_offset(offset);
        }
        self.poke_scrollbar();
    }

    /// Submit active tab's Secure Input overlay (either askpass socket or local PTY termios).
    pub fn submit_secure_input(&mut self) {
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        let secret = Zeroizing::new(tab.secure_edit.text.clone());
        tab.wipe_secure_edit();

        if let Some(req) = tab.pending_askpass.take() {
            req.submit(secret);
        } else if tab.termios_password_active {
            let mut payload = Zeroizing::new(secret.as_bytes().to_vec());
            payload.push(b'\r');
            tab.write_pty(&payload);
            tab.termios_dismissed = true;
        }
    }

    /// Cancel or dismiss active tab's Secure Input overlay (`Esc` or Cancel button).
    pub fn cancel_secure_input(&mut self) {
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        tab.wipe_secure_edit();
        if let Some(req) = tab.pending_askpass.take() {
            req.cancel();
        } else if tab.termios_password_active {
            tab.termios_dismissed = true;
        }
    }

    /// Resolve front SSH signature request on active tab (Accept or Deny with selected RememberDuration).
    pub fn resolve_ssh_sign_request(&mut self, allow: bool, remember: RememberDuration) {
        let (key_blob, req) = match self.active_tab_mut() {
            Some(tab) => {
                let Some(req) = tab.ssh_sign_queue.pop_front() else {
                    return;
                };
                tab.ssh_remember = RememberDuration::Once;
                (req.key.key_blob.clone(), req)
            }
            None => return,
        };
        if let Some(hub) = &self.ssh_hub {
            hub.record_decision(key_blob, SignDecision { allow, remember });
        }
        req.respond(allow);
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
            runtime_dir,
            backing_agent_socket,
            managed_agent_pid,
            askpass_listener_fd,
            askpass_socket_path,
            tabs: saved_tabs,
        })
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        // Ensure tabs & servers drop before removing runtime_dir.
        self.tabs.clear();
        self.askpass_server = None;
        self.ssh_hub = None;
        if let Some(dir) = self.runtime_dir.take() {
            if !self.pending_live_restart {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
}

fn spawn_pty_reader(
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
            let mut buf = [0u8; 16 * 1024];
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
                    continue;
                }
                if (pfd.revents & libc::POLLIN) != 0 {
                    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                    if n > 0 {
                        if tx.send(PtyMsg::Output(buf[..n as usize].to_vec())).is_err() {
                            return;
                        }
                        wake();
                    } else if n == 0 {
                        let _ = tx.send(PtyMsg::Exited);
                        wake();
                        return;
                    } else {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted
                            || err.kind() == io::ErrorKind::WouldBlock
                        {
                            continue;
                        }
                        // EIO on Linux PTY master signals slave closed / child exited.
                        let _ = tx.send(PtyMsg::Exited);
                        wake();
                        return;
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

/// Convert local `(x, y)` coordinates inside a grid pane starting at `start_grid_line` into `GridPos`.
pub fn local_xy_to_grid_pos(
    x: f32,
    y: f32,
    metrics: CellMetrics,
    cols: u16,
    pane_rows: usize,
    start_grid_line: i32,
) -> GridPos {
    let col = (x / metrics.cell_w).floor().max(0.0) as usize;
    let row = (y / metrics.cell_h).floor().max(0.0) as usize;
    let clamped_col = col.min(usize::from(cols).saturating_sub(1));
    let clamped_row = row.min(pane_rows.saturating_sub(1));
    GridPos::new(start_grid_line + clamped_row as i32, clamped_col)
}

/// Choose selection kind from pointer click count (1=char drag, 2=word, 3+=line).
pub fn click_count_to_selection_kind(clicks: u32) -> SelectionKind {
    match clicks {
        0 | 1 => SelectionKind::Simple,
        2 => SelectionKind::Word,
        _ => SelectionKind::Line,
    }
}
