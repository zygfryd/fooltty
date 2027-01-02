//! Window-level application state, tab ownership, layout geometry, and scrollbar state.

mod modal;
mod poll;
mod restart;
mod search;
mod session;
mod tab;

use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use rune::{Tx, WakeKey, Waker};
use term_core::askpass::{AskpassServer, ENV_ASKPASS_SOCK, ENV_ASKPASS_TOKEN};
use term_core::live_restart::LiveRestartState;
use term_core::log::{LogEntry, LogLevel};
use term_core::master_key::MasterKey;
use term_core::pty::{PtySession, PtySpawnConfig};
use term_core::pty_io::PtyIo;
use term_core::runtime::{ensure_askpass_helper_script, generate_tab_token};
use term_core::scrollback_writer::ScrollbackWriter;
use ssh_agent::{BackingSshAgent, SshAgentHub};
use term_core::terminal::{GridPos, SelectionKind, TerminalEngine};

use crate::config::AppConfig;
use crate::fonts::{CellMetrics, TerminalFontSpec};
use crate::grid_render::{GridColors, rgb_to_color};
use crate::view::ChromeColors;
pub use modal::{
    ActiveModalId, CloseConfirmFocus, SecureModalFocus, SshModalFocus, StartupModalFocus,
    StartupRestoreStage, StartupUnlockState,
};
pub use search::SearchUi;
pub use tab::TabState;
use tab::{TabRuntime, make_askpass_binding};
pub use term_core::pty_io::PtyMsg;

pub const DEFAULT_WINDOW_SIZE: (f32, f32) = (1160.0, 760.0);
pub const DEFAULT_SIDEBAR_WIDTH: f32 = 216.0;
pub const MIN_SIDEBAR_WIDTH: f32 = 120.0;
pub const MAX_SIDEBAR_WIDTH: f32 = 420.0;
pub const SIDEBAR_DIVIDER_W: f32 = 4.0;
pub const SPLIT_DIVIDER_H: f32 = 6.0;
pub const DEFAULT_SPLIT_RATIO: f32 = 0.75;
pub const MIN_SPLIT_RATIO: f32 = 0.20;
pub const MAX_SPLIT_RATIO: f32 = 0.88;

/// Clamp a split-scrollback top-pane ratio, preserving exact `1.0` (full-screen scrollback).
#[inline]
pub fn clamp_split_ratio(ratio: f32) -> f32 {
    if ratio.is_finite() && ratio >= 0.9999 {
        1.0
    } else if ratio.is_finite() {
        ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO)
    } else {
        DEFAULT_SPLIT_RATIO
    }
}
pub const SCROLLBAR_IDLE_SECS: f64 = 1.2;
pub const SCROLLBAR_FADE_SECS: f64 = 0.125;
pub const SCROLLBAR_WAKE_KEY: WakeKey = WakeKey::new(1);
pub const PTY_DRAIN_WAKE_KEY: WakeKey = WakeKey::new(2);
pub const PTY_WRITE_STALL_AFTER: std::time::Duration = std::time::Duration::from_millis(500);
pub const PTY_WRITE_STALL_WAKE_KEY: WakeKey = WakeKey::new(4);
pub const MODAL_GRACE_WAKE_KEY: WakeKey = WakeKey::new(5);
/// Default half-second input guard whenever a modal overlay steals focus from the terminal.
#[cfg_attr(not(test), allow(dead_code))]
pub const MODAL_GRACE_SECS: f64 = 0.5;

/// Active context menu item list (in-window menu on Linux/headless; native `Tx::popup_menu` on macOS).
#[derive(Clone, Debug)]
pub struct ContextMenuState {
    pub x: f32,
    pub y: f32,
    pub selected_text: Option<String>,
    pub link_url: Option<String>,
    pub command_text: Option<String>,
    pub output_text: Option<String>,
}

/// Top-level single-window state for `fooltty`.
pub struct AppState {
    pub config: AppConfig,
    pub terminal_font: TerminalFontSpec,
    pub tabs: Vec<TabState>,
    pub active_tab_id: u64,
    pub next_tab_id: u64,

    /// Optional `--session` name; when absent, session persistence and master-key prompt are off.
    pub session_name: Option<String>,
    /// Optional override for the XDG state base directory (used by tests/embedding).
    pub scrollback_state_home: Option<PathBuf>,
    /// Background persistence writer thread (created for named unlocked sessions).
    pub scrollback_writer: Option<ScrollbackWriter>,
    /// Exclusive per-session lock held while this process owns a named session.
    pub session_lock: Option<std::fs::File>,
    /// Background unlock/session-restore job in progress, if any.
    session_restore: Option<restart::SessionRestoreHandle>,
    pub window_size: (f32, f32),
    pub scale: f32,
    pub observed_window: std::cell::Cell<(f32, f32, f32)>,
    pub window_focused: bool,
    pub clock_secs: f64,

    // Sidebar state (Section 2)
    pub sidebar_width: f32,
    pub sidebar_scroll_y: f32,
    pub sidebar_scroll_max: f32,
    pub sidebar_viewport_h: f32,
    pub hovered_tab_id: Option<u64>,
    pub dragging_tab_id: Option<u64>,
    pub drag_target_index: Option<usize>,

    // Split scrollback & overlay scrollbar state (Section 3)
    pub split_ratio: f32,
    pub scrollbar_hovered: bool,
    pub scrollbar_dragging: bool,
    pub scrollbar_visible_until: f64,
    pub wheel_accum_px: f32,
    pub wheel_accum_x_px: f32,

    // Scrollback search UI (Section 4)
    pub search: SearchUi,

    // Modal focus navigation & 0.5s focus-steal input grace period
    pub modal_last_id: ActiveModalId,
    pub modal_grace_until: f64,
    pub ssh_modal_focus: SshModalFocus,
    pub secure_modal_focus: SecureModalFocus,

    // Alt-key disambiguation (Left Alt vs Right Alt / AltGr)
    pub left_alt_held: bool,
    pub right_alt_held: bool,

    // Context menu (in-window fallback on Linux; macOS uses native Tx::popup_menu)
    pub context_menu: Option<ContextMenuState>,

    // Per-window background services
    pub runtime_dir: PathBuf,
    pub askpass_helper_path: Option<PathBuf>,
    pub askpass_server: Option<AskpassServer>,
    pub ssh_hub: Option<SshAgentHub>,
    pub waker: Option<Waker>,

    // Startup password / in-memory master key (never serialized or written to disk)
    pub master_key: Option<MasterKey>,
    pub startup_unlock: Option<StartupUnlockState>,
    /// Window close confirmation dialog (shown on OS window close / Quit when tabs are open).
    pub close_confirm: Option<CloseConfirmFocus>,

    // Status tab (internal message log, accessible via sidebar header button)
    pub status_open: bool,
    pub status_entries: VecDeque<LogEntry>,
    pub status_log_cursor: u64,
    pub status_unread_level: Option<LogLevel>,
    status_local_seq: u64,

    // Live restart coordination (Linux)
    pub pending_live_restart: bool,
    pub pty_drain_pending: bool,
    pub should_close_window: bool,
    pub headless_no_pty: bool,
    pub(crate) pending_scroll_active_tab: bool,
    last_window_title: String,
    pub(super) last_persisted_window_layout:
        Option<term_core::scrollback_store::SessionWindowLayout>,
    pub(super) next_bg_drain_index: usize,
}

const MAX_STATUS_ENTRIES: usize = 2000;

impl AppState {
    /// Construct a fresh production `AppState` using the validated startup runtime directory.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new_live(runtime_dir: PathBuf) -> Self {
        Self::new_live_with_config(runtime_dir, AppConfig::default(), TerminalFontSpec::default())
    }

    /// Construct a fresh production `AppState` with resolved user configuration and font metrics.
    pub fn new_live_with_config(
        runtime_dir: PathBuf,
        config: AppConfig,
        terminal_font: TerminalFontSpec,
    ) -> Self {
        let mut s = Self::new_empty(false, runtime_dir, 0, config, terminal_font);
        s.poll_status_log();
        s
    }

    /// Construct a headless/test `AppState` with no OS PTYs or Unix sockets.
    #[cfg(test)]
    pub fn new_headless(cols: u16, rows: u16) -> Self {
        Self::new_headless_with_config(cols, rows, AppConfig::default())
    }

    /// Construct a headless/test `AppState` with an explicit [`AppConfig`].
    #[cfg(test)]
    pub fn new_headless_with_config(cols: u16, rows: u16, config: AppConfig) -> Self {
        let runtime_dir = term_core::runtime::window_runtime_dir()
            .expect("create headless test runtime directory");
        let font = TerminalFontSpec {
            size: config.font.terminal.size,
            line_height: config.font.terminal.effective_line_height(),
            advance_em: crate::fonts::FANTASQUE_ADVANCE_EM,
        };
        let mut s = Self::new_empty(true, runtime_dir, term_core::log::latest_seq(), config, font);
        let engine = s.new_terminal_engine(cols, rows);
        let mut tab = TabState::new(
            1,
            engine,
            TabRuntime {
                askpass_token: "test-token".into(),
                fallback_title: "bash".into(),
                ..TabRuntime::default()
            },
        );
        tab.ssh_remember = s.config.security.ssh_default_remember;
        tab.termios_overlay_enabled = s.config.security.termios_password_overlay;
        s.tabs.push(tab);
        s.active_tab_id = 1;
        s.next_tab_id = 2;
        s
    }

    /// Construct an unlocked headless `AppState` for UI tests unrelated to startup unlock.
    #[cfg(test)]
    pub fn new_headless_unlocked(cols: u16, rows: u16) -> Self {
        Self::new_headless(cols, rows)
    }

    /// Construct a named-session headless `AppState` (startup password required, no disk use).
    #[cfg(test)]
    pub fn new_headless_session(cols: u16, rows: u16, session: &str) -> Self {
        let mut s = Self::new_headless(cols, rows);
        s.set_session_name(Some(session.to_string()));
        s
    }

    /// Construct an empty named-session headless `AppState` for testing session restore.
    #[cfg(test)]
    pub fn new_headless_named_empty(cols: u16, rows: u16, session: &str) -> Self {
        let mut s = Self::new_headless(cols, rows);
        s.tabs.clear();
        s.active_tab_id = 0;
        s.next_tab_id = 1;
        s.set_session_name(Some(session.to_string()));
        s
    }

    fn new_empty(
        headless_no_pty: bool,
        runtime_dir: PathBuf,
        status_log_cursor: u64,
        config: AppConfig,
        terminal_font: TerminalFontSpec,
    ) -> Self {
        let window_size = (config.window.width, config.window.height);
        let sidebar_width = config.sidebar.width;
        let split_ratio = config.scrollback.default_split_ratio();
        Self {
            config,
            terminal_font,
            tabs: Vec::new(),
            active_tab_id: 0,
            next_tab_id: 1,
            session_name: None,
            scrollback_state_home: None,
            window_size,
            scale: 1.0,
            observed_window: std::cell::Cell::new((window_size.0, window_size.1, 1.0)),
            window_focused: true,
            clock_secs: 0.0,
            sidebar_width,
            sidebar_scroll_y: 0.0,
            sidebar_scroll_max: 0.0,
            sidebar_viewport_h: 0.0,
            hovered_tab_id: None,
            dragging_tab_id: None,
            drag_target_index: None,
            split_ratio,
            scrollbar_hovered: false,
            scrollbar_dragging: false,
            scrollbar_visible_until: 0.0,
            wheel_accum_px: 0.0,
            wheel_accum_x_px: 0.0,
            search: SearchUi::default(),
            modal_last_id: ActiveModalId::None,
            modal_grace_until: 0.0,
            ssh_modal_focus: SshModalFocus::RememberGroup,
            secure_modal_focus: SecureModalFocus::Input,
            left_alt_held: false,
            right_alt_held: false,
            context_menu: None,
            runtime_dir,
            askpass_helper_path: None,
            askpass_server: None,
            ssh_hub: None,
            waker: None,
            master_key: None,
            startup_unlock: None,
            close_confirm: None,
            scrollback_writer: None,
            session_lock: None,
            session_restore: None,
            status_open: false,
            status_entries: VecDeque::new(),
            status_log_cursor,
            status_unread_level: None,
            status_local_seq: 1 << 62,
            pending_live_restart: false,
            pty_drain_pending: false,
            should_close_window: false,
            headless_no_pty,
            pending_scroll_active_tab: false,
            last_window_title: String::new(),
            last_persisted_window_layout: None,
            next_bg_drain_index: 0,
        }
    }

    #[inline]
    pub fn chrome(&self) -> ChromeColors {
        self.config.colors.chrome
    }

    #[inline]
    pub fn terminal_bg(&self) -> rune::Color {
        rgb_to_color(self.config.colors.palette.bg)
    }

    #[inline]
    pub fn grid_colors(&self) -> GridColors {
        GridColors::from_colors_config(&self.config.colors)
    }

    #[inline]
    pub fn terminal_text_style(&self) -> rune::TextStyle {
        self.terminal_font.text_style()
    }

    /// Construct a fresh [`TerminalEngine`] using the configured scrollback limit, color palette,
    /// and default cursor shape.
    pub fn new_terminal_engine(&self, cols: u16, rows: u16) -> TerminalEngine {
        TerminalEngine::with_options(
            cols,
            rows,
            self.config.scrollback.lines,
            self.config.colors.palette,
            self.config.terminal.cursor_shape,
        )
    }

    /// Consume any deferred sidebar scroll-into-view request for the active tab (set on
    /// session restore and live reload).
    pub fn take_pending_scroll_active_tab(&mut self) -> Option<u64> {
        if !self.pending_scroll_active_tab || self.status_open || self.is_startup_locked() {
            return None;
        }
        self.pending_scroll_active_tab = false;
        let id = self.active_tab_id;
        self.tabs.iter().any(|t| t.id == id).then_some(id)
    }

    fn push_status_entry(&mut self, entry: LogEntry) {
        if !self.status_open && matches!(entry.level, LogLevel::Warn | LogLevel::Error) {
            self.status_unread_level = Some(match self.status_unread_level {
                Some(prev) => prev.max(entry.level),
                None => entry.level,
            });
        }
        if self.status_entries.len() >= MAX_STATUS_ENTRIES {
            self.status_entries.pop_front();
        }
        self.status_entries.push_back(entry);
    }

    /// Drain newly recorded internal messages from the global `term_core::log` ring buffer.
    pub fn poll_status_log(&mut self) -> bool {
        let new_entries = term_core::log::entries_since(self.status_log_cursor);
        if new_entries.is_empty() {
            return false;
        }
        for entry in new_entries {
            self.status_log_cursor = self.status_log_cursor.max(entry.seq);
            self.push_status_entry(entry);
        }
        true
    }

    /// Append a local internal status message directly to this window's status tab.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn log_status(&mut self, level: LogLevel, message: impl Into<String>) {
        let seq = self.status_local_seq;
        self.status_local_seq = self.status_local_seq.saturating_add(1);
        self.push_status_entry(LogEntry {
            seq,
            timestamp: term_core::log::current_local_hms(),
            level,
            message: message.into(),
        });
    }

    /// Open the internal status log view without creating a sidebar tab row.
    pub fn open_status_tab(&mut self) {
        self.poll_status_log();
        if !self.status_open
            && self.window_focused
            && let Some(tab) = self.active_tab()
            && tab.engine.is_focus_reporting()
        {
            tab.write_pty(b"\x1b[O");
        }
        self.status_open = true;
        self.status_unread_level = None;
        self.context_menu = None;
        self.close_search();
    }

    /// Close the internal status log view and return focus to the active terminal tab.
    pub fn close_status_tab(&mut self) {
        if !self.status_open {
            return;
        }
        self.status_open = false;
        self.context_menu = None;
        self.sync_pty_dimensions();
        if self.window_focused
            && let Some(tab) = self.active_tab_mut()
        {
            tab.refresh_termios_state();
            if tab.engine.is_focus_reporting() {
                tab.write_pty(b"\x1b[I");
            }
        }
        self.sync_modal_transition();
    }

    /// Toggle the internal status log view.
    pub fn toggle_status_tab(&mut self) {
        if self.status_open {
            self.close_status_tab();
        } else {
            self.open_status_tab();
        }
    }

    /// Clear all messages currently shown in this window's status tab.
    pub fn clear_status_log(&mut self) {
        self.status_entries.clear();
        self.status_unread_level = None;
    }

    /// Format all messages currently in the status tab as newline-separated plaintext.
    pub fn format_status_log_text(&self) -> String {
        let mut out = String::new();
        for (idx, entry) in self.status_entries.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            out.push_str(&entry.format_line());
        }
        out
    }

    /// Wake the Rune event loop if a `Waker` has been registered.
    #[cfg(target_os = "linux")]
    pub fn wake(&self) {
        if let Some(w) = &self.waker {
            w();
        }
    }

    /// Build a thread-safe wake callback for background worker threads.
    pub(super) fn wake_callback(&self) -> Arc<dyn Fn() + Send + Sync> {
        match &self.waker {
            Some(w) => {
                let wc = w.clone();
                Arc::new(move || wc())
            }
            None => Arc::new(|| {}),
        }
    }

    /// Name shown as the application name in the window title and sidebar header.
    pub fn window_app_name(&self) -> &str {
        self.session_name.as_deref().unwrap_or("fooltty")
    }

    /// Window title for the active tab: `<tab> — <session-or-app-name>`.
    pub fn window_title(&self, tab_title: &str) -> String {
        format!("{tab_title} — {}", self.window_app_name())
    }

    /// Return the active window title only when it differs from the last sent title, avoiding
    /// redundant window-manager IPC and heap allocations on unchanged frames.
    pub fn take_changed_window_title(&mut self) -> Option<String> {
        const SEP: &str = " — ";
        let tab_title = if self.status_open {
            "Status"
        } else {
            self.active_tab()?.display_title()
        };
        let app_name = self.window_app_name();
        let expected_len = tab_title.len() + SEP.len() + app_name.len();
        if self.last_window_title.len() == expected_len
            && self.last_window_title.starts_with(tab_title)
            && self.last_window_title.ends_with(app_name)
            && self.last_window_title[tab_title.len()..].starts_with(SEP)
        {
            return None;
        }
        let next = self.window_title(tab_title);
        self.last_window_title = next.clone();
        Some(next)
    }

    #[cfg(test)]
    pub fn last_window_title_for_test(&self) -> &str {
        &self.last_window_title
    }

    /// Initialize runtime directory, askpass socket, SSH agent hub, and spawn first tab
    /// (or restore tabs from a Linux `memfd` live restart snapshot).
    pub fn setup_live(&mut self, waker: Waker, restored: Option<LiveRestartState>) {
        self.waker = Some(waker.clone());
        let wake_fn: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            waker();
        });
        term_core::log::set_log_waker(Arc::clone(&wake_fn));

        if let Some(saved) = restored {
            self.restore_from_live_restart(saved, wake_fn);
            self.poll_status_log();
            return;
        }

        if let Some(session) = self.session_name.as_deref() {
            term_core::log::log_info(format!("starting fooltty (session '{session}')"));
        } else {
            term_core::log::log_info("starting fooltty (unnamed session)");
        }

        let dir = self.runtime_dir.clone();
        if self.config.security.askpass {
            match ensure_askpass_helper_script(&dir) {
                Ok(path) => self.askpass_helper_path = Some(path),
                Err(err) => term_core::log::log_warn(format!(
                    "could not prepare askpass helper script: {err}"
                )),
            }
            match AskpassServer::bind(&dir, Arc::clone(&wake_fn)) {
                Ok(server) => self.askpass_server = Some(server),
                Err(err) => term_core::log::log_warn(format!(
                    "could not bind askpass server: {err}"
                )),
            }
        }
        if self.config.security.ssh_agent {
            match BackingSshAgent::discover_or_spawn(&dir) {
                Ok(backing) => {
                    log_backing_ssh_agent(&backing, false);
                    self.ssh_hub = Some(SshAgentHub::new(backing, Arc::clone(&wake_fn)));
                }
                Err(err) => term_core::log::log_warn(format!(
                    "SSH agent proxy unavailable: {err}"
                )),
            }
        }

        if self.tabs.is_empty() && !self.headless_no_pty && self.session_name.is_none() {
            let _ = self.spawn_tab_below_active(None);
        }
        self.poll_status_log();
    }

    /// Compute current viewport width & height in logical points (excluding sidebar + divider).
    pub fn viewport_rect_size(&self) -> (f32, f32) {
        let vw = (self.window_size.0 - self.sidebar_width - SIDEBAR_DIVIDER_W).max(80.0);
        let vh = self.window_size.1.max(60.0);
        (vw, vh)
    }

    /// Compute terminal `(cols, rows)` for the current viewport size and display scale.
    pub fn compute_grid_dims(&self) -> (u16, u16, CellMetrics) {
        let m = CellMetrics::measure_with(self.terminal_font, self.scale);
        let (vw, vh) = self.viewport_rect_size();
        let cols = (vw / m.cell_w).floor().max(2.0) as u16;
        let rows = (vh / m.cell_h).floor().max(2.0) as u16;
        (cols, rows, m)
    }

    /// Compute row counts `(top_rows, bottom_rows)` for split scrollback without resizing PTY
    /// or shifting the bottom live-tail pane off its unsplit row grid.
    /// When `split_ratio >= 1.0` (`scrollback.split_percent = 0`), returns `(total, 0)` for
    /// full-screen scrollback with no bottom live pane.
    pub fn compute_split_rows(&self, total_rows: u16, _cell_h: f32) -> (usize, usize) {
        let total = usize::from(total_rows).max(2);
        if self.split_ratio >= 0.9999 {
            return (total, 0);
        }
        let total = total.max(4);
        let min_each = 2usize.min(total / 2);
        let top = ((total as f32 * self.split_ratio).round() as usize)
            .clamp(min_each, total.saturating_sub(min_each));
        let bottom = total.saturating_sub(top).max(1);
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

    /// Switch focus to `tab_id`, automatically clearing its unread bell icon (Section 2)
    /// and emitting `DECSET 1004` focus-out/focus-in events when the window is focused.
    pub fn focus_tab(&mut self, tab_id: u64) {
        if !self.tabs.iter().any(|t| t.id == tab_id) {
            return;
        }
        let was_status = self.status_open;
        self.status_open = false;
        let prev_id = self.active_tab_id;
        if !was_status
            && self.window_focused
            && prev_id != tab_id
            && let Some(prev) = self.tabs.iter().find(|t| t.id == prev_id)
            && prev.engine.is_focus_reporting()
        {
            prev.write_pty(b"\x1b[O");
        }
        self.active_tab_id = tab_id;
        self.sync_tab_dimensions(tab_id);
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            tab.bell_unread = false;
            tab.refresh_termios_state();
            if self.window_focused
                && (was_status || prev_id != tab_id)
                && tab.engine.is_focus_reporting()
            {
                tab.write_pty(b"\x1b[I");
            }
        }
        self.context_menu = None;
        if prev_id != tab_id {
            self.persist_tab_order();
        }
        if self.search.open && self.search_refresh_pending() {
            self.refresh_search(false);
        }
        self.sync_modal_transition();
    }

    /// Update window focus state and emit `DECSET 1004` focus-in (`\x1b[I`) or focus-out
    /// (`\x1b[O`) to the active tab when enabled.
    pub fn notify_window_focus(&mut self, focused: bool) {
        let changed = self.window_focused != focused;
        self.window_focused = focused;
        if !focused {
            self.left_alt_held = false;
            self.right_alt_held = false;
        }
        if self.status_open {
            return;
        }
        if let Some(tab) = self.active_tab_mut() {
            if focused {
                tab.refresh_termios_state();
            }
            if changed && tab.engine.is_focus_reporting() {
                tab.write_pty(if focused { b"\x1b[I" } else { b"\x1b[O" });
            }
        }
    }

    /// Switch to next/previous tab wrapping around (`Ctrl+Tab` / `Ctrl+Shift+Tab`),
    /// treating the internal status tab as slot `0` before the first terminal tab.
    /// Returns `Some(tab_id)` when focusing a terminal tab, or `None` when focusing the status tab.
    pub fn cycle_tab(&mut self, delta: isize) -> Option<u64> {
        let len = self.tabs.len();
        if len == 0 {
            return None;
        }
        let total = (len + 1) as isize;
        let cur = if self.status_open {
            0
        } else {
            self.active_tab_index().unwrap_or(0) + 1
        } as isize;
        let next = (cur + delta).rem_euclid(total) as usize;
        if next == 0 {
            self.open_status_tab();
            None
        } else {
            let id = self.tabs[next - 1].id;
            self.focus_tab(id);
            Some(id)
        }
    }

    /// Spawn a new tab **directly below** the currently active tab, inheriting its CWD (Section 6).
    pub fn spawn_tab_below_active(&mut self, explicit_cwd: Option<PathBuf>) -> io::Result<u64> {
        self.spawn_tab_inner(explicit_cwd, None, true, None)
    }

    pub(super) fn spawn_tab_inner(
        &mut self,
        explicit_cwd: Option<PathBuf>,
        forced_id: Option<u64>,
        register_persistence: bool,
        existing_engine: Option<TerminalEngine>,
    ) -> io::Result<u64> {
        let active_seed_source = if self.status_open {
            None
        } else {
            self.active_tab()
                .map(|t| (t.id, t.shell_history.as_ref().map(|h| h.live_path.clone())))
        };
        let cwd = match forced_id {
            Some(_) => explicit_cwd,
            None => explicit_cwd.or_else(|| {
                (!self.status_open)
                    .then(|| self.active_tab().and_then(TabState::current_cwd))
                    .flatten()
            }),
        };
        let (cols, rows, m) = self.compute_grid_dims();
        let tab_id = match forced_id {
            Some(id) => {
                let next = id
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("tab id space exhausted"))?;
                self.next_tab_id = self.next_tab_id.max(next);
                id
            }
            None => {
                let id = self.next_tab_id;
                self.next_tab_id = id
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("tab id space exhausted"))?;
                id
            }
        };
        let token = generate_tab_token();
        let mut engine = existing_engine.unwrap_or_else(|| self.new_terminal_engine(cols, rows));

        let (pty, pty_io, ssh_proxy, fallback_title, configured_shell_history) =
            if self.headless_no_pty {
                (None, None, None, format!("tab-{tab_id}"), None)
            } else {
                let mut env = HashMap::new();
                if self.config.security.askpass
                    && let (Some(askpass), Some(helper)) =
                        (&self.askpass_server, &self.askpass_helper_path)
                {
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

                let proxy = if self.config.security.ssh_agent {
                    self.ssh_hub
                        .as_ref()
                        .and_then(|hub| hub.spawn_tab_proxy(&self.runtime_dir, tab_id, 0, false).ok())
                } else {
                    None
                };
                if let Some(ref p) = proxy {
                    env.insert(
                        "SSH_AUTH_SOCK".into(),
                        p.socket_path().to_string_lossy().into_owned(),
                    );
                }

                let mut cfg = PtySpawnConfig {
                    program: (!self.config.terminal.shell.is_empty())
                        .then(|| self.config.terminal.shell.clone()),
                    args: self.config.terminal.shell_args.clone(),
                    cwd: cwd.clone(),
                    cols,
                    rows,
                    pixel_width: (f32::from(cols) * m.cell_w * self.scale).round() as u16,
                    pixel_height: (f32::from(rows) * m.cell_h * self.scale).round() as u16,
                    env,
                    login_shell: self.config.terminal.login_shell,
                };
                let mut configured_hist = None;
                if self.config.session.isolate_shell_history
                    && let (Some(session), Some(master), Ok(state_home)) = (
                        self.session_name.as_deref(),
                        self.master_key.as_ref(),
                        self.history_state_home(),
                    )
                {
                    let seed = history_seed_for_spawn(
                        forced_id,
                        active_seed_source
                            .as_ref()
                            .map(|(id, path)| (*id, path.as_deref())),
                    );
                    match term_core::shell_history::configure_tab_shell_history(
                        &mut cfg,
                        &self.runtime_dir,
                        &state_home,
                        session,
                        tab_id,
                        master,
                        seed,
                    ) {
                        Ok(configured) => configured_hist = configured,
                        Err(err) => {
                            term_core::log::log_warn(format!(
                                "could not configure per-tab shell history for tab {tab_id}: {err}"
                            ));
                        }
                    }
                }
                if self.config.terminal.show_launch_banner {
                    let banner = format_shell_launch_banner(
                        &cfg,
                        configured_hist.as_ref().map(|c| c.history.shell),
                    );
                    let _ = engine.feed(banner.as_bytes());
                }
                let pty = PtySession::spawn(&cfg).map_err(|e| io::Error::other(e.to_string()))?;
                if let Some(ref pr) = proxy {
                    pr.set_shell_pid(pty.child_pid());
                }
                if let Some(askpass) = &self.askpass_server {
                    askpass.register_tab(make_askpass_binding(tab_id, token.clone(), &pty));
                }
                let fb = pty.fallback_title();
                let io = PtyIo::spawn(&pty, self.wake_callback());
                (Some(pty), Some(io), proxy, fb, configured_hist)
            };

        let mut tab = TabState::new(
            tab_id,
            engine,
            TabRuntime {
                pty,
                pty_io,
                ssh_proxy,
                askpass_token: token,
                fallback_title,
            },
        );
        tab.ssh_remember = self.config.security.ssh_default_remember;
        tab.termios_overlay_enabled = self.config.security.termios_password_overlay;
        if let Some(configured) = configured_shell_history {
            tab.shell_history = Some(configured.history);
            tab.shell_history_initial_sync = configured.initial_sync;
        }
        if self.headless_no_pty
            && forced_id.is_none()
            && let Some(dir) = cwd.as_ref().filter(|p| p.is_dir())
        {
            tab.engine.set_osc7_cwd(Some(dir.clone()));
        }

        let prev_id = self.active_tab_id;
        if !self.status_open
            && self.window_focused
            && prev_id != tab_id
            && let Some(prev) = self.tabs.iter().find(|t| t.id == prev_id)
            && prev.engine.is_focus_reporting()
        {
            prev.write_pty(b"\x1b[O");
        }
        let insert_idx = if forced_id.is_none() && self.status_open {
            0
        } else {
            self.active_tab_index().map_or(self.tabs.len(), |i| i + 1)
        };
        self.tabs.insert(insert_idx, tab);
        self.active_tab_id = tab_id;
        self.status_open = false;
        self.context_menu = None;
        if register_persistence && self.session_name.is_some() && self.master_key.is_some() {
            self.register_tab_for_persistence(tab_id, None, zeroize::Zeroizing::new(Vec::new()));
            self.persist_tab_order();
            self.persist_tab_cwd_if_changed(tab_id);
        }
        Ok(tab_id)
    }

    /// Close a tab immediately with no confirmation prompt (Sections 2 & 6).
    /// Closing the last tab sets `should_close_window = true` (Section 1).
    pub fn close_tab(&mut self, tab_id: u64) {
        let Some(idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return;
        };
        if let Some(askpass) = &self.askpass_server {
            askpass.unregister_tab(tab_id);
        }
        if let Some(hub) = &self.ssh_hub {
            hub.clear_tab_policy(tab_id);
        }
        if let (Some(session), Ok(state_home)) =
            (self.session_name.clone(), self.history_state_home())
            && let Some(sender) = self.ensure_scrollback_sender()
        {
            sender.remove_tab(state_home, &session, tab_id);
        }
        let mut removed = self.tabs.remove(idx);
        removed.cancel_inflight_modals();
        let live_hist = removed.shell_history.take();
        drop(removed);
        if let Some(sh) = live_hist {
            term_core::shell_history::remove_live_history_file(&sh);
        }

        if self.tabs.is_empty() {
            self.active_tab_id = 0;
            self.status_open = false;
            self.persist_tab_order();
            self.should_close_window = true;
            return;
        }
        if self.active_tab_id == tab_id {
            let next_idx = idx.min(self.tabs.len() - 1);
            let next_id = self.tabs[next_idx].id;
            if self.status_open {
                self.active_tab_id = next_id;
                self.persist_tab_order();
            } else {
                self.focus_tab(next_id);
            }
        } else {
            self.persist_tab_order();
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
        self.persist_tab_order();
    }

    /// Resize a single tab's VT engine & PTY to match the current viewport dimensions (`SIGWINCH`).
    /// Never called when opening/resizing/closing split scrollback!
    pub fn sync_tab_dimensions(&mut self, tab_id: u64) {
        let (cols, rows, m) = self.compute_grid_dims();
        let cw_px = (m.cell_w * self.scale).round().max(1.0) as u16;
        let ch_px = (m.cell_h * self.scale).round().max(1.0) as u16;
        let pw = cols.saturating_mul(cw_px);
        let ph = rows.saturating_mul(ch_px);

        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            let dims_changed = tab.engine.cols() != cols || tab.engine.rows() != rows;
            let px_changed = tab.last_cell_px != (cw_px, ch_px);
            if dims_changed || px_changed {
                tab.engine.resize(cols, rows, cw_px, ch_px);
                tab.last_cell_px = (cw_px, ch_px);
                if let Some(pty) = &tab.pty {
                    let _ = pty.resize(cols, rows, pw, ph);
                }
            }
        }
    }

    /// Resize the currently visible tab's VT engine & PTY when the window or sidebar width changes
    /// (`SIGWINCH`). Inactive tabs are resized lazily when focused.
    /// Never called when opening/resizing/closing split scrollback!
    pub fn sync_pty_dimensions(&mut self) {
        if self.status_open {
            return;
        }
        self.sync_tab_dimensions(self.active_tab_id);
    }

    /// Trigger overlay scrollbar visibility timer (Section 3).
    pub fn poke_scrollbar(&mut self) {
        self.scrollbar_visible_until = self.clock_secs + SCROLLBAR_IDLE_SECS;
    }

    /// Current overlay scrollbar opacity in `0.0..=1.0` with smooth fade-out after idle timeout.
    pub fn scrollbar_opacity(&self) -> f32 {
        let Some(tab) = self.active_tab() else {
            return 0.0;
        };
        if tab.engine.is_alt_screen() || tab.engine.history_size() == 0 {
            return 0.0;
        }
        if self.scrollbar_hovered || self.scrollbar_dragging {
            return 1.0;
        }
        if self.scrollbar_visible_until <= 0.0 {
            return 0.0;
        }
        if self.clock_secs < self.scrollbar_visible_until {
            return 1.0;
        }
        let fade_end = self.scrollbar_visible_until + SCROLLBAR_FADE_SECS;
        if self.clock_secs < fade_end {
            let t = ((fade_end - self.clock_secs) / SCROLLBAR_FADE_SECS).clamp(0.0, 1.0) as f32;
            // Smoothstep ease-out curve for crisp, smooth alpha fade-out
            t * t * (3.0 - 2.0 * t)
        } else {
            0.0
        }
    }

    /// Schedule (or cancel) a Rune keyed timer wake so the overlay scrollbar begins fading
    /// right at `scrollbar_visible_until` and animates smoothly to 0 even when totally idle.
    pub fn schedule_scrollbar_wake(&self, tx: &mut Tx) {
        let has_history = self
            .active_tab()
            .is_some_and(|t| !t.engine.is_alt_screen() && t.engine.history_size() > 0);
        if !has_history
            || self.scrollbar_hovered
            || self.scrollbar_dragging
            || self.scrollbar_visible_until <= 0.0
        {
            tx.cancel_wake(SCROLLBAR_WAKE_KEY);
            return;
        }
        let fade_end = self.scrollbar_visible_until + SCROLLBAR_FADE_SECS;
        if self.clock_secs < self.scrollbar_visible_until {
            tx.wake_at_key(SCROLLBAR_WAKE_KEY, self.scrollbar_visible_until);
        } else if self.clock_secs < fade_end {
            tx.wake_after_key(SCROLLBAR_WAKE_KEY, std::time::Duration::from_millis(16));
        } else {
            tx.cancel_wake(SCROLLBAR_WAKE_KEY);
        }
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        self.session_restore = None;
        self.drain_readers_to_writer();
        if let Some(mut writer) = self.scrollback_writer.take() {
            if self.pending_live_restart {
                writer.shutdown_for_live_restart();
            } else {
                writer.shutdown();
            }
        }
        self.session_lock = None;
        // Wipe the in-memory key/password promptly on shutdown.
        self.master_key = None;
        self.startup_unlock = None;
        // Ensure tabs & servers drop before removing live history files & runtime_dir.
        let leftover_live_hists: Vec<_> = if self.pending_live_restart {
            Vec::new()
        } else {
            self.tabs
                .iter_mut()
                .filter_map(|t| t.shell_history.take())
                .collect()
        };
        self.tabs.clear();
        self.askpass_server = None;
        self.ssh_hub = None;
        if !self.pending_live_restart {
            for sh in leftover_live_hists {
                term_core::shell_history::remove_live_history_file(&sh);
            }
            let _ = std::fs::remove_dir_all(&self.runtime_dir);
        }
    }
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

/// Choose how a spawned named-session tab's isolated shell command history should be seeded:
/// - Restored tabs (`forced_id.is_some()`): never seed (keep existing persisted history).
/// - New tab with an active tab: seed from the active tab's isolated history.
/// - First tab of a new named session (no active tab yet): seed from the user's global histfile.
pub(crate) fn history_seed_for_spawn<'a>(
    forced_id: Option<u64>,
    active_tab: Option<(u64, Option<&'a std::path::Path>)>,
) -> term_core::shell_history::HistorySeed<'a> {
    if forced_id.is_some() {
        term_core::shell_history::HistorySeed::None
    } else if let Some((source_id, live_path)) = active_tab {
        term_core::shell_history::HistorySeed::Tab {
            tab_id: source_id,
            live_path,
        }
    } else {
        term_core::shell_history::HistorySeed::Global
    }
}

fn is_omitted_launch_env(key: &str) -> bool {
    key.starts_with("FOOLTTY_")
        || matches!(
            key,
            "SSH_AUTH_SOCK"
                | "SSH_ASKPASS"
                | "GIT_ASKPASS"
                | "SUDO_ASKPASS"
                | "SSH_ASKPASS_REQUIRE"
        )
        || key == ENV_ASKPASS_SOCK
        || key == ENV_ASKPASS_TOKEN
}

fn shell_quote(value: &str) -> String {
    if value.is_empty() {
        return "''".to_string();
    }
    if value.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-')
    }) {
        return value.to_string();
    }
    if value.chars().any(char::is_control) {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(value.len() + 4);
        out.push_str("$'");
        for ch in value.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '\'' => out.push_str("\\'"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if c.is_control() => {
                    let _ = write!(out, "\\u{{{:x}}}", c as u32);
                }
                c => out.push(c),
            }
        }
        out.push('\'');
        return out;
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Format the pre-spawn terminal banner showing shell detection/history status, injected
/// shell-config environment variables (excluding SSH agent, askpass, and internal `FOOLTTY_*`
/// wrapper variables), and the resolved shell commandline.
pub(crate) fn format_shell_launch_banner(
    cfg: &PtySpawnConfig,
    history_shell: Option<term_core::shell_history::SupportedShell>,
) -> String {
    use std::fmt::Write as _;
    use term_core::shell_history::{SupportedShell, detect_shell};

    let (program, login_argv0, args) = cfg.resolved_command();
    let detected = history_shell.or_else(|| detect_shell(&program));

    let mut out = String::new();
    match detected {
        Some(shell) => {
            let name = match shell {
                SupportedShell::Bash => "BASH",
                SupportedShell::Zsh => "ZSH",
            };
            let status = if history_shell.is_some() {
                "enabled"
            } else {
                "disabled"
            };
            let _ = write!(
                out,
                "\x1b[0;94mShell detected: \x1b[96m{name}\x1b[94m. Individual tab command history {status}.\x1b[0m\r\n"
            );
        }
        None => {
            out.push_str(
                "\x1b[0;31mShell unrecognized. Individual tab command history disabled.\x1b[0m\r\n",
            );
        }
    }

    let mut env_vars: Vec<(&str, &str)> = cfg
        .env
        .iter()
        .filter(|(k, _)| !is_omitted_launch_env(k))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    env_vars.sort_unstable_by(|a, b| a.0.cmp(b.0));

    for (k, v) in env_vars {
        let _ = write!(
            out,
            "\x1b[0;33m{}=\x1b[0;37m{}\x1b[0m\r\n",
            shell_quote(k),
            shell_quote(v),
        );
    }

    if let Some(arg0) = login_argv0 {
        let _ = write!(
            out,
            "\x1b[0;37mexec -a {} \x1b[0;33m{}\x1b[0m\r\n",
            shell_quote(&arg0),
            shell_quote(&program),
        );
    } else {
        let _ = write!(out, "\x1b[0;33m{}", shell_quote(&program));
        if !args.is_empty() {
            out.push_str("\x1b[0;37m");
            for arg in &args {
                out.push(' ');
                out.push_str(&shell_quote(arg));
            }
        }
        out.push_str("\x1b[0m\r\n");
    }
    out
}

pub(super) fn log_backing_ssh_agent(backing: &BackingSshAgent, reattached: bool) {
    if backing.is_managed() {
        let verb = if reattached {
            "reattached to"
        } else {
            "started new"
        };
        if let Some(pid) = backing.managed_pid() {
            term_core::log::log_info(format!("{verb} managed ssh-agent (pid {pid})"));
        } else {
            term_core::log::log_info(format!("{verb} managed ssh-agent"));
        }
    } else {
        term_core::log::log_info("using existing upstream ssh-agent");
    }
}

#[cfg(test)]
mod ssh_agent_log_tests {
    use super::*;

    #[test]
    fn logs_backing_ssh_agent_source_without_socket_path() {
        let mut state = AppState::new_headless_unlocked(80, 24);
        state.poll_status_log();
        state.clear_status_log();

        let upstream =
            BackingSshAgent::from_inherited(PathBuf::from("/tmp/secret-agent-sock-1"), None);
        log_backing_ssh_agent(&upstream, false);

        let managed_new =
            BackingSshAgent::from_inherited(PathBuf::from("/tmp/secret-agent-sock-2"), Some(42424));
        log_backing_ssh_agent(&managed_new, false);
        log_backing_ssh_agent(&managed_new, true);

        // Disarm Drop cleanup for synthetic test PIDs before leaving scope.
        let _ = upstream.release_for_exec();
        let _ = managed_new.release_for_exec();

        assert!(state.poll_status_log());
        let text = state.format_status_log_text();
        assert!(
            text.contains("using existing upstream ssh-agent"),
            "missing upstream entry in: {text}"
        );
        assert!(
            text.contains("started new managed ssh-agent (pid 42424)"),
            "missing started managed entry in: {text}"
        );
        assert!(
            text.contains("reattached to managed ssh-agent (pid 42424)"),
            "missing reattached managed entry in: {text}"
        );
        assert!(
            !text.contains("secret-agent-sock-1") && !text.contains("secret-agent-sock-2"),
            "status log must not leak socket paths: {text}"
        );
    }
}

