//! Window-level application state, tab management, search, and background service polling.

mod restart;
mod tab;

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, mpsc};

use rune::{TextEdit, Tx, WakeKey, Waker};
use term_core::askpass::{
    AskpassServer, ENV_ASKPASS_SOCK, ENV_ASKPASS_TOKEN, TabAskpassQueue,
    ensure_askpass_helper_script, generate_tab_token,
};
use term_core::live_restart::LiveRestartState;
use term_core::master_key::MasterKey;
use term_core::pty::{PtySession, PtySpawnConfig};
use term_core::pty_io::spawn_pty_reader;
use term_core::scrollback_store::{self, tab_history_path_in};
use term_core::scrollback_writer::{ScrollbackSender, ScrollbackWriter};
use term_core::ssh_agent::{
    BackingSshAgent, RememberDuration, SignDecision, SshAgentHub, TabSignQueue,
};
use term_core::terminal::{
    GridPos, SearchMatch, SearchOptions, SelectionKind, TerminalEngine,
};
use zeroize::{Zeroize, Zeroizing};

use crate::fonts::CellMetrics;
pub use tab::TabState;
use tab::make_askpass_binding;
pub use term_core::pty_io::PtyMsg;

pub const DEFAULT_SIDEBAR_WIDTH: f32 = 216.0;
pub const MIN_SIDEBAR_WIDTH: f32 = 120.0;
pub const MAX_SIDEBAR_WIDTH: f32 = 420.0;
pub const SIDEBAR_DIVIDER_W: f32 = 4.0;
pub const SPLIT_DIVIDER_H: f32 = 6.0;
pub const DEFAULT_SPLIT_RATIO: f32 = 0.75;
pub const MIN_SPLIT_RATIO: f32 = 0.20;
pub const MAX_SPLIT_RATIO: f32 = 0.88;
pub const SCROLLBAR_IDLE_SECS: f64 = 1.2;
pub const SCROLLBAR_FADE_SECS: f64 = 0.125;
pub const SCROLLBAR_WAKE_KEY: WakeKey = WakeKey::new(1);
pub const PTY_DRAIN_WAKE_KEY: WakeKey = WakeKey::new(2);
pub const SEARCH_REFRESH_WAKE_KEY: WakeKey = WakeKey::new(3);
const SEARCH_REFRESH_DEBOUNCE_SECS: f64 = 0.1;
pub const PTY_WRITE_STALL_AFTER: std::time::Duration = std::time::Duration::from_millis(500);
pub const PTY_WRITE_STALL_WAKE_KEY: WakeKey = WakeKey::new(4);
/// Half-second input guard whenever a modal overlay steals focus from the terminal.
pub const MODAL_GRACE_SECS: f64 = 0.5;

/// Identity of the currently displayed modal on the active tab, used to detect transitions
/// and arm the 0.5s anti-focus-stealing input grace period.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ActiveModalId {
    #[default]
    None,
    StartupPassword,
    SshSign { tab_id: u64, req_id: u64 },
    Askpass { tab_id: u64, req_id: u64 },
    Termios { tab_id: u64 },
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
    pub fn cycle(self, delta: isize, confirm_required: bool) -> Self {
        let mut order = vec![Self::Input];
        if confirm_required {
            order.push(Self::ConfirmInput);
        }
        order.extend([Self::ToggleVisibility, Self::QuitButton, Self::UnlockButton]);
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
    pub last_refresh_secs: Option<f64>,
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
            last_refresh_secs: None,
        }
    }
}

/// Top-level single-window state for `fooltty`.
pub struct AppState {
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

    // Live restart coordination (Linux)
    pub pending_live_restart: bool,
    pub pty_drain_pending: bool,
    pub should_close_window: bool,
    pub headless_no_pty: bool,
}

impl AppState {
    /// Construct a fresh production `AppState` using the validated startup runtime directory.
    pub fn new_live(runtime_dir: PathBuf) -> Self {
        Self::new_empty(false, runtime_dir)
    }

    /// Construct a headless/test `AppState` with no OS PTYs or Unix sockets.
    #[cfg(test)]
    pub fn new_headless(cols: u16, rows: u16) -> Self {
        let runtime_dir = term_core::askpass::window_runtime_dir()
            .expect("create headless test runtime directory");
        let mut s = Self::new_empty(true, runtime_dir);
        let tab = TabState {
            id: 1,
            engine: TerminalEngine::new(cols, rows),
            pty: None,
            pty_rx: None,
            pty_stop: None,
            pty_thread: None,
            pty_writer: None,
            pty_write_stall_active: false,
            ssh_proxy: None,
            askpass_token: "test-token".into(),
            fallback_title: "bash".into(),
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
        };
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

    fn new_empty(headless_no_pty: bool, runtime_dir: PathBuf) -> Self {
        Self {
            tabs: Vec::new(),
            active_tab_id: 0,
            next_tab_id: 1,
            session_name: None,
            scrollback_state_home: None,
            window_size: (1160.0, 760.0),
            scale: 1.0,
            observed_window: std::cell::Cell::new((1160.0, 760.0, 1.0)),
            window_focused: true,
            clock_secs: 0.0,
            sidebar_width: DEFAULT_SIDEBAR_WIDTH,
            sidebar_scroll_y: 0.0,
            sidebar_scroll_max: 0.0,
            sidebar_viewport_h: 0.0,
            hovered_tab_id: None,
            dragging_tab_id: None,
            drag_target_index: None,
            split_ratio: DEFAULT_SPLIT_RATIO,
            scrollbar_hovered: false,
            scrollbar_dragging: false,
            scrollbar_visible_until: 0.0,
            wheel_accum_px: 0.0,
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
            scrollback_writer: None,
            session_lock: None,
            session_restore: None,
            pending_live_restart: false,
            pty_drain_pending: false,
            should_close_window: false,
            headless_no_pty,
        }
    }

    /// Wake the Rune event loop if a `Waker` has been registered.
    #[cfg(target_os = "linux")]
    pub fn wake(&self) {
        if let Some(w) = &self.waker {
            w();
        }
    }

    /// Configure the optional named session. Named sessions require a startup password and
    /// enable the in-memory master key; unnamed sessions skip the prompt and persistence.
    pub fn set_session_name(&mut self, name: Option<String>) {
        let name = name
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty());
        let changed = self.session_name != name;
        if changed {
            self.drain_readers_to_writer();
            self.session_restore = None;
            self.session_name = name;
            self.master_key = None;
            self.startup_unlock = None;
            if let Some(mut writer) = self.scrollback_writer.take() {
                writer.shutdown();
            }
            self.session_lock = None;
            for tab in &mut self.tabs {
                tab.scrollback_registered = false;
                tab.scrollback_pending_prefix.zeroize();
                tab.scrollback_pending_prefix.clear();
            }
        } else {
            self.session_name = name;
        }
        // Re-applying the same session name must not clobber an in-flight unlock/restore prompt.
        if !changed && self.session_restore.is_some() {
            return;
        }
        if self.session_name.is_some() && self.master_key.is_none() {
            let requires_confirmation = self
                .session_name
                .as_deref()
                .zip(self.history_state_home().ok())
                .is_some_and(|(session, home)| {
                    scrollback_store::session_requires_new_password_confirmation(&home, session)
                });
            self.startup_unlock = Some(StartupUnlockState {
                requires_confirmation,
                ..StartupUnlockState::default()
            });
        } else if self.session_name.is_none() {
            self.master_key = None;
            self.startup_unlock = None;
        }
        if changed
            && let Some(session) = self.session_name.as_deref()
            && let Ok(state_home) = self.history_state_home()
        {
            match scrollback_store::next_tab_id_in(&state_home, session) {
                Some(existing_next) => {
                    self.next_tab_id = self.next_tab_id.max(existing_next).max(1);
                }
                None => self.next_tab_id = u64::MAX,
            }
        }
    }

    fn history_state_home(&self) -> io::Result<PathBuf> {
        match &self.scrollback_state_home {
            Some(path) if !path.as_os_str().is_empty() => Ok(path.clone()),
            Some(_) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "session state home is empty",
            )),
            None => scrollback_store::xdg_state_home(),
        }
    }

    /// History file path for a tab in the active named session, if persistence applies.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn tab_history_path(&self, tab_id: u64) -> Option<PathBuf> {
        let session = self.session_name.as_deref()?;
        let state_home = self.history_state_home().ok()?;
        Some(tab_history_path_in(&state_home, session, tab_id))
    }

    fn ensure_scrollback_sender(&mut self) -> Option<ScrollbackSender> {
        self.session_name.as_ref()?;
        if self.scrollback_writer.is_none()
            && let Ok(writer) = ScrollbackWriter::new()
        {
            self.scrollback_writer = Some(writer);
        }
        self.scrollback_writer.as_ref().map(ScrollbackWriter::sender)
    }

    /// Stop PTY reader threads, drain queued output into the writer if logging is active,
    /// and otherwise zeroize the drained plaintext.
    fn drain_readers_to_writer(&mut self) {
        let sender = if self.session_name.is_some() && self.master_key.is_some() {
            self.ensure_scrollback_sender()
        } else {
            None
        };
        let session = self.session_name.clone();
        for tab in &mut self.tabs {
            let mut chunks = tab.stop_reader_thread();
            if let (Some(sender), Some(session)) = (&sender, &session)
                && !chunks.is_empty()
            {
                let total: usize = chunks.iter().map(Vec::len).sum();
                let mut combined = Vec::with_capacity(total);
                for mut chunk in chunks {
                    combined.extend_from_slice(&chunk);
                    chunk.zeroize();
                }
                if sender.append_owned(session, tab.id, combined)
                    && !tab.scrollback_pending_prefix.is_empty()
                {
                    tab.scrollback_pending_prefix.zeroize();
                    tab.scrollback_pending_prefix.clear();
                }
            } else {
                for chunk in &mut chunks {
                    chunk.zeroize();
                }
            }
        }
    }

    pub(super) fn register_tab_for_persistence(
        &mut self,
        tab_id: u64,
        start_chunk_id: Option<u64>,
        initial_prefix: Zeroizing<Vec<u8>>,
    ) {
        let Some(session) = self.session_name.clone() else {
            return;
        };
        let Some(master) = self.master_key.as_ref().cloned() else {
            return;
        };
        let Ok(state_home) = self.history_state_home() else {
            return;
        };
        let Some(sender) = self.ensure_scrollback_sender() else {
            return;
        };
        let tab_prefix = initial_prefix.clone();
        sender.register(
            state_home,
            &session,
            tab_id,
            &master,
            start_chunk_id,
            initial_prefix.to_vec(),
        );
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            tab.scrollback_registered = true;
            tab.scrollback_pending_prefix = tab_prefix;
        }
    }

    pub(super) fn attach_persistence_to_tabs(&mut self) {
        let pending: Vec<(u64, Zeroizing<Vec<u8>>)> = self
            .tabs
            .iter()
            .filter(|t| !t.scrollback_registered)
            .map(|t| (t.id, t.scrollback_pending_prefix.clone()))
            .collect();
        for (tab_id, prefix) in pending {
            self.register_tab_for_persistence(tab_id, None, prefix);
        }
    }

    /// Flush all previously queued scrollback I/O and wait for the worker to finish.
    #[allow(dead_code)]
    pub fn flush_scrollback(&mut self, _now_secs: f64, _force: bool) {
        self.persist_scrollback_now();
    }

    /// Synchronously wait for all queued scrollback writes/removals to complete.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn persist_scrollback_now(&mut self) {
        if let Some(writer) = &self.scrollback_writer {
            let _ = writer.sender().flush_sync();
        }
    }

    /// Latest background scrollback persistence error, if any.
    #[allow(dead_code)]
    pub fn scrollback_io_error(&self) -> Option<String> {
        self.scrollback_writer
            .as_ref()
            .and_then(|writer| writer.sender().last_error())
    }

    /// Feed output into a tab engine and queue it for persistence when logging is active.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn feed_tab_output(&mut self, tab_id: u64, bytes: &[u8]) {
        let log = self.session_name.is_some() && self.master_key.is_some();
        if log {
            let _ = self.ensure_scrollback_sender();
        }
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            let _ = tab.engine.feed(bytes);
        }
        let sent = if log
            && let (Some(sender), Some(session)) = (
                self.scrollback_writer.as_ref().map(ScrollbackWriter::sender),
                self.session_name.as_deref(),
            )
        {
            sender.append_owned(session, tab_id, bytes.to_vec())
        } else {
            false
        };
        if sent
            && let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id)
        {
            tab.scrollback_pending_prefix.zeroize();
            tab.scrollback_pending_prefix.clear();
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

    /// Whether the startup password prompt is still blocking the app.
    pub fn is_startup_locked(&self) -> bool {
        self.startup_unlock.is_some()
    }

    /// Identity of the highest-priority modal overlay currently visible on the active tab.
    pub fn active_modal_id(&self) -> ActiveModalId {
        if self.startup_unlock.is_some() {
            return ActiveModalId::StartupPassword;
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
            self.modal_grace_until = self.clock_secs + MODAL_GRACE_SECS;
            // Wake the event loop right after the grace period ends even if the user is idle.
            if let Some(w) = self.waker.clone() {
                let _ = std::thread::Builder::new()
                    .name("fooltty-modal-grace".into())
                    .spawn(move || {
                        std::thread::sleep(std::time::Duration::from_millis(510));
                        w();
                    });
            }
        }
        true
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

        let dir = self.runtime_dir.clone();
        self.askpass_helper_path = ensure_askpass_helper_script(&dir).ok();
        self.askpass_server = AskpassServer::bind(&dir, Arc::clone(&wake_fn)).ok();
        if let Ok(backing) = BackingSshAgent::discover_or_spawn(&dir) {
            self.ssh_hub = Some(SshAgentHub::new(backing, Arc::clone(&wake_fn)));
        }

        if self.tabs.is_empty() && !self.headless_no_pty && self.session_name.is_none() {
            let _ = self.spawn_tab_below_active(None);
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

    /// Compute row counts `(top_rows, bottom_rows)` for 75/25 split scrollback without resizing PTY
    /// or shifting the bottom live-tail pane off its unsplit row grid.
    pub fn compute_split_rows(&self, total_rows: u16, _cell_h: f32) -> (usize, usize) {
        let total = usize::from(total_rows).max(4);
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
            self.sync_modal_transition();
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
        self.spawn_tab_inner(explicit_cwd, None, true)
    }

    pub(super) fn spawn_tab_inner(
        &mut self,
        explicit_cwd: Option<PathBuf>,
        forced_id: Option<u64>,
        register_persistence: bool,
    ) -> io::Result<u64> {
        let cwd = explicit_cwd.or_else(|| self.active_tab().and_then(TabState::current_cwd));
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

        let (pty, pty_rx, pty_stop, pty_thread, pty_writer, ssh_proxy, fallback_title) =
            if self.headless_no_pty {
                (None, None, None, None, None, None, format!("tab-{tab_id}"))
            } else {
            let mut env = HashMap::new();
            if let (Some(askpass), Some(helper)) = (&self.askpass_server, &self.askpass_helper_path)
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

            let proxy = self
                .ssh_hub
                .as_ref()
                .and_then(|hub| hub.spawn_tab_proxy(&self.runtime_dir, tab_id, 0, false).ok());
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
            let pty = PtySession::spawn(&cfg).map_err(|e| io::Error::other(e.to_string()))?;
            if let Some(ref pr) = proxy {
                pr.set_shell_pid(pty.child_pid());
            }
            if let Some(askpass) = &self.askpass_server {
                askpass.register_tab(make_askpass_binding(tab_id, token.clone(), &pty));
            }
            let fb = pty.fallback_title();
            let wake_fn: Arc<dyn Fn() + Send + Sync> = match &self.waker {
                Some(w) => {
                    let wc = w.clone();
                    Arc::new(move || wc())
                }
                None => Arc::new(|| {}),
            };
            let (rx, stop, handle, writer) = spawn_pty_reader(&pty, wake_fn);
            (Some(pty), Some(rx), Some(stop), Some(handle), Some(writer), proxy, fb)
        };

        let tab = TabState {
            id: tab_id,
            engine: TerminalEngine::new(cols, rows),
            pty,
            pty_rx,
            pty_stop,
            pty_thread,
            pty_writer,
            pty_write_stall_active: false,
            ssh_proxy,
            askpass_token: token,
            fallback_title,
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
        };

        let insert_idx = self.active_tab_index().map_or(self.tabs.len(), |i| i + 1);
        self.tabs.insert(insert_idx, tab);
        self.active_tab_id = tab_id;
        self.context_menu = None;
        if register_persistence && self.session_name.is_some() && self.master_key.is_some() {
            self.register_tab_for_persistence(tab_id, None, Zeroizing::new(Vec::new()));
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
        if let (Some(session), Ok(state_home)) =
            (self.session_name.clone(), self.history_state_home())
            && let Some(sender) = self.ensure_scrollback_sender()
        {
            sender.remove_tab(state_home, &session, tab_id);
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

    /// Drain incoming PTY bytes, termios transitions, askpass requests, SSH agent sign requests,
    /// and child exits. Returns `true` if any visible state changed.
    pub fn poll_background(&mut self, now_secs: f64) -> bool {
        let mut changed = false;
        let (ow, oh, os) = self.observed_window.get();
        let next_window_size = (ow.max(320.0), oh.max(200.0));
        let next_scale = if os.is_finite() && os > 0.0 { os } else { 1.0 };
        if (next_window_size.0 - self.window_size.0).abs() > 0.5
            || (next_window_size.1 - self.window_size.1).abs() > 0.5
            || (next_scale - self.scale).abs() > 0.01
        {
            self.window_size = next_window_size;
            self.scale = next_scale;
            self.sync_pty_dimensions();
            changed = true;
        }
        let was_sb_op = self.scrollbar_opacity();
        let was_grace = self.is_modal_in_grace();
        self.clock_secs = now_secs;
        if (was_sb_op - self.scrollbar_opacity()).abs() > 1e-4
            || was_grace != self.is_modal_in_grace()
        {
            changed = true;
        }

        if self.poll_session_restore() {
            changed = true;
        }
        // While a background unlock is pending, leave PTY output queued so it can be logged
        // once the master key is installed instead of being consumed unpersisted.
        let restore_pending = self.session_restore.is_some()
            && self
                .startup_unlock
                .as_ref()
                .is_some_and(|u| u.restore_stage.is_some());

        // 1. Drain PTY output & termios updates across all tabs
        const MAX_DRAIN_BYTES_PER_TAB: usize = 2 * 1024 * 1024;
        const MAX_DRAIN_TIME_PER_TAB: std::time::Duration = std::time::Duration::from_millis(8);
        let active_id = self.active_tab_id;
        let log_sender = if self.session_name.is_some() && self.master_key.is_some() {
            self.ensure_scrollback_sender()
        } else {
            None
        };
        let log_session = self.session_name.clone();
        let mut exited_ids = Vec::new();
        let mut has_more_pty = false;
        for tab in &mut self.tabs {
            if restore_pending {
                break;
            }
            let mut got_output = false;
            let mut got_termios = false;
            let mut pty_writes = Vec::new();
            let mut logged_chunks = Vec::new();
            let mut hit_budget = false;
            if let Some(rx) = &tab.pty_rx {
                let mut drained_bytes = 0usize;
                let mut drained_chunks = 0usize;
                let started = std::time::Instant::now();
                loop {
                    match rx.try_recv() {
                        Ok(PtyMsg::Output(chunk)) => {
                            drained_bytes += chunk.len();
                            drained_chunks += 1;
                            let ev = tab.engine.feed(&chunk);
                            if log_sender.is_some() {
                                logged_chunks.push(chunk);
                            }
                            if ev.bell && tab.id != active_id {
                                tab.bell_unread = true;
                            }
                            if !ev.pty_writes.is_empty() {
                                pty_writes.extend(ev.pty_writes);
                            }
                            got_output = true;
                            if drained_bytes >= MAX_DRAIN_BYTES_PER_TAB
                                || (drained_chunks.is_multiple_of(16)
                                    && started.elapsed() >= MAX_DRAIN_TIME_PER_TAB)
                            {
                                hit_budget = true;
                                break;
                            }
                        }
                        Ok(PtyMsg::TermiosChanged) => {
                            got_termios = true;
                        }
                        Ok(PtyMsg::Exited) | Err(mpsc::TryRecvError::Disconnected) => {
                            tab.exited = true;
                            exited_ids.push(tab.id);
                            changed = true;
                            break;
                        }
                        Err(mpsc::TryRecvError::Empty) => break,
                    }
                }
                if hit_budget && !tab.exited {
                    has_more_pty = true;
                }
            }
            if let (Some(sender), Some(session)) = (&log_sender, &log_session)
                && !logged_chunks.is_empty()
            {
                let total: usize = logged_chunks.iter().map(Vec::len).sum();
                let mut combined = Vec::with_capacity(total);
                for mut chunk in logged_chunks {
                    combined.extend_from_slice(&chunk);
                    chunk.zeroize();
                }
                if sender.append_owned(session, tab.id, combined)
                    && !tab.scrollback_pending_prefix.is_empty()
                {
                    tab.scrollback_pending_prefix.zeroize();
                    tab.scrollback_pending_prefix.clear();
                }
            }
            for w in pty_writes {
                tab.write_pty(&w);
            }
            if got_output {
                tab.refresh_termios_state();
                if tab.engine.title().is_none_or(|t| t.trim().is_empty())
                    && let Some(pty) = &tab.pty
                {
                    tab.fallback_title = pty.fallback_title();
                }
                changed = true;
            } else if got_termios {
                if tab.refresh_termios_state() {
                    changed = true;
                }
            } else if !tab.exited
                && let Some(pty) = &mut tab.pty
                && pty.try_wait_exited().is_some()
            {
                tab.exited = true;
                exited_ids.push(tab.id);
                changed = true;
            }
            if tab.prune_disconnected_askpass() {
                changed = true;
            }
            if tab.ssh_sign_queue.prune_disconnected() {
                changed = true;
            }
        }
        self.pty_drain_pending = has_more_pty;

        for id in exited_ids {
            self.close_tab(id);
        }

        // 2. Drain verified askpass requests into per-tab FIFO queues
        if let Some(askpass) = &self.askpass_server {
            while let Some(req) = askpass.try_recv() {
                if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == req.tab_id) {
                    let was_empty = tab.askpass_queue.is_empty();
                    tab.askpass_queue.push(req);
                    if was_empty {
                        tab.reset_secure_input_for_current_prompt();
                    }
                    changed = true;
                } else {
                    req.cancel();
                }
            }
        }

        // 3. Drain intercepted SSH signature requests into per-tab FIFO queues
        if let Some(hub) = &self.ssh_hub {
            while let Some(req) = hub.try_recv() {
                if req.is_client_disconnected() {
                    req.respond(false);
                    continue;
                }
                if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == req.tab_id) {
                    tab.ssh_sign_queue.push(req);
                    changed = true;
                } else {
                    req.respond(false);
                }
            }
            // A request may have timed out after the per-tab prune pass above or while draining.
            for tab in &mut self.tabs {
                if tab.ssh_sign_queue.prune_disconnected() {
                    changed = true;
                }
            }
        }

        // 4. Refresh search results when active tab content or search parameters changed.
        let search_due = self.search_refresh_pending()
            && !self.pty_drain_pending
            && self.search.last_refresh_secs.is_none_or(|last| {
                self.clock_secs <= last
                    || self.clock_secs - last >= SEARCH_REFRESH_DEBOUNCE_SECS
            });
        if search_due {
            self.refresh_search(false);
            changed = true;
        }

        for tab in &mut self.tabs {
            let stalled = tab.pty_write_stalled(PTY_WRITE_STALL_AFTER);
            if stalled != tab.pty_write_stall_active {
                tab.pty_write_stall_active = stalled;
                changed = true;
            }
        }

        if self.sync_modal_transition() {
            changed = true;
        }

        changed
    }

    /// Schedule a wake when a pending PTY write is approaching the stall threshold.
    pub fn schedule_pty_write_stall_wake(&self, tx: &mut Tx) {
        let mut next: Option<std::time::Duration> = None;
        for tab in &self.tabs {
            if tab.pty_write_stall_active {
                continue;
            }
            let Some(remaining) = tab.pty_write_stall_remaining(PTY_WRITE_STALL_AFTER) else {
                continue;
            };
            next = Some(next.map_or(remaining, |current| current.min(remaining)));
        }
        match next {
            Some(remaining) if remaining.is_zero() => {
                tx.wake_after_key(PTY_WRITE_STALL_WAKE_KEY, std::time::Duration::from_millis(1));
            }
            Some(remaining) => {
                tx.wake_after_key(PTY_WRITE_STALL_WAKE_KEY, remaining);
            }
            None => tx.cancel_wake(PTY_WRITE_STALL_WAKE_KEY),
        }
    }

    /// True when the open search bar's results are stale relative to the active tab/content.
    pub fn search_refresh_pending(&self) -> bool {
        if !self.search.open {
            return false;
        }
        let Some(tab) = self.active_tab() else {
            return false;
        };
        tab.engine.generation() != self.search.last_term_gen
            || tab.id != self.search.last_tab_id
            || self.search.edit.text != self.search.last_query
            || self.search.regex != self.search.last_regex
            || self.search.match_case != self.search.last_match_case
    }

    /// Schedule a wake when a debounced search refresh is still pending.
    pub fn schedule_search_wake(&self, tx: &mut Tx) {
        if !self.search_refresh_pending() || self.pty_drain_pending {
            tx.cancel_wake(SEARCH_REFRESH_WAKE_KEY);
            return;
        }
        let delay = match self.search.last_refresh_secs {
            Some(last) if self.clock_secs > last => {
                let remaining = SEARCH_REFRESH_DEBOUNCE_SECS - (self.clock_secs - last);
                if remaining > 0.0 {
                    std::time::Duration::from_secs_f64(remaining)
                } else {
                    std::time::Duration::from_millis(1)
                }
            }
            _ => std::time::Duration::from_millis(1),
        };
        tx.wake_after_key(SEARCH_REFRESH_WAKE_KEY, delay);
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
        self.search.last_refresh_secs = Some(self.clock_secs);
        self.search.error = res.error;
        self.search.matches = res.matches;

        if self.search.matches.is_empty() {
            self.search.active_match = None;
        } else {
            let idx = self
                .search
                .active_match
                .map_or(self.search.matches.len() - 1, |i| {
                    i.min(self.search.matches.len() - 1)
                });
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
            None => {
                if forward {
                    0
                } else {
                    len - 1
                }
            }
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
            eprintln!("fooltty: failed to start session restore: {err}");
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
        let secret = Zeroizing::new(tab.secure_edit.text.clone());
        tab.wipe_secure_edit();

        if let Some(req) = tab.askpass_queue.pop_front() {
            req.submit(secret);
            tab.reset_secure_input_for_current_prompt();
        } else if tab.termios_password_active {
            let mut payload = Zeroizing::new(secret.as_bytes().to_vec());
            payload.push(b'\r');
            tab.write_pty(&payload);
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
    /// and immediately auto-resolve any queued requests across tabs that now match the cached policy.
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
        let req = {
            let Some(tab) = self.active_tab_mut() else {
                return;
            };
            let Some(req) = tab.ssh_sign_queue.pop_front() else {
                return;
            };
            tab.ssh_remember = RememberDuration::Once;
            req
        };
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
            hub.record_decision(key_blob, SignDecision { allow, remember });
            for tab in &mut self.tabs {
                tab.ssh_sign_queue.resolve_cached(hub);
            }
        }
        self.sync_modal_transition();
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        self.session_restore = None;
        self.drain_readers_to_writer();
        if let Some(mut writer) = self.scrollback_writer.take() {
            writer.shutdown();
        }
        self.session_lock = None;
        // Wipe the in-memory key/password promptly on shutdown.
        self.master_key = None;
        self.startup_unlock = None;
        // Ensure tabs & servers drop before removing runtime_dir.
        self.tabs.clear();
        self.askpass_server = None;
        self.ssh_hub = None;
        if !self.pending_live_restart {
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
