//! Named-session lifecycle, scrollback persistence plumbing, and tab output logging.

use std::io;
use std::path::PathBuf;

use term_core::scrollback_store::{self, tab_history_path_in};
use term_core::scrollback_writer::{ScrollbackSender, ScrollbackWriter};
use zeroize::{Zeroize, Zeroizing};

use super::AppState;
use super::modal::StartupUnlockState;
use super::tab::TabState;

impl AppState {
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
            self.last_persisted_window_layout = None;
            for tab in &mut self.tabs {
                tab.scrollback_registered = false;
                tab.scrollback_pending_prefix.zeroize();
                tab.scrollback_pending_prefix.clear();
                tab.shell_history = None;
                tab.shell_history_initial_sync = None;
            }
        } else {
            self.session_name = name;
        }
        // Re-applying the same session name must not clobber an in-flight unlock/restore prompt.
        if !changed && self.session_restore.is_some() {
            return;
        }
        if self.session_name.is_some() && self.master_key.is_none() {
            let requires_confirmation = self.session_requires_new_password_confirmation();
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

    pub(super) fn session_requires_new_password_confirmation(&self) -> bool {
        self.session_name
            .as_deref()
            .zip(self.history_state_home().ok())
            .is_some_and(|(session, home)| {
                scrollback_store::session_requires_new_password_confirmation(&home, session)
            })
    }

    pub(super) fn history_state_home(&self) -> io::Result<PathBuf> {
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

    pub(super) fn ensure_scrollback_sender(&mut self) -> Option<ScrollbackSender> {
        self.session_name.as_ref()?;
        if self.scrollback_writer.is_none()
            && let Ok(writer) = ScrollbackWriter::new()
        {
            self.scrollback_writer = Some(writer);
        }
        self.scrollback_writer.as_ref().map(ScrollbackWriter::sender)
    }

    /// Stop PTY reader threads and drain queued output into the scrollback writer if logging is
    /// active, otherwise zeroize the drained plaintext. Optionally cancels in-flight modals first.
    pub(super) fn stop_tab_readers_to_writer(&mut self, cancel_modals: bool) {
        let sender = if self.session_name.is_some() && self.master_key.is_some() {
            self.ensure_scrollback_sender()
        } else {
            None
        };
        let session = self.session_name.clone();
        for tab in &mut self.tabs {
            if cancel_modals {
                tab.cancel_inflight_modals();
            }
            let chunks = tab.stop_reader_thread();
            append_chunks_to_scrollback(tab, sender.as_ref(), session.as_deref(), chunks);
        }
        if sender.is_some() {
            self.persist_all_tab_cwds();
            self.persist_window_layout_if_changed();
        }
    }

    /// Stop PTY reader threads, draining queued output into the writer when logging is active.
    pub(super) fn drain_readers_to_writer(&mut self) {
        self.stop_tab_readers_to_writer(false);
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
            initial_prefix,
        );
        let shell_history = if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            tab.scrollback_registered = true;
            tab.scrollback_pending_prefix = tab_prefix;
            tab.shell_history
                .clone()
                .map(|h| (h, tab.shell_history_initial_sync))
        } else {
            None
        };
        if let Some((history, initial_sync)) = shell_history {
            sender.watch_shell_history(&session, tab_id, &master, history, initial_sync);
        }
    }

    pub(super) fn persist_tab_order(&mut self) {
        let Some(session) = self.session_name.clone() else {
            return;
        };
        if self.master_key.is_none() {
            return;
        }
        let Ok(state_home) = self.history_state_home() else {
            return;
        };
        let Some(sender) = self.ensure_scrollback_sender() else {
            return;
        };
        let tab_ids: Vec<u64> = self.tabs.iter().map(|t| t.id).collect();
        let active_tab_id = tab_ids
            .iter()
            .copied()
            .find(|&id| id == self.active_tab_id);
        sender.save_tab_order(
            state_home,
            &session,
            scrollback_store::SessionTabOrder { tab_ids, active_tab_id },
        );
    }

    pub(crate) fn persist_window_layout_if_changed(&mut self) {
        let Some(session) = self.session_name.clone() else {
            return;
        };
        if self.master_key.is_none() {
            return;
        }
        let Ok(state_home) = self.history_state_home() else {
            return;
        };
        let Some(layout) = scrollback_store::SessionWindowLayout::from_logical(
            self.window_size.0,
            self.window_size.1,
            self.sidebar_width,
            self.split_ratio,
        ) else {
            return;
        };
        if self.last_persisted_window_layout == Some(layout) {
            return;
        }
        self.last_persisted_window_layout = Some(layout);
        if let Some(sender) = self.ensure_scrollback_sender() {
            sender.save_window_layout(state_home, &session, layout);
        }
    }

    pub(super) fn persist_tab_cwd_if_changed(&mut self, tab_id: u64) {
        let Some(session) = self.session_name.clone() else {
            return;
        };
        let Some(master) = self.master_key.as_ref().cloned() else {
            return;
        };
        let Ok(state_home) = self.history_state_home() else {
            return;
        };
        let next_cwd = {
            let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) else {
                return;
            };
            let Some(cwd) = tab.detected_cwd() else {
                return;
            };
            if tab.last_persisted_cwd.as_ref() == Some(&cwd) {
                return;
            }
            tab.last_persisted_cwd = Some(cwd.clone());
            cwd
        };
        if let Some(sender) = self.ensure_scrollback_sender() {
            sender.save_tab_cwd(state_home, &session, tab_id, &master, next_cwd);
        }
    }

    pub(super) fn persist_all_tab_cwds(&mut self) {
        let ids: Vec<u64> = self.tabs.iter().map(|t| t.id).collect();
        for tab_id in ids {
            self.persist_tab_cwd_if_changed(tab_id);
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
        self.persist_tab_order();
        self.persist_all_tab_cwds();
        self.persist_window_layout_if_changed();
    }

    /// Flush all previously queued scrollback I/O and wait for the worker to finish.
    #[allow(dead_code)]
    pub fn flush_scrollback(&mut self, _now_secs: f64, _force: bool) {
        self.persist_scrollback_now();
    }

    /// Synchronously wait for all queued scrollback writes/removals to complete.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn persist_scrollback_now(&mut self) {
        self.persist_all_tab_cwds();
        self.persist_window_layout_if_changed();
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
        let sender = if log {
            self.ensure_scrollback_sender()
        } else {
            None
        };
        let session = self.session_name.clone();
        let mut cwd_changed = false;
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            let ev = tab.engine.feed(bytes);
            cwd_changed = ev.cwd_changed.is_some();
            if log {
                append_chunks_to_scrollback(
                    tab,
                    sender.as_ref(),
                    session.as_deref(),
                    vec![Zeroizing::new(bytes.to_vec())],
                );
            }
        }
        if log && cwd_changed {
            self.persist_tab_cwd_if_changed(tab_id);
        }
    }
}

/// Forward drained output chunks for one tab directly to the persistence writer without copying
/// them into an intermediate combined buffer. Dropping `Zeroizing<Vec<u8>>` wipes plaintext.
pub(super) fn append_chunks_to_scrollback(
    tab: &mut TabState,
    sender: Option<&ScrollbackSender>,
    session: Option<&str>,
    chunks: Vec<Zeroizing<Vec<u8>>>,
) {
    if chunks.is_empty() {
        return;
    }
    let Some((sender, session)) = sender.zip(session) else {
        return;
    };
    let mut appended_any = false;
    for chunk in chunks {
        if chunk.is_empty() {
            continue;
        }
        if sender.append_owned(session, tab.id, chunk) {
            appended_any = true;
        }
    }
    if appended_any && !tab.scrollback_pending_prefix.is_empty() {
        tab.scrollback_pending_prefix.zeroize();
        tab.scrollback_pending_prefix.clear();
    }
}
