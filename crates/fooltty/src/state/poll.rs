//! Event-loop polling: window normalization, PTY draining, background service queues,
//! search refresh scheduling, and PTY write-stall detection.

use rune::Tx;

use super::session::append_chunks_to_scrollback;
use super::search::SEARCH_REFRESH_DEBOUNCE_SECS;
use super::{AppState, PTY_WRITE_STALL_AFTER, PTY_WRITE_STALL_WAKE_KEY, PtyMsg};

const FALLBACK_TITLE_REFRESH_SECS: f64 = 0.25;

impl AppState {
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
            if let Some(io) = &tab.pty_io {
                let mut drained_bytes = 0usize;
                let mut drained_chunks = 0usize;
                let started = std::time::Instant::now();
                while let Some(msg) = io.try_recv() {
                    match msg {
                        PtyMsg::Output(chunk) => {
                            drained_bytes += chunk.len();
                            drained_chunks += 1;
                            let ev = tab.engine.feed(&chunk);
                            if log_sender.is_some() {
                                logged_chunks.push(chunk);
                            } else {
                                io.recycle_buf(chunk);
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
                                hit_budget = io.has_pending_events();
                                break;
                            }
                        }
                        PtyMsg::TermiosChanged => {
                            got_termios = true;
                        }
                        PtyMsg::Exited => {
                            tab.exited = true;
                            exited_ids.push(tab.id);
                            changed = true;
                            break;
                        }
                    }
                }
                if hit_budget && !tab.exited {
                    has_more_pty = true;
                }
            }
            append_chunks_to_scrollback(
                tab,
                log_sender.as_ref(),
                log_session.as_deref(),
                logged_chunks,
            );
            for w in pty_writes {
                tab.write_pty_owned(w);
            }
            if got_output {
                tab.refresh_termios_state();
                if tab.engine.title().is_none_or(|t| t.trim().is_empty())
                    && let Some(pty) = &tab.pty
                {
                    let fg_pgrp = pty.foreground_pgrp();
                    let due = fg_pgrp != tab.last_fallback_pgrp
                        || now_secs < tab.last_fallback_title_secs
                        || now_secs - tab.last_fallback_title_secs >= FALLBACK_TITLE_REFRESH_SECS;
                    if due {
                        tab.fallback_title = pty.fallback_title();
                        tab.last_fallback_pgrp = fg_pgrp;
                        tab.last_fallback_title_secs = now_secs;
                    }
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
        let search_pending = self.search_refresh_pending();
        if !search_pending {
            self.search.pending_scroll = false;
            self.search.refresh_due_secs = None;
        }
        let search_due = search_pending
            && !self.pty_drain_pending
            && match self.search.refresh_due_secs {
                Some(due) => self.clock_secs >= due,
                None => self.search.last_refresh_secs.is_none_or(|last| {
                    self.clock_secs <= last
                        || self.clock_secs - last >= SEARCH_REFRESH_DEBOUNCE_SECS
                }),
            };
        if search_due {
            let scroll_to_match = self.search.pending_scroll;
            self.refresh_search(scroll_to_match);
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
}
