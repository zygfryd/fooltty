//! Scrollback search UI state and debounced full-history search refresh logic.

use rune::{TextEdit, Tx, WakeKey};
use term_core::terminal::{SearchMatch, SearchOptions};

use super::AppState;

pub const SEARCH_REFRESH_WAKE_KEY: WakeKey = WakeKey::new(3);
pub(super) const SEARCH_REFRESH_DEBOUNCE_SECS: f64 = 0.1;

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
    /// Earliest time at which a requested (user-input) refresh may run.
    pub refresh_due_secs: Option<f64>,
    /// Scroll to the active match when the next debounced refresh completes.
    pub pending_scroll: bool,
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
            refresh_due_secs: None,
            pending_scroll: false,
        }
    }
}

impl AppState {
    /// True when the open search bar's results are stale relative to the active tab/content.
    pub fn search_refresh_pending(&self) -> bool {
        if !self.search.open {
            return false;
        }
        let Some(tab) = self.active_tab() else {
            return false;
        };
        if self.search.edit.text.is_empty()
            && self.search.last_query.is_empty()
            && self.search.matches.is_empty()
            && self.search.error.is_none()
        {
            return false;
        }
        tab.engine.generation() != self.search.last_term_gen
            || tab.id != self.search.last_tab_id
            || self.search.edit.text != self.search.last_query
            || self.search.regex != self.search.last_regex
            || self.search.match_case != self.search.last_match_case
    }

    /// Queue a search refresh for the next debounced poll instead of running a potentially
    /// expensive full-scrollback search synchronously inside an input/callback.
    pub fn request_search_refresh(&mut self, scroll_to_match: bool) {
        if !self.search_refresh_pending() {
            self.search.pending_scroll = false;
            self.search.refresh_due_secs = None;
            return;
        }
        self.search.pending_scroll |= scroll_to_match;
        self.search.refresh_due_secs = Some(self.clock_secs + SEARCH_REFRESH_DEBOUNCE_SECS);
    }

    /// Close the search bar and clear per-query transient state.
    pub fn close_search(&mut self) {
        self.search.open = false;
        self.search.matches.clear();
        self.search.active_match = None;
        self.search.error = None;
        self.search.last_query.clear();
        self.search.last_tab_id = 0;
        self.search.pending_scroll = false;
        self.search.refresh_due_secs = None;
    }

    /// Refresh stale results and then step to the next/previous match.
    pub fn refresh_and_jump_search(&mut self, forward: bool) {
        if self.search_refresh_pending() {
            self.refresh_search(false);
        }
        self.jump_search_match(forward);
    }

    /// Schedule a wake when a debounced search refresh is still pending.
    pub fn schedule_search_wake(&self, tx: &mut Tx) {
        if !self.search_refresh_pending() || self.pty_drain_pending {
            tx.cancel_wake(SEARCH_REFRESH_WAKE_KEY);
            return;
        }
        let due = self.search.refresh_due_secs.or_else(|| {
            self.search
                .last_refresh_secs
                .map(|last| last + SEARCH_REFRESH_DEBOUNCE_SECS)
        });
        let clock_rolled_back = self.search.refresh_due_secs.is_none()
            && self
                .search
                .last_refresh_secs
                .is_some_and(|last| self.clock_secs <= last);
        let delay = if clock_rolled_back {
            std::time::Duration::from_millis(1)
        } else {
            match due {
                Some(due) if due > self.clock_secs => {
                    std::time::Duration::from_secs_f64(due - self.clock_secs)
                }
                _ => std::time::Duration::from_millis(1),
            }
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
        self.search.refresh_due_secs = None;
        self.search.pending_scroll = false;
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
}
