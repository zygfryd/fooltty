//! Pending SSH signature request state machine, per-tab FIFO queue, and strictly in-memory
//! "Remember for" policy cache (never persisted to disk or carried across restarts).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use term_core::process_info::CallerAttribution;

use crate::protocol::SshKeyDetails;
use crate::proxy::SshAgentHub;

/// Remember-for policy durations for both Accept and Deny (Section 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RememberDuration {
    Once,
    OneMinute,
    OneHour,
    OneDay,
    OneWeek,
}

impl RememberDuration {
    pub const ALL: [Self; 5] = [
        Self::Once,
        Self::OneMinute,
        Self::OneHour,
        Self::OneDay,
        Self::OneWeek,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::OneMinute => "1m",
            Self::OneHour => "1h",
            Self::OneDay => "1d",
            Self::OneWeek => "1w",
        }
    }

    pub const fn duration(self) -> Option<Duration> {
        match self {
            Self::Once => None,
            Self::OneMinute => Some(Duration::from_secs(60)),
            Self::OneHour => Some(Duration::from_secs(3600)),
            Self::OneDay => Some(Duration::from_secs(86_400)),
            Self::OneWeek => Some(Duration::from_secs(7 * 86_400)),
        }
    }

    pub fn step(self, delta: isize) -> Self {
        let idx = Self::ALL.iter().position(|&d| d == self).unwrap_or(0) as isize;
        let next = (idx + delta).clamp(0, (Self::ALL.len() - 1) as isize) as usize;
        Self::ALL[next]
    }
}

/// Decision made by the user (or remembered policy) on a signature request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignDecision {
    pub allow: bool,
    pub remember: RememberDuration,
}

const PENDING_STATUS: u8 = 0;
const CLAIMED_STATUS: u8 = 1;
const CANCELLED_STATUS: u8 = 2;

pub(crate) struct PendingSignState {
    status: AtomicU8,
    client_disconnected: AtomicBool,
}

impl PendingSignState {
    pub(crate) fn new() -> Self {
        Self {
            status: AtomicU8::new(PENDING_STATUS),
            client_disconnected: AtomicBool::new(false),
        }
    }

    pub(crate) fn try_claim(&self) -> bool {
        self.status
            .compare_exchange(
                PENDING_STATUS,
                CLAIMED_STATUS,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    }

    pub(crate) fn cancel_if_pending(&self) -> bool {
        self.status
            .compare_exchange(
                PENDING_STATUS,
                CANCELLED_STATUS,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    }

    pub(crate) fn mark_disconnected(&self) {
        self.client_disconnected.store(true, Ordering::SeqCst);
    }

    pub(crate) fn is_disconnected(&self) -> bool {
        self.client_disconnected.load(Ordering::SeqCst)
    }

    pub(crate) fn is_claimed(&self) -> bool {
        self.status.load(Ordering::SeqCst) == CLAIMED_STATUS
    }
}

/// A verified pending SSH signature request waiting in a tab's FIFO queue.
pub struct PendingSignRequest {
    pub id: u64,
    pub tab_id: u64,
    pub caller: CallerAttribution,
    pub key: SshKeyDetails,
    state: Arc<PendingSignState>,
    responder: Option<mpsc::Sender<bool>>,
}

impl PendingSignRequest {
    pub(crate) fn new(
        id: u64,
        tab_id: u64,
        caller: CallerAttribution,
        key: SshKeyDetails,
        state: Arc<PendingSignState>,
        responder: mpsc::Sender<bool>,
    ) -> Self {
        Self {
            id,
            tab_id,
            caller,
            key,
            state,
            responder: Some(responder),
        }
    }

    /// Construct a synthetic pending signature request for headless UI tests.
    pub fn new_for_test(
        id: u64,
        tab_id: u64,
        caller: CallerAttribution,
        key: SshKeyDetails,
    ) -> (Self, mpsc::Receiver<bool>) {
        let (tx, rx) = mpsc::channel();
        (
            Self::new(
                id,
                tab_id,
                caller,
                key,
                Arc::new(PendingSignState::new()),
                tx,
            ),
            rx,
        )
    }

    pub fn is_client_disconnected(&self) -> bool {
        self.state.is_disconnected()
    }

    /// Atomically claim the decision so the worker cannot time out/cancel it concurrently, and
    /// so the UI knows it is allowed to record a remember-policy.
    pub fn try_claim_decision(&self) -> bool {
        self.state.try_claim()
    }

    /// Test helper for headless UI tests that need a stale front request.
    #[doc(hidden)]
    pub fn force_disconnected_for_test(&self) {
        self.state.cancel_if_pending();
        self.state.mark_disconnected();
    }

    pub fn respond(mut self, allow: bool) {
        let is_claimed = self.state.is_claimed();
        let send_allow = if allow {
            self.state.try_claim() || is_claimed
        } else {
            self.state.try_claim();
            false
        };
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(send_allow);
        }
    }
}

impl Drop for PendingSignRequest {
    fn drop(&mut self) {
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(false);
        }
    }
}

/// Strictly in-memory cache of remembered Accept/Deny decisions scoped per `(tab_id, key_blob)`.
#[derive(Default)]
pub struct SignPolicyCache {
    entries: HashMap<u64, HashMap<Vec<u8>, (bool, Instant)>>,
}

impl SignPolicyCache {
    pub fn lookup(&mut self, tab_id: u64, key_blob: &[u8]) -> Option<bool> {
        let now = Instant::now();
        let tab_entries = self.entries.get_mut(&tab_id)?;
        let result = if let Some(&(allow, expires_at)) = tab_entries.get(key_blob) {
            if now < expires_at {
                Some(allow)
            } else {
                tab_entries.remove(key_blob);
                None
            }
        } else {
            None
        };
        if tab_entries.is_empty() {
            self.entries.remove(&tab_id);
        }
        result
    }

    pub fn record(
        &mut self,
        tab_id: u64,
        key_blob: Vec<u8>,
        allow: bool,
        remember: RememberDuration,
    ) {
        if let Some(dur) = remember.duration() {
            self.entries
                .entry(tab_id)
                .or_default()
                .insert(key_blob, (allow, Instant::now() + dur));
        }
    }

    pub fn clear_tab(&mut self, tab_id: u64) {
        self.entries.remove(&tab_id);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Per-tab FIFO queue helper for pending SSH signature confirmation modals.
#[derive(Default)]
pub struct TabSignQueue {
    queue: VecDeque<PendingSignRequest>,
}

impl TabSignQueue {
    pub fn push(&mut self, req: PendingSignRequest) {
        self.queue.push_back(req);
    }

    /// Prune any entries whose requesting client disconnected (`POLLHUP`).
    pub fn prune_disconnected(&mut self) -> bool {
        let before = self.queue.len();
        self.queue.retain(|r| !r.is_client_disconnected());
        self.queue.len() != before
    }

    /// Auto-resolve any queued requests that now match a remembered per-tab policy in `hub`.
    /// Disconnected requests are denied rather than forwarded upstream.
    pub fn resolve_cached(&mut self, hub: &SshAgentHub) -> bool {
        let mut resolved_any = false;
        let mut remaining = VecDeque::with_capacity(self.queue.len());
        while let Some(req) = self.queue.pop_front() {
            if req.is_client_disconnected() {
                req.respond(false);
                resolved_any = true;
                continue;
            }
            if let Some(allow) = hub.lookup_policy(req.tab_id, &req.key.key_blob) {
                req.respond(allow);
                resolved_any = true;
            } else {
                remaining.push_back(req);
            }
        }
        self.queue = remaining;
        resolved_any
    }

    pub fn front(&self) -> Option<&PendingSignRequest> {
        self.queue.front()
    }

    pub fn pop_front(&mut self) -> Option<PendingSignRequest> {
        self.queue.pop_front()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Cancel and drop all queued requests (used on tab close or live restart).
    pub fn cancel_all(&mut self) {
        while let Some(req) = self.queue.pop_front() {
            req.respond(false);
        }
    }
}
