//! Background scrollback persistence writer.
//!
//! All active-chunk buffering, rotation, zstd compression, AES-128-GCM encryption, disk writes,
//! pruning, and closed-tab deletion run on a dedicated worker thread so the UI thread never
//! performs persistence I/O or crypto. The command queue is bounded and save failures use
//! exponential backoff so a broken disk cannot spin the worker or grow memory without bound.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::mpsc::{
    self, Receiver, RecvTimeoutError, SyncSender, TrySendError,
};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use zeroize::{Zeroize, Zeroizing};

use crate::master_key::MasterKey;
use crate::scrollback_store::{
    SCROLLBACK_CHUNK_MAX_BYTES, SCROLLBACK_RESTORE_MAX_BYTES, derive_tab_key, next_chunk_id_in,
    prune_old_chunks_with_key, remove_tab_history_in, rotation_split_point, save_chunk_file,
    tab_history_chunk_path_in,
};

pub const SCROLLBACK_FLUSH_INTERVAL: Duration = Duration::from_secs(1);
const SCROLLBACK_QUEUE_DEPTH: usize = 256;
const MAX_BUFFER_BYTES: usize = SCROLLBACK_CHUNK_MAX_BYTES * 2;
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(30);

enum Cmd {
    Register {
        state_home: PathBuf,
        session: String,
        tab_id: u64,
        master: MasterKey,
        start_chunk_id: Option<u64>,
        initial_prefix: Zeroizing<Vec<u8>>,
    },
    Append {
        session: String,
        tab_id: u64,
        bytes: Zeroizing<Vec<u8>>,
    },
    RemoveTab {
        state_home: PathBuf,
        session: String,
        tab_id: u64,
    },
    Flush {
        ack: Sender<bool>,
    },
    Shutdown {
        ack: Option<Sender<bool>>,
    },
}

use std::sync::mpsc::Sender;

type ErrorSlot = Arc<Mutex<Option<String>>>;

struct TabWriter {
    state_home: PathBuf,
    session: String,
    tab_id: u64,
    key: Zeroizing<[u8; 16]>,
    chunk_id: u64,
    buf: Vec<u8>,
    dirty: bool,
    last_save: Option<Instant>,
    next_retry: Option<Instant>,
    retry_backoff: Duration,
    pending_prefix: Zeroizing<Vec<u8>>,
}

impl Drop for TabWriter {
    fn drop(&mut self) {
        self.buf.zeroize();
        self.pending_prefix.zeroize();
    }
}

type TabKey = (String, u64);

fn note_error(slot: &ErrorSlot, message: impl Into<String>) {
    let message = message.into();
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        eprintln!("fooltty: {message}");
    }
    *guard = Some(message);
}

fn clear_error(slot: &ErrorSlot) {
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    *guard = None;
}

fn mark_failure(tab: &mut TabWriter, slot: &ErrorSlot, message: impl Into<String>) {
    note_error(slot, message);
    tab.dirty = true;
    let now = Instant::now();
    tab.next_retry = Some(now + tab.retry_backoff);
    tab.retry_backoff = (tab.retry_backoff * 2).min(MAX_RETRY_BACKOFF);
}

fn mark_success(tab: &mut TabWriter, slot: &ErrorSlot) {
    tab.dirty = false;
    tab.last_save = Some(Instant::now());
    tab.next_retry = None;
    tab.retry_backoff = SCROLLBACK_FLUSH_INTERVAL;
    clear_error(slot);
}

fn rotate_completed(tab: &mut TabWriter, slot: &ErrorSlot) -> bool {
    let mut ok = true;
    while let Some(split) = rotation_split_point(&tab.buf, SCROLLBACK_CHUNK_MAX_BYTES) {
        let Some(next_id) = tab.chunk_id.checked_add(1) else {
            mark_failure(tab, slot, "scrollback chunk id space exhausted");
            return false;
        };
        let rest = tab.buf.split_off(split);
        let mut chunk = std::mem::replace(&mut tab.buf, rest);
        let path =
            tab_history_chunk_path_in(&tab.state_home, &tab.session, tab.tab_id, tab.chunk_id);
        if let Err(err) = save_chunk_file(
            &path,
            &tab.key,
            &tab.session,
            tab.tab_id,
            tab.chunk_id,
            &chunk,
        ) {
            mark_failure(tab, slot, format!("failed to save scrollback chunk: {err}"));
            chunk.extend_from_slice(&tab.buf);
            let mut old_tail = std::mem::replace(&mut tab.buf, chunk);
            old_tail.zeroize();
            ok = false;
            break;
        }
        chunk.zeroize();
        tab.chunk_id = next_id;
        prune_old_chunks_with_key(
            &tab.state_home,
            &tab.session,
            tab.tab_id,
            &tab.key,
            SCROLLBACK_RESTORE_MAX_BYTES,
        );
    }
    if tab.buf.is_empty() && ok {
        tab.dirty = false;
    }
    ok
}

fn save_active(tab: &mut TabWriter, slot: &ErrorSlot) -> bool {
    if !tab.dirty || tab.buf.is_empty() {
        return true;
    }
    if !rotate_completed(tab, slot) {
        return false;
    }
    if tab.buf.is_empty() {
        return true;
    }
    if tab.buf.len() >= SCROLLBACK_CHUNK_MAX_BYTES {
        mark_failure(tab, slot, "scrollback chunk exceeds rotation limit");
        return false;
    }
    let path = tab_history_chunk_path_in(&tab.state_home, &tab.session, tab.tab_id, tab.chunk_id);
    match save_chunk_file(
        &path,
        &tab.key,
        &tab.session,
        tab.tab_id,
        tab.chunk_id,
        &tab.buf,
    ) {
        Ok(()) => {
            mark_success(tab, slot);
            true
        }
        Err(err) => {
            mark_failure(tab, slot, format!("failed to save scrollback chunk: {err}"));
            false
        }
    }
}

fn append_bytes(tab: &mut TabWriter, mut bytes: Vec<u8>, slot: &ErrorSlot) {
    if bytes.is_empty() {
        return;
    }
    if !tab.pending_prefix.is_empty() {
        let mut prefix = std::mem::take(&mut *tab.pending_prefix);
        if tab.buf.is_empty() {
            tab.buf = prefix;
        } else {
            prefix.extend_from_slice(&tab.buf);
            let mut old_buf = std::mem::replace(&mut tab.buf, prefix);
            old_buf.zeroize();
        }
        tab.dirty = true;
    }
    if tab.buf.len() >= MAX_BUFFER_BYTES {
        bytes.zeroize();
        mark_failure(
            tab,
            slot,
            "scrollback log buffer full while persistence is failing; dropping output",
        );
        return;
    }
    if tab.buf.is_empty() {
        tab.buf = bytes;
    } else {
        tab.buf.extend_from_slice(&bytes);
        bytes.zeroize();
    }
    tab.dirty = true;
    if tab.next_retry.is_none_or(|t| Instant::now() >= t) {
        let _ = rotate_completed(tab, slot);
    }
}

fn next_save_timeout(tabs: &HashMap<TabKey, TabWriter>) -> Duration {
    let mut timeout = Duration::from_secs(60);
    let now = Instant::now();
    for tab in tabs.values() {
        if !tab.dirty || tab.buf.is_empty() {
            continue;
        }
        if let Some(retry) = tab.next_retry {
            timeout = timeout.min(retry.saturating_duration_since(now));
            continue;
        }
        match tab.last_save {
            None => return Duration::ZERO,
            Some(last) => {
                let due = SCROLLBACK_FLUSH_INTERVAL.saturating_sub(now.saturating_duration_since(last));
                timeout = timeout.min(due);
            }
        }
    }
    timeout
}

fn save_due(
    tabs: &mut HashMap<TabKey, TabWriter>,
    force: bool,
    slot: &ErrorSlot,
) -> bool {
    let mut ok = true;
    let now = Instant::now();
    for tab in tabs.values_mut() {
        if !tab.dirty || tab.buf.is_empty() {
            continue;
        }
        if !force && tab.next_retry.is_some_and(|retry| now < retry) {
            continue;
        }
        let due = force
            || tab.last_save.is_none_or(|last| {
                now.saturating_duration_since(last) >= SCROLLBACK_FLUSH_INTERVAL
            });
        if due {
            ok &= save_active(tab, slot);
        }
    }
    ok
}

fn process_cmd(
    cmd: Cmd,
    tabs: &mut HashMap<TabKey, TabWriter>,
    should_stop: &mut bool,
    slot: &ErrorSlot,
) -> bool {
    let mut ok = true;
    match cmd {
        Cmd::Register {
            state_home,
            session,
            tab_id,
            master,
            start_chunk_id,
            initial_prefix,
        } => {
            let key = derive_tab_key(&master, &session, tab_id);
            let chunk_id = match start_chunk_id {
                Some(id) => Some(id),
                None => next_chunk_id_in(&state_home, &session, tab_id),
            };
            let Some(chunk_id) = chunk_id else {
                note_error(slot, "scrollback chunk id space exhausted");
                return false;
            };
            prune_old_chunks_with_key(
                &state_home,
                &session,
                tab_id,
                &key,
                SCROLLBACK_RESTORE_MAX_BYTES,
            );
            let tab = TabWriter {
                state_home,
                session: session.clone(),
                tab_id,
                key,
                chunk_id,
                buf: Vec::new(),
                dirty: false,
                last_save: None,
                next_retry: None,
                retry_backoff: SCROLLBACK_FLUSH_INTERVAL,
                pending_prefix: initial_prefix,
            };
            tabs.insert((session, tab_id), tab);
        }
        Cmd::Append {
            session,
            tab_id,
            mut bytes,
        } => {
            let raw = std::mem::take(&mut *bytes);
            if let Some(tab) = tabs.get_mut(&(session, tab_id)) {
                append_bytes(tab, raw, slot);
            } else {
                let mut raw = raw;
                raw.zeroize();
            }
        }
        Cmd::RemoveTab {
            state_home,
            session,
            tab_id,
        } => {
            tabs.remove(&(session.clone(), tab_id));
            remove_tab_history_in(&state_home, &session, tab_id);
        }
        Cmd::Flush { ack } => {
            ok = save_due(tabs, true, slot);
            let _ = ack.send(ok);
        }
        Cmd::Shutdown { ack } => {
            ok = save_due(tabs, true, slot);
            tabs.clear();
            if let Some(ack) = ack {
                let _ = ack.send(ok);
            }
            *should_stop = true;
        }
    }
    ok
}

fn worker_loop(rx: Receiver<Cmd>, slot: ErrorSlot) {
    let mut tabs: HashMap<TabKey, TabWriter> = HashMap::new();
    let mut should_stop = false;
    while !should_stop {
        let timeout = next_save_timeout(&tabs);
        let first = match rx.recv_timeout(timeout) {
            Ok(cmd) => Some(cmd),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        if let Some(cmd) = first {
            let mut ok = process_cmd(cmd, &mut tabs, &mut should_stop, &slot);
            if should_stop {
                let _ = ok;
                break;
            }
            while let Ok(cmd) = rx.try_recv() {
                ok &= process_cmd(cmd, &mut tabs, &mut should_stop, &slot);
                if should_stop {
                    break;
                }
            }
            let _ = ok;
        }
        if !should_stop {
            let _ = save_due(&mut tabs, false, &slot);
        }
    }
    tabs.clear();
}

/// Cloneable handle for submitting persistence commands to the worker thread.
#[derive(Clone)]
pub struct ScrollbackSender {
    tx: SyncSender<Cmd>,
    error: ErrorSlot,
}

impl ScrollbackSender {
    pub fn register(
        &self,
        state_home: PathBuf,
        session: &str,
        tab_id: u64,
        master: &MasterKey,
        start_chunk_id: Option<u64>,
        initial_prefix: Vec<u8>,
    ) {
        let cmd = Cmd::Register {
            state_home,
            session: session.to_string(),
            tab_id,
            master: master.clone(),
            start_chunk_id,
            initial_prefix: Zeroizing::new(initial_prefix),
        };
        if self.tx.send(cmd).is_err() {
            note_error(&self.error, "scrollback writer unavailable during register");
        }
    }

    pub fn append_owned(&self, session: &str, tab_id: u64, bytes: Vec<u8>) -> bool {
        if bytes.is_empty() {
            return true;
        }
        let cmd = Cmd::Append {
            session: session.to_string(),
            tab_id,
            bytes: Zeroizing::new(bytes),
        };
        match self.tx.try_send(cmd) {
            Ok(()) => true,
            Err(err) => {
                match err {
                    TrySendError::Full(cmd) | TrySendError::Disconnected(cmd) => {
                        note_error(
                            &self.error,
                            "scrollback write queue full/unavailable; dropping new output",
                        );
                        drop(cmd);
                    }
                }
                false
            }
        }
    }

    pub fn remove_tab(&self, state_home: PathBuf, session: &str, tab_id: u64) {
        let cmd = Cmd::RemoveTab {
            state_home,
            session: session.to_string(),
            tab_id,
        };
        if self.tx.send(cmd).is_err() {
            note_error(&self.error, "scrollback writer unavailable during remove");
        }
    }

    /// Wait for all previously queued appends/removals to be flushed to disk.
    pub fn flush_sync(&self) -> bool {
        let (tx, rx) = mpsc::channel();
        if self.tx.send(Cmd::Flush { ack: tx }).is_err() {
            return false;
        }
        rx.recv().unwrap_or(false)
    }

    /// Last background persistence error, if any.
    pub fn last_error(&self) -> Option<String> {
        self.error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

/// Owns the background persistence worker thread.
pub struct ScrollbackWriter {
    sender: ScrollbackSender,
    join: Option<JoinHandle<()>>,
}

impl ScrollbackWriter {
    pub fn new() -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(SCROLLBACK_QUEUE_DEPTH);
        let error = Arc::new(Mutex::new(None));
        let worker_error = Arc::clone(&error);
        let join = thread::Builder::new()
            .name("fooltty-scrollback-io".into())
            .spawn(move || worker_loop(rx, worker_error))
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self {
            sender: ScrollbackSender { tx, error },
            join: Some(join),
        })
    }

    pub fn sender(&self) -> ScrollbackSender {
        self.sender.clone()
    }

    pub fn shutdown(&mut self) {
        if let Some(join) = self.join.take() {
            let (tx, rx) = mpsc::channel();
            if self.sender.tx.send(Cmd::Shutdown { ack: Some(tx) }).is_ok() {
                let _ = rx.recv();
            }
            let _ = join.join();
        }
    }
}

impl Drop for ScrollbackWriter {
    fn drop(&mut self) {
        self.shutdown();
    }
}
