//! Background scrollback persistence writer.
//!
//! Output is compressed and AES-128-CTR encrypted incrementally on a worker thread and appended
//! directly to the active chunk file. No chunk is rewritten from scratch and no per-flush frames
//! are used. Chunks rotate at 10 MB of uncompressed input. Appends are batched (~1 s or 256 KiB)
//! before flushing/syncing data and publishing a MAC sidecar. The command queue is bounded and
//! failures back off instead of spinning.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use zeroize::{Zeroize, Zeroizing};

use crate::master_key::MasterKey;
use crate::scrollback_store::{
    SCROLLBACK_CHUNK_MAX_BYTES, SCROLLBACK_RESTORE_MAX_BYTES, ChunkEncryptWriter, SessionTabOrder,
    create_chunk_writer, derive_tab_key, derive_tab_mac_key, finalize_chunk_file,
    next_chunk_id_in, prune_old_chunks, remove_tab_history_in, save_session_tab_order_in,
    save_tab_cwd_in, tab_history_chunk_path_in, tab_history_finalized_chunk_path_in,
};

const MAX_QUEUED_BYTES: usize = 32 * 1024 * 1024;
const MAX_PENDING_BYTES: usize = SCROLLBACK_CHUNK_MAX_BYTES * 2;
const INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(1);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(30);
const BATCH_COMMIT_INTERVAL: Duration = Duration::from_secs(1);
const BATCH_COMMIT_BYTES: usize = 256 * 1024;
const MAX_RETAINED_BATCH_CAP: usize = BATCH_COMMIT_BYTES * 2;
const ZSTD_LEVEL: i32 = 3;
const GAP_RESET: &[u8] =
    b"\x1b[0m\x1b]8;;\x1b\\\x1b[?1049l\x1b[r\x1b[?6l\x1b[4l\x1b[?7h\x1b[?25h\x1b[H";

type ErrorSlot = Arc<Mutex<Option<String>>>;
type TabKey = (String, u64);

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
        accounted_bytes: usize,
    },
    RemoveTab {
        state_home: PathBuf,
        session: String,
        tab_id: u64,
    },
    SaveTabOrder {
        state_home: PathBuf,
        session: String,
        order: SessionTabOrder,
    },
    SaveTabCwd {
        state_home: PathBuf,
        session: String,
        tab_id: u64,
        master: MasterKey,
        cwd: PathBuf,
    },
    Flush {
        ack: Sender<bool>,
    },
    Shutdown {
        ack: Option<Sender<bool>>,
    },
}

struct TabWriter {
    state_home: PathBuf,
    session: String,
    tab_id: u64,
    key: Zeroizing<[u8; 16]>,
    mac_key: Zeroizing<[u8; 32]>,
    chunk_id: u64,
    chunk_uncompressed: usize,
    encoder: Option<zstd::stream::write::Encoder<'static, ChunkEncryptWriter>>,
    pending_prefix: Zeroizing<Vec<u8>>,
    batch_buf: Zeroizing<Vec<u8>>,
    batch_due: Option<Instant>,
    retry_buf: Zeroizing<Vec<u8>>,
    next_retry: Option<Instant>,
    retry_backoff: Duration,
}

fn note_error(slot: &ErrorSlot, message: impl Into<String>) {
    let message = message.into();
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        eprintln!("fooltty: {message}");
    }
    *guard = Some(message);
}

fn mark_failure(tab: &mut TabWriter, slot: &ErrorSlot, message: impl Into<String>) {
    note_error(slot, message);
    // Drop any partially-written zstd stream and move to a fresh chunk on retry.
    let _ = tab.encoder.take();
    tab.chunk_uncompressed = 0;
    if let Some(next_id) = tab.chunk_id.checked_add(1) {
        tab.chunk_id = next_id;
    }
    let now = Instant::now();
    tab.next_retry = Some(now + tab.retry_backoff);
    tab.retry_backoff = (tab.retry_backoff * 2).min(MAX_RETRY_BACKOFF);
}

fn finish_encoder(tab: &mut TabWriter) -> io::Result<()> {
    if let Some(encoder) = tab.encoder.take() {
        let uncompressed_len = tab.chunk_uncompressed as u64;
        let writer = encoder.finish()?;
        let tag = writer.mac_tag();
        let ct_len = writer.ciphertext_len();
        let active_path = writer.path().to_path_buf();
        writer.finish()?;
        let final_path = tab_history_finalized_chunk_path_in(
            &tab.state_home,
            &tab.session,
            tab.tab_id,
            tab.chunk_id,
            uncompressed_len,
        );
        finalize_chunk_file(&active_path, &final_path, ct_len, &tag)?;
    }
    tab.chunk_uncompressed = 0;
    Ok(())
}

fn choose_write_len(data: &[u8], remaining: usize) -> usize {
    let limit = remaining.min(data.len()).max(1);
    if limit == data.len() {
        return limit;
    }
    data[..limit]
        .iter()
        .rposition(|&b| b == b'\n')
        .map(|rel| rel + 1)
        .filter(|&boundary| boundary >= limit / 2)
        .unwrap_or(limit)
}

fn ensure_encoder(tab: &mut TabWriter) -> io::Result<()> {
    if tab.encoder.is_some() {
        return Ok(());
    }
    let path = tab_history_chunk_path_in(&tab.state_home, &tab.session, tab.tab_id, tab.chunk_id);
    let writer = create_chunk_writer(
        &path,
        &tab.key,
        &tab.mac_key,
        &tab.session,
        tab.tab_id,
        tab.chunk_id,
    )?;
    let encoder = zstd::stream::write::Encoder::new(writer, ZSTD_LEVEL)?;
    tab.encoder = Some(encoder);
    tab.chunk_uncompressed = 0;
    Ok(())
}

fn rotate_chunk(tab: &mut TabWriter) -> Result<(), String> {
    finish_encoder(tab).map_err(|err| format!("failed to finish scrollback chunk: {err}"))?;
    let Some(next_id) = tab.chunk_id.checked_add(1) else {
        return Err("scrollback chunk id space exhausted".into());
    };
    tab.chunk_id = next_id;
    prune_old_chunks(
        &tab.state_home,
        &tab.session,
        tab.tab_id,
        SCROLLBACK_RESTORE_MAX_BYTES,
    );
    Ok(())
}

fn write_stream(tab: &mut TabWriter, data: &[u8]) -> Result<(), (usize, String)> {
    let mut pos = 0usize;
    while pos < data.len() {
        if tab.chunk_uncompressed >= SCROLLBACK_CHUNK_MAX_BYTES
            && let Err(msg) = rotate_chunk(tab)
        {
            return Err((pos, msg));
        }
        if let Err(err) = ensure_encoder(tab) {
            return Err((pos, format!("failed to open scrollback chunk: {err}")));
        }
        let remaining = SCROLLBACK_CHUNK_MAX_BYTES.saturating_sub(tab.chunk_uncompressed);
        if remaining == 0 {
            if let Err(msg) = rotate_chunk(tab) {
                return Err((pos, msg));
            }
            continue;
        }
        let take = choose_write_len(&data[pos..], remaining);
        let slice = &data[pos..pos + take];
        let result = (|| -> io::Result<()> {
            {
                let encoder = tab.encoder.as_mut().expect("encoder opened above");
                encoder.write_all(slice)?;
                encoder.flush()?;
            }
            let writer = tab
                .encoder
                .as_ref()
                .expect("encoder opened above")
                .get_ref();
            // Make the ciphertext durable before publishing a MAC that covers it; otherwise
            // a crash could leave a MAC claiming more bytes than reached disk.
            writer.sync_data()?;
            writer.write_mac()?;
            Ok(())
        })();
        if let Err(err) = result {
            return Err((pos, format!("failed to write scrollback chunk: {err}")));
        }
        pos += take;
        tab.chunk_uncompressed += take;
        if tab.chunk_uncompressed >= SCROLLBACK_CHUNK_MAX_BYTES
            && let Err(msg) = rotate_chunk(tab)
        {
            return Err((pos, msg));
        }
    }
    Ok(())
}

fn keep_tail(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    if bytes.len() > MAX_PENDING_BYTES {
        let keep_len = MAX_PENDING_BYTES.saturating_sub(GAP_RESET.len());
        let tail = &bytes[bytes.len() - keep_len..];
        let mut out = Vec::with_capacity(GAP_RESET.len() + tail.len());
        out.extend_from_slice(GAP_RESET);
        out.extend_from_slice(tail);
        Zeroizing::new(out)
    } else {
        Zeroizing::new(bytes.to_vec())
    }
}

fn append_bounded(target: &mut Zeroizing<Vec<u8>>, bytes: &[u8], slot: &ErrorSlot) {
    if target.len() + bytes.len() <= MAX_PENDING_BYTES {
        target.extend_from_slice(bytes);
        return;
    }
    note_error(
        slot,
        "scrollback pending buffer exceeded limit; dropping oldest output and inserting a parser reset gap",
    );
    let keep_len = MAX_PENDING_BYTES.saturating_sub(GAP_RESET.len());
    let mut replacement = Vec::with_capacity(MAX_PENDING_BYTES);
    replacement.extend_from_slice(GAP_RESET);
    if bytes.len() >= keep_len {
        replacement.extend_from_slice(&bytes[bytes.len() - keep_len..]);
    } else {
        let take_old = keep_len - bytes.len();
        let old_tail = &target[target.len().saturating_sub(take_old)..];
        replacement.extend_from_slice(old_tail);
        replacement.extend_from_slice(bytes);
    }
    let mut old = std::mem::take(&mut **target);
    old.zeroize();
    *target = Zeroizing::new(replacement);
}

fn keep_tail_owned(buf: Zeroizing<Vec<u8>>, committed: usize) -> Zeroizing<Vec<u8>> {
    if committed == 0 && buf.len() <= MAX_PENDING_BYTES {
        buf
    } else {
        keep_tail(&buf[committed.min(buf.len())..])
    }
}

fn recycle_buf(mut buf: Zeroizing<Vec<u8>>, max_cap: usize) -> Zeroizing<Vec<u8>> {
    buf.as_mut_slice().zeroize();
    buf.clear();
    if buf.capacity() <= max_cap {
        buf
    } else {
        Zeroizing::new(Vec::new())
    }
}

fn append_owned_bounded(
    target: &mut Zeroizing<Vec<u8>>,
    bytes: Zeroizing<Vec<u8>>,
    slot: &ErrorSlot,
) {
    if target.is_empty() && bytes.len() <= MAX_PENDING_BYTES && bytes.capacity() >= target.capacity()
    {
        *target = bytes;
    } else {
        append_bounded(target, &bytes, slot);
    }
}

fn clear_retry_state(tab: &mut TabWriter) {
    tab.next_retry = None;
    tab.retry_backoff = INITIAL_RETRY_BACKOFF;
}

fn flush_retry_buf(tab: &mut TabWriter, slot: &ErrorSlot) -> bool {
    if tab.retry_buf.is_empty() {
        return true;
    }
    let combined = Zeroizing::new(std::mem::take(&mut *tab.retry_buf));
    match write_stream(tab, combined.as_slice()) {
        Ok(()) => {
            clear_retry_state(tab);
            true
        }
        Err((committed, message)) => {
            mark_failure(tab, slot, message);
            tab.retry_buf = keep_tail_owned(combined, committed);
            false
        }
    }
}

fn write_batch(tab: &mut TabWriter, slot: &ErrorSlot) -> bool {
    if tab.batch_buf.is_empty() {
        return true;
    }
    let combined = Zeroizing::new(std::mem::take(&mut *tab.batch_buf));
    tab.batch_due = None;
    match write_stream(tab, combined.as_slice()) {
        Ok(()) => {
            tab.batch_buf = recycle_buf(combined, MAX_RETAINED_BATCH_CAP);
            clear_retry_state(tab);
            true
        }
        Err((committed, message)) => {
            mark_failure(tab, slot, message);
            tab.retry_buf = keep_tail_owned(combined, committed);
            false
        }
    }
}

fn queue_or_write(tab: &mut TabWriter, bytes: Zeroizing<Vec<u8>>, slot: &ErrorSlot) {
    if bytes.is_empty() {
        return;
    }
    let has_prefix = !tab.pending_prefix.is_empty();
    let prefix = has_prefix.then(|| Zeroizing::new(std::mem::take(&mut *tab.pending_prefix)));
    if !tab.retry_buf.is_empty() {
        if let Some(prefix) = prefix {
            append_bounded(&mut tab.retry_buf, &prefix, slot);
        }
        append_bounded(&mut tab.retry_buf, &bytes, slot);
        if tab.next_retry.is_some_and(|retry| Instant::now() < retry) {
            return;
        }
        let _ = flush_retry_buf(tab, slot);
        return;
    }
    if prefix.is_none()
        && tab.batch_buf.is_empty()
        && bytes.len() >= BATCH_COMMIT_BYTES
        && bytes.len() <= MAX_PENDING_BYTES
    {
        tab.batch_due = None;
        match write_stream(tab, &bytes) {
            Ok(()) => clear_retry_state(tab),
            Err((committed, message)) => {
                mark_failure(tab, slot, message);
                tab.retry_buf = keep_tail(&bytes[committed.min(bytes.len())..]);
            }
        }
        return;
    }
    if let Some(prefix) = prefix {
        append_owned_bounded(&mut tab.batch_buf, prefix, slot);
        append_bounded(&mut tab.batch_buf, &bytes, slot);
    } else {
        append_owned_bounded(&mut tab.batch_buf, bytes, slot);
    }
    let now = Instant::now();
    if tab.batch_due.is_none() {
        tab.batch_due = Some(now + BATCH_COMMIT_INTERVAL);
    }
    if tab.batch_buf.len() >= BATCH_COMMIT_BYTES
        || tab.batch_due.is_some_and(|due| now >= due)
    {
        write_batch(tab, slot);
    }
}

fn flush_due(tabs: &mut HashMap<TabKey, TabWriter>, force: bool, slot: &ErrorSlot) -> bool {
    let now = Instant::now();
    let mut ok = true;
    for tab in tabs.values_mut() {
        if !tab.batch_buf.is_empty() {
            let due = force
                || tab.batch_buf.len() >= BATCH_COMMIT_BYTES
                || tab.batch_due.is_none_or(|due| now >= due);
            if due {
                ok &= write_batch(tab, slot);
            }
            continue;
        }
        if tab.retry_buf.is_empty() {
            continue;
        }
        if !force && tab.next_retry.is_some_and(|retry| now < retry) {
            continue;
        }
        ok &= flush_retry_buf(tab, slot);
    }
    ok
}

fn next_timeout(tabs: &HashMap<TabKey, TabWriter>) -> Duration {
    let now = Instant::now();
    let mut timeout = Duration::from_secs(60);
    for tab in tabs.values() {
        if !tab.batch_buf.is_empty() {
            timeout = timeout.min(
                tab.batch_due
                    .map_or(Duration::ZERO, |due| due.saturating_duration_since(now)),
            );
        }
        if !tab.retry_buf.is_empty() {
            timeout = timeout.min(
                tab.next_retry
                    .map_or(Duration::ZERO, |retry| retry.saturating_duration_since(now)),
            );
        }
    }
    timeout
}

#[derive(Default)]
struct PendingMeta {
    tab_orders: HashMap<(PathBuf, String), SessionTabOrder>,
    tab_cwds: HashMap<(PathBuf, String, u64), (MasterKey, PathBuf)>,
}

impl PendingMeta {
    fn flush(&mut self, slot: &ErrorSlot) -> bool {
        let mut ok = true;
        for ((state_home, session, tab_id), (master, cwd)) in self.tab_cwds.drain() {
            if let Err(err) = save_tab_cwd_in(&state_home, &session, tab_id, &master, &cwd) {
                note_error(slot, format!("failed to persist tab cwd: {err}"));
                ok = false;
            }
        }
        for ((state_home, session), order) in self.tab_orders.drain() {
            if let Err(err) = save_session_tab_order_in(&state_home, &session, &order) {
                note_error(slot, format!("failed to persist session tab order: {err}"));
                ok = false;
            }
        }
        ok
    }
}

fn process_cmd(
    cmd: Cmd,
    tabs: &mut HashMap<TabKey, TabWriter>,
    pending_meta: &mut PendingMeta,
    should_stop: &mut bool,
    slot: &ErrorSlot,
    queued_bytes: &AtomicUsize,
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
            let mac_key = derive_tab_mac_key(&master, &session, tab_id);
            let chunk_id = match start_chunk_id {
                Some(id) => Some(id),
                None => next_chunk_id_in(&state_home, &session, tab_id),
            };
            let Some(chunk_id) = chunk_id else {
                note_error(slot, "scrollback chunk id space exhausted");
                return false;
            };
            prune_old_chunks(
                &state_home,
                &session,
                tab_id,
                SCROLLBACK_RESTORE_MAX_BYTES,
            );
            let tab = TabWriter {
                state_home,
                session: session.clone(),
                tab_id,
                key,
                mac_key,
                chunk_id,
                chunk_uncompressed: 0,
                encoder: None,
                pending_prefix: initial_prefix,
                batch_buf: Zeroizing::new(Vec::new()),
                batch_due: None,
                retry_buf: Zeroizing::new(Vec::new()),
                next_retry: None,
                retry_backoff: INITIAL_RETRY_BACKOFF,
            };
            tabs.insert((session, tab_id), tab);
        }
        Cmd::Append {
            session,
            tab_id,
            bytes,
            accounted_bytes,
        } => {
            let mut current = queued_bytes.load(Ordering::Acquire);
            loop {
                let next = current.saturating_sub(accounted_bytes);
                match queued_bytes.compare_exchange_weak(
                    current,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(observed) => current = observed,
                }
            }
            if let Some(tab) = tabs.get_mut(&(session, tab_id)) {
                queue_or_write(tab, bytes, slot);
            } else {
                drop(bytes);
                note_error(slot, "scrollback append for unregistered tab");
            }
        }
        Cmd::RemoveTab {
            state_home,
            session,
            tab_id,
        } => {
            tabs.remove(&(session.clone(), tab_id));
            pending_meta
                .tab_cwds
                .remove(&(state_home.clone(), session.clone(), tab_id));
            remove_tab_history_in(&state_home, &session, tab_id);
        }
        Cmd::SaveTabOrder {
            state_home,
            session,
            order,
        } => {
            pending_meta.tab_orders.insert((state_home, session), order);
        }
        Cmd::SaveTabCwd {
            state_home,
            session,
            tab_id,
            master,
            cwd,
        } => {
            pending_meta
                .tab_cwds
                .insert((state_home, session, tab_id), (master, cwd));
        }
        Cmd::Flush { ack } => {
            ok = flush_due(tabs, true, slot);
            ok &= pending_meta.flush(slot);
            let _ = ack.send(ok);
        }
        Cmd::Shutdown { ack } => {
            ok = flush_due(tabs, true, slot);
            for tab in tabs.values_mut() {
                if tab.encoder.is_some()
                    && let Err(err) = finish_encoder(tab)
                {
                    note_error(slot, format!("failed to finish scrollback chunk: {err}"));
                    ok = false;
                }
            }
            ok &= pending_meta.flush(slot);
            tabs.clear();
            if let Some(ack) = ack {
                let _ = ack.send(ok);
            }
            *should_stop = true;
        }
    }
    ok
}

fn worker_loop(rx: Receiver<Cmd>, slot: ErrorSlot, queued_bytes: Arc<AtomicUsize>) {
    let mut tabs: HashMap<TabKey, TabWriter> = HashMap::new();
    let mut pending_meta = PendingMeta::default();
    let mut should_stop = false;
    while !should_stop {
        let timeout = next_timeout(&tabs);
        let first = match rx.recv_timeout(timeout) {
            Ok(cmd) => Some(cmd),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        if let Some(cmd) = first {
            let mut ok = process_cmd(
                cmd,
                &mut tabs,
                &mut pending_meta,
                &mut should_stop,
                &slot,
                &queued_bytes,
            );
            if should_stop {
                let _ = ok;
                break;
            }
            while let Ok(cmd) = rx.try_recv() {
                ok &= process_cmd(
                    cmd,
                    &mut tabs,
                    &mut pending_meta,
                    &mut should_stop,
                    &slot,
                    &queued_bytes,
                );
                if should_stop {
                    break;
                }
            }
            let _ = ok;
        }
        if !should_stop {
            let _ = pending_meta.flush(&slot);
            let _ = flush_due(&mut tabs, false, &slot);
        }
    }
    let _ = pending_meta.flush(&slot);
    tabs.clear();
}

/// Cloneable handle for submitting persistence commands to the worker thread.
#[derive(Clone)]
pub struct ScrollbackSender {
    tx: Sender<Cmd>,
    error: ErrorSlot,
    queued_bytes: Arc<AtomicUsize>,
    need_gap: Arc<Mutex<HashSet<(String, u64)>>>,
}

impl ScrollbackSender {
    pub fn register(
        &self,
        state_home: PathBuf,
        session: &str,
        tab_id: u64,
        master: &MasterKey,
        start_chunk_id: Option<u64>,
        initial_prefix: impl Into<Zeroizing<Vec<u8>>>,
    ) {
        let cmd = Cmd::Register {
            state_home,
            session: session.to_string(),
            tab_id,
            master: master.clone(),
            start_chunk_id,
            initial_prefix: initial_prefix.into(),
        };
        if self.tx.send(cmd).is_err() {
            note_error(&self.error, "scrollback writer unavailable during register");
        }
    }

    pub fn append_owned(
        &self,
        session: &str,
        tab_id: u64,
        bytes: impl Into<Zeroizing<Vec<u8>>>,
    ) -> bool {
        let mut bytes: Zeroizing<Vec<u8>> = bytes.into();
        if bytes.is_empty() {
            return true;
        }
        if bytes.len() > MAX_QUEUED_BYTES / 2 {
            let step = MAX_QUEUED_BYTES / 2;
            let mut ok = true;
            for part in bytes.chunks(step) {
                ok &= self.append_owned(session, tab_id, Zeroizing::new(part.to_vec()));
            }
            return ok;
        }
        let key = (session.to_string(), tab_id);
        let gap = {
            let mut guards = self.need_gap.lock().unwrap_or_else(|e| e.into_inner());
            if guards.contains(&key) {
                guards.remove(&key);
                true
            } else {
                false
            }
        };
        let accounted = bytes.len() + if gap { GAP_RESET.len() } else { 0 };
        let previous = self.queued_bytes.fetch_add(accounted, Ordering::AcqRel);
        if previous.saturating_add(accounted) > MAX_QUEUED_BYTES {
            self.queued_bytes.fetch_sub(accounted, Ordering::AcqRel);
            self.need_gap.lock().unwrap_or_else(|e| e.into_inner()).insert(key);
            note_error(
                &self.error,
                "scrollback write queue full; dropping output and marking a parser reset gap",
            );
            return false;
        }
        if gap {
            let mut with_gap = Vec::with_capacity(accounted);
            with_gap.extend_from_slice(GAP_RESET);
            with_gap.extend_from_slice(&bytes);
            bytes = Zeroizing::new(with_gap);
        }
        let cmd = Cmd::Append {
            session: session.to_string(),
            tab_id,
            bytes,
            accounted_bytes: accounted,
        };
        if self.tx.send(cmd).is_err() {
            self.queued_bytes.fetch_sub(accounted, Ordering::AcqRel);
            self.need_gap.lock().unwrap_or_else(|e| e.into_inner()).insert(key);
            note_error(&self.error, "scrollback writer unavailable during append");
            return false;
        }
        true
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

    pub fn save_tab_order(&self, state_home: PathBuf, session: &str, order: SessionTabOrder) {
        let cmd = Cmd::SaveTabOrder {
            state_home,
            session: session.to_string(),
            order,
        };
        if self.tx.send(cmd).is_err() {
            note_error(&self.error, "scrollback writer unavailable during save_tab_order");
        }
    }

    pub fn save_tab_cwd(
        &self,
        state_home: PathBuf,
        session: &str,
        tab_id: u64,
        master: &MasterKey,
        cwd: PathBuf,
    ) {
        let cmd = Cmd::SaveTabCwd {
            state_home,
            session: session.to_string(),
            tab_id,
            master: master.clone(),
            cwd,
        };
        if self.tx.send(cmd).is_err() {
            note_error(&self.error, "scrollback writer unavailable during save_tab_cwd");
        }
    }

    /// Wait for all previously queued appends/removals and retries to complete.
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
        let (tx, rx) = mpsc::channel();
        let error = Arc::new(Mutex::new(None));
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let need_gap = Arc::new(Mutex::new(HashSet::new()));
        let worker_error = Arc::clone(&error);
        let worker_bytes = Arc::clone(&queued_bytes);
        let join = thread::Builder::new()
            .name("fooltty-scrollback-io".into())
            .spawn(move || worker_loop(rx, worker_error, worker_bytes))
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self {
            sender: ScrollbackSender { tx, error, queued_bytes, need_gap },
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

#[cfg(test)]
mod tests;
