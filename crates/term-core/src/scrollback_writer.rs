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
    SCROLLBACK_CHUNK_MAX_BYTES, SCROLLBACK_RESTORE_MAX_BYTES, ChunkEncryptWriter,
    create_chunk_writer, derive_tab_key, finalize_chunk_file, next_chunk_id_in,
    prune_old_chunks_with_keys, remove_tab_history_in, tab_history_chunk_path_in,
    tab_history_finalized_chunk_path_in, write_chunk_mac,
};

const MAX_QUEUED_BYTES: usize = 32 * 1024 * 1024;
const MAX_PENDING_BYTES: usize = SCROLLBACK_CHUNK_MAX_BYTES * 2;
const INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(1);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(30);
const BATCH_COMMIT_INTERVAL: Duration = Duration::from_secs(1);
const BATCH_COMMIT_BYTES: usize = 256 * 1024;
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

impl Drop for TabWriter {
    fn drop(&mut self) {
        self.pending_prefix.zeroize();
        self.batch_buf.zeroize();
        self.retry_buf.zeroize();
    }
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
        writer.finish()?;
        let active_path =
            tab_history_chunk_path_in(&tab.state_home, &tab.session, tab.tab_id, tab.chunk_id);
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
    prune_old_chunks_with_keys(
        &tab.state_home,
        &tab.session,
        tab.tab_id,
        &tab.key,
        &tab.mac_key,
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
            let (ct_len, tag) = (writer.ciphertext_len(), writer.mac_tag());
            let path = tab_history_chunk_path_in(
                &tab.state_home,
                &tab.session,
                tab.tab_id,
                tab.chunk_id,
            );
            write_chunk_mac(&path, ct_len, &tag)?;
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

fn write_batch(tab: &mut TabWriter, slot: &ErrorSlot) -> bool {
    if tab.batch_buf.is_empty() {
        return true;
    }
    let combined = Zeroizing::new(std::mem::take(&mut *tab.batch_buf));
    tab.batch_due = None;
    match write_stream(tab, combined.as_slice()) {
        Ok(()) => {
            tab.next_retry = None;
            tab.retry_backoff = INITIAL_RETRY_BACKOFF;
            true
        }
        Err((committed, message)) => {
            mark_failure(tab, slot, message);
            tab.retry_buf = keep_tail(&combined[committed.min(combined.len())..]);
            false
        }
    }
}

fn queue_or_write(tab: &mut TabWriter, mut bytes: Vec<u8>, slot: &ErrorSlot) {
    if bytes.is_empty() {
        return;
    }
    if !tab.pending_prefix.is_empty() {
        let mut prefix = std::mem::take(&mut *tab.pending_prefix);
        prefix.extend_from_slice(&bytes);
        bytes.zeroize();
        bytes = prefix;
    }
    if !tab.retry_buf.is_empty() {
        append_bounded(&mut tab.retry_buf, &bytes, slot);
        bytes.zeroize();
        if tab.next_retry.is_some_and(|retry| Instant::now() < retry) {
            return;
        }
        let combined = Zeroizing::new(std::mem::take(&mut *tab.retry_buf));
        match write_stream(tab, combined.as_slice()) {
            Ok(()) => {
                tab.next_retry = None;
                tab.retry_backoff = INITIAL_RETRY_BACKOFF;
            }
            Err((committed, message)) => {
                mark_failure(tab, slot, message);
                tab.retry_buf = keep_tail(&combined[committed.min(combined.len())..]);
            }
        }
        return;
    }
    append_bounded(&mut tab.batch_buf, &bytes, slot);
    bytes.zeroize();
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
        let combined = Zeroizing::new(std::mem::take(&mut *tab.retry_buf));
        match write_stream(tab, combined.as_slice()) {
            Ok(()) => {
                tab.next_retry = None;
                tab.retry_backoff = INITIAL_RETRY_BACKOFF;
            }
            Err((committed, message)) => {
                mark_failure(tab, slot, message);
                tab.retry_buf = keep_tail(&combined[committed.min(combined.len())..]);
                ok = false;
            }
        }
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

fn process_cmd(
    cmd: Cmd,
    tabs: &mut HashMap<TabKey, TabWriter>,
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
            let mac_key = crate::scrollback_store::derive_tab_mac_key_for_worker(
                &master, &session, tab_id,
            );
            let chunk_id = match start_chunk_id {
                Some(id) => Some(id),
                None => next_chunk_id_in(&state_home, &session, tab_id),
            };
            let Some(chunk_id) = chunk_id else {
                note_error(slot, "scrollback chunk id space exhausted");
                return false;
            };
            prune_old_chunks_with_keys(
                &state_home,
                &session,
                tab_id,
                &key,
                &mac_key,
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
            mut bytes,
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
            let raw = std::mem::take(&mut *bytes);
            if let Some(tab) = tabs.get_mut(&(session, tab_id)) {
                queue_or_write(tab, raw, slot);
            } else {
                let mut raw = raw;
                raw.zeroize();
                note_error(slot, "scrollback append for unregistered tab");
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
            ok = flush_due(tabs, true, slot);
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
    let mut should_stop = false;
    while !should_stop {
        let timeout = next_timeout(&tabs);
        let first = match rx.recv_timeout(timeout) {
            Ok(cmd) => Some(cmd),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        if let Some(cmd) = first {
            let mut ok = process_cmd(cmd, &mut tabs, &mut should_stop, &slot, &queued_bytes);
            if should_stop {
                let _ = ok;
                break;
            }
            while let Ok(cmd) = rx.try_recv() {
                ok &= process_cmd(cmd, &mut tabs, &mut should_stop, &slot, &queued_bytes);
                if should_stop {
                    break;
                }
            }
            let _ = ok;
        }
        if !should_stop {
            let _ = flush_due(&mut tabs, false, &slot);
        }
    }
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

    pub fn append_owned(&self, session: &str, tab_id: u64, mut bytes: Vec<u8>) -> bool {
        if bytes.is_empty() {
            return true;
        }
        if bytes.len() > MAX_QUEUED_BYTES / 2 {
            let step = MAX_QUEUED_BYTES / 2;
            let mut ok = true;
            for part in bytes.chunks(step) {
                ok &= self.append_owned(session, tab_id, part.to_vec());
            }
            bytes.zeroize();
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
            bytes.zeroize();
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
            bytes.zeroize();
            bytes = with_gap;
        }
        let cmd = Cmd::Append {
            session: session.to_string(),
            tab_id,
            bytes: Zeroizing::new(bytes),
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
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    use crate::scrollback_store::load_chunk_plaintext;

    const TEST_MASTER: [u8; 32] = [0x42; 32];

    fn test_tab(state_home: &Path, session: &str, tab_id: u64) -> TabWriter {
        let master = MasterKey::from_bytes(TEST_MASTER);
        let key = derive_tab_key(&master, session, tab_id);
        let mac_key = crate::scrollback_store::derive_tab_mac_key_for_worker(
            &master, session, tab_id,
        );
        TabWriter {
            state_home: state_home.to_path_buf(),
            session: session.to_string(),
            tab_id,
            key,
            mac_key,
            chunk_id: 1,
            chunk_uncompressed: 0,
            encoder: None,
            pending_prefix: Zeroizing::new(Vec::new()),
            batch_buf: Zeroizing::new(Vec::new()),
            batch_due: None,
            retry_buf: Zeroizing::new(Vec::new()),
            next_retry: None,
            retry_backoff: INITIAL_RETRY_BACKOFF,
        }
    }

    #[test]
    fn choose_write_len_prefers_newline_boundaries() {
        let data = b"aaaa\nbbbbbbbbbb";
        assert_eq!(choose_write_len(data, 8), 5);
        assert_eq!(choose_write_len(b"aaaaaaaaaaaaaaaaaaaa", 8), 8);
        assert_eq!(choose_write_len(b"short", 100), 5);
    }

    #[test]
    fn keep_tail_is_bounded_and_inserts_reset_gap() {
        let huge = vec![7u8; MAX_PENDING_BYTES + 10];
        let kept = keep_tail(&huge);
        assert_eq!(kept.len(), MAX_PENDING_BYTES);
        assert!(kept.starts_with(GAP_RESET));
        assert!(kept[GAP_RESET.len()..].iter().all(|&b| b == 7));
    }

    #[test]
    fn append_bounded_trims_with_gap() {
        let slot: ErrorSlot = Arc::new(Mutex::new(None));
        let mut buf = Zeroizing::new(vec![b'a'; MAX_PENDING_BYTES - 4]);
        append_bounded(&mut buf, b"bbbbbbbb", &slot);
        assert_eq!(buf.len(), MAX_PENDING_BYTES);
        assert!(buf.starts_with(GAP_RESET));
        assert!(buf.ends_with(b"bbbbbbbb"));
        assert!(slot.lock().unwrap().is_some());
    }

    #[test]
    fn queue_or_write_batches_until_forced_flush() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-writer-batch-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let slot: ErrorSlot = Arc::new(Mutex::new(None));
        let mut tab = test_tab(&base, "work", 1);
        queue_or_write(&mut tab, b"first ".to_vec(), &slot);
        queue_or_write(&mut tab, b"second".to_vec(), &slot);
        assert_eq!(&**tab.batch_buf, b"first second");
        assert!(tab.encoder.is_none());
        let mut tabs = HashMap::new();
        tabs.insert(("work".to_string(), 1), tab);
        assert!(flush_due(&mut tabs, true, &slot));
        let tab = tabs.get(&("work".to_string(), 1)).unwrap();
        assert!(tab.batch_buf.is_empty());
        let path = tab_history_chunk_path_in(&base, "work", 1, 1);
        let plain =
            load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, 1)
                .unwrap();
        assert_eq!(&**plain, b"first second");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn finished_chunk_is_finalized_with_uncompressed_size_in_filename() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-writer-finalize-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let slot: ErrorSlot = Arc::new(Mutex::new(None));
        let mut tab = test_tab(&base, "work", 1);
        queue_or_write(&mut tab, b"first second".to_vec(), &slot);
        let mut tabs = HashMap::new();
        tabs.insert(("work".to_string(), 1), tab);
        assert!(flush_due(&mut tabs, true, &slot));
        let mut tab = tabs.remove(&("work".to_string(), 1)).unwrap();
        finish_encoder(&mut tab).unwrap();

        let active = tab_history_chunk_path_in(&base, "work", 1, 1);
        assert!(!active.exists());
        let finalized = tab_history_finalized_chunk_path_in(&base, "work", 1, 1, 12);
        assert!(finalized.exists());
        let plain =
            load_chunk_plaintext(&finalized, &MasterKey::from_bytes(TEST_MASTER), "work", 1, 1)
                .unwrap();
        assert_eq!(&**plain, b"first second");
        let listed = crate::scrollback_store::list_chunks_in(&base, "work", 1);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].1, finalized);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn queue_or_write_flushes_when_batch_deadline_is_due() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-writer-deadline-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let slot: ErrorSlot = Arc::new(Mutex::new(None));
        let mut tab = test_tab(&base, "work", 1);
        queue_or_write(&mut tab, b"early".to_vec(), &slot);
        assert!(!tab.batch_buf.is_empty());
        tab.batch_due = Some(Instant::now() - Duration::from_secs(1));
        queue_or_write(&mut tab, b"late".to_vec(), &slot);
        assert!(tab.batch_buf.is_empty());
        let path = tab_history_chunk_path_in(&base, "work", 1, 1);
        let plain =
            load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, 1)
                .unwrap();
        assert_eq!(&**plain, b"earlylate");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn flush_due_commits_expired_batch_without_new_append() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-writer-timer-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let slot: ErrorSlot = Arc::new(Mutex::new(None));
        let mut tab = test_tab(&base, "work", 1);
        queue_or_write(&mut tab, b"timer data".to_vec(), &slot);
        assert!(!tab.batch_buf.is_empty());
        tab.batch_due = Some(Instant::now() - Duration::from_secs(1));
        let mut tabs = HashMap::new();
        tabs.insert(("work".to_string(), 1), tab);
        assert!(flush_due(&mut tabs, false, &slot));
        let tab = tabs.get(&("work".to_string(), 1)).unwrap();
        assert!(tab.batch_buf.is_empty());
        let path = tab_history_chunk_path_in(&base, "work", 1, 1);
        let plain =
            load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, 1)
                .unwrap();
        assert_eq!(&**plain, b"timer data");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn queue_or_write_flushes_at_batch_threshold() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-writer-threshold-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let slot: ErrorSlot = Arc::new(Mutex::new(None));
        let mut tab = test_tab(&base, "work", 1);
        let payload = vec![b'z'; BATCH_COMMIT_BYTES];
        queue_or_write(&mut tab, payload.clone(), &slot);
        assert!(tab.batch_buf.is_empty());
        let path = tab_history_chunk_path_in(&base, "work", 1, 1);
        let plain =
            load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, 1)
                .unwrap();
        assert_eq!(&**plain, payload.as_slice());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn failed_batch_preserves_retry_data_and_recovers() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-writer-retry-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let blocked = base.join("blocked");
        fs::write(&blocked, b"not a directory").unwrap();
        let slot: ErrorSlot = Arc::new(Mutex::new(None));
        let mut tab = test_tab(&blocked, "work", 1);
        queue_or_write(&mut tab, b"kept data".to_vec(), &slot);
        assert!(!write_batch(&mut tab, &slot));
        assert!(tab.batch_buf.is_empty());
        assert_eq!(&**tab.retry_buf, b"kept data");
        assert!(tab.next_retry.is_some());
        assert!(slot.lock().unwrap().is_some());

        // New output during backoff joins the retry buffer without being dropped or written.
        queue_or_write(&mut tab, b" more".to_vec(), &slot);
        assert_eq!(&**tab.retry_buf, b"kept data more");
        assert!(tab.next_retry.is_some());

        tab.state_home = base.clone();
        tab.next_retry = Some(Instant::now() - Duration::from_secs(1));
        let mut tabs = HashMap::new();
        tabs.insert(("work".to_string(), 1), tab);
        assert!(flush_due(&mut tabs, false, &slot));
        let tab = tabs.get(&("work".to_string(), 1)).unwrap();
        assert!(tab.retry_buf.is_empty());
        let path = tab_history_chunk_path_in(&base, "work", 1, tab.chunk_id);
        let plain =
            load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, tab.chunk_id)
                .unwrap();
        assert_eq!(&**plain, b"kept data more");
        let _ = fs::remove_dir_all(&base);
    }
}
