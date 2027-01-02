//! Background persistence writer for scrollback chunks, session metadata, and encrypted
//! per-tab shell command history.
//!
//! Scrollback output is compressed and AES-128-CTR encrypted incrementally into an in-memory
//! staging buffer (zeroizing plaintext promptly without hitting disk). Chunks rotate at 10 MB of
//! uncompressed input and superseded chunks are pruned in memory before ever touching disk.
//! Durable checkpoints to `state_home` run on a coarse timer (~30 s), on large staged bursts, on
//! explicit flush, and on shutdown. Session metadata (`tab_order`, `window_layout`, `cwd`) is
//! similarly coalesced (~5 s), and ephemeral live shell command history files are mirrored to
//! encrypted `<tab_id>/history` logs (~30 s, append-only frames, plus immediate flush on live
//! restart and shutdown).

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
    CMDHIST_MAX_PLAINTEXT_BYTES, SCROLLBACK_CHUNK_MAX_BYTES, SCROLLBACK_RESTORE_MAX_BYTES,
    SessionTabOrder, SessionWindowLayout, StagedChunkEncryptWriter, StagedFinalizedChunk,
    TabCmdHistAppender, create_staged_chunk_writer, derive_tab_key, derive_tab_mac_key,
    next_chunk_id_in, prune_old_chunks, remove_tab_history_in, save_session_tab_order_in,
    save_session_window_layout_in, save_tab_cwd_in, tab_history_chunk_path_in,
    tab_history_finalized_chunk_path_in,
};
use crate::shell_history::{
    FileStatStamp, InitialHistorySync, LiveHistoryRead, TabShellHistory, parse_shell_history,
    read_live_history_incremental, remove_live_history_file, stat_regular_file,
};

const MAX_QUEUED_BYTES: usize = 32 * 1024 * 1024;
const MAX_PENDING_BYTES: usize = SCROLLBACK_CHUNK_MAX_BYTES * 2;
const INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(1);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(30);
const BATCH_COMMIT_INTERVAL: Duration = Duration::from_secs(1);
const BATCH_COMMIT_BYTES: usize = 256 * 1024;
const MAX_RETAINED_BATCH_CAP: usize = BATCH_COMMIT_BYTES * 2;
const DISK_SYNC_INTERVAL: Duration = Duration::from_secs(30);
const DISK_SYNC_CIPHERTEXT_BYTES: usize = 2 * 1024 * 1024;
const META_COMMIT_INTERVAL: Duration = Duration::from_secs(5);
const CMDHIST_SYNC_INTERVAL: Duration = Duration::from_secs(30);
const ZSTD_LEVEL: i32 = 3;
const GAP_RESET: &[u8] =
    b"\x1b[0m\x1b]8;;\x1b\\\x1b[?1049l\x1b[r\x1b[?6l\x1b[4l\x1b[?7h\x1b[?25h\x1b[H";

type ErrorSlot = Arc<Mutex<Option<String>>>;
type TabKey = (String, u64);

struct ShellHistorySync {
    history: TabShellHistory,
    appender: TabCmdHistAppender,
    synced_ino: Option<u64>,
    synced_offset: u64,
    last_stat: Option<FileStatStamp>,
    next_check: Instant,
}

enum Cmd {
    Register {
        state_home: PathBuf,
        session: String,
        tab_id: u64,
        master: MasterKey,
        start_chunk_id: Option<u64>,
        initial_prefix: Zeroizing<Vec<u8>>,
    },
    WatchShellHistory {
        session: String,
        tab_id: u64,
        master: MasterKey,
        history: TabShellHistory,
        initial_sync: Option<InitialHistorySync>,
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
    SaveWindowLayout {
        state_home: PathBuf,
        session: String,
        layout: SessionWindowLayout,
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
        cleanup_live_files: bool,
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
    encoder: Option<zstd::stream::write::Encoder<'static, StagedChunkEncryptWriter>>,
    encoder_dirty: bool,
    staged_finalized: Vec<StagedFinalizedChunk>,
    pending_prefix: Zeroizing<Vec<u8>>,
    batch_buf: Zeroizing<Vec<u8>>,
    batch_due: Option<Instant>,
    disk_sync_due: Option<Instant>,
    retry_buf: Zeroizing<Vec<u8>>,
    next_retry: Option<Instant>,
    retry_backoff: Duration,
    shell_history: Option<ShellHistorySync>,
}

fn note_error(slot: &ErrorSlot, message: impl Into<String>) {
    let message = message.into();
    let should_log = {
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        let changed = guard.as_deref() != Some(message.as_str());
        *guard = Some(message.clone());
        changed
    };
    if should_log {
        crate::log::log_error(message);
    }
}

fn schedule_retry(tab: &mut TabWriter, slot: &ErrorSlot, message: impl Into<String>) {
    note_error(slot, message);
    let now = Instant::now();
    tab.next_retry = Some(now + tab.retry_backoff);
    tab.retry_backoff = (tab.retry_backoff * 2).min(MAX_RETRY_BACKOFF);
}

fn clear_retry_state(tab: &mut TabWriter) {
    tab.next_retry = None;
    tab.retry_backoff = INITIAL_RETRY_BACKOFF;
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
    let writer = create_staged_chunk_writer(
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

fn prune_staged_finalized(tab: &mut TabWriter) {
    if tab.staged_finalized.is_empty() {
        return;
    }
    let mut total: usize = tab.chunk_uncompressed;
    let mut keep = vec![false; tab.staged_finalized.len()];
    for idx in (0..tab.staged_finalized.len()).rev() {
        if total >= SCROLLBACK_RESTORE_MAX_BYTES {
            keep[idx] = false;
            continue;
        }
        keep[idx] = true;
        let len = usize::try_from(tab.staged_finalized[idx].uncompressed_len).unwrap_or(usize::MAX);
        total = total.saturating_add(len);
    }
    let mut next = Vec::with_capacity(tab.staged_finalized.len());
    for (idx, mut chunk) in tab.staged_finalized.drain(..).enumerate() {
        if keep[idx] {
            next.push(chunk);
        } else {
            chunk.discard_memory_only();
        }
    }
    tab.staged_finalized = next;
}

fn total_staged_ciphertext_bytes(tab: &TabWriter) -> usize {
    let active = tab
        .encoder
        .as_ref()
        .map_or(0, |enc| enc.get_ref().pending_bytes());
    let fin: usize = tab
        .staged_finalized
        .iter()
        .map(StagedFinalizedChunk::pending_bytes)
        .sum();
    active.saturating_add(fin)
}

fn enforce_staged_ciphertext_bound(tab: &mut TabWriter, slot: &ErrorSlot) {
    while total_staged_ciphertext_bytes(tab) > MAX_PENDING_BYTES && !tab.staged_finalized.is_empty() {
        let mut oldest = tab.staged_finalized.remove(0);
        oldest.discard_memory_only();
        note_error(
            slot,
            "scrollback staged buffer exceeded limit; dropping oldest unsynced chunk",
        );
    }
    if total_staged_ciphertext_bytes(tab) > MAX_PENDING_BYTES {
        if let Some(mut enc) = tab.encoder.take() {
            enc.get_mut().discard_on_disk();
        }
        tab.encoder_dirty = false;
        tab.chunk_uncompressed = 0;
        if let Some(next_id) = tab.chunk_id.checked_add(1) {
            tab.chunk_id = next_id;
        }
        append_bounded(&mut tab.retry_buf, GAP_RESET, slot);
        note_error(
            slot,
            "scrollback staged buffer exceeded limit; resetting active chunk with a parser gap",
        );
    }
}

fn rotate_chunk_in_memory(tab: &mut TabWriter) -> Result<(), String> {
    if let Some(encoder) = tab.encoder.take() {
        let uncompressed_len = tab.chunk_uncompressed as u64;
        let writer = encoder
            .finish()
            .map_err(|err| format!("failed to finish scrollback chunk: {err}"))?;
        let finalized = writer.into_finalized(uncompressed_len);
        tab.staged_finalized.push(finalized);
    }
    tab.encoder_dirty = false;
    tab.chunk_uncompressed = 0;
    let Some(next_id) = tab.chunk_id.checked_add(1) else {
        return Err("scrollback chunk id space exhausted".into());
    };
    tab.chunk_id = next_id;
    prune_staged_finalized(tab);
    Ok(())
}

/// Compress and encrypt `data` into the tab's in-memory staged chunk(s) without touching disk.
fn stage_stream(tab: &mut TabWriter, data: &[u8]) -> Result<(), (usize, String)> {
    let mut pos = 0usize;
    while pos < data.len() {
        if tab.chunk_uncompressed >= SCROLLBACK_CHUNK_MAX_BYTES
            && let Err(msg) = rotate_chunk_in_memory(tab)
        {
            return Err((pos, msg));
        }
        if let Err(err) = ensure_encoder(tab) {
            return Err((pos, format!("failed to initialize scrollback chunk: {err}")));
        }
        let remaining = SCROLLBACK_CHUNK_MAX_BYTES.saturating_sub(tab.chunk_uncompressed);
        if remaining == 0 {
            if let Err(msg) = rotate_chunk_in_memory(tab) {
                return Err((pos, msg));
            }
            continue;
        }
        let take = choose_write_len(&data[pos..], remaining);
        let slice = &data[pos..pos + take];
        let write_res = tab
            .encoder
            .as_mut()
            .expect("encoder initialized above")
            .write_all(slice);
        if let Err(err) = write_res {
            return Err((pos, format!("failed to encode scrollback chunk: {err}")));
        }
        pos += take;
        tab.chunk_uncompressed += take;
        tab.encoder_dirty = true;
        if tab.chunk_uncompressed >= SCROLLBACK_CHUNK_MAX_BYTES
            && let Err(msg) = rotate_chunk_in_memory(tab)
        {
            return Err((pos, msg));
        }
    }
    if tab.disk_sync_due.is_none() {
        tab.disk_sync_due = Some(Instant::now() + DISK_SYNC_INTERVAL);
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

fn flush_retry_buf(tab: &mut TabWriter, slot: &ErrorSlot) -> bool {
    if tab.retry_buf.is_empty() {
        return true;
    }
    let combined = Zeroizing::new(std::mem::take(&mut *tab.retry_buf));
    match stage_stream(tab, combined.as_slice()) {
        Ok(()) => {
            enforce_staged_ciphertext_bound(tab, slot);
            true
        }
        Err((committed, message)) => {
            schedule_retry(tab, slot, message);
            tab.retry_buf = keep_tail_owned(combined, committed);
            false
        }
    }
}

/// Compress and encrypt any buffered plaintext batch into the in-memory staged chunk.
fn stage_batch(tab: &mut TabWriter, slot: &ErrorSlot) -> bool {
    if tab.batch_buf.is_empty() {
        return true;
    }
    let combined = Zeroizing::new(std::mem::take(&mut *tab.batch_buf));
    tab.batch_due = None;
    match stage_stream(tab, combined.as_slice()) {
        Ok(()) => {
            tab.batch_buf = recycle_buf(combined, MAX_RETAINED_BATCH_CAP);
            enforce_staged_ciphertext_bound(tab, slot);
            true
        }
        Err((committed, message)) => {
            schedule_retry(tab, slot, message);
            tab.retry_buf = keep_tail_owned(combined, committed);
            false
        }
    }
}

fn has_unsynced_scrollback(tab: &TabWriter) -> bool {
    !tab.staged_finalized.is_empty()
        || tab.encoder_dirty
        || tab
            .encoder
            .as_ref()
            .is_some_and(|enc| enc.get_ref().has_unsynced_data())
}

/// Flush staged encrypted scrollback data to `state_home`.
/// When `finalize_active` is true (shutdown), finishes and finalizes the active chunk too.
fn sync_tab_to_disk(tab: &mut TabWriter, finalize_active: bool, slot: &ErrorSlot) -> bool {
    if !flush_retry_buf(tab, slot) {
        return false;
    }
    if !stage_batch(tab, slot) {
        return false;
    }

    let mut published_any = false;
    while !tab.staged_finalized.is_empty() {
        let chunk_id = tab.staged_finalized[0].chunk_id;
        let uncompressed_len = tab.staged_finalized[0].uncompressed_len;
        let active_path =
            tab_history_chunk_path_in(&tab.state_home, &tab.session, tab.tab_id, chunk_id);
        let final_path = tab_history_finalized_chunk_path_in(
            &tab.state_home,
            &tab.session,
            tab.tab_id,
            chunk_id,
            uncompressed_len,
        );
        if let Err(err) = tab.staged_finalized[0].publish_to_disk(&active_path, &final_path) {
            schedule_retry(tab, slot, format!("failed to publish scrollback chunk: {err}"));
            return false;
        }
        tab.staged_finalized.remove(0);
        published_any = true;
    }

    if finalize_active {
        if let Some(encoder) = tab.encoder.take() {
            let uncompressed_len = tab.chunk_uncompressed as u64;
            tab.chunk_uncompressed = 0;
            tab.encoder_dirty = false;
            if uncompressed_len > 0 {
                let writer = match encoder.finish() {
                    Ok(w) => w,
                    Err(err) => {
                        schedule_retry(
                            tab,
                            slot,
                            format!("failed to finish scrollback chunk: {err}"),
                        );
                        return false;
                    }
                };
                if let Some(next_id) = tab.chunk_id.checked_add(1) {
                    tab.chunk_id = next_id;
                }
                let mut finalized = writer.into_finalized(uncompressed_len);
                let active_path = tab_history_chunk_path_in(
                    &tab.state_home,
                    &tab.session,
                    tab.tab_id,
                    finalized.chunk_id,
                );
                let final_path = tab_history_finalized_chunk_path_in(
                    &tab.state_home,
                    &tab.session,
                    tab.tab_id,
                    finalized.chunk_id,
                    uncompressed_len,
                );
                if let Err(err) = finalized.publish_to_disk(&active_path, &final_path) {
                    tab.staged_finalized.push(finalized);
                    schedule_retry(
                        tab,
                        slot,
                        format!("failed to finalize scrollback chunk: {err}"),
                    );
                    return false;
                }
                published_any = true;
            }
        }
    } else if let Some(encoder) = tab.encoder.as_mut() {
        if tab.encoder_dirty {
            if let Err(err) = encoder.flush() {
                schedule_retry(tab, slot, format!("failed to flush scrollback encoder: {err}"));
                return false;
            }
            tab.encoder_dirty = false;
        }
        let chunk_id = encoder.get_ref().chunk_id();
        let active_path =
            tab_history_chunk_path_in(&tab.state_home, &tab.session, tab.tab_id, chunk_id);
        if let Err(err) = encoder.get_mut().sync_to_disk(&active_path) {
            schedule_retry(tab, slot, format!("failed to write scrollback chunk: {err}"));
            return false;
        }
    }

    if published_any {
        prune_old_chunks(
            &tab.state_home,
            &tab.session,
            tab.tab_id,
            SCROLLBACK_RESTORE_MAX_BYTES,
        );
    }

    tab.disk_sync_due = None;
    clear_retry_state(tab);
    true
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
        match stage_stream(tab, &bytes) {
            Ok(()) => enforce_staged_ciphertext_bound(tab, slot),
            Err((committed, message)) => {
                schedule_retry(tab, slot, message);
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
        stage_batch(tab, slot);
    }
}

fn apply_full_rewrite_result(
    sh: &mut ShellHistorySync,
    stamp: FileStatStamp,
    read_end: u64,
    bytes: &[u8],
    force: bool,
    slot: &ErrorSlot,
    err_context: &str,
) -> bool {
    let (commands, consumed) = parse_shell_history(sh.history.shell, bytes, force);
    if let Err(err) = sh.appender.rewrite_compacted(&commands) {
        note_error(slot, format!("{err_context}: {err}"));
        return false;
    }
    let unconsumed = (bytes.len() - consumed) as u64;
    sh.synced_ino = Some(stamp.ino);
    sh.synced_offset = read_end.saturating_sub(unconsumed);
    sh.last_stat = if unconsumed == 0 && read_end == stamp.len {
        Some(stamp)
    } else {
        None
    };
    true
}

fn rewrite_full_shell_history(sh: &mut ShellHistorySync, force: bool, slot: &ErrorSlot) -> bool {
    let read = match read_live_history_incremental(
        &sh.history.live_path,
        None,
        0,
        CMDHIST_MAX_PLAINTEXT_BYTES,
    ) {
        Ok(read) => read,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return true,
        Err(err) => {
            note_error(slot, format!("failed to read live shell history: {err}"));
            return false;
        }
    };
    let LiveHistoryRead::FullRewrite {
        stamp,
        read_end,
        bytes,
    } = read
    else {
        return true;
    };
    apply_full_rewrite_result(
        sh,
        stamp,
        read_end,
        &bytes,
        force,
        slot,
        "failed to persist compacted shell command history",
    )
}

fn sync_tab_shell_history(tab: &mut TabWriter, force: bool, slot: &ErrorSlot) -> bool {
    let Some(sh) = tab.shell_history.as_mut() else {
        return true;
    };
    let now = Instant::now();
    if !force && now < sh.next_check {
        return true;
    }
    sh.next_check = now + CMDHIST_SYNC_INTERVAL;

    let Some(pre_stamp) = stat_regular_file(&sh.history.live_path) else {
        return true;
    };
    if sh.last_stat == Some(pre_stamp) {
        return true;
    }
    let read = match read_live_history_incremental(
        &sh.history.live_path,
        sh.synced_ino,
        sh.synced_offset,
        CMDHIST_MAX_PLAINTEXT_BYTES,
    ) {
        Ok(read) => read,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return true,
        Err(err) => {
            note_error(slot, format!("failed to read live shell history: {err}"));
            return false;
        }
    };

    match read {
        LiveHistoryRead::Delta {
            stamp,
            read_end,
            bytes,
        } => {
            if bytes.is_empty() {
                sh.last_stat = (read_end == stamp.len).then_some(stamp);
                return true;
            }
            let (commands, consumed) = parse_shell_history(sh.history.shell, &bytes, force);
            if !commands.is_empty()
                && let Err(err) = sh.appender.append_commands(&commands)
            {
                if matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::InvalidData) {
                    return rewrite_full_shell_history(sh, force, slot);
                }
                note_error(slot, format!("failed to append shell command history: {err}"));
                return false;
            }
            sh.synced_offset = sh.synced_offset.saturating_add(consumed as u64);
            sh.last_stat = if consumed == bytes.len() && read_end == stamp.len {
                Some(stamp)
            } else {
                None
            };
            if sh.appender.should_compact() {
                let _ = rewrite_full_shell_history(sh, force, slot);
            }
            true
        }
        LiveHistoryRead::FullRewrite {
            stamp,
            read_end,
            bytes,
        } => apply_full_rewrite_result(
            sh,
            stamp,
            read_end,
            &bytes,
            force,
            slot,
            "failed to encrypt shell command history",
        ),
    }
}

fn flush_due(tabs: &mut HashMap<TabKey, TabWriter>, force: bool, slot: &ErrorSlot) -> bool {
    let now = Instant::now();
    let mut ok = true;
    for tab in tabs.values_mut() {
        if !tab.batch_buf.is_empty() {
            let stage_due = force
                || tab.batch_buf.len() >= BATCH_COMMIT_BYTES
                || tab.batch_due.is_none_or(|due| now >= due);
            if stage_due {
                ok &= stage_batch(tab, slot);
            }
        }
        if !tab.retry_buf.is_empty() && (force || tab.next_retry.is_none_or(|r| now >= r)) {
            ok &= flush_retry_buf(tab, slot);
        }

        let staged_bytes = total_staged_ciphertext_bytes(tab);
        let disk_due = if force {
            has_unsynced_scrollback(tab)
        } else if let Some(retry) = tab.next_retry {
            now >= retry && has_unsynced_scrollback(tab)
        } else {
            has_unsynced_scrollback(tab)
                && (staged_bytes >= DISK_SYNC_CIPHERTEXT_BYTES
                    || tab.disk_sync_due.is_some_and(|due| now >= due))
        };
        if disk_due {
            ok &= sync_tab_to_disk(tab, false, slot);
        }

        ok &= sync_tab_shell_history(tab, force, slot);
    }
    ok
}

fn next_timeout(tabs: &HashMap<TabKey, TabWriter>, pending_meta: &PendingMeta) -> Duration {
    let now = Instant::now();
    let mut timeout = Duration::from_secs(60);
    if let Some(due) = pending_meta.due {
        timeout = timeout.min(due.saturating_duration_since(now));
    }
    for tab in tabs.values() {
        if !tab.batch_buf.is_empty() {
            timeout = timeout.min(
                tab.batch_due
                    .map_or(Duration::ZERO, |due| due.saturating_duration_since(now)),
            );
        }
        if let Some(retry) = tab.next_retry {
            if !tab.retry_buf.is_empty() || has_unsynced_scrollback(tab) {
                timeout = timeout.min(retry.saturating_duration_since(now));
            }
        } else if let Some(due) = tab.disk_sync_due
            && has_unsynced_scrollback(tab)
        {
            timeout = timeout.min(due.saturating_duration_since(now));
        }
        if let Some(sh) = &tab.shell_history {
            timeout = timeout.min(sh.next_check.saturating_duration_since(now));
        }
    }
    timeout
}

#[derive(Default)]
struct PendingMeta {
    tab_orders: HashMap<(PathBuf, String), SessionTabOrder>,
    window_layouts: HashMap<(PathBuf, String), SessionWindowLayout>,
    tab_cwds: HashMap<(PathBuf, String, u64), (MasterKey, PathBuf)>,
    due: Option<Instant>,
}

impl PendingMeta {
    fn is_empty(&self) -> bool {
        self.tab_orders.is_empty() && self.window_layouts.is_empty() && self.tab_cwds.is_empty()
    }

    fn arm_due(&mut self) {
        if self.due.is_none() {
            self.due = Some(Instant::now() + META_COMMIT_INTERVAL);
        }
    }

    fn flush_if_due(&mut self, force: bool, slot: &ErrorSlot) -> bool {
        if self.is_empty() {
            self.due = None;
            return true;
        }
        if !force && self.due.is_some_and(|due| Instant::now() < due) {
            return true;
        }
        self.due = None;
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
        for ((state_home, session), layout) in self.window_layouts.drain() {
            if let Err(err) = save_session_window_layout_in(&state_home, &session, layout) {
                note_error(slot, format!("failed to persist session window layout: {err}"));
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
            let existing_shell_history = if let Some(mut old) = tabs.remove(&(session.clone(), tab_id)) {
                let _ = sync_tab_to_disk(&mut old, true, slot);
                old.shell_history
            } else {
                None
            };
            let tab = TabWriter {
                state_home,
                session: session.clone(),
                tab_id,
                key,
                mac_key,
                chunk_id,
                chunk_uncompressed: 0,
                encoder: None,
                encoder_dirty: false,
                staged_finalized: Vec::new(),
                pending_prefix: initial_prefix,
                batch_buf: Zeroizing::new(Vec::new()),
                batch_due: None,
                disk_sync_due: None,
                retry_buf: Zeroizing::new(Vec::new()),
                next_retry: None,
                retry_backoff: INITIAL_RETRY_BACKOFF,
                shell_history: existing_shell_history,
            };
            tabs.insert((session, tab_id), tab);
        }
        Cmd::WatchShellHistory {
            session,
            tab_id,
            master,
            history,
            initial_sync,
        } => {
            if let Some(tab) = tabs.get_mut(&(session.clone(), tab_id)) {
                let (next_seq, valid_len, synced_ino, synced_offset, last_stat) = match initial_sync
                {
                    Some(init) => (
                        init.next_frame_seq,
                        init.valid_file_len,
                        Some(init.live_stamp.ino),
                        init.live_stamp.len,
                        Some(init.live_stamp),
                    ),
                    None => (0, 0, None, 0, None),
                };
                let appender = TabCmdHistAppender::new(
                    &tab.state_home,
                    &session,
                    tab_id,
                    &master,
                    next_seq,
                    valid_len,
                );
                tab.shell_history = Some(ShellHistorySync {
                    history,
                    appender,
                    synced_ino,
                    synced_offset,
                    last_stat,
                    next_check: Instant::now() + CMDHIST_SYNC_INTERVAL,
                });
            }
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
            if let Some(mut removed) = tabs.remove(&(session.clone(), tab_id)) {
                if let Some(sh) = removed.shell_history.take() {
                    remove_live_history_file(&sh.history);
                }
                for mut fin in removed.staged_finalized.drain(..) {
                    fin.discard();
                }
                if let Some(mut enc) = removed.encoder.take() {
                    enc.get_mut().discard_on_disk();
                }
            }
            pending_meta
                .tab_cwds
                .remove(&(state_home.clone(), session.clone(), tab_id));
            if pending_meta.is_empty() {
                pending_meta.due = None;
            }
            remove_tab_history_in(&state_home, &session, tab_id);
        }
        Cmd::SaveTabOrder {
            state_home,
            session,
            order,
        } => {
            pending_meta.tab_orders.insert((state_home, session), order);
            pending_meta.arm_due();
        }
        Cmd::SaveWindowLayout {
            state_home,
            session,
            layout,
        } => {
            pending_meta
                .window_layouts
                .insert((state_home, session), layout);
            pending_meta.arm_due();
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
            pending_meta.arm_due();
        }
        Cmd::Flush { ack } => {
            ok = flush_due(tabs, true, slot);
            ok &= pending_meta.flush_if_due(true, slot);
            let _ = ack.send(ok);
        }
        Cmd::Shutdown {
            ack,
            cleanup_live_files,
        } => {
            for tab in tabs.values_mut() {
                ok &= sync_tab_to_disk(tab, true, slot);
                ok &= sync_tab_shell_history(tab, true, slot);
                if cleanup_live_files
                    && let Some(sh) = tab.shell_history.take()
                {
                    remove_live_history_file(&sh.history);
                }
            }
            ok &= pending_meta.flush_if_due(true, slot);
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
        let timeout = next_timeout(&tabs, &pending_meta);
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
            let _ = pending_meta.flush_if_due(false, &slot);
            let _ = flush_due(&mut tabs, false, &slot);
        }
    }
    for tab in tabs.values_mut() {
        let _ = sync_tab_to_disk(tab, true, &slot);
        let _ = sync_tab_shell_history(tab, true, &slot);
    }
    let _ = pending_meta.flush_if_due(true, &slot);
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

    pub fn watch_shell_history(
        &self,
        session: &str,
        tab_id: u64,
        master: &MasterKey,
        history: TabShellHistory,
        initial_sync: Option<InitialHistorySync>,
    ) {
        let cmd = Cmd::WatchShellHistory {
            session: session.to_string(),
            tab_id,
            master: master.clone(),
            history,
            initial_sync,
        };
        if self.tx.send(cmd).is_err() {
            note_error(
                &self.error,
                "scrollback writer unavailable during watch_shell_history",
            );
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

    pub fn save_window_layout(
        &self,
        state_home: PathBuf,
        session: &str,
        layout: SessionWindowLayout,
    ) {
        let cmd = Cmd::SaveWindowLayout {
            state_home,
            session: session.to_string(),
            layout,
        };
        if self.tx.send(cmd).is_err() {
            note_error(&self.error, "scrollback writer unavailable during save_window_layout");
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

    /// Wait for all previously queued appends/removals, metadata, and shell history syncs to complete.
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

    fn shutdown_inner(&mut self, cleanup_live_files: bool) {
        if let Some(join) = self.join.take() {
            let (tx, rx) = mpsc::channel();
            if self
                .sender
                .tx
                .send(Cmd::Shutdown {
                    ack: Some(tx),
                    cleanup_live_files,
                })
                .is_ok()
            {
                let _ = rx.recv();
            }
            let _ = join.join();
        }
    }

    /// Flush all scrollback, metadata, and encrypted shell history, then unlink live histfiles.
    pub fn shutdown(&mut self) {
        self.shutdown_inner(true);
    }

    /// Flush all scrollback, metadata, and encrypted shell history while preserving live histfiles
    /// for shells staying alive across Linux `execve` live restart.
    pub fn shutdown_for_live_restart(&mut self) {
        self.shutdown_inner(false);
    }
}

impl Drop for ScrollbackWriter {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests;
