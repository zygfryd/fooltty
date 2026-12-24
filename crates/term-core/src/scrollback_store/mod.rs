//! Named-session scrollback persistence: XDG state paths, per-tab key derivation,
//! zstd compression, append-only AES-128-CTR encryption, session password verification,
//! and 10 MB-uncompressed chunk rotation.
//!
//! On-disk layout:
//! `<XDG_STATE_HOME>/fooltty/sessions/<encoded-session>/.verifier`
//! `<XDG_STATE_HOME>/fooltty/sessions/<encoded-session>/<tab_id>/<chunk_id>.fthy` (active)
//! `<XDG_STATE_HOME>/fooltty/sessions/<encoded-session>/<tab_id>/<chunk_id>.<uncompressed_len>.fthy` (finalized)
//!
//! A chunk file is `[version][magic][random 128-bit IV][ciphertext...]` where the ciphertext
//! is a continuous AES-128-CTR encrypted zstd stream of raw terminal output. New output is
//! compressed/encrypted and appended directly; chunks are finalized and rotated at 10 MB of
//! uncompressed input.
//!
//! Only [`SCROLLBACK_FILE_VERSION`] is accepted today. When introducing new on-disk formats,
//! keep the version byte and add explicit migration/read support for older versions rather than
//! changing the layout in place.

mod crypto;
mod fs_util;
mod lock;
mod paths;
mod verifier;

use std::fs;
use std::path::Path;

use zeroize::Zeroizing;

use crate::master_key::MasterKey;

pub use crypto::{
    ChunkEncryptWriter, create_chunk_writer, derive_tab_key, finalize_chunk_file,
    load_chunk_plaintext, write_chunk_mac,
};
pub(crate) use crypto::derive_tab_mac_key;
use crypto::{finalized_chunk_size, load_chunk_plaintext_with_keys};
pub use lock::{
    acquire_session_lock, adopt_inherited_session_lock, release_session_lock_for_exec,
};
use paths::{chunk_mac_path, list_chunks_checked};
pub use paths::{
    encode_session_segment, list_chunks_in, list_session_tab_ids_in, max_chunk_id_in,
    next_chunk_id_in, next_tab_id, next_tab_id_in, session_history_dir, session_history_dir_in,
    tab_history_chunk_path_in, tab_history_dir_in, tab_history_finalized_chunk_path_in,
    tab_history_path, tab_history_path_in, xdg_state_home,
};
pub use verifier::{
    ensure_or_verify_session_verifier, session_requires_new_password_confirmation,
};

pub const SCROLLBACK_FILE_MAGIC: &[u8; 8] = b"FTTYHIST";
pub const SCROLLBACK_FILE_VERSION: u8 = 2;
pub const TAB_KEY_LEN: usize = 16;
pub const SCROLLBACK_CHUNK_MAX_BYTES: usize = 10 * 1024 * 1024;
pub const SCROLLBACK_RESTORE_MAX_BYTES: usize = 10 * 1024 * 1024;

fn prune_old_chunks_impl(state_home: &Path, session: &str, tab_id: u64, max_bytes: usize) {
    let chunks = list_chunks_in(state_home, session, tab_id);
    let mut total = 0usize;
    let mut keep = vec![false; chunks.len()];
    for idx in (0..chunks.len()).rev() {
        if total >= max_bytes {
            keep[idx] = false;
            continue;
        }
        let (_, path) = &chunks[idx];
        let size = finalized_chunk_size(path)
            .or_else(|| fs::metadata(path).ok().and_then(|m| usize::try_from(m.len()).ok()))
            .unwrap_or(0);
        keep[idx] = true;
        total += size.min(max_bytes.saturating_sub(total));
    }
    for (idx, (_, path)) in chunks.iter().enumerate() {
        if !keep[idx] {
            let _ = fs::remove_file(path);
            let _ = fs::remove_file(chunk_mac_path(path));
        }
    }
}

/// Remove chunks older than the newest chunks needed for the restore byte budget.
pub fn prune_old_chunks(state_home: &Path, session: &str, tab_id: u64, max_bytes: usize) {
    prune_old_chunks_impl(state_home, session, tab_id, max_bytes);
}

/// Ensure a per-tab state directory exists with private `0700` permissions (rejecting symlinks).
pub fn ensure_tab_history_dir(path: &Path) -> std::io::Result<()> {
    fs_util::create_private_dir_all(path)
}

/// Remove all persisted history for a closed tab.
pub fn remove_tab_history_in(state_home: &Path, session: &str, tab_id: u64) {
    let dir = tab_history_dir_in(state_home, session, tab_id);
    let _ = fs::remove_dir_all(dir);
    crate::shell_history::remove_tab_fish_history(session, tab_id);
}

/// Result of restoring chunks for one tab with a per-tab uncompressed byte budget.
#[derive(Debug, Default)]
pub struct LoadedHistory {
    pub bytes: Zeroizing<Vec<u8>>,
    pub loaded_bytes: usize,
    pub loaded_chunk_ids: Vec<u64>,
    pub max_chunk_id: u64,
    pub failed_chunk_ids: Vec<u64>,
    pub listing_failed: bool,
}

fn trim_to_record_boundary(bytes: &[u8]) -> &[u8] {
    if let Some(pos) = bytes.iter().position(|&b| b == b'\n')
        && pos + 1 < bytes.len()
    {
        return &bytes[pos + 1..];
    }
    bytes
}

/// Load at most `max_bytes` of uncompressed history per tab, newest chunks first, and return
/// the selected chunks concatenated in chronological order.
pub fn load_tab_history_within_limit(
    state_home: &Path,
    session: &str,
    tab_id: u64,
    master: &MasterKey,
    max_bytes: usize,
) -> LoadedHistory {
    let chunks = match list_chunks_checked(state_home, session, tab_id) {
        Ok(chunks) => chunks,
        Err(_) => {
            return LoadedHistory {
                listing_failed: true,
                max_chunk_id: u64::MAX,
                ..LoadedHistory::default()
            };
        }
    };
    let enc_key = derive_tab_key(master, session, tab_id);
    let mac_key = derive_tab_mac_key(master, session, tab_id);
    let max_chunk_id = chunks.last().map_or(0, |(id, _)| *id);
    let mut selected: Vec<(u64, Zeroizing<Vec<u8>>)> = Vec::new();
    let mut failed_chunk_ids = Vec::new();
    let mut total = 0usize;

    for (id, path) in chunks.into_iter().rev() {
        let bytes = match load_chunk_plaintext_with_keys(
            &path, &enc_key, &mac_key, session, tab_id, id,
        ) {
            Ok(bytes) => bytes,
            Err(_) => {
                failed_chunk_ids.push(id);
                continue;
            }
        };
        if bytes.is_empty() {
            continue;
        }
        let remaining = max_bytes.saturating_sub(total);
        if remaining == 0 {
            break;
        }
        if bytes.len() > remaining {
            let start = bytes.len() - remaining;
            let tail = trim_to_record_boundary(&bytes[start..]).to_vec();
            total += tail.len();
            selected.push((id, Zeroizing::new(tail)));
            break;
        }
        total += bytes.len();
        selected.push((id, bytes));
    }

    selected.reverse();
    let loaded_chunk_ids = selected.iter().map(|(id, _)| *id).collect();
    let bytes = if selected.len() == 1 {
        selected.pop().expect("single chunk").1
    } else {
        let mut combined = Zeroizing::new(Vec::with_capacity(total));
        for (_, chunk) in selected {
            combined.extend_from_slice(&chunk);
        }
        combined
    };
    LoadedHistory {
        bytes,
        loaded_bytes: total,
        loaded_chunk_ids,
        max_chunk_id,
        failed_chunk_ids,
        listing_failed: false,
    }
}

#[cfg(test)]
mod tests;
