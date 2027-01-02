//! Named-session scrollback persistence: XDG state paths, per-tab key derivation,
//! zstd compression, append-only AES-128-CTR encryption, session password verification,
//! and 10 MB-uncompressed chunk rotation.
//!
//! On-disk layout:
//! `<XDG_STATE_HOME>/fooltty/sessions/<encoded-session>/verifier`
//! `<XDG_STATE_HOME>/fooltty/sessions/<encoded-session>/lock`
//! `<XDG_STATE_HOME>/fooltty/sessions/<encoded-session>/tab_order`
//! `<XDG_STATE_HOME>/fooltty/sessions/<encoded-session>/window_layout`
//! `<XDG_STATE_HOME>/fooltty/sessions/<encoded-session>/<tab_id>/cwd`
//! `<XDG_STATE_HOME>/fooltty/sessions/<encoded-session>/<tab_id>/history`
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
    CMDHIST_MAX_PLAINTEXT_BYTES, LoadedCommandHistory, derive_tab_key, finalize_chunk_file,
    load_chunk_plaintext, load_cmdhist_file, load_tab_cmdhist_in, load_tab_cwd_in,
    save_tab_cmdhist_in, save_tab_cwd_in, write_chunk_mac,
};
pub(crate) use crypto::{
    StagedChunkEncryptWriter, StagedFinalizedChunk, TabCmdHistAppender,
    create_staged_chunk_writer, derive_tab_mac_key,
};
use crypto::{finalized_chunk_size, load_chunk_plaintext_with_keys};
pub use lock::{
    acquire_session_lock, adopt_inherited_session_lock, release_session_lock_for_exec,
};
use paths::{chunk_mac_path, list_chunks_checked};
pub use paths::{
    decode_session_segment, encode_session_segment, infer_session_and_tab_from_path,
    list_chunks_in, list_chunks_in_dir, list_session_tab_ids_in, max_chunk_id_in,
    next_chunk_id_in, next_tab_id, next_tab_id_in, parse_chunk_id_from_path, session_history_dir,
    session_history_dir_in, tab_cmdhist_path_in, tab_history_chunk_path_in, tab_history_dir_in,
    tab_history_finalized_chunk_path_in, tab_history_path, tab_history_path_in, xdg_state_home,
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
}

const TAB_ORDER_HEADER: &str = "v1";
const TAB_ORDER_MAX_BYTES: usize = 64 * 1024;

/// Persisted sidebar tab ordering and active tab selection for a named session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionTabOrder {
    pub tab_ids: Vec<u64>,
    pub active_tab_id: Option<u64>,
}

/// Atomically persist the sidebar tab order and active tab for a named session.
/// When `order.tab_ids` is empty, removes the order file so closed sessions leave no stale order.
pub fn save_session_tab_order_in(
    state_home: &Path,
    session: &str,
    order: &SessionTabOrder,
) -> std::io::Result<()> {
    let path = paths::tab_order_path_in(state_home, session);
    let mut seen = std::collections::HashSet::with_capacity(order.tab_ids.len());
    let mut unique_ids = Vec::with_capacity(order.tab_ids.len());
    for &id in &order.tab_ids {
        if id > 0 && seen.insert(id) {
            unique_ids.push(id);
        }
    }
    if unique_ids.is_empty() {
        return match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        };
    }
    let active = order.active_tab_id.filter(|id| seen.contains(id));
    let mut payload = String::with_capacity(16 + unique_ids.len() * 8);
    payload.push_str(TAB_ORDER_HEADER);
    payload.push('\n');
    if let Some(active_id) = active {
        use std::fmt::Write as _;
        let _ = writeln!(payload, "active={active_id}");
    }
    for id in unique_ids {
        use std::fmt::Write as _;
        let _ = writeln!(payload, "{id}");
    }
    fs_util::write_private_atomic(&path, payload.as_bytes())
}

/// Load the persisted tab order for a named session, returning default/empty if missing or corrupt.
pub fn load_session_tab_order_in(state_home: &Path, session: &str) -> SessionTabOrder {
    let path = paths::tab_order_path_in(state_home, session);
    let Ok(bytes) = fs_util::read_bounded_file(&path, TAB_ORDER_MAX_BYTES) else {
        return SessionTabOrder::default();
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return SessionTabOrder::default();
    };
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some(TAB_ORDER_HEADER) {
        return SessionTabOrder::default();
    }
    let mut seen = std::collections::HashSet::new();
    let mut tab_ids = Vec::new();
    let mut active_tab_id = None;
    for raw in lines {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(val) = line.strip_prefix("active=") {
            if let Ok(id) = val.parse::<u64>()
                && id > 0
            {
                active_tab_id = Some(id);
            }
            continue;
        }
        if let Ok(id) = line.parse::<u64>()
            && id > 0
            && seen.insert(id)
        {
            tab_ids.push(id);
        }
    }
    let active_tab_id = active_tab_id.filter(|id| seen.contains(id));
    SessionTabOrder { tab_ids, active_tab_id }
}

/// List existing on-disk tab IDs for a session reconciled against the saved sidebar order:
/// - Preserves the saved order for all tabs that still exist on disk.
/// - Appends any extra on-disk tabs not present in the saved order in ascending numeric order.
/// - Returns the saved `active_tab_id` if it is among the restored tabs.
pub fn list_ordered_session_tab_ids_in(state_home: &Path, session: &str) -> SessionTabOrder {
    let disk_ids = list_session_tab_ids_in(state_home, session);
    if disk_ids.is_empty() {
        return SessionTabOrder::default();
    }
    let disk_set: std::collections::HashSet<u64> = disk_ids.iter().copied().collect();
    let saved = load_session_tab_order_in(state_home, session);

    let mut ordered = Vec::with_capacity(disk_ids.len());
    let mut placed = std::collections::HashSet::with_capacity(disk_ids.len());
    for id in saved.tab_ids {
        if disk_set.contains(&id) && placed.insert(id) {
            ordered.push(id);
        }
    }
    for id in disk_ids {
        if placed.insert(id) {
            ordered.push(id);
        }
    }
    let active_tab_id = saved.active_tab_id.filter(|id| placed.contains(id));
    SessionTabOrder { tab_ids: ordered, active_tab_id }
}

const WINDOW_LAYOUT_HEADER: &str = "v1";
const WINDOW_LAYOUT_MAX_BYTES: usize = 4 * 1024;
const MIN_SESSION_WINDOW_WIDTH: u32 = 320;
const MIN_SESSION_WINDOW_HEIGHT: u32 = 200;
const MAX_SESSION_WINDOW_DIM: u32 = 16_384;
const MIN_SESSION_SIDEBAR_WIDTH: u32 = 120;
const MAX_SESSION_SIDEBAR_WIDTH: u32 = 420;
const MIN_SESSION_SPLIT_RATIO_BPS: u16 = 2_000;
const MAX_SESSION_SPLIT_RATIO_BPS: u16 = 8_800;
const FULLSCREEN_SPLIT_RATIO_BPS: u16 = 10_000;

#[inline]
fn is_valid_split_ratio_bps(bps: u32) -> bool {
    (u32::from(MIN_SESSION_SPLIT_RATIO_BPS)..=u32::from(MAX_SESSION_SPLIT_RATIO_BPS))
        .contains(&bps)
        || bps == u32::from(FULLSCREEN_SPLIT_RATIO_BPS)
}

/// Persisted logical window dimensions, sidebar width, and split-scrollback ratio for a named session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionWindowLayout {
    pub width: u32,
    pub height: u32,
    pub sidebar_width: Option<u32>,
    /// Split-scrollback top-pane fraction in basis points (`2000..=8800` for `0.20..=0.88`,
    /// or `10000` for `1.0` full-screen scrollback).
    pub split_ratio_bps: Option<u16>,
}

impl SessionWindowLayout {
    /// Convert floating-point logical window dimensions, sidebar width, and split ratio into
    /// validated integer values. Returns `None` if `width` or `height` is non-finite or non-positive.
    pub fn from_logical(
        width: f32,
        height: f32,
        sidebar_width: f32,
        split_ratio: f32,
    ) -> Option<Self> {
        if !width.is_finite() || !height.is_finite() || width <= 0.0 || height <= 0.0 {
            return None;
        }
        let width = (width.round() as u32).clamp(MIN_SESSION_WINDOW_WIDTH, MAX_SESSION_WINDOW_DIM);
        let height =
            (height.round() as u32).clamp(MIN_SESSION_WINDOW_HEIGHT, MAX_SESSION_WINDOW_DIM);
        let sidebar_width = (sidebar_width.is_finite() && sidebar_width > 0.0).then(|| {
            (sidebar_width.round() as u32)
                .clamp(MIN_SESSION_SIDEBAR_WIDTH, MAX_SESSION_SIDEBAR_WIDTH)
        });
        let split_ratio_bps = (split_ratio.is_finite() && split_ratio > 0.0).then(|| {
            if split_ratio >= 0.9999 {
                FULLSCREEN_SPLIT_RATIO_BPS
            } else {
                ((split_ratio * 10_000.0).round() as u32).clamp(
                    u32::from(MIN_SESSION_SPLIT_RATIO_BPS),
                    u32::from(MAX_SESSION_SPLIT_RATIO_BPS),
                ) as u16
            }
        });
        Some(Self {
            width,
            height,
            sidebar_width,
            split_ratio_bps,
        })
    }

    #[inline]
    pub fn to_logical_window_size(self) -> (f32, f32) {
        (self.width as f32, self.height as f32)
    }

    #[inline]
    pub fn to_logical_sidebar_width(self) -> Option<f32> {
        self.sidebar_width.map(|w| w as f32)
    }

    #[inline]
    pub fn to_logical_split_ratio(self) -> Option<f32> {
        self.split_ratio_bps.map(|bps| f32::from(bps) / 10_000.0)
    }

    fn is_valid_window_size(self) -> bool {
        (MIN_SESSION_WINDOW_WIDTH..=MAX_SESSION_WINDOW_DIM).contains(&self.width)
            && (MIN_SESSION_WINDOW_HEIGHT..=MAX_SESSION_WINDOW_DIM).contains(&self.height)
    }
}

/// Atomically persist the logical window size, sidebar width, and split ratio for a named session.
pub fn save_session_window_layout_in(
    state_home: &Path,
    session: &str,
    layout: SessionWindowLayout,
) -> std::io::Result<()> {
    use std::fmt::Write as _;
    let width = layout.width.clamp(MIN_SESSION_WINDOW_WIDTH, MAX_SESSION_WINDOW_DIM);
    let height = layout.height.clamp(MIN_SESSION_WINDOW_HEIGHT, MAX_SESSION_WINDOW_DIM);
    let path = paths::window_layout_path_in(state_home, session);
    let mut payload = format!("{WINDOW_LAYOUT_HEADER}\nwidth={width}\nheight={height}\n");
    if let Some(sb) = layout.sidebar_width {
        let sb = sb.clamp(MIN_SESSION_SIDEBAR_WIDTH, MAX_SESSION_SIDEBAR_WIDTH);
        let _ = writeln!(payload, "sidebar_width={sb}");
    }
    if let Some(bps) = layout.split_ratio_bps {
        let bps = if bps == FULLSCREEN_SPLIT_RATIO_BPS {
            FULLSCREEN_SPLIT_RATIO_BPS
        } else {
            bps.clamp(MIN_SESSION_SPLIT_RATIO_BPS, MAX_SESSION_SPLIT_RATIO_BPS)
        };
        let _ = writeln!(payload, "split_ratio={:.4}", f32::from(bps) / 10_000.0);
    }
    fs_util::write_private_atomic(&path, payload.as_bytes())
}

/// Load the persisted logical window layout for a named session, returning `None` if missing or invalid.
pub fn load_session_window_layout_in(
    state_home: &Path,
    session: &str,
) -> Option<SessionWindowLayout> {
    let path = paths::window_layout_path_in(state_home, session);
    let bytes = fs_util::read_bounded_file(&path, WINDOW_LAYOUT_MAX_BYTES).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some(WINDOW_LAYOUT_HEADER) {
        return None;
    }
    let mut width = None;
    let mut height = None;
    let mut sidebar_width = None;
    let mut split_ratio_bps = None;
    for raw in lines {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(val) = line.strip_prefix("width=") {
            width = val.trim().parse::<u32>().ok();
        } else if let Some(val) = line.strip_prefix("height=") {
            height = val.trim().parse::<u32>().ok();
        } else if let Some(val) = line.strip_prefix("sidebar_width=") {
            sidebar_width = val
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|w| (MIN_SESSION_SIDEBAR_WIDTH..=MAX_SESSION_SIDEBAR_WIDTH).contains(w));
        } else if let Some(val) = line.strip_prefix("split_ratio=") {
            split_ratio_bps = val
                .trim()
                .parse::<f32>()
                .ok()
                .filter(|r| r.is_finite() && *r > 0.0)
                .map(|r| (r * 10_000.0).round() as u32)
                .filter(|bps| is_valid_split_ratio_bps(*bps))
                .map(|bps| bps as u16);
        }
    }
    let layout = SessionWindowLayout {
        width: width?,
        height: height?,
        sidebar_width,
        split_ratio_bps,
    };
    layout.is_valid_window_size().then_some(layout)
}

/// Load the persisted logical window layout for a named session from the user's XDG state home.
pub fn load_session_window_layout(session: &str) -> Option<SessionWindowLayout> {
    let state_home = xdg_state_home().ok()?;
    load_session_window_layout_in(&state_home, session)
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
