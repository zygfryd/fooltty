//! XDG state paths, session segment encoding, and canonical tab/chunk filename parsing & listing.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub(super) const CHUNK_EXTENSION: &str = "fthy";
pub(super) const VERIFIER_FILE: &str = "verifier";
pub(super) const SESSION_LOCK_FILE: &str = "lock";
pub(super) const TAB_ORDER_FILE: &str = "tab_order";
pub(super) const WINDOW_LAYOUT_FILE: &str = "window_layout";
pub(super) const TAB_CWD_FILE: &str = "cwd";
pub(super) const TAB_CMDHIST_FILE: &str = "history";

pub(super) fn verifier_path_in(state_home: &Path, session: &str) -> PathBuf {
    session_history_dir_in(state_home, session).join(VERIFIER_FILE)
}

pub(super) fn tab_order_path_in(state_home: &Path, session: &str) -> PathBuf {
    session_history_dir_in(state_home, session).join(TAB_ORDER_FILE)
}

pub(super) fn window_layout_path_in(state_home: &Path, session: &str) -> PathBuf {
    session_history_dir_in(state_home, session).join(WINDOW_LAYOUT_FILE)
}

pub(super) fn tab_cwd_path_in(state_home: &Path, session: &str, tab_id: u64) -> PathBuf {
    tab_history_dir_in(state_home, session, tab_id).join(TAB_CWD_FILE)
}

/// Shell-independent, append-only encrypted command history path for a tab (`<tab_id>/history`).
pub fn tab_cmdhist_path_in(state_home: &Path, session: &str, tab_id: u64) -> PathBuf {
    tab_history_dir_in(state_home, session, tab_id).join(TAB_CMDHIST_FILE)
}

pub(super) fn chunk_mac_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".mac");
    PathBuf::from(name)
}

/// Resolve the XDG state home (`$XDG_STATE_HOME` if absolute, else `$HOME/.local/state`).
pub fn xdg_state_home() -> io::Result<PathBuf> {
    crate::util::xdg_base_dir("XDG_STATE_HOME", "state")
}

/// Percent-encode a session name into a single safe path component.
pub fn encode_session_segment(session: &str) -> String {
    let mut out = String::with_capacity(session.len());
    for b in session.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_') {
            out.push(*b as char);
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    if out.is_empty() {
        out.push('%');
    }
    out
}

/// Inverse of [`encode_session_segment`], rejecting malformed percent-escapes or empty names.
pub fn decode_session_segment(encoded: &str) -> Option<String> {
    if encoded.is_empty() || encoded == "%" {
        return None;
    }
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    (!decoded.is_empty()).then_some(decoded)
}

/// Session history directory under an explicit XDG state home (pure, testable).
pub fn session_history_dir_in(state_home: &Path, session: &str) -> PathBuf {
    state_home
        .join("fooltty")
        .join("sessions")
        .join(encode_session_segment(session))
}

/// Session history directory under the user's XDG state home.
pub fn session_history_dir(session: &str) -> io::Result<PathBuf> {
    Ok(session_history_dir_in(&xdg_state_home()?, session))
}

/// Per-tab directory containing rotated scrollback chunk files.
pub fn tab_history_dir_in(state_home: &Path, session: &str, tab_id: u64) -> PathBuf {
    session_history_dir_in(state_home, session).join(tab_id.to_string())
}

/// Path of a specific chunk file for a tab.
pub fn tab_history_chunk_path_in(
    state_home: &Path,
    session: &str,
    tab_id: u64,
    chunk_id: u64,
) -> PathBuf {
    tab_history_dir_in(state_home, session, tab_id).join(format!("{chunk_id}.{CHUNK_EXTENSION}"))
}

/// Finalized chunk path encoding its uncompressed byte length for pruning without decryption.
pub fn tab_history_finalized_chunk_path_in(
    state_home: &Path,
    session: &str,
    tab_id: u64,
    chunk_id: u64,
    uncompressed_len: u64,
) -> PathBuf {
    tab_history_dir_in(state_home, session, tab_id)
        .join(format!("{chunk_id}.{uncompressed_len}.{CHUNK_EXTENSION}"))
}

/// First chunk path for a tab under an explicit XDG state home.
pub fn tab_history_path_in(state_home: &Path, session: &str, tab_id: u64) -> PathBuf {
    tab_history_chunk_path_in(state_home, session, tab_id, 1)
}

/// History file path for a specific tab id under the user's XDG state home.
pub fn tab_history_path(session: &str, tab_id: u64) -> io::Result<PathBuf> {
    Ok(tab_history_path_in(&xdg_state_home()?, session, tab_id))
}

fn parse_canonical_id(name: &str) -> Option<u64> {
    let id = name.parse::<u64>().ok()?;
    (id > 0 && id.to_string() == name).then_some(id)
}

/// Parse either `<chunk_id>` (active) or `<chunk_id>.<uncompressed_len>` (finalized).
pub(super) fn parse_chunk_stem(stem: &str) -> Option<(u64, Option<u64>)> {
    if let Some(id) = parse_canonical_id(stem) {
        return Some((id, None));
    }
    let (id_part, size_part) = stem.split_once('.')?;
    let id = parse_canonical_id(id_part)?;
    let size = size_part.parse::<u64>().ok()?;
    (size.to_string() == size_part).then_some((id, Some(size)))
}

/// Parse `<chunk_id>` from a canonical `<chunk_id>.fthy` or `<chunk_id>.<len>.fthy` path.
pub fn parse_chunk_id_from_path(path: &Path) -> Option<u64> {
    if path.extension().and_then(|e| e.to_str()) != Some(CHUNK_EXTENSION) {
        return None;
    }
    let stem = path.file_stem()?.to_str()?;
    parse_chunk_stem(stem).map(|(id, _)| id)
}

pub(super) fn chunk_uncompressed_size_from_path(path: &Path) -> Option<u64> {
    let stem = path.file_stem()?.to_str()?;
    parse_chunk_stem(stem)?.1
}

/// Best-effort inference of `(session, tab_id)` from a standard fooltty path of the form
/// `.../sessions/<encoded-session>/<tab_id>` or `.../sessions/<encoded-session>/<tab_id>/<file>`.
///
/// Only canonicalizes the directory portion (never following a symlink at a file leaf).
pub fn infer_session_and_tab_from_path(path: &Path) -> (Option<String>, Option<u64>) {
    let dir_candidate = if fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
        path
    } else {
        match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        }
    };
    let resolved = fs::canonicalize(dir_candidate).unwrap_or_else(|_| dir_candidate.to_path_buf());
    let tab_id = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(parse_canonical_id);
    let session = resolved
        .parent()
        .filter(|session_dir| {
            session_dir
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                == Some("sessions")
        })
        .and_then(|session_dir| session_dir.file_name())
        .and_then(|n| n.to_str())
        .and_then(decode_session_segment);
    (session, tab_id)
}

fn list_session_tab_ids_checked(state_home: &Path, session: &str) -> io::Result<Vec<u64>> {
    let dir = session_history_dir_in(state_home, session);
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut ids = BTreeSet::new();
    for entry in entries {
        let path = entry?.path();
        if !path.is_dir() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && let Some(id) = parse_canonical_id(name)
        {
            ids.insert(id);
        }
    }
    Ok(ids.into_iter().collect())
}

/// List all canonical numeric tab ids that have a history directory in this session.
pub fn list_session_tab_ids_in(state_home: &Path, session: &str) -> Vec<u64> {
    list_session_tab_ids_checked(state_home, session).unwrap_or_default()
}

/// List canonical `.fthy` scrollback chunk files inside a tab directory in ascending chunk-id order.
pub fn list_chunks_in_dir(dir: &Path) -> io::Result<Vec<(u64, PathBuf)>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut chunks = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if let Some(id) = parse_chunk_id_from_path(&path) {
            chunks.push((id, path));
        }
    }
    chunks.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    chunks.dedup_by_key(|(id, _)| *id);
    Ok(chunks)
}

pub(super) fn list_chunks_checked(
    state_home: &Path,
    session: &str,
    tab_id: u64,
) -> io::Result<Vec<(u64, PathBuf)>> {
    list_chunks_in_dir(&tab_history_dir_in(state_home, session, tab_id))
}

/// List canonical chunk files for a tab in ascending chunk-id order.
pub fn list_chunks_in(state_home: &Path, session: &str, tab_id: u64) -> Vec<(u64, PathBuf)> {
    list_chunks_checked(state_home, session, tab_id).unwrap_or_default()
}

/// Maximum chunk id used for a tab, or 0 if none exist.
pub fn max_chunk_id_in(state_home: &Path, session: &str, tab_id: u64) -> u64 {
    list_chunks_in(state_home, session, tab_id)
        .last()
        .map_or(0, |(id, _)| *id)
}

/// Next unused natural tab id, or `None` if the id space is exhausted.
pub fn next_tab_id_in(state_home: &Path, session: &str) -> Option<u64> {
    match list_session_tab_ids_in(state_home, session).last().copied() {
        Some(max) => max.checked_add(1),
        None => Some(1),
    }
}

/// Next unused chunk id for a tab, or `None` if the id space is exhausted or history cannot be listed.
pub fn next_chunk_id_in(state_home: &Path, session: &str, tab_id: u64) -> Option<u64> {
    let chunks = list_chunks_checked(state_home, session, tab_id).ok()?;
    let max = chunks.last().map_or(0, |(id, _)| *id);
    if max == 0 {
        Some(1)
    } else {
        max.checked_add(1)
    }
}

/// Next unused natural tab id in the current user's XDG state home.
pub fn next_tab_id(session: &str) -> io::Result<Option<u64>> {
    let state_home = xdg_state_home()?;
    Ok(next_tab_id_in(&state_home, session))
}
