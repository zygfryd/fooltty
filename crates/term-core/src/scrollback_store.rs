//! Named-session scrollback persistence: XDG state paths, per-tab key derivation,
//! zstd compression, AES-128-GCM encryption, and 10 MB-uncompressed chunk rotation.
//!
//! On-disk layout (when `--session <name>` is used):
//! `<XDG_STATE_HOME>/fooltty/sessions/<encoded-session>/<tab_id>/<chunk_id>.fthy`
//!
//! Each chunk is an opaque binary envelope: format version, magic, random 96-bit nonce,
//! and AES-128-GCM ciphertext (with authentication tag) of the zstd-compressed raw terminal
//! output bytes logged in that chunk. Chunk rotation is based on the uncompressed byte size.
//! The per-tab key is derived with HKDF-SHA256 from the in-memory master key, session name,
//! and the tab's numeric id; the AAD binds version, magic, session, tab, and chunk id.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::master_key::MasterKey;

pub const SCROLLBACK_FILE_MAGIC: &[u8; 8] = b"FTTYHIST";
pub const SCROLLBACK_FILE_VERSION: u8 = 1;
pub const TAB_KEY_LEN: usize = 16;
/// Rotate to a new chunk once the uncompressed log payload reaches 10 MB.
pub const SCROLLBACK_CHUNK_MAX_BYTES: usize = 10 * 1024 * 1024;
/// Restore at most 10 MB of uncompressed scrollback history per tab on startup.
pub const SCROLLBACK_RESTORE_MAX_BYTES: usize = 10 * 1024 * 1024;
const AES_GCM_NONCE_LEN: usize = 12;
const AES_GCM_TAG_LEN: usize = 16;
const ZSTD_LEVEL: i32 = 3;
const CHUNK_EXTENSION: &str = "fthy";
const HEADER_PREFIX_LEN: usize = 1 + SCROLLBACK_FILE_MAGIC.len();
const MAX_ENVELOPE_BYTES: usize = SCROLLBACK_CHUNK_MAX_BYTES + 1024 * 1024;

/// Deterministically derive the 128-bit per-tab AES key from master key, session, and tab id.
#[must_use]
pub fn derive_tab_key(
    master: &MasterKey,
    session: &str,
    tab_id: u64,
) -> Zeroizing<[u8; TAB_KEY_LEN]> {
    let hkdf = Hkdf::<Sha256>::new(Some(session.as_bytes()), master.as_bytes());
    let mut key = Zeroizing::new([0u8; TAB_KEY_LEN]);
    let mut info = Vec::with_capacity(32);
    info.extend_from_slice(b"fooltty-scrollback-v1");
    info.extend_from_slice(&tab_id.to_le_bytes());
    hkdf.expand(&info, &mut key[..])
        .expect("HKDF expand output length is valid");
    key
}

/// Resolve the XDG state home (`$XDG_STATE_HOME` if absolute, else `$HOME/.local/state`).
pub fn xdg_state_home() -> io::Result<PathBuf> {
    if let Some(value) = std::env::var_os("XDG_STATE_HOME") {
        let path = PathBuf::from(value);
        if !path.as_os_str().is_empty() && path.is_absolute() {
            return Ok(path);
        }
    }
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set/absolute"))?;
    Ok(home.join(".local").join("state"))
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

/// First chunk path for a tab under an explicit XDG state home (compatibility helper).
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

/// List all canonical numeric tab ids that have a history directory in this session.
pub fn list_session_tab_ids_in(state_home: &Path, session: &str) -> Vec<u64> {
    let dir = session_history_dir_in(state_home, session);
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut ids = BTreeSet::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && let Some(id) = parse_canonical_id(name)
        {
            ids.insert(id);
        }
    }
    ids.into_iter().collect()
}

/// List canonical chunk files for a tab in ascending chunk-id order.
pub fn list_chunks_in(state_home: &Path, session: &str, tab_id: u64) -> Vec<(u64, PathBuf)> {
    let dir = tab_history_dir_in(state_home, session, tab_id);
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut chunks = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some(CHUNK_EXTENSION) {
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            && let Some(id) = parse_canonical_id(stem)
        {
            chunks.push((id, path));
        }
    }
    chunks.sort_unstable_by_key(|(id, _)| *id);
    chunks.dedup_by_key(|(id, _)| *id);
    chunks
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

/// Next unused chunk id for a tab, or `None` if the id space is exhausted.
pub fn next_chunk_id_in(state_home: &Path, session: &str, tab_id: u64) -> Option<u64> {
    let max = max_chunk_id_in(state_home, session, tab_id);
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

/// Return the split point of a full active chunk, preferring a newline boundary near the end.
/// Returns `None` while the buffer is below the rotation threshold.
pub fn rotation_split_point(buf: &[u8], max_bytes: usize) -> Option<usize> {
    let max_bytes = max_bytes.max(1);
    if buf.len() < max_bytes {
        return None;
    }
    let limit = max_bytes.min(buf.len());
    Some(
        buf[..limit]
            .iter()
            .rposition(|&b| b == b'\n')
            .map(|rel| rel + 1)
            .filter(|&boundary| boundary >= max_bytes / 2)
            .unwrap_or(limit),
    )
}

/// Build authenticated additional data binding a chunk to its version, session, tab, and id.
pub fn chunk_aad(session: &str, tab_id: u64, chunk_id: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(HEADER_PREFIX_LEN + 8 + session.len() + 16);
    aad.push(SCROLLBACK_FILE_VERSION);
    aad.extend_from_slice(SCROLLBACK_FILE_MAGIC);
    aad.extend_from_slice(&(session.len() as u64).to_le_bytes());
    aad.extend_from_slice(session.as_bytes());
    aad.extend_from_slice(&tab_id.to_le_bytes());
    aad.extend_from_slice(&chunk_id.to_le_bytes());
    aad
}

/// Zstd-compress and AES-128-GCM encrypt `plaintext` into the chunk file envelope.
pub fn compress_and_encrypt(
    key: &[u8; TAB_KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> io::Result<Vec<u8>> {
    let compressed = Zeroizing::new(zstd::stream::encode_all(plaintext, ZSTD_LEVEL)?);
    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    getrandom::getrandom(&mut nonce)
        .map_err(|e| io::Error::other(format!("OS CSPRNG unavailable: {e}")))?;

    let cipher = Aes128Gcm::new_from_slice(key)
        .map_err(|e| io::Error::other(format!("invalid AES-128 key: {e}")))?;
    let mut header = [0u8; HEADER_PREFIX_LEN];
    header[0] = SCROLLBACK_FILE_VERSION;
    header[1..1 + SCROLLBACK_FILE_MAGIC.len()].copy_from_slice(SCROLLBACK_FILE_MAGIC);
    let mut payload_aad = Vec::with_capacity(aad.len());
    payload_aad.extend_from_slice(aad);
    // Header bytes are also part of the AAD even if a caller supplied a shorter context.
    if !payload_aad.starts_with(&header) {
        let mut full = Vec::with_capacity(header.len() + payload_aad.len());
        full.extend_from_slice(&header);
        full.extend_from_slice(&payload_aad);
        payload_aad = full;
    }
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload { msg: compressed.as_slice(), aad: &payload_aad },
        )
        .map_err(|e| io::Error::other(format!("scrollback encryption failed: {e}")))?;

    let mut out = Vec::with_capacity(HEADER_PREFIX_LEN + AES_GCM_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Validate, AES-128-GCM decrypt, and zstd-decompress a chunk file envelope.
pub fn decrypt_and_decompress(
    key: &[u8; TAB_KEY_LEN],
    aad: &[u8],
    envelope: &[u8],
) -> io::Result<Zeroizing<Vec<u8>>> {
    let min_len = HEADER_PREFIX_LEN + AES_GCM_NONCE_LEN + AES_GCM_TAG_LEN;
    if envelope.len() < min_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated scrollback file"));
    }
    let header = &envelope[..HEADER_PREFIX_LEN];
    if header[0] != SCROLLBACK_FILE_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported scrollback file version {}", header[0]),
        ));
    }
    if &header[1..1 + SCROLLBACK_FILE_MAGIC.len()] != SCROLLBACK_FILE_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad scrollback file magic"));
    }
    let mut payload_aad = Vec::with_capacity(aad.len());
    payload_aad.extend_from_slice(aad);
    if !payload_aad.starts_with(header) {
        let mut full = Vec::with_capacity(header.len() + payload_aad.len());
        full.extend_from_slice(header);
        full.extend_from_slice(&payload_aad);
        payload_aad = full;
    }
    let nonce = &envelope[HEADER_PREFIX_LEN..HEADER_PREFIX_LEN + AES_GCM_NONCE_LEN];
    let ciphertext = &envelope[HEADER_PREFIX_LEN + AES_GCM_NONCE_LEN..];
    let cipher = Aes128Gcm::new_from_slice(key)
        .map_err(|e| io::Error::other(format!("invalid AES-128 key: {e}")))?;
    let compressed = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload { msg: ciphertext, aad: &payload_aad },
            )
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "scrollback decryption failed")
            })?,
    );
    let decoder = zstd::stream::Decoder::new(compressed.as_slice())?;
    let mut out = Zeroizing::new(Vec::new());
    let limit = (SCROLLBACK_CHUNK_MAX_BYTES as u64).saturating_add(1);
    decoder.take(limit).read_to_end(&mut out)?;
    if out.len() > SCROLLBACK_CHUNK_MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "scrollback chunk exceeds uncompressed size limit",
        ));
    }
    Ok(out)
}

fn create_private_dir_all(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut cur = path;
    loop {
        match fs::symlink_metadata(cur) {
            Ok(meta) => {
                if !meta.is_dir() || meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "non-directory in scrollback state path",
                    ));
                }
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                missing.push(cur.to_path_buf());
                match cur.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => cur = parent,
                    _ => break,
                }
            }
            Err(err) => return Err(err),
        }
    }
    for dir in missing.into_iter().rev() {
        match fs::create_dir(&dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn write_private_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid history path"));
    };
    create_private_dir_all(parent)?;
    let tmp_path = loop {
        let mut rand = [0u8; 8];
        getrandom::getrandom(&mut rand)
            .map_err(|e| io::Error::other(format!("OS CSPRNG unavailable: {e}")))?;
        let mut tmp_name = OsString::from(".tmp-");
        for b in rand {
            let _ = write!(&mut tmp_name, "{b:02x}");
        }
        let candidate = parent.join(tmp_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&candidate)
        {
            Ok(mut file) => {
                fs::set_permissions(&candidate, fs::Permissions::from_mode(0o600))?;
                let res = (|| -> io::Result<()> {
                    file.write_all(data)?;
                    file.flush()?;
                    file.sync_all()?;
                    Ok(())
                })();
                if let Err(err) = res {
                    let _ = fs::remove_file(&candidate);
                    return Err(err);
                }
                drop(file);
                break candidate;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    };
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    let _ = fs::File::open(parent).and_then(|dir| dir.sync_all());
    Ok(())
}

/// Save a single uncompressed chunk payload, compressing and encrypting it atomically.
pub fn save_chunk_file(
    path: &Path,
    key: &[u8; TAB_KEY_LEN],
    session: &str,
    tab_id: u64,
    chunk_id: u64,
    plaintext: &[u8],
) -> io::Result<()> {
    let aad = chunk_aad(session, tab_id, chunk_id);
    let envelope = compress_and_encrypt(key, &aad, plaintext)?;
    write_private_atomic(path, &envelope)
}

/// Load and decrypt a single chunk file to its uncompressed bytes.
pub fn load_chunk_file(
    path: &Path,
    key: &[u8; TAB_KEY_LEN],
    session: &str,
    tab_id: u64,
    chunk_id: u64,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let file = fs::File::open(path)?;
    let meta = file.metadata()?;
    if meta.len() > MAX_ENVELOPE_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "scrollback file exceeds size limit",
        ));
    }
    let mut envelope = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_ENVELOPE_BYTES as u64 + 1).read_to_end(&mut envelope)?;
    if envelope.len() > MAX_ENVELOPE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "scrollback file exceeds size limit",
        ));
    }
    let aad = chunk_aad(session, tab_id, chunk_id);
    decrypt_and_decompress(key, &aad, &envelope)
}

/// Verify that `master` can decrypt the newest non-empty chunk of every restored tab.
pub fn verify_session_key(
    state_home: &Path,
    session: &str,
    master: &MasterKey,
) -> Result<(), String> {
    for tab_id in list_session_tab_ids_in(state_home, session) {
        let key = derive_tab_key(master, session, tab_id);
        let chunks = list_chunks_in(state_home, session, tab_id);
        if chunks.is_empty() {
            continue;
        }
        let mut any_decrypted = false;
        for (chunk_id, path) in chunks.into_iter().rev() {
            if load_chunk_file(&path, &key, session, tab_id, chunk_id).is_ok() {
                any_decrypted = true;
                break;
            }
        }
        if !any_decrypted {
            return Err(format!(
                "incorrect password or unreadable scrollback history for tab {tab_id}"
            ));
        }
    }
    Ok(())
}

/// Remove chunks older than the newest chunks needed for the restore byte budget.
pub fn prune_old_chunks(state_home: &Path, session: &str, tab_id: u64, master: &MasterKey) {
    let key = derive_tab_key(master, session, tab_id);
    prune_old_chunks_with_key(
        state_home,
        session,
        tab_id,
        &key,
        SCROLLBACK_RESTORE_MAX_BYTES,
    );
}

/// Same as [`prune_old_chunks`] using an already-derived per-tab key.
pub fn prune_old_chunks_with_key(
    state_home: &Path,
    session: &str,
    tab_id: u64,
    key: &[u8; TAB_KEY_LEN],
    max_bytes: usize,
) {
    let chunks = list_chunks_in(state_home, session, tab_id);
    let mut total = 0usize;
    let mut keep_from = chunks.len();
    for (idx, (chunk_id, path)) in chunks.iter().enumerate().rev() {
        let Ok(bytes) = load_chunk_file(path, key, session, tab_id, *chunk_id) else {
            // Keep all older chunks too: never delete history based on a corrupt newer chunk.
            keep_from = 0;
            break;
        };
        let len = bytes.len();
        if len == 0 {
            keep_from = idx;
            continue;
        }
        let remaining = max_bytes.saturating_sub(total);
        total += len.min(remaining);
        keep_from = idx;
        if total >= max_bytes {
            break;
        }
    }
    for (_, path) in &chunks[..keep_from] {
        let _ = fs::remove_file(path);
    }
}

/// Remove all persisted history for a closed tab.
pub fn remove_tab_history_in(state_home: &Path, session: &str, tab_id: u64) {
    let dir = tab_history_dir_in(state_home, session, tab_id);
    let _ = fs::remove_dir_all(dir);
}

/// Result of restoring chunks for one tab with a per-tab uncompressed byte budget.
#[derive(Debug, Default)]
pub struct LoadedHistory {
    pub bytes: Zeroizing<Vec<u8>>,
    pub loaded_bytes: usize,
    pub loaded_chunk_ids: Vec<u64>,
    pub max_chunk_id: u64,
    pub failed_chunk_ids: Vec<u64>,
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
    let key = derive_tab_key(master, session, tab_id);
    let chunks = list_chunks_in(state_home, session, tab_id);
    let max_chunk_id = chunks.last().map_or(0, |(id, _)| *id);
    let mut selected: Vec<(u64, Zeroizing<Vec<u8>>)> = Vec::new();
    let mut failed_chunk_ids = Vec::new();
    let mut total = 0usize;

    for (id, path) in chunks.into_iter().rev() {
        let bytes = match load_chunk_file(&path, &key, session, tab_id, id) {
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
    let mut bytes = Zeroizing::new(Vec::with_capacity(total));
    for (_, chunk) in selected {
        bytes.extend_from_slice(&chunk);
    }
    LoadedHistory {
        bytes,
        loaded_bytes: total,
        loaded_chunk_ids,
        max_chunk_id,
        failed_chunk_ids,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_aad(session: &str, tab: u64, chunk: u64) -> Vec<u8> {
        chunk_aad(session, tab, chunk)
    }

    #[test]
    fn xdg_paths_encode_session_safely_and_use_tab_id() {
        let base = Path::new("/tmp/xdg-state");
        let dir = session_history_dir_in(base, "work-1");
        assert_eq!(dir, base.join("fooltty/sessions/work-1"));
        assert_eq!(
            tab_history_chunk_path_in(base, "work-1", 7, 3),
            base.join("fooltty/sessions/work-1/7/3.fthy")
        );
        assert_eq!(
            session_history_dir_in(base, "../escape/name"),
            base.join("fooltty/sessions/%2E%2E%2Fescape%2Fname")
        );
    }

    #[test]
    fn tab_key_derivation_is_deterministic_and_session_tab_specific() {
        let master = MasterKey::from_bytes([0x11; 32]);
        let k1 = derive_tab_key(&master, "work", 1);
        let k1_again = derive_tab_key(&master, "work", 1);
        let k2 = derive_tab_key(&master, "work", 2);
        let k3 = derive_tab_key(&master, "other", 1);
        assert_eq!(k1.as_ref(), k1_again.as_ref());
        assert_ne!(k1.as_ref(), k2.as_ref());
        assert_ne!(k1.as_ref(), k3.as_ref());
        assert_eq!(k1.len(), 16);
    }

    #[test]
    fn zstd_and_aes_roundtrip_and_reject_wrong_key_or_aad_or_tamper() {
        let key = [0x42u8; 16];
        let aad = test_aad("work", 1, 1);
        let plaintext = b"hello scrollback \x1b[31mworld\x1b[0m ".repeat(64);
        let envelope = compress_and_encrypt(&key, &aad, &plaintext).unwrap();
        assert_eq!(envelope[0], SCROLLBACK_FILE_VERSION);
        assert_eq!(&envelope[1..1 + SCROLLBACK_FILE_MAGIC.len()], SCROLLBACK_FILE_MAGIC);
        assert!(!envelope.windows(8).any(|w| w == b"hello sc"));
        assert_eq!(&*decrypt_and_decompress(&key, &aad, &envelope).unwrap(), &plaintext);

        let wrong = [0x43u8; 16];
        assert!(decrypt_and_decompress(&wrong, &aad, &envelope).is_err());
        let wrong_aad = test_aad("work", 1, 2);
        assert!(decrypt_and_decompress(&key, &wrong_aad, &envelope).is_err());

        let mut tampered = envelope;
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(decrypt_and_decompress(&key, &aad, &tampered).is_err());
    }

    #[test]
    fn rotation_split_point_respects_limit_and_newlines() {
        let bytes: Vec<u8> = (0..50u8).map(|b| b'A' + (b % 26)).collect();
        let mut rest = bytes.as_slice();
        let mut chunks = Vec::new();
        while let Some(split) = rotation_split_point(rest, 12) {
            chunks.push(&rest[..split]);
            rest = &rest[split..];
        }
        assert!(!chunks.is_empty());
        assert!(chunks.iter().all(|c| !c.is_empty() && c.len() <= 12));
        assert!(rest.len() <= 12);
        let mut combined = Vec::new();
        for c in chunks {
            combined.extend_from_slice(c);
        }
        combined.extend_from_slice(rest);
        assert_eq!(combined, bytes);

        let data = b"aaaa\nbbbb\ncccc\ndddd\n";
        let split = rotation_split_point(data, 12).unwrap();
        assert!(split <= 12);
        assert_eq!(data[split - 1], b'\n');
    }

    #[test]
    fn restore_limit_loads_newest_chunks_up_to_budget_in_order() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-scrollback-restore-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let master = MasterKey::from_bytes([0x24; 32]);
        let key = derive_tab_key(&master, "work", 1);
        let session = "work";
        let tab_id = 1;
        let dir = tab_history_dir_in(&base, session, tab_id);
        fs::create_dir_all(&dir).unwrap();
        save_chunk_file(&dir.join("1.fthy"), &key, session, tab_id, 1, b"aaaaaa").unwrap();
        save_chunk_file(&dir.join("2.fthy"), &key, session, tab_id, 2, b"bbbbbb").unwrap();
        save_chunk_file(&dir.join("3.fthy"), &key, session, tab_id, 3, b"cccccc").unwrap();
        let loaded =
            load_tab_history_within_limit(&base, session, tab_id, &master, 9);
        assert_eq!(loaded.loaded_chunk_ids, vec![2, 3]);
        assert_eq!(loaded.loaded_bytes, 9);
        assert_eq!(&**loaded.bytes, b"bbbcccccc");
        assert_eq!(loaded.max_chunk_id, 3);

        let loaded =
            load_tab_history_within_limit(&base, session, tab_id, &master, 12);
        assert_eq!(loaded.loaded_chunk_ids, vec![2, 3]);
        assert_eq!(loaded.loaded_bytes, 12);
        assert_eq!(&**loaded.bytes, b"bbbbbbcccccc");

        // Small newest chunk plus a full older chunk should tail-truncate the older chunk.
        let loaded =
            load_tab_history_within_limit(&base, session, tab_id, &master, 8);
        assert_eq!(loaded.loaded_chunk_ids, vec![2, 3]);
        assert_eq!(loaded.loaded_bytes, 8);
        assert_eq!(&**loaded.bytes, b"bbcccccc");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn verify_password_and_prune_old_chunks() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-scrollback-verify-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let master = MasterKey::from_bytes([0x24; 32]);
        let wrong = MasterKey::from_bytes([0x25; 32]);
        let session = "work";
        let tab_id = 2;
        let key = derive_tab_key(&master, session, tab_id);
        let dir = tab_history_dir_in(&base, session, tab_id);
        fs::create_dir_all(&dir).unwrap();
        save_chunk_file(&dir.join("1.fthy"), &key, session, tab_id, 1, b"chunk1").unwrap();
        assert!(verify_session_key(&base, session, &master).is_ok());
        assert!(verify_session_key(&base, session, &wrong).is_err());

        // A chunk bound to a different chunk id cannot be swapped in.
        assert!(
            load_chunk_file(&dir.join("1.fthy"), &key, session, tab_id, 2).is_err()
        );

        save_chunk_file(&dir.join("2.fthy"), &key, session, tab_id, 2, b"bbbbbb").unwrap();
        save_chunk_file(&dir.join("3.fthy"), &key, session, tab_id, 3, b"cccccc").unwrap();
        prune_old_chunks_with_key(&base, session, tab_id, &key, 9);
        let remaining: Vec<u64> = list_chunks_in(&base, session, tab_id)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(remaining, vec![2, 3]);

        // Corrupt newest chunk must not lock out a password that decrypts an older valid chunk,
        // and pruning must not delete older valid history when a newer chunk is unreadable.
        fs::write(dir.join("4.fthy"), b"corrupt").unwrap();
        assert!(verify_session_key(&base, session, &master).is_ok());
        prune_old_chunks_with_key(&base, session, tab_id, &key, 0);
        assert!(dir.join("2.fthy").exists());
        assert!(dir.join("3.fthy").exists());
        assert!(dir.join("4.fthy").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn next_tab_id_and_chunk_ids_ignore_noncanonical_names() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-scrollback-next-id-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        assert_eq!(next_tab_id_in(&base, "work"), Some(1));
        let dir = tab_history_dir_in(&base, "work", 4);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("2.fthy"), b"x").unwrap();
        fs::write(dir.join("02.fthy"), b"x").unwrap();
        fs::write(dir.join("+03.fthy"), b"x").unwrap();
        fs::write(dir.join("0.fthy"), b"x").unwrap();
        fs::write(dir.join("ignore.txt"), b"x").unwrap();
        fs::create_dir_all(session_history_dir_in(&base, "work").join("01")).unwrap();
        assert_eq!(next_tab_id_in(&base, "work"), Some(5));
        assert_eq!(max_chunk_id_in(&base, "work", 4), 2);
        assert_eq!(next_chunk_id_in(&base, "work", 4), Some(3));
        assert_eq!(list_session_tab_ids_in(&base, "work"), vec![4]);
        let _ = fs::remove_dir_all(&base);
    }
}
