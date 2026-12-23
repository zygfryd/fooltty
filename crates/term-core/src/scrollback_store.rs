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
//! uncompressed input. MAC sidecars authenticate the prefix they cover, but do not prevent an
//! attacker with write access to the state directory from rolling back to an older valid MAC.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use aes::Aes128;
use aes_gcm::aead::{Aead, KeyInit as GcmKeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce as GcmNonce};
use ctr::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::master_key::MasterKey;

pub const SCROLLBACK_FILE_MAGIC: &[u8; 8] = b"FTTYHIST";
pub const SCROLLBACK_FILE_VERSION: u8 = 2;
pub const TAB_KEY_LEN: usize = 16;
pub const SCROLLBACK_CHUNK_MAX_BYTES: usize = 10 * 1024 * 1024;
pub const SCROLLBACK_RESTORE_MAX_BYTES: usize = 10 * 1024 * 1024;
const CHUNK_IV_LEN: usize = 16;
const CHUNK_HEADER_LEN: usize = 1 + SCROLLBACK_FILE_MAGIC.len() + CHUNK_IV_LEN;
const CHUNK_EXTENSION: &str = "fthy";
const MAX_ENVELOPE_BYTES: usize = SCROLLBACK_CHUNK_MAX_BYTES * 2;
const VERIFIER_FILE: &str = ".verifier";
const SESSION_LOCK_FILE: &str = ".lock";
const VERIFIER_VERSION: u8 = 1;
const VERIFIER_MAGIC: &[u8; 8] = b"FTTYVERF";
const MAC_MAGIC: &[u8; 8] = b"FTTYMAC2";
const MAC_VERSION: u8 = 1;
const MAC_FILE_LEN: usize = 1 + MAC_MAGIC.len() + 8 + 32;
const LEGACY_V1_KEY_INFO: &[u8] = b"fooltty-scrollback-v1";

/// Deterministically derive the 128-bit per-tab AES-CTR key from master key, session, tab id.
#[must_use]
pub fn derive_tab_key(
    master: &MasterKey,
    session: &str,
    tab_id: u64,
) -> Zeroizing<[u8; TAB_KEY_LEN]> {
    derive_tab_key_info(master, session, tab_id, b"fooltty-scrollback-enc-v2")
}

pub(crate) fn derive_tab_mac_key_for_worker(
    master: &MasterKey,
    session: &str,
    tab_id: u64,
) -> Zeroizing<[u8; 32]> {
    derive_tab_mac_key(master, session, tab_id)
}

fn derive_tab_mac_key(master: &MasterKey, session: &str, tab_id: u64) -> Zeroizing<[u8; 32]> {
    let hkdf = Hkdf::<Sha256>::new(Some(session.as_bytes()), master.as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    let mut info = Vec::with_capacity(40);
    info.extend_from_slice(b"fooltty-scrollback-mac-v2");
    info.extend_from_slice(&tab_id.to_le_bytes());
    hkdf.expand(&info, &mut key[..])
        .expect("HKDF expand output length is valid");
    key
}

fn derive_tab_key_info(
    master: &MasterKey,
    session: &str,
    tab_id: u64,
    domain: &[u8],
) -> Zeroizing<[u8; TAB_KEY_LEN]> {
    let hkdf = Hkdf::<Sha256>::new(Some(session.as_bytes()), master.as_bytes());
    let mut key = Zeroizing::new([0u8; TAB_KEY_LEN]);
    let mut info = Vec::with_capacity(domain.len() + 8);
    info.extend_from_slice(domain);
    info.extend_from_slice(&tab_id.to_le_bytes());
    hkdf.expand(&info, &mut key[..])
        .expect("HKDF expand output length is valid");
    key
}

fn derive_legacy_v1_key(master: &MasterKey, session: &str, tab_id: u64) -> Zeroizing<[u8; 16]> {
    derive_tab_key_info(master, session, tab_id, LEGACY_V1_KEY_INFO)
}

fn derive_verifier_key(master: &MasterKey, session: &str) -> Zeroizing<[u8; 32]> {
    let hkdf = Hkdf::<Sha256>::new(Some(session.as_bytes()), master.as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"fooltty-session-verifier-key-v2", &mut key[..])
        .expect("HKDF expand output length is valid");
    key
}

fn verifier_path_in(state_home: &Path, session: &str) -> PathBuf {
    session_history_dir_in(state_home, session).join(VERIFIER_FILE)
}

fn verifier_mac(master: &MasterKey, session: &str) -> Zeroizing<[u8; 32]> {
    let key = derive_verifier_key(master, session);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key[..])
        .expect("HMAC accepts any key length");
    mac.update(b"fooltty-session-verifier-v2\0");
    mac.update(session.as_bytes());
    let tag = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&tag);
    out
}

fn read_bounded_file(path: &Path, max_len: usize) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if meta.len() > max_len as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    file.take(max_len as u64 + 1).read_to_end(&mut data)?;
    if data.len() > max_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
    }
    Ok(data)
}

fn verifier_format_valid(data: &[u8]) -> bool {
    data.len() == 1 + VERIFIER_MAGIC.len() + 32
        && data[0] == VERIFIER_VERSION
        && &data[1..1 + VERIFIER_MAGIC.len()] == VERIFIER_MAGIC
}

fn verify_verifier_contents(master: &MasterKey, session: &str, data: &[u8]) -> Result<(), String> {
    if !verifier_format_valid(data) {
        return Err("corrupted session verifier".into());
    }
    let key = derive_verifier_key(master, session);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key[..])
        .map_err(|_| "invalid verifier key".to_string())?;
    mac.update(b"fooltty-session-verifier-v2\0");
    mac.update(session.as_bytes());
    mac.verify_slice(&data[1 + VERIFIER_MAGIC.len()..])
        .map_err(|_| "incorrect password or corrupted session verifier".to_string())
}

fn verifier_payload(master: &MasterKey, session: &str) -> Zeroizing<Vec<u8>> {
    let expected = verifier_mac(master, session);
    let mut payload = Zeroizing::new(Vec::with_capacity(1 + VERIFIER_MAGIC.len() + 32));
    payload.push(VERIFIER_VERSION);
    payload.extend_from_slice(VERIFIER_MAGIC);
    payload.extend_from_slice(&expected[..]);
    payload
}

fn replace_verifier_file(path: &Path, master: &MasterKey, session: &str) -> io::Result<()> {
    write_private_atomic(path, &verifier_payload(master, session))
}

fn create_verifier_file(path: &Path, master: &MasterKey, session: &str) -> io::Result<()> {
    let payload = verifier_payload(master, session);
    if write_private_atomic_create_new(path, &payload)? {
        return Ok(());
    }
    let data = read_bounded_file(path, 1 + VERIFIER_MAGIC.len() + 32)?;
    verify_verifier_contents(master, session, &data)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))
}

/// Return true if any existing chunk in the session decrypts and decompresses with `master`.
/// Returns false when the session has no chunks yet. A `true` result proves the key is right.
fn existing_chunks_match_key(
    state_home: &Path,
    session: &str,
    master: &MasterKey,
) -> Result<bool, String> {
    let tab_ids = list_session_tab_ids_in(state_home, session);
    let mut any_chunks = false;
    for tab_id in tab_ids {
        let chunks = list_chunks_checked(state_home, session, tab_id)
            .map_err(|err| format!("failed to read scrollback history for tab {tab_id}: {err}"))?;
        if chunks.is_empty() {
            continue;
        }
        any_chunks = true;
        for (chunk_id, path) in chunks {
            if load_chunk_plaintext(&path, master, session, tab_id, chunk_id).is_ok() {
                return Ok(true);
            }
        }
    }
    if any_chunks {
        Err("incorrect password or unreadable scrollback history".into())
    } else {
        Ok(false)
    }
}

/// True when this named session has no verifier and no existing chunks (new session setup).
/// A present but malformed verifier is NOT a new session; it fails closed during unlock.
pub fn session_requires_new_password_confirmation(state_home: &Path, session: &str) -> bool {
    fs::symlink_metadata(verifier_path_in(state_home, session)).is_err()
        && list_session_tab_ids_in(state_home, session).is_empty()
}

fn recover_malformed_verifier(
    path: &Path,
    state_home: &Path,
    session: &str,
    master: &MasterKey,
) -> Result<(), String> {
    // Only repair a corrupt verifier when an existing chunk actually proves the entered key.
    if !existing_chunks_match_key(state_home, session, master)? {
        return Err("corrupted session verifier".into());
    }
    eprintln!(
        "fooltty: warning: corrupted session verifier; verified against scrollback history"
    );
    if let Err(err) = replace_verifier_file(path, master, session) {
        eprintln!("fooltty: warning: could not repair session verifier: {err}");
    }
    Ok(())
}

/// Create the session password verifier on first unlock, or verify it on later unlocks.
pub fn ensure_or_verify_session_verifier(
    state_home: &Path,
    session: &str,
    master: &MasterKey,
) -> Result<(), String> {
    let path = verifier_path_in(state_home, session);
    match read_bounded_file(&path, 1 + VERIFIER_MAGIC.len() + 32) {
        // A well-formed verifier with a wrong MAC is rejected as a wrong password rather than
        // falling back to expensive chunk probing; only structurally malformed files use fallback.
        Ok(data) if verifier_format_valid(&data) => verify_verifier_contents(master, session, &data),
        Ok(_) => recover_malformed_verifier(&path, state_home, session, master),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // Never bind a fresh verifier to a mistyped password when history already exists.
            existing_chunks_match_key(state_home, session, master)?;
            // Best-effort creation: a read-only state dir must not block an otherwise valid unlock.
            if let Err(err) = create_verifier_file(&path, master, session) {
                eprintln!("fooltty: warning: could not create session verifier: {err}");
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::InvalidData => {
            recover_malformed_verifier(&path, state_home, session, master)
        }
        Err(err) => Err(format!("failed to read session verifier: {err}")),
    }
}

/// Acquire an exclusive non-blocking flock for a named session; held for process lifetime.
pub fn acquire_session_lock(state_home: &Path, session: &str) -> io::Result<std::fs::File> {
    let dir = session_history_dir_in(state_home, session);
    create_private_dir_all(&dir)?;
    let path = dir.join(SESSION_LOCK_FILE);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == io::ErrorKind::WouldBlock
            || err.raw_os_error() == Some(libc::EWOULDBLOCK)
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "session is already open in another fooltty instance",
            ));
        }
        return Err(err);
    }
    Ok(file)
}

/// Clear `FD_CLOEXEC` and hand the session lock FD off across `execve`.
pub fn release_session_lock_for_exec(
    lock: &mut Option<std::fs::File>,
) -> io::Result<Option<RawFd>> {
    let Some(file) = lock.as_ref() else {
        return Ok(None);
    };
    crate::pty::set_cloexec(file.as_raw_fd(), false)?;
    Ok(lock.take().map(IntoRawFd::into_raw_fd))
}

/// Take ownership of a session lock FD inherited across `execve` and restore `FD_CLOEXEC`.
///
/// # Safety
/// `raw_fd` must be a valid, open file descriptor inherited from this process's live restart.
pub unsafe fn adopt_inherited_session_lock(raw_fd: RawFd) -> io::Result<std::fs::File> {
    let file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
    crate::pty::set_cloexec(file.as_raw_fd(), true)?;
    Ok(file)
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

/// Parse either `<chunk_id>` (active/legacy) or `<chunk_id>.<uncompressed_len>`.
fn parse_chunk_stem(stem: &str) -> Option<(u64, Option<u64>)> {
    if let Some(id) = parse_canonical_id(stem) {
        return Some((id, None));
    }
    let (id_part, size_part) = stem.split_once('.')?;
    let id = parse_canonical_id(id_part)?;
    let size = size_part.parse::<u64>().ok()?;
    (size.to_string() == size_part).then_some((id, Some(size)))
}

fn chunk_uncompressed_size_from_path(path: &Path) -> Option<u64> {
    let stem = path.file_stem()?.to_str()?;
    parse_chunk_stem(stem)?.1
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

fn list_chunks_checked(
    state_home: &Path,
    session: &str,
    tab_id: u64,
) -> io::Result<Vec<(u64, PathBuf)>> {
    let dir = tab_history_dir_in(state_home, session, tab_id);
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut chunks = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some(CHUNK_EXTENSION) {
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            && let Some((id, _)) = parse_chunk_stem(stem)
        {
            chunks.push((id, path));
        }
    }
    chunks.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    chunks.dedup_by_key(|(id, _)| *id);
    Ok(chunks)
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

fn chunk_mac_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".mac");
    PathBuf::from(name)
}

fn chunk_mac_context(
    session: &str,
    tab_id: u64,
    chunk_id: u64,
    header: &[u8],
) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(header.len() + 16 + session.len());
    ctx.extend_from_slice(header);
    ctx.extend_from_slice(&(session.len() as u64).to_le_bytes());
    ctx.extend_from_slice(session.as_bytes());
    ctx.extend_from_slice(&tab_id.to_le_bytes());
    ctx.extend_from_slice(&chunk_id.to_le_bytes());
    ctx
}

fn init_chunk_mac(
    mac_key: &[u8; 32],
    session: &str,
    tab_id: u64,
    chunk_id: u64,
    header: &[u8],
) -> io::Result<Hmac<Sha256>> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(mac_key)
        .map_err(|_| io::Error::other("invalid chunk MAC key"))?;
    mac.update(&chunk_mac_context(session, tab_id, chunk_id, header));
    Ok(mac)
}

/// Append-only encrypting writer for a chunk file. The CTR stream continues across writes.
pub struct ChunkEncryptWriter {
    file: fs::File,
    cipher: Ctr128BE<Aes128>,
    scratch: Zeroizing<Vec<u8>>,
    mac: Hmac<Sha256>,
    ciphertext_len: u64,
}

impl ChunkEncryptWriter {
    pub fn mac_tag(&self) -> [u8; 32] {
        let clone = self.mac.clone();
        let tag = clone.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&tag);
        out
    }

    pub fn ciphertext_len(&self) -> u64 {
        self.ciphertext_len
    }

    /// Flush chunk data to stable storage without closing the writer.
    pub fn sync_data(&self) -> io::Result<()> {
        self.file.sync_data()
    }

    /// Flush and fsync the current chunk, finishing it permanently.
    pub fn finish(mut self) -> io::Result<()> {
        self.file.flush()?;
        self.file.sync_all()?;
        Ok(())
    }
}

impl Write for ChunkEncryptWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.scratch.clear();
        self.scratch.extend_from_slice(buf);
        self.cipher.apply_keystream(&mut self.scratch);
        self.file.write_all(&self.scratch)?;
        self.mac.update(&self.scratch);
        self.ciphertext_len += self.scratch.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Create a new chunk file with a fresh random IV and return its append-only encrypting writer.
pub fn create_chunk_writer(
    path: &Path,
    enc_key: &[u8; TAB_KEY_LEN],
    mac_key: &[u8; 32],
    session: &str,
    tab_id: u64,
    chunk_id: u64,
) -> io::Result<ChunkEncryptWriter> {
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid chunk path"));
    };
    create_private_dir_all(parent)?;
    let mut iv = [0u8; CHUNK_IV_LEN];
    getrandom::getrandom(&mut iv)
        .map_err(|e| io::Error::other(format!("OS CSPRNG unavailable: {e}")))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    let mut header = [0u8; CHUNK_HEADER_LEN];
    header[0] = SCROLLBACK_FILE_VERSION;
    header[1..1 + SCROLLBACK_FILE_MAGIC.len()].copy_from_slice(SCROLLBACK_FILE_MAGIC);
    header[1 + SCROLLBACK_FILE_MAGIC.len()..].copy_from_slice(&iv);
    file.write_all(&header)?;
    file.flush()?;
    let cipher = Ctr128BE::<Aes128>::new_from_slices(enc_key, &iv)
        .map_err(|_| io::Error::other("invalid AES-128-CTR key/IV"))?;
    let mac = init_chunk_mac(mac_key, session, tab_id, chunk_id, &header)?;
    Ok(ChunkEncryptWriter {
        file,
        cipher,
        scratch: Zeroizing::new(Vec::new()),
        mac,
        ciphertext_len: 0,
    })
}

/// Persist the current chunk MAC sidecar after a successful append.
pub fn write_chunk_mac(path: &Path, ciphertext_len: u64, tag: &[u8; 32]) -> io::Result<()> {
    let mut payload = Vec::with_capacity(MAC_FILE_LEN);
    payload.push(MAC_VERSION);
    payload.extend_from_slice(MAC_MAGIC);
    payload.extend_from_slice(&ciphertext_len.to_le_bytes());
    payload.extend_from_slice(tag);
    write_private_atomic(&chunk_mac_path(path), &payload)
}

/// Publish a finished chunk under its size-bearing final path.
///
/// The final MAC is written first so at no point is the finalized data file visible without
/// its matching sidecar.
pub fn finalize_chunk_file(
    active_path: &Path,
    final_path: &Path,
    ciphertext_len: u64,
    tag: &[u8; 32],
) -> io::Result<()> {
    if fs::symlink_metadata(final_path).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "finalized scrollback chunk already exists",
        ));
    }
    write_chunk_mac(final_path, ciphertext_len, tag)?;
    if let Err(err) = fs::rename(active_path, final_path) {
        let _ = fs::remove_file(chunk_mac_path(final_path));
        return Err(err);
    }
    if let Some(parent) = final_path.parent() {
        sync_parent_dir_or_warn(parent, final_path);
    }
    let _ = fs::remove_file(chunk_mac_path(active_path));
    Ok(())
}

fn load_legacy_v1_chunk(
    data: &Zeroizing<Vec<u8>>,
    master: &MasterKey,
    session: &str,
    tab_id: u64,
    chunk_id: u64,
) -> io::Result<Zeroizing<Vec<u8>>> {
    const V1_HEADER_LEN: usize = 1 + SCROLLBACK_FILE_MAGIC.len() + 12 + 16;
    if data.len() < V1_HEADER_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated v1 chunk"));
    }
    let key = derive_legacy_v1_key(master, session, tab_id);
    let nonce = &data[1 + SCROLLBACK_FILE_MAGIC.len()..1 + SCROLLBACK_FILE_MAGIC.len() + 12];
    let ciphertext = &data[1 + SCROLLBACK_FILE_MAGIC.len() + 12..];
    let mut aad = Vec::with_capacity(9 + 8 + session.len() + 16);
    aad.push(1);
    aad.extend_from_slice(SCROLLBACK_FILE_MAGIC);
    aad.extend_from_slice(&(session.len() as u64).to_le_bytes());
    aad.extend_from_slice(session.as_bytes());
    aad.extend_from_slice(&tab_id.to_le_bytes());
    aad.extend_from_slice(&chunk_id.to_le_bytes());
    let cipher = Aes128Gcm::new_from_slice(&key[..])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid legacy key"))?;
    let compressed = Zeroizing::new(
        cipher
            .decrypt(
                GcmNonce::from_slice(nonce),
                Payload { msg: ciphertext, aad: &aad },
            )
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "legacy chunk decryption failed"))?,
    );
    let decoder = zstd::stream::Decoder::new(compressed.as_slice())?;
    let mut out = Zeroizing::new(Vec::new());
    decoder
        .take(SCROLLBACK_CHUNK_MAX_BYTES as u64 + 1)
        .read_to_end(&mut out)?;
    if out.len() > SCROLLBACK_CHUNK_MAX_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "scrollback chunk too large"));
    }
    Ok(out)
}

fn decrypt_v2_with_mac(
    path: &Path,
    data: &Zeroizing<Vec<u8>>,
    enc_key: &[u8; TAB_KEY_LEN],
    mac_key: &[u8; 32],
    session: &str,
    tab_id: u64,
    chunk_id: u64,
) -> io::Result<Zeroizing<Vec<u8>>> {
    if data.len() < CHUNK_HEADER_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated scrollback chunk"));
    }
    let header = &data[..CHUNK_HEADER_LEN];
    let mac_data = read_bounded_file(&chunk_mac_path(path), MAC_FILE_LEN)?;
    if mac_data.len() != MAC_FILE_LEN
        || mac_data[0] != MAC_VERSION
        || &mac_data[1..1 + MAC_MAGIC.len()] != MAC_MAGIC
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid chunk MAC sidecar"));
    }
    let auth_len = u64::from_le_bytes(
        mac_data[1 + MAC_MAGIC.len()..1 + MAC_MAGIC.len() + 8]
            .try_into()
            .expect("8 bytes"),
    ) as usize;
    let file_ct_len = data.len() - CHUNK_HEADER_LEN;
    if auth_len > file_ct_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated chunk ciphertext"));
    }
    let mut mac = init_chunk_mac(mac_key, session, tab_id, chunk_id, header)?;
    mac.update(&data[CHUNK_HEADER_LEN..CHUNK_HEADER_LEN + auth_len]);
    mac.verify_slice(&mac_data[1 + MAC_MAGIC.len() + 8..])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk authentication failed"))?;

    let iv = &header[1 + SCROLLBACK_FILE_MAGIC.len()..CHUNK_HEADER_LEN];
    let mut cipher = Ctr128BE::<Aes128>::new_from_slices(enc_key, iv)
        .map_err(|_| io::Error::other("invalid AES-128-CTR key/IV"))?;
    let mut ciphertext = Zeroizing::new(
        data[CHUNK_HEADER_LEN..CHUNK_HEADER_LEN + auth_len].to_vec(),
    );
    cipher.apply_keystream(&mut ciphertext);
    let decoder = zstd::stream::Decoder::new(ciphertext.as_slice())?;
    let mut out = Zeroizing::new(Vec::new());
    let mut limited = decoder.take(SCROLLBACK_CHUNK_MAX_BYTES as u64 + 1);
    let mut buf = Zeroizing::new([0u8; 64 * 1024]);
    loop {
        match limited.read(&mut buf[..]) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > SCROLLBACK_CHUNK_MAX_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "scrollback chunk too large",
                    ));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(err)
                if err.kind() == io::ErrorKind::UnexpectedEof && !out.is_empty() =>
            {
                break;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(out)
}

/// Decrypt and zstd-decompress an entire chunk file.
pub fn load_chunk_plaintext(
    path: &Path,
    master: &MasterKey,
    session: &str,
    tab_id: u64,
    chunk_id: u64,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let file = fs::File::open(path)?;
    let meta = file.metadata()?;
    if meta.len() > MAX_ENVELOPE_BYTES as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "scrollback chunk too large"));
    }
    drop(file);
    let data = Zeroizing::new(read_bounded_file(path, MAX_ENVELOPE_BYTES)?);
    if data.len() < 1 + SCROLLBACK_FILE_MAGIC.len()
        || &data[1..1 + SCROLLBACK_FILE_MAGIC.len()] != SCROLLBACK_FILE_MAGIC
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid scrollback chunk header"));
    }
    match data[0] {
        1 => load_legacy_v1_chunk(&data, master, session, tab_id, chunk_id),
        SCROLLBACK_FILE_VERSION => {
            let enc_key = derive_tab_key(master, session, tab_id);
            let mac_key = derive_tab_mac_key(master, session, tab_id);
            decrypt_v2_with_mac(path, &data, &enc_key, &mac_key, session, tab_id, chunk_id)
        }
        version => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported scrollback file version {version}"),
        )),
    }
}

fn create_private_dir_all(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "scrollback state leaf must not be a symlink",
        ));
    }
    let mut missing = Vec::new();
    let mut cur = path;
    loop {
        match fs::metadata(cur) {
            Ok(meta) => {
                if !meta.is_dir() {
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

fn write_private_temp(parent: &Path, data: &[u8]) -> io::Result<PathBuf> {
    loop {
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
                return Ok(candidate);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
}

fn sync_parent_dir(parent: &Path) -> io::Result<()> {
    match fs::File::open(parent).and_then(|dir| dir.sync_all()) {
        Ok(()) => Ok(()),
        // Some platforms/filesystems do not permit fsync on a directory handle.
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn sync_parent_dir_or_warn(parent: &Path, path: &Path) {
    if let Err(err) = sync_parent_dir(parent) {
        eprintln!(
            "fooltty: warning: published {} but failed to sync parent directory: {err}",
            path.display()
        );
    }
}

fn write_private_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid history path"));
    };
    create_private_dir_all(parent)?;
    let tmp_path = write_private_temp(parent, data)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    // The rename has already published the file; reporting an error here would make callers
    // retry a committed write (duplicating scrollback), so only warn about directory sync.
    sync_parent_dir_or_warn(parent, path);
    Ok(())
}

fn write_private_create_new_fallback(path: &Path, parent: &Path, data: &[u8]) -> io::Result<bool> {
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(mut file) => {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            if let Err(err) = (|| -> io::Result<()> {
                file.write_all(data)?;
                file.flush()?;
                file.sync_all()?;
                Ok(())
            })() {
                let _ = fs::remove_file(path);
                return Err(err);
            }
            drop(file);
            sync_parent_dir_or_warn(parent, path);
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(err),
    }
}

/// Atomically publish `data` at `path`, returning `false` if an entry already exists.
fn write_private_atomic_create_new(path: &Path, data: &[u8]) -> io::Result<bool> {
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid history path"));
    };
    create_private_dir_all(parent)?;
    let tmp_path = write_private_temp(parent, data)?;
    match fs::hard_link(&tmp_path, path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
            sync_parent_dir_or_warn(parent, path);
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            Ok(false)
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            eprintln!(
                "fooltty: warning: hard links unavailable for {} ({err}); falling back to exclusive create",
                path.display()
            );
            write_private_create_new_fallback(path, parent, data)
        }
    }
}

/// Trust a finalized filename size only when its MAC sidecar still covers a non-truncated file.
fn finalized_chunk_size(path: &Path) -> Option<usize> {
    let declared = usize::try_from(chunk_uncompressed_size_from_path(path)?).ok()?;
    let meta = fs::metadata(path).ok()?;
    if meta.len() < CHUNK_HEADER_LEN as u64 {
        return None;
    }
    let mac_data = read_bounded_file(&chunk_mac_path(path), MAC_FILE_LEN).ok()?;
    if mac_data.len() != MAC_FILE_LEN
        || mac_data[0] != MAC_VERSION
        || &mac_data[1..1 + MAC_MAGIC.len()] != MAC_MAGIC
    {
        return None;
    }
    let auth_len = u64::from_le_bytes(
        mac_data[1 + MAC_MAGIC.len()..1 + MAC_MAGIC.len() + 8]
            .try_into()
            .ok()?,
    );
    let ciphertext_len = meta.len() - CHUNK_HEADER_LEN as u64;
    (auth_len <= ciphertext_len).then_some(declared)
}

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
pub fn prune_old_chunks(state_home: &Path, session: &str, tab_id: u64, _master: &MasterKey) {
    prune_old_chunks_impl(state_home, session, tab_id, SCROLLBACK_RESTORE_MAX_BYTES);
}

/// Same as [`prune_old_chunks`] using an already-derived per-tab key.
pub fn prune_old_chunks_with_key(
    state_home: &Path,
    session: &str,
    tab_id: u64,
    _master: &MasterKey,
    max_bytes: usize,
) {
    prune_old_chunks_impl(state_home, session, tab_id, max_bytes);
}

pub fn prune_old_chunks_with_keys(
    state_home: &Path,
    session: &str,
    tab_id: u64,
    _enc_key: &[u8; TAB_KEY_LEN],
    _mac_key: &[u8; 32],
    max_bytes: usize,
) {
    prune_old_chunks_impl(state_home, session, tab_id, max_bytes);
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
    let chunks = list_chunks_in(state_home, session, tab_id);
    let max_chunk_id = chunks.last().map_or(0, |(id, _)| *id);
    let mut selected: Vec<(u64, Zeroizing<Vec<u8>>)> = Vec::new();
    let mut failed_chunk_ids = Vec::new();
    let mut total = 0usize;

    for (id, path) in chunks.into_iter().rev() {
        let bytes = match load_chunk_plaintext(&path, master, session, tab_id, id) {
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

    fn write_chunk(
        path: &Path,
        master: &MasterKey,
        session: &str,
        tab_id: u64,
        chunk_id: u64,
        parts: &[&[u8]],
    ) {
        let key = derive_tab_key(master, session, tab_id);
        let mac_key = derive_tab_mac_key(master, session, tab_id);
        let writer =
            create_chunk_writer(path, &key, &mac_key, session, tab_id, chunk_id).unwrap();
        let mut encoder = zstd::stream::write::Encoder::new(writer, 3).unwrap();
        for part in parts {
            encoder.write_all(part).unwrap();
            encoder.flush().unwrap();
            let w = encoder.get_ref();
            write_chunk_mac(path, w.ciphertext_len(), &w.mac_tag()).unwrap();
        }
        let writer = encoder.finish().unwrap();
        let tag = writer.mac_tag();
        let len = writer.ciphertext_len();
        writer.finish().unwrap();
        write_chunk_mac(path, len, &tag).unwrap();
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
    fn session_verifier_accepts_correct_password_and_rejects_wrong() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-verifier-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let master = MasterKey::from_bytes([0x24; 32]);
        let wrong = MasterKey::from_bytes([0x25; 32]);
        assert!(ensure_or_verify_session_verifier(&base, "work", &master).is_ok());
        assert!(ensure_or_verify_session_verifier(&base, "work", &master).is_ok());
        assert!(ensure_or_verify_session_verifier(&base, "work", &wrong).is_err());
        let verifier = verifier_path_in(&base, "work");
        let mut data = fs::read(&verifier).unwrap();
        let last = data.len() - 1;
        data[last] ^= 0xff;
        fs::write(&verifier, data).unwrap();
        assert!(ensure_or_verify_session_verifier(&base, "work", &master).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn malformed_verifier_falls_back_to_chunk_validation_and_repairs() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-verifier-repair-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let master = MasterKey::from_bytes([0x24; 32]);
        let wrong = MasterKey::from_bytes([0x25; 32]);
        let session = "work";
        let dir = tab_history_dir_in(&base, session, 1);
        fs::create_dir_all(&dir).unwrap();
        write_chunk(&dir.join("1.fthy"), &master, session, 1, 1, &[b"secret"]);
        let verifier = verifier_path_in(&base, session);
        fs::write(&verifier, b"garbage").unwrap();
        assert!(!session_requires_new_password_confirmation(&base, session));
        assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());
        assert_eq!(fs::read(&verifier).unwrap(), b"garbage");
        assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
        assert!(verifier_format_valid(&fs::read(&verifier).unwrap()));
        assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
        assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());
        // Oversized verifier with valid chunks also recovers only after proving the key.
        let oversized = vec![0u8; 100];
        fs::write(&verifier, &oversized).unwrap();
        assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());
        assert_eq!(fs::read(&verifier).unwrap(), oversized);
        assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
        assert!(verifier_format_valid(&fs::read(&verifier).unwrap()));
        let _ = fs::remove_dir_all(&base);

        // With no chunks there is no way to prove any key, so a malformed/oversized verifier
        // fails closed instead of being treated as a new session or silently rebound.
        let base = std::env::temp_dir().join(format!(
            "fooltty-verifier-corrupt-empty-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(session_history_dir_in(&base, session)).unwrap();
        let verifier = verifier_path_in(&base, session);
        let corrupt = vec![0u8; 100];
        fs::write(&verifier, &corrupt).unwrap();
        assert!(!session_requires_new_password_confirmation(&base, session));
        assert!(ensure_or_verify_session_verifier(&base, session, &master).is_err());
        assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());
        assert_eq!(fs::read(&verifier).unwrap(), corrupt);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn missing_verifier_with_existing_chunk_rejects_mistyped_password() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-verifier-existing-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let master = MasterKey::from_bytes([0x24; 32]);
        let wrong = MasterKey::from_bytes([0x25; 32]);
        let session = "work";
        let dir = tab_history_dir_in(&base, session, 1);
        fs::create_dir_all(&dir).unwrap();
        write_chunk(&dir.join("1.fthy"), &master, session, 1, 1, &[b"secret"]);
        assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());
        assert!(!verifier_path_in(&base, session).exists());
        assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
        assert!(verifier_path_in(&base, session).exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn append_only_ctr_chunk_roundtrip_and_wrong_key_rejection() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-stream-chunk-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let master = MasterKey::from_bytes([0x42; 32]);
        let wrong = MasterKey::from_bytes([0x43; 32]);
        let path = base.join("1.fthy");
        write_chunk(&path, &master, "work", 1, 1, &[b"hello ", b"scrollback ", &[b'x'; 1024]]);
        let plaintext = load_chunk_plaintext(&path, &master, "work", 1, 1).unwrap();
        assert!(plaintext.starts_with(b"hello scrollback "));
        assert_eq!(plaintext.len(), 17 + 1024);
        assert!(load_chunk_plaintext(&path, &wrong, "work", 1, 1).is_err());
        let raw = fs::read(&path).unwrap();
        assert_eq!(raw[0], SCROLLBACK_FILE_VERSION);
        assert_eq!(&raw[1..9], SCROLLBACK_FILE_MAGIC);
        assert!(!raw.windows(8).any(|w| w == b"hello sc"));
        // Swapping in a MAC sidecar from another chunk id must fail authentication.
        write_chunk(&base.join("2.fthy"), &master, "work", 1, 2, &[b"other"]);
        fs::rename(base.join("2.fthy.mac"), base.join("1.fthy.mac")).unwrap();
        assert!(load_chunk_plaintext(&path, &master, "work", 1, 1).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn restore_limit_loads_newest_chunks_up_to_budget_in_order() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-scrollback-restore-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let master = MasterKey::from_bytes([0x24; 32]);
        let session = "work";
        let tab_id = 1;
        let dir = tab_history_dir_in(&base, session, tab_id);
        fs::create_dir_all(&dir).unwrap();
        write_chunk(&dir.join("1.fthy"), &master, session, tab_id, 1, &[b"aaaaaa"]);
        write_chunk(&dir.join("2.fthy"), &master, session, tab_id, 2, &[b"bbbbbb"]);
        write_chunk(&dir.join("3.fthy"), &master, session, tab_id, 3, &[b"cccccc"]);
        let loaded = load_tab_history_within_limit(&base, session, tab_id, &master, 9);
        assert_eq!(loaded.loaded_chunk_ids, vec![2, 3]);
        assert_eq!(loaded.loaded_bytes, 9);
        assert_eq!(&**loaded.bytes, b"bbbcccccc");
        assert_eq!(loaded.max_chunk_id, 3);

        let loaded = load_tab_history_within_limit(&base, session, tab_id, &master, 12);
        assert_eq!(loaded.loaded_chunk_ids, vec![2, 3]);
        assert_eq!(loaded.loaded_bytes, 12);
        assert_eq!(&**loaded.bytes, b"bbbbbbcccccc");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn prune_preserves_history_around_corrupt_chunks() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-scrollback-prune-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let master = MasterKey::from_bytes([0x24; 32]);
        let session = "work";
        let tab_id = 2;
        let key = derive_tab_key(&master, session, tab_id);
        let mac_key = derive_tab_mac_key(&master, session, tab_id);
        let dir = tab_history_dir_in(&base, session, tab_id);
        fs::create_dir_all(&dir).unwrap();
        write_chunk(&dir.join("1.6.fthy"), &master, session, tab_id, 1, &[b"aaaaaa"]);
        write_chunk(&dir.join("2.6.fthy"), &master, session, tab_id, 2, &[b"bbbbbb"]);
        prune_old_chunks_with_keys(&base, session, tab_id, &key, &mac_key, 6);
        let remaining: Vec<u64> = list_chunks_in(&base, session, tab_id)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(remaining, vec![2]);

        write_chunk(&dir.join("3.6.fthy"), &master, session, tab_id, 3, &[b"cccccc"]);
        fs::write(dir.join("4.fthy"), b"corrupt").unwrap();
        prune_old_chunks_with_keys(&base, session, tab_id, &key, &mac_key, 18);
        assert!(!dir.join("1.6.fthy").exists());
        assert!(dir.join("2.6.fthy").exists());
        assert!(dir.join("3.6.fthy").exists());
        assert!(dir.join("4.fthy").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn chunk_stem_parsing_accepts_only_canonical_finalized_names() {
        assert_eq!(parse_chunk_stem("1"), Some((1, None)));
        assert_eq!(parse_chunk_stem("1.6"), Some((1, Some(6))));
        assert_eq!(parse_chunk_stem("1.0"), Some((1, Some(0))));
        assert_eq!(parse_chunk_stem("0"), None);
        assert_eq!(parse_chunk_stem("01"), None);
        assert_eq!(parse_chunk_stem("1.06"), None);
        assert_eq!(parse_chunk_stem("01.6"), None);
        assert_eq!(parse_chunk_stem("1.6.7"), None);
        assert_eq!(parse_chunk_stem("a.6"), None);
    }

    #[test]
    fn prune_uses_finalized_filename_size_without_decrypting() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-scrollback-prune-name-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let dir = tab_history_dir_in(&base, "work", 2);
        fs::create_dir_all(&dir).unwrap();
        let path1 = dir.join("1.100.fthy");
        let path2 = dir.join("2.60.fthy");
        fs::write(&path1, vec![b'x'; 32]).unwrap();
        fs::write(&path2, vec![b'x'; 32]).unwrap();
        write_chunk_mac(&path1, 0, &[0; 32]).unwrap();
        write_chunk_mac(&path2, 0, &[0; 32]).unwrap();

        prune_old_chunks_with_keys(&base, "work", 2, &[0; 16], &[0; 32], 60);
        let ids: Vec<u64> = list_chunks_in(&base, "work", 2)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(ids, vec![2]);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn exclusive_create_fallback_writes_once_and_rejects_existing() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-verifier-fallback-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let path = base.join("verifier");
        assert!(write_private_create_new_fallback(&path, &base, b"first").unwrap());
        assert!(!write_private_create_new_fallback(&path, &base, b"second").unwrap());
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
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

    #[test]
    fn session_lock_stays_held_across_release_and_adopt_for_exec() {
        let base = std::env::temp_dir().join(format!(
            "fooltty-session-lock-exec-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let lock = acquire_session_lock(&base, "work").unwrap();
        let mut slot = Some(lock);
        let fd = release_session_lock_for_exec(&mut slot).unwrap().expect("lock fd");
        assert!(slot.is_none());
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(flags >= 0);
        assert_eq!(flags & libc::FD_CLOEXEC, 0, "exec handoff must clear CLOEXEC");

        let err = acquire_session_lock(&base, "work").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        let adopted = unsafe { adopt_inherited_session_lock(fd) }.unwrap();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0, "adopted lock must restore CLOEXEC");
        let err = acquire_session_lock(&base, "work").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        drop(adopted);
        let reacquired = acquire_session_lock(&base, "work").unwrap();
        drop(reacquired);
        let _ = fs::remove_dir_all(&base);
    }
}
