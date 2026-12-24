//! Per-session password verifier (`.verifier`) creation, validation, and pristine cleanup.

use std::fs;
use std::io;
use std::path::Path;

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::master_key::MasterKey;

use super::fs_util::{read_bounded_file, write_private_atomic};
use super::paths::{SESSION_LOCK_FILE, VERIFIER_FILE, session_history_dir_in, verifier_path_in};

const VERIFIER_VERSION: u8 = 1;
const VERIFIER_MAGIC: &[u8; 8] = b"FTTYVERF";

fn derive_verifier_key(master: &MasterKey, session: &str) -> Zeroizing<[u8; 32]> {
    let hkdf = Hkdf::<Sha256>::new(Some(session.as_bytes()), master.as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"fooltty-session-verifier-key-v2", &mut key[..])
        .expect("HKDF expand output length is valid");
    key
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

pub(super) fn verifier_format_valid(data: &[u8]) -> bool {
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

fn write_verifier_file(path: &Path, master: &MasterKey, session: &str) -> io::Result<()> {
    write_private_atomic(path, &verifier_payload(master, session))
}

/// True when this named session has no verifier yet (a pristine new session).
pub fn session_requires_new_password_confirmation(state_home: &Path, session: &str) -> bool {
    matches!(
        fs::symlink_metadata(verifier_path_in(state_home, session)),
        Err(err) if err.kind() == io::ErrorKind::NotFound
    )
}

fn replace_malformed_verifier(path: &Path, master: &MasterKey, session: &str) -> Result<(), String> {
    eprintln!("fooltty: warning: corrupted session verifier; replacing it");
    write_verifier_file(path, master, session)
        .map_err(|err| format!("failed to replace session verifier: {err}"))
}

/// A missing verifier means this session is pristine: remove any leftover tab history/logs.
fn clear_session_history(state_home: &Path, session: &str) {
    crate::shell_history::remove_session_fish_history(session);
    let dir = session_history_dir_in(state_home, session);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return,
        Err(err) => {
            eprintln!("fooltty: warning: could not read session history directory: {err}");
            return;
        }
    };
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name();
        if name.to_str() == Some(SESSION_LOCK_FILE) || name.to_str() == Some(VERIFIER_FILE) {
            continue;
        }
        let path = entry.path();
        let result = match entry.file_type() {
            Ok(meta) if meta.is_dir() => fs::remove_dir_all(&path),
            Ok(_) => fs::remove_file(&path),
            Err(err) => Err(err),
        };
        if let Err(err) = result {
            eprintln!(
                "fooltty: warning: could not remove stale session history {}: {err}",
                path.display()
            );
        }
    }
}

/// Check the session password verifier, creating it on first use or replacing a corrupt one.
pub fn ensure_or_verify_session_verifier(
    state_home: &Path,
    session: &str,
    master: &MasterKey,
) -> Result<(), String> {
    let path = verifier_path_in(state_home, session);
    match read_bounded_file(&path, 1 + VERIFIER_MAGIC.len() + 32) {
        Ok(data) if verifier_format_valid(&data) => verify_verifier_contents(master, session, &data),
        Ok(_) => replace_malformed_verifier(&path, master, session),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            clear_session_history(state_home, session);
            write_verifier_file(&path, master, session)
                .map_err(|err| format!("failed to create session verifier: {err}"))
        }
        Err(err) if err.kind() == io::ErrorKind::InvalidData => {
            replace_malformed_verifier(&path, master, session)
        }
        Err(err) => Err(format!("failed to read session verifier: {err}")),
    }
}
