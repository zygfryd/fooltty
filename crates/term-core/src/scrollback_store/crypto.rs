//! Per-tab key derivation, append-only AES-128-CTR encryption, HMAC-SHA256 chunk sidecars,
//! and zstd chunk decoding.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use aes::Aes128;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::master_key::MasterKey;

use super::fs_util::{
    create_private_dir_all, read_bounded_file, sync_parent_dir_or_warn, write_private_atomic,
};
use super::paths::{chunk_mac_path, chunk_uncompressed_size_from_path};
use super::{
    SCROLLBACK_CHUNK_MAX_BYTES, SCROLLBACK_FILE_MAGIC, SCROLLBACK_FILE_VERSION, TAB_KEY_LEN,
};

const CHUNK_IV_LEN: usize = 16;
pub(super) const CHUNK_HEADER_LEN: usize = 1 + SCROLLBACK_FILE_MAGIC.len() + CHUNK_IV_LEN;
const MAX_ENVELOPE_BYTES: usize = SCROLLBACK_CHUNK_MAX_BYTES * 2;
const MAC_MAGIC: &[u8; 8] = b"FTTYMAC2";
const MAC_VERSION: u8 = 1;
const MAC_FILE_LEN: usize = 1 + MAC_MAGIC.len() + 8 + 32;
const ENC_INFO_LABEL: &[u8; 25] = b"fooltty-scrollback-enc-v2";
const MAC_INFO_LABEL: &[u8; 25] = b"fooltty-scrollback-mac-v2";

/// Deterministically derive the 128-bit per-tab AES-CTR key from master key, session, tab id.
#[must_use]
pub fn derive_tab_key(
    master: &MasterKey,
    session: &str,
    tab_id: u64,
) -> Zeroizing<[u8; TAB_KEY_LEN]> {
    let hkdf = Hkdf::<Sha256>::new(Some(session.as_bytes()), master.as_bytes());
    let mut key = Zeroizing::new([0u8; TAB_KEY_LEN]);
    let mut info = [0u8; 33];
    info[..25].copy_from_slice(ENC_INFO_LABEL);
    info[25..].copy_from_slice(&tab_id.to_le_bytes());
    hkdf.expand(&info, &mut key[..])
        .expect("HKDF expand output length is valid");
    key
}

pub(crate) fn derive_tab_mac_key(
    master: &MasterKey,
    session: &str,
    tab_id: u64,
) -> Zeroizing<[u8; 32]> {
    let hkdf = Hkdf::<Sha256>::new(Some(session.as_bytes()), master.as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    let mut info = [0u8; 33];
    info[..25].copy_from_slice(MAC_INFO_LABEL);
    info[25..].copy_from_slice(&tab_id.to_le_bytes());
    hkdf.expand(&info, &mut key[..])
        .expect("HKDF expand output length is valid");
    key
}

pub(super) fn init_chunk_mac(
    mac_key: &[u8; 32],
    session: &str,
    tab_id: u64,
    chunk_id: u64,
    header: &[u8],
) -> io::Result<Hmac<Sha256>> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(mac_key)
        .map_err(|_| io::Error::other("invalid chunk MAC key"))?;
    mac.update(header);
    mac.update(&(session.len() as u64).to_le_bytes());
    mac.update(session.as_bytes());
    mac.update(&tab_id.to_le_bytes());
    mac.update(&chunk_id.to_le_bytes());
    Ok(mac)
}

/// Append-only encrypting writer for a chunk file. The CTR stream continues across writes.
pub struct ChunkEncryptWriter {
    path: PathBuf,
    mac_path: PathBuf,
    file: fs::File,
    cipher: Ctr128BE<Aes128>,
    scratch: Zeroizing<Vec<u8>>,
    mac: Hmac<Sha256>,
    ciphertext_len: u64,
}

impl ChunkEncryptWriter {
    pub fn path(&self) -> &Path {
        &self.path
    }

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

    /// Persist the current chunk MAC sidecar using this writer's cached sidecar path.
    pub fn write_mac(&self) -> io::Result<()> {
        let tag = self.mac_tag();
        write_chunk_mac_to_path(&self.mac_path, self.ciphertext_len, &tag)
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
        path: path.to_path_buf(),
        mac_path: chunk_mac_path(path),
        file,
        cipher,
        scratch: Zeroizing::new(Vec::new()),
        mac,
        ciphertext_len: 0,
    })
}

fn write_chunk_mac_to_path(mac_path: &Path, ciphertext_len: u64, tag: &[u8; 32]) -> io::Result<()> {
    let mut payload = [0u8; MAC_FILE_LEN];
    payload[0] = MAC_VERSION;
    payload[1..1 + MAC_MAGIC.len()].copy_from_slice(MAC_MAGIC);
    payload[1 + MAC_MAGIC.len()..1 + MAC_MAGIC.len() + 8]
        .copy_from_slice(&ciphertext_len.to_le_bytes());
    payload[1 + MAC_MAGIC.len() + 8..].copy_from_slice(tag);
    write_private_atomic(mac_path, &payload)
}

/// Persist the current chunk MAC sidecar after a successful append.
pub fn write_chunk_mac(path: &Path, ciphertext_len: u64, tag: &[u8; 32]) -> io::Result<()> {
    write_chunk_mac_to_path(&chunk_mac_path(path), ciphertext_len, tag)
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

fn read_chunk_envelope(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    let data = Zeroizing::new(read_bounded_file(path, MAX_ENVELOPE_BYTES)?);
    if data.len() < 1 + SCROLLBACK_FILE_MAGIC.len()
        || &data[1..1 + SCROLLBACK_FILE_MAGIC.len()] != SCROLLBACK_FILE_MAGIC
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid scrollback chunk header"));
    }
    if data[0] != SCROLLBACK_FILE_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported scrollback file version {}", data[0]),
        ));
    }
    Ok(data)
}

fn decode_mac_sidecar(mac_data: &[u8]) -> io::Result<(u64, [u8; 32])> {
    if mac_data.len() != MAC_FILE_LEN
        || mac_data[0] != MAC_VERSION
        || &mac_data[1..1 + MAC_MAGIC.len()] != MAC_MAGIC
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid chunk MAC sidecar"));
    }
    let auth_len = u64::from_le_bytes(
        mac_data[1 + MAC_MAGIC.len()..1 + MAC_MAGIC.len() + 8]
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk MAC sidecar"))?,
    );
    let tag = mac_data[1 + MAC_MAGIC.len() + 8..]
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk MAC sidecar"))?;
    Ok((auth_len, tag))
}

fn verify_chunk_mac(
    path: &Path,
    data: &[u8],
    mac_key: &[u8; 32],
    session: &str,
    tab_id: u64,
    chunk_id: u64,
) -> io::Result<usize> {
    if data.len() < CHUNK_HEADER_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated scrollback chunk"));
    }
    let header = &data[..CHUNK_HEADER_LEN];
    let mac_data = read_bounded_file(&chunk_mac_path(path), MAC_FILE_LEN)?;
    let (auth_len, tag) = decode_mac_sidecar(&mac_data)?;
    let auth_len = usize::try_from(auth_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk too large"))?;
    let file_ct_len = data.len() - CHUNK_HEADER_LEN;
    if auth_len > file_ct_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated chunk ciphertext"));
    }
    let mut mac = init_chunk_mac(mac_key, session, tab_id, chunk_id, header)?;
    mac.update(&data[CHUNK_HEADER_LEN..CHUNK_HEADER_LEN + auth_len]);
    mac.verify_slice(&tag)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk authentication failed"))?;
    Ok(auth_len)
}

/// Trust a finalized filename size only when its MAC sidecar still covers a non-truncated file.
pub(super) fn finalized_chunk_size(path: &Path) -> Option<usize> {
    let declared = usize::try_from(chunk_uncompressed_size_from_path(path)?).ok()?;
    let meta = fs::metadata(path).ok()?;
    if meta.len() < CHUNK_HEADER_LEN as u64 {
        return None;
    }
    let mac_data = read_bounded_file(&chunk_mac_path(path), MAC_FILE_LEN).ok()?;
    let (auth_len, _tag) = decode_mac_sidecar(&mac_data).ok()?;
    let ciphertext_len = meta.len() - CHUNK_HEADER_LEN as u64;
    (auth_len <= ciphertext_len).then_some(declared)
}

fn decrypt_v2_with_mac(
    path: &Path,
    mut data: Zeroizing<Vec<u8>>,
    enc_key: &[u8; TAB_KEY_LEN],
    mac_key: &[u8; 32],
    session: &str,
    tab_id: u64,
    chunk_id: u64,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let auth_len = verify_chunk_mac(path, &data, mac_key, session, tab_id, chunk_id)?;
    let mut iv = [0u8; CHUNK_IV_LEN];
    iv.copy_from_slice(&data[1 + SCROLLBACK_FILE_MAGIC.len()..CHUNK_HEADER_LEN]);
    let mut cipher = Ctr128BE::<Aes128>::new_from_slices(enc_key, &iv)
        .map_err(|_| io::Error::other("invalid AES-128-CTR key/IV"))?;
    let ciphertext = &mut data[CHUNK_HEADER_LEN..CHUNK_HEADER_LEN + auth_len];
    cipher.apply_keystream(ciphertext);
    let decoder = zstd::stream::Decoder::new(&*ciphertext).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("scrollback chunk decode failed: {err}"),
        )
    })?;
    let mut out = Zeroizing::new(Vec::new());
    let mut limited = decoder.take(SCROLLBACK_CHUNK_MAX_BYTES as u64 + 1);
    let mut buf = Zeroizing::new([0u8; 64 * 1024]);
    let active_chunk = chunk_uncompressed_size_from_path(path).is_none();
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
                if err.kind() == io::ErrorKind::UnexpectedEof
                    && !out.is_empty()
                    && active_chunk =>
            {
                break;
            }
            Err(err) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("scrollback chunk decode failed: {err}"),
                ));
            }
        }
    }
    Ok(out)
}

pub(super) fn load_chunk_plaintext_with_keys(
    path: &Path,
    enc_key: &[u8; TAB_KEY_LEN],
    mac_key: &[u8; 32],
    session: &str,
    tab_id: u64,
    chunk_id: u64,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let data = read_chunk_envelope(path)?;
    decrypt_v2_with_mac(path, data, enc_key, mac_key, session, tab_id, chunk_id)
}

/// Decrypt and zstd-decompress an entire chunk file.
pub fn load_chunk_plaintext(
    path: &Path,
    master: &MasterKey,
    session: &str,
    tab_id: u64,
    chunk_id: u64,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let enc_key = derive_tab_key(master, session, tab_id);
    let mac_key = derive_tab_mac_key(master, session, tab_id);
    load_chunk_plaintext_with_keys(path, &enc_key, &mac_key, session, tab_id, chunk_id)
}

const CWD_FILE_VERSION: u8 = 1;
const CWD_FILE_MAGIC: &[u8; 8] = b"FTTYCWD1";
const CWD_ENC_INFO_LABEL: &[u8; 21] = b"fooltty-tab-cwd-enc-1";
const CWD_MAC_INFO_LABEL: &[u8; 21] = b"fooltty-tab-cwd-mac-1";
const CWD_HEADER_LEN: usize = 1 + CWD_FILE_MAGIC.len() + CHUNK_IV_LEN;
const CWD_TAG_LEN: usize = 32;
const CWD_MAX_PATH_BYTES: usize = 16 * 1024;

fn derive_tab_cwd_keys(
    master: &MasterKey,
    session: &str,
    tab_id: u64,
) -> (Zeroizing<[u8; TAB_KEY_LEN]>, Zeroizing<[u8; 32]>) {
    let hkdf = Hkdf::<Sha256>::new(Some(session.as_bytes()), master.as_bytes());
    let mut enc_key = Zeroizing::new([0u8; TAB_KEY_LEN]);
    let mut enc_info = [0u8; 29];
    enc_info[..21].copy_from_slice(CWD_ENC_INFO_LABEL);
    enc_info[21..].copy_from_slice(&tab_id.to_le_bytes());
    hkdf.expand(&enc_info, &mut enc_key[..])
        .expect("HKDF expand output length is valid");

    let mut mac_key = Zeroizing::new([0u8; 32]);
    let mut mac_info = [0u8; 29];
    mac_info[..21].copy_from_slice(CWD_MAC_INFO_LABEL);
    mac_info[21..].copy_from_slice(&tab_id.to_le_bytes());
    hkdf.expand(&mac_info, &mut mac_key[..])
        .expect("HKDF expand output length is valid");
    (enc_key, mac_key)
}

fn init_cwd_mac(
    mac_key: &[u8; 32],
    session: &str,
    tab_id: u64,
    header: &[u8],
) -> io::Result<Hmac<Sha256>> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(mac_key)
        .map_err(|_| io::Error::other("invalid tab cwd MAC key"))?;
    mac.update(header);
    mac.update(&(session.len() as u64).to_le_bytes());
    mac.update(session.as_bytes());
    mac.update(&tab_id.to_le_bytes());
    Ok(mac)
}

/// Atomically encrypt and authenticate a tab's current working directory (`<tab_id>/.cwd`).
pub fn save_tab_cwd_in(
    state_home: &Path,
    session: &str,
    tab_id: u64,
    master: &MasterKey,
    cwd: &Path,
) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let raw = cwd.as_os_str().as_bytes();
    if raw.is_empty() || raw.len() > CWD_MAX_PATH_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid tab cwd length"));
    }
    let path = super::paths::tab_cwd_path_in(state_home, session, tab_id);
    let (enc_key, mac_key) = derive_tab_cwd_keys(master, session, tab_id);

    let mut iv = [0u8; CHUNK_IV_LEN];
    getrandom::getrandom(&mut iv)
        .map_err(|e| io::Error::other(format!("OS CSPRNG unavailable: {e}")))?;

    let mut payload = Zeroizing::new(Vec::with_capacity(CWD_HEADER_LEN + raw.len() + CWD_TAG_LEN));
    payload.push(CWD_FILE_VERSION);
    payload.extend_from_slice(CWD_FILE_MAGIC);
    payload.extend_from_slice(&iv);

    let ct_start = payload.len();
    payload.extend_from_slice(raw);
    let mut cipher = Ctr128BE::<Aes128>::new_from_slices(&enc_key[..], &iv)
        .map_err(|_| io::Error::other("invalid AES-128-CTR key/IV"))?;
    cipher.apply_keystream(&mut payload[ct_start..]);

    let mut mac = init_cwd_mac(&mac_key, session, tab_id, &payload[..CWD_HEADER_LEN])?;
    mac.update(&payload[ct_start..]);
    let tag = mac.finalize().into_bytes();
    payload.extend_from_slice(&tag);

    write_private_atomic(&path, &payload)
}

/// Decrypt and verify a tab's persisted working directory, returning `None` if missing,
/// tampered, or unreadable.
pub fn load_tab_cwd_in(
    state_home: &Path,
    session: &str,
    tab_id: u64,
    master: &MasterKey,
) -> Option<PathBuf> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let path = super::paths::tab_cwd_path_in(state_home, session, tab_id);
    let max_len = CWD_HEADER_LEN + CWD_MAX_PATH_BYTES + CWD_TAG_LEN;
    let data = Zeroizing::new(read_bounded_file(&path, max_len).ok()?);
    if data.len() <= CWD_HEADER_LEN + CWD_TAG_LEN
        || data[0] != CWD_FILE_VERSION
        || &data[1..1 + CWD_FILE_MAGIC.len()] != CWD_FILE_MAGIC
    {
        return None;
    }

    let (enc_key, mac_key) = derive_tab_cwd_keys(master, session, tab_id);
    let header = &data[..CWD_HEADER_LEN];
    let iv = &data[1 + CWD_FILE_MAGIC.len()..CWD_HEADER_LEN];
    let tag_start = data.len() - CWD_TAG_LEN;
    let ciphertext = &data[CWD_HEADER_LEN..tag_start];
    let tag = &data[tag_start..];

    let mut mac = init_cwd_mac(&mac_key, session, tab_id, header).ok()?;
    mac.update(ciphertext);
    mac.verify_slice(tag).ok()?;

    let mut plain = Zeroizing::new(ciphertext.to_vec());
    let mut cipher = Ctr128BE::<Aes128>::new_from_slices(&enc_key[..], iv).ok()?;
    cipher.apply_keystream(&mut plain);
    if plain.is_empty() {
        return None;
    }
    Some(PathBuf::from(OsStr::from_bytes(&plain)))
}
