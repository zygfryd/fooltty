//! Per-tab key derivation, append-only AES-128-CTR encryption, HMAC-SHA256 chunk sidecars,
//! and zstd chunk decoding.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use aes::Aes128;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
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
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key)
        .map_err(|_| io::Error::other("invalid chunk MAC key"))?;
    mac.update(header);
    mac.update(&(session.len() as u64).to_le_bytes());
    mac.update(session.as_bytes());
    mac.update(&tab_id.to_le_bytes());
    mac.update(&chunk_id.to_le_bytes());
    Ok(mac)
}

/// Persist the current chunk MAC sidecar after a successful append.
pub fn write_chunk_mac(path: &Path, ciphertext_len: u64, tag: &[u8; 32]) -> io::Result<()> {
    let mut payload = [0u8; MAC_FILE_LEN];
    payload[0] = MAC_VERSION;
    payload[1..1 + MAC_MAGIC.len()].copy_from_slice(MAC_MAGIC);
    payload[1 + MAC_MAGIC.len()..1 + MAC_MAGIC.len() + 8]
        .copy_from_slice(&ciphertext_len.to_le_bytes());
    payload[1 + MAC_MAGIC.len() + 8..].copy_from_slice(tag);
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
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key)
        .map_err(|_| io::Error::other("invalid tab cwd MAC key"))?;
    mac.update(header);
    mac.update(&(session.len() as u64).to_le_bytes());
    mac.update(session.as_bytes());
    mac.update(&tab_id.to_le_bytes());
    Ok(mac)
}

/// Atomically encrypt and authenticate a tab's current working directory (`<tab_id>/cwd`).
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
    getrandom::fill(&mut iv)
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

const MAX_RETAINED_STAGED_CT_CAP: usize = 512 * 1024;
const SHRINK_STAGED_CT_CAP: usize = 64 * 1024;

/// In-memory staging encrypting writer for an active scrollback chunk.
///
/// Compressed bytes are encrypted with AES-128-CTR, folded into the running HMAC-SHA256, and
/// buffered in memory without touching `state_home`. Periodic checkpoints or flushes append only
/// the unsynced ciphertext tail via [`Self::sync_to_disk`], and chunk rotation / shutdown finalize
/// via [`Self::into_finalized`].
pub(crate) struct StagedChunkEncryptWriter {
    chunk_id: u64,
    header: [u8; CHUNK_HEADER_LEN],
    file: Option<fs::File>,
    active_path: Option<PathBuf>,
    cipher: Ctr128BE<Aes128>,
    mac: Hmac<Sha256>,
    ciphertext_len: u64,
    synced_ct_len: u64,
    pending_ct: Vec<u8>,
}

/// A finished zstd+AES-CTR chunk held in memory until the next durable checkpoint or pruned if
/// superseded by newer chunks exceeding the restore budget.
pub(crate) struct StagedFinalizedChunk {
    pub(crate) chunk_id: u64,
    pub(crate) uncompressed_len: u64,
    header: [u8; CHUNK_HEADER_LEN],
    file: Option<fs::File>,
    active_path: Option<PathBuf>,
    synced_ct_len: u64,
    pending_ct: Vec<u8>,
    ciphertext_len: u64,
    mac_tag: [u8; 32],
}

fn open_staged_chunk_file(active_path: &Path, header: &[u8; CHUNK_HEADER_LEN]) -> io::Result<fs::File> {
    let Some(parent) = active_path.parent() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid chunk path"));
    };
    create_private_dir_all(parent)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(active_path)?;
    fs::set_permissions(active_path, fs::Permissions::from_mode(0o600))?;
    file.write_all(header)?;
    file.flush()?;
    Ok(file)
}

pub(crate) fn create_staged_chunk_writer(
    enc_key: &[u8; TAB_KEY_LEN],
    mac_key: &[u8; 32],
    session: &str,
    tab_id: u64,
    chunk_id: u64,
) -> io::Result<StagedChunkEncryptWriter> {
    let mut iv = [0u8; CHUNK_IV_LEN];
    getrandom::fill(&mut iv)
        .map_err(|e| io::Error::other(format!("OS CSPRNG unavailable: {e}")))?;
    let mut header = [0u8; CHUNK_HEADER_LEN];
    header[0] = SCROLLBACK_FILE_VERSION;
    header[1..1 + SCROLLBACK_FILE_MAGIC.len()].copy_from_slice(SCROLLBACK_FILE_MAGIC);
    header[1 + SCROLLBACK_FILE_MAGIC.len()..].copy_from_slice(&iv);
    let cipher = Ctr128BE::<Aes128>::new_from_slices(enc_key, &iv)
        .map_err(|_| io::Error::other("invalid AES-128-CTR key/IV"))?;
    let mac = init_chunk_mac(mac_key, session, tab_id, chunk_id, &header)?;
    Ok(StagedChunkEncryptWriter {
        chunk_id,
        header,
        file: None,
        active_path: None,
        cipher,
        mac,
        ciphertext_len: 0,
        synced_ct_len: 0,
        pending_ct: Vec::new(),
    })
}

impl StagedChunkEncryptWriter {
    pub(crate) fn chunk_id(&self) -> u64 {
        self.chunk_id
    }

    pub(crate) fn pending_bytes(&self) -> usize {
        self.pending_ct.len()
    }

    pub(crate) fn has_unsynced_data(&self) -> bool {
        !self.pending_ct.is_empty()
    }

    pub(crate) fn mac_tag(&self) -> [u8; 32] {
        let clone = self.mac.clone();
        let tag = clone.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&tag);
        out
    }

    /// Append any unsynced ciphertext tail to `active_path`, sync data, and update the MAC sidecar.
    /// On error, unsynced ciphertext remains buffered so a subsequent retry is lossless.
    pub(crate) fn sync_to_disk(&mut self, active_path: &Path) -> io::Result<()> {
        if self.pending_ct.is_empty() {
            return Ok(());
        }
        let mut created_now = false;
        if self.file.is_none() || self.active_path.as_deref() != Some(active_path) {
            if self.file.is_some() && self.synced_ct_len > 0 {
                return Err(io::Error::other("cannot relocate partially synced scrollback chunk"));
            }
            let file = open_staged_chunk_file(active_path, &self.header)?;
            self.file = Some(file);
            self.active_path = Some(active_path.to_path_buf());
            created_now = true;
        }
        let write_res = (|| -> io::Result<()> {
            let file = self.file.as_mut().expect("chunk file opened above");
            file.seek(SeekFrom::Start(CHUNK_HEADER_LEN as u64 + self.synced_ct_len))?;
            file.write_all(&self.pending_ct)?;
            file.flush()?;
            file.sync_data()?;
            let tag = self.mac_tag();
            write_chunk_mac(active_path, self.ciphertext_len, &tag)?;
            Ok(())
        })();
        if let Err(err) = write_res {
            if created_now {
                self.file = None;
                self.active_path = None;
                let _ = fs::remove_file(active_path);
                let _ = fs::remove_file(chunk_mac_path(active_path));
            }
            return Err(err);
        }
        self.synced_ct_len = self.ciphertext_len;
        self.pending_ct.clear();
        if self.pending_ct.capacity() > MAX_RETAINED_STAGED_CT_CAP {
            self.pending_ct.shrink_to(SHRINK_STAGED_CT_CAP);
        }
        Ok(())
    }

    pub(crate) fn discard_on_disk(&mut self) {
        self.file = None;
        if let Some(path) = self.active_path.take() {
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(chunk_mac_path(&path));
        }
    }

    pub(crate) fn into_finalized(self, uncompressed_len: u64) -> StagedFinalizedChunk {
        let mac_tag = self.mac_tag();
        StagedFinalizedChunk {
            chunk_id: self.chunk_id,
            uncompressed_len,
            header: self.header,
            file: self.file,
            active_path: self.active_path,
            synced_ct_len: self.synced_ct_len,
            pending_ct: self.pending_ct,
            ciphertext_len: self.ciphertext_len,
            mac_tag,
        }
    }
}

impl Write for StagedChunkEncryptWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let start = self.pending_ct.len();
        self.pending_ct.extend_from_slice(buf);
        self.cipher.apply_keystream(&mut self.pending_ct[start..]);
        self.mac.update(&self.pending_ct[start..]);
        self.ciphertext_len += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl StagedFinalizedChunk {
    pub(crate) fn pending_bytes(&self) -> usize {
        self.pending_ct.len()
    }

    /// Write any remaining unsynced ciphertext and publish this chunk under `final_path`.
    pub(crate) fn publish_to_disk(&mut self, active_path: &Path, final_path: &Path) -> io::Result<()> {
        let mut created_now = false;
        if self.file.is_none() || self.active_path.as_deref() != Some(active_path) {
            if self.file.is_some() && self.synced_ct_len > 0 {
                return Err(io::Error::other("cannot relocate partially synced scrollback chunk"));
            }
            let file = open_staged_chunk_file(active_path, &self.header)?;
            self.file = Some(file);
            self.active_path = Some(active_path.to_path_buf());
            created_now = true;
        }
        let write_res = (|| -> io::Result<()> {
            let file = self.file.as_mut().expect("chunk file opened above");
            if !self.pending_ct.is_empty() {
                file.seek(SeekFrom::Start(CHUNK_HEADER_LEN as u64 + self.synced_ct_len))?;
                file.write_all(&self.pending_ct)?;
            }
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            if created_now {
                self.file = None;
                self.active_path = None;
                let _ = fs::remove_file(active_path);
                let _ = fs::remove_file(chunk_mac_path(active_path));
            }
            return Err(err);
        }
        // Detach the handle before finalizing; on success it drops at function exit, and on
        // failure for an already-synced chunk we restore it so the next retry can reuse it.
        let mut closed_file = self.file.take();
        if let Err(err) =
            finalize_chunk_file(active_path, final_path, self.ciphertext_len, &self.mac_tag)
        {
            if created_now {
                drop(closed_file.take());
                self.active_path = None;
                let _ = fs::remove_file(active_path);
                let _ = fs::remove_file(chunk_mac_path(active_path));
            } else {
                self.file = closed_file;
            }
            return Err(err);
        }
        self.synced_ct_len = self.ciphertext_len;
        self.pending_ct.clear();
        self.active_path = None;
        Ok(())
    }

    /// Drop in-memory staging buffers and any open handle without unlinking an already-synced
    /// on-disk file (leaving durable cleanup to `prune_old_chunks` once a newer chunk publishes).
    pub(crate) fn discard_memory_only(&mut self) {
        self.file = None;
        self.pending_ct.clear();
        self.active_path = None;
    }

    pub(crate) fn discard(&mut self) {
        self.file = None;
        self.pending_ct.clear();
        if let Some(path) = self.active_path.take() {
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(chunk_mac_path(&path));
        }
    }
}

const CMDHIST_FILE_VERSION: u8 = 1;
const CMDHIST_FILE_MAGIC: &[u8; 8] = b"FTTYCMD1";
const CMDHIST_FILE_HEADER_LEN: usize = 1 + CMDHIST_FILE_MAGIC.len();
const CMDHIST_ENC_INFO_LABEL: &[u8; 25] = b"fooltty-tab-cmdhist-enc-1";
const CMDHIST_MAC_INFO_LABEL: &[u8; 25] = b"fooltty-tab-cmdhist-mac-1";
const CMDHIST_FRAME_PREFIX_LEN: usize = 8 + CHUNK_IV_LEN + 4;
const CMDHIST_TAG_LEN: usize = 32;
pub const CMDHIST_MAX_PLAINTEXT_BYTES: usize = 16 * 1024 * 1024;
const CMDHIST_MAX_FILE_BYTES: usize = CMDHIST_MAX_PLAINTEXT_BYTES + 4 * 1024 * 1024;
const CMDHIST_COMPACT_GROWTH_BYTES: u64 = 2 * 1024 * 1024;
const CMDHIST_COMPACT_MAX_FRAMES: u64 = 1024;
const CMDHIST_COMPACT_HARD_LIMIT_BYTES: u64 = (CMDHIST_MAX_FILE_BYTES - 2 * 1024 * 1024) as u64;
const CMDHIST_ZSTD_LEVEL: i32 = 3;

/// Decoded command history loaded from a tab's append-only encrypted `history` file.
#[derive(Debug, Default)]
pub struct LoadedCommandHistory {
    /// Canonical shell-independent command entries in chronological order (oldest first).
    pub commands: Vec<Zeroizing<Vec<u8>>>,
    /// Next frame sequence number to assign when appending new frames.
    pub next_frame_seq: u64,
    /// Valid authenticated byte length of the on-disk file (excluding any torn trailing frame).
    pub valid_file_len: u64,
}

/// Append-only encrypted writer for a tab's `<tab_id>/history` file.
///
/// Each flush appends one self-authenticated frame (`[seq][iv][ct_len][ciphertext][hmac]`) with
/// a single `write_all` + `sync_data` and no sidecar or rename. Full atomic compaction runs only
/// when the shell replaces/truncates its live histfile or delta growth crosses compaction limits.
pub(crate) struct TabCmdHistAppender {
    path: PathBuf,
    session: String,
    tab_id: u64,
    enc_key: Zeroizing<[u8; TAB_KEY_LEN]>,
    mac_key: Zeroizing<[u8; 32]>,
    file: Option<fs::File>,
    next_frame_seq: u64,
    valid_file_len: u64,
    appended_bytes: u64,
}

pub(crate) fn derive_tab_cmdhist_keys(
    master: &MasterKey,
    session: &str,
    tab_id: u64,
) -> (Zeroizing<[u8; TAB_KEY_LEN]>, Zeroizing<[u8; 32]>) {
    let hkdf = Hkdf::<Sha256>::new(Some(session.as_bytes()), master.as_bytes());
    let mut enc_key = Zeroizing::new([0u8; TAB_KEY_LEN]);
    let mut enc_info = [0u8; 33];
    enc_info[..25].copy_from_slice(CMDHIST_ENC_INFO_LABEL);
    enc_info[25..].copy_from_slice(&tab_id.to_le_bytes());
    hkdf.expand(&enc_info, &mut enc_key[..])
        .expect("HKDF expand output length is valid");

    let mut mac_key = Zeroizing::new([0u8; 32]);
    let mut mac_info = [0u8; 33];
    mac_info[..25].copy_from_slice(CMDHIST_MAC_INFO_LABEL);
    mac_info[25..].copy_from_slice(&tab_id.to_le_bytes());
    hkdf.expand(&mac_info, &mut mac_key[..])
        .expect("HKDF expand output length is valid");
    (enc_key, mac_key)
}

fn cmdhist_file_header() -> [u8; CMDHIST_FILE_HEADER_LEN] {
    let mut header = [0u8; CMDHIST_FILE_HEADER_LEN];
    header[0] = CMDHIST_FILE_VERSION;
    header[1..].copy_from_slice(CMDHIST_FILE_MAGIC);
    header
}

fn init_cmdhist_frame_mac(
    mac_key: &[u8; 32],
    session: &str,
    tab_id: u64,
    file_header: &[u8; CMDHIST_FILE_HEADER_LEN],
    frame_seq: u64,
    iv: &[u8],
    ct_len: u32,
) -> io::Result<Hmac<Sha256>> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key)
        .map_err(|_| io::Error::other("invalid tab cmdhist MAC key"))?;
    mac.update(file_header);
    mac.update(&(session.len() as u64).to_le_bytes());
    mac.update(session.as_bytes());
    mac.update(&tab_id.to_le_bytes());
    mac.update(&frame_seq.to_le_bytes());
    mac.update(iv);
    mac.update(&ct_len.to_le_bytes());
    Ok(mac)
}

/// Encode canonical commands as repeated `[len: u32 LE][cmd bytes]`, capping total bytes to
/// `CMDHIST_MAX_PLAINTEXT_BYTES` by keeping the newest commands.
fn encode_cmdhist_records<T: AsRef<[u8]>>(commands: &[T]) -> Zeroizing<Vec<u8>> {
    let mut start = commands.len();
    let mut total_bytes = 0usize;
    for (idx, cmd) in commands.iter().enumerate().rev() {
        let len = cmd.as_ref().len();
        let rec_len = 4usize.saturating_add(len);
        if total_bytes.saturating_add(rec_len) > CMDHIST_MAX_PLAINTEXT_BYTES {
            break;
        }
        total_bytes += rec_len;
        start = idx;
    }
    let mut encoded = Zeroizing::new(Vec::with_capacity(total_bytes));
    for cmd in &commands[start..] {
        let bytes = cmd.as_ref();
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        encoded.extend_from_slice(&len.to_le_bytes());
        encoded.extend_from_slice(&bytes[..len as usize]);
    }
    encoded
}

fn decode_cmdhist_records(
    raw: &[u8],
    out: &mut Vec<Zeroizing<Vec<u8>>>,
    total_cmd_bytes: &mut usize,
) -> io::Result<()> {
    let mut pos = 0usize;
    while pos < raw.len() {
        if pos + 4 > raw.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated command history record length",
            ));
        }
        let len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos.checked_add(len).is_none_or(|end| end > raw.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated command history record body",
            ));
        }
        *total_cmd_bytes = total_cmd_bytes.saturating_add(4 + len);
        out.push(Zeroizing::new(raw[pos..pos + len].to_vec()));
        pos += len;
    }
    Ok(())
}

fn trim_commands_to_budget(commands: &mut Vec<Zeroizing<Vec<u8>>>) {
    let mut total = 0usize;
    let mut keep_from = commands.len();
    for (idx, cmd) in commands.iter().enumerate().rev() {
        let rec_len = 4usize.saturating_add(cmd.len());
        if total.saturating_add(rec_len) > CMDHIST_MAX_PLAINTEXT_BYTES {
            break;
        }
        total += rec_len;
        keep_from = idx;
    }
    if keep_from > 0 {
        commands.drain(..keep_from);
    }
}

fn build_cmdhist_frame<T: AsRef<[u8]>>(
    session: &str,
    tab_id: u64,
    enc_key: &[u8; TAB_KEY_LEN],
    mac_key: &[u8; 32],
    frame_seq: u64,
    commands: &[T],
) -> io::Result<Vec<u8>> {
    let encoded = encode_cmdhist_records(commands);
    let mut compressed = Zeroizing::new(Vec::new());
    {
        let mut encoder = zstd::stream::write::Encoder::new(&mut *compressed, CMDHIST_ZSTD_LEVEL)?;
        encoder.write_all(&encoded)?;
        encoder.finish()?;
    }
    let ct_len = u32::try_from(compressed.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "command history frame too large"))?;

    let mut iv = [0u8; CHUNK_IV_LEN];
    getrandom::fill(&mut iv)
        .map_err(|e| io::Error::other(format!("OS CSPRNG unavailable: {e}")))?;

    let file_header = cmdhist_file_header();
    let mut frame =
        Vec::with_capacity(CMDHIST_FRAME_PREFIX_LEN + compressed.len() + CMDHIST_TAG_LEN);
    frame.extend_from_slice(&frame_seq.to_le_bytes());
    frame.extend_from_slice(&iv);
    frame.extend_from_slice(&ct_len.to_le_bytes());
    let ct_start = frame.len();
    frame.extend_from_slice(&compressed);

    let mut cipher = Ctr128BE::<Aes128>::new_from_slices(enc_key, &iv)
        .map_err(|_| io::Error::other("invalid AES-128-CTR key/IV"))?;
    cipher.apply_keystream(&mut frame[ct_start..]);

    let mut mac = init_cmdhist_frame_mac(
        mac_key,
        session,
        tab_id,
        &file_header,
        frame_seq,
        &iv,
        ct_len,
    )?;
    mac.update(&frame[ct_start..]);
    let tag = mac.finalize().into_bytes();
    frame.extend_from_slice(&tag);
    Ok(frame)
}

impl TabCmdHistAppender {
    pub(crate) fn new(
        state_home: &Path,
        session: &str,
        tab_id: u64,
        master: &MasterKey,
        next_frame_seq: u64,
        valid_file_len: u64,
    ) -> Self {
        let (enc_key, mac_key) = derive_tab_cmdhist_keys(master, session, tab_id);
        Self {
            path: super::paths::tab_cmdhist_path_in(state_home, session, tab_id),
            session: session.to_string(),
            tab_id,
            enc_key,
            mac_key,
            file: None,
            next_frame_seq,
            valid_file_len,
            appended_bytes: 0,
        }
    }

    /// Whether delta frames accumulated since the last compaction justify rewriting a single
    /// compacted base frame. Never triggers when only the compacted base frame (`seq == 0`) exists,
    /// avoiding repeated full rewrites when the base history itself is large.
    pub(crate) fn should_compact(&self) -> bool {
        self.next_frame_seq > 1
            && (self.appended_bytes >= CMDHIST_COMPACT_GROWTH_BYTES
                || self.next_frame_seq >= CMDHIST_COMPACT_MAX_FRAMES
                || self.valid_file_len >= CMDHIST_COMPACT_HARD_LIMIT_BYTES)
    }

    /// Append one self-authenticated encrypted frame to `<tab_id>/history` without rewriting the
    /// file or creating a sidecar.
    pub(crate) fn append_commands<T: AsRef<[u8]>>(&mut self, commands: &[T]) -> io::Result<()> {
        if commands.is_empty() {
            return Ok(());
        }
        let frame = build_cmdhist_frame(
            &self.session,
            self.tab_id,
            &self.enc_key,
            &self.mac_key,
            self.next_frame_seq,
            commands,
        )?;
        let mut created_now = false;
        if self.file.is_none() {
            if self.next_frame_seq == 0 && self.valid_file_len == 0 {
                let Some(parent) = self.path.parent() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid command history path",
                    ));
                };
                create_private_dir_all(parent)?;
                let mut file = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&self.path)?;
                fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))?;
                let header = cmdhist_file_header();
                file.write_all(&header)?;
                self.valid_file_len = header.len() as u64;
                self.file = Some(file);
                created_now = true;
            } else {
                let file = OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&self.path)?;
                let meta = file.metadata()?;
                if !meta.file_type().is_file() || meta.len() < self.valid_file_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "command history file shrunk unexpectedly",
                    ));
                }
                if meta.len() > self.valid_file_len {
                    // Clean up any torn trailing frame from an earlier crash before appending.
                    file.set_len(self.valid_file_len)?;
                }
                self.file = Some(file);
            }
        }
        let write_res = (|| -> io::Result<()> {
            let file = self.file.as_mut().expect("history file opened above");
            file.seek(SeekFrom::Start(self.valid_file_len))?;
            file.write_all(&frame)?;
            file.flush()?;
            file.sync_data()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            if created_now {
                self.file = None;
                self.valid_file_len = 0;
                let _ = fs::remove_file(&self.path);
            } else if let Some(file) = self.file.as_mut() {
                let _ = file.set_len(self.valid_file_len);
            }
            return Err(err);
        }
        if created_now && let Some(parent) = self.path.parent() {
            sync_parent_dir_or_warn(parent, &self.path);
        }
        let frame_len = frame.len() as u64;
        self.valid_file_len += frame_len;
        self.appended_bytes = self.appended_bytes.saturating_add(frame_len);
        self.next_frame_seq = self.next_frame_seq.saturating_add(1);
        Ok(())
    }

    /// Atomically replace `<tab_id>/history` with a single compacted frame (`frame_seq = 0`).
    /// Used on initial seed persistence, shell histfile truncation/compaction, or log compaction.
    pub(crate) fn rewrite_compacted<T: AsRef<[u8]>>(&mut self, commands: &[T]) -> io::Result<()> {
        self.file = None;
        let header = cmdhist_file_header();
        let mut payload = Vec::with_capacity(header.len() + 256);
        payload.extend_from_slice(&header);
        let next_seq = if commands.is_empty() {
            0
        } else {
            let frame = build_cmdhist_frame(
                &self.session,
                self.tab_id,
                &self.enc_key,
                &self.mac_key,
                0,
                commands,
            )?;
            payload.extend_from_slice(&frame);
            1
        };
        write_private_atomic(&self.path, &payload)?;
        self.next_frame_seq = next_seq;
        self.valid_file_len = payload.len() as u64;
        self.appended_bytes = 0;
        Ok(())
    }
}

/// Atomically write a compacted, shell-independent encrypted `<tab_id>/history` file.
pub fn save_tab_cmdhist_in<T: AsRef<[u8]>>(
    state_home: &Path,
    session: &str,
    tab_id: u64,
    master: &MasterKey,
    commands: &[T],
) -> io::Result<()> {
    let mut appender = TabCmdHistAppender::new(state_home, session, tab_id, master, 0, 0);
    appender.rewrite_compacted(commands)
}

/// Load and verify all authenticated frames from an explicit encrypted command history file path.
///
/// If a crash left a partial trailing frame after at least one valid frame, keeps all verified
/// leading frames and reports `valid_file_len`.
pub fn load_cmdhist_file(
    path: &Path,
    master: &MasterKey,
    session: &str,
    tab_id: u64,
) -> io::Result<LoadedCommandHistory> {
    let data = Zeroizing::new(read_bounded_file(path, CMDHIST_MAX_FILE_BYTES)?);
    if data.len() < CMDHIST_FILE_HEADER_LEN
        || &data[1..CMDHIST_FILE_HEADER_LEN] != CMDHIST_FILE_MAGIC
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid command history header",
        ));
    }
    if data[0] != CMDHIST_FILE_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported command history file version {}", data[0]),
        ));
    }
    let mut file_header = [0u8; CMDHIST_FILE_HEADER_LEN];
    file_header.copy_from_slice(&data[..CMDHIST_FILE_HEADER_LEN]);

    let (enc_key, mac_key) = derive_tab_cmdhist_keys(master, session, tab_id);
    let mut pos = CMDHIST_FILE_HEADER_LEN;
    let mut expected_seq = 0u64;
    let mut commands = Vec::new();
    let mut total_cmd_bytes = 0usize;

    while pos < data.len() {
        let frame_res = (|| -> io::Result<(usize, Zeroizing<Vec<u8>>)> {
            if pos + CMDHIST_FRAME_PREFIX_LEN + CMDHIST_TAG_LEN > data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated command history frame header",
                ));
            }
            let seq = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
            if seq != expected_seq {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "command history frame sequence mismatch",
                ));
            }
            let iv = &data[pos + 8..pos + 8 + CHUNK_IV_LEN];
            let ct_len = u32::from_le_bytes(
                data[pos + 8 + CHUNK_IV_LEN..pos + CMDHIST_FRAME_PREFIX_LEN]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let ct_start = pos + CMDHIST_FRAME_PREFIX_LEN;
            let ct_end = ct_start
                .checked_add(ct_len)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
            let frame_end = ct_end
                .checked_add(CMDHIST_TAG_LEN)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
            if frame_end > data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated command history frame body",
                ));
            }
            let ciphertext = &data[ct_start..ct_end];
            let tag = &data[ct_end..frame_end];

            let mut mac = init_cmdhist_frame_mac(
                &mac_key,
                session,
                tab_id,
                &file_header,
                seq,
                iv,
                ct_len as u32,
            )?;
            mac.update(ciphertext);
            mac.verify_slice(tag).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "command history authentication failed")
            })?;

            let mut compressed = Zeroizing::new(ciphertext.to_vec());
            let mut cipher = Ctr128BE::<Aes128>::new_from_slices(&enc_key[..], iv)
                .map_err(|_| io::Error::other("invalid AES-128-CTR key/IV"))?;
            cipher.apply_keystream(&mut compressed);

            let decoder = zstd::stream::Decoder::new(compressed.as_slice()).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("command history decode failed: {err}"),
                )
            })?;
            let mut raw = Zeroizing::new(Vec::new());
            let mut limited = decoder.take(CMDHIST_MAX_PLAINTEXT_BYTES as u64 + 1);
            let mut buf = Zeroizing::new([0u8; 64 * 1024]);
            loop {
                match limited.read(&mut buf[..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        if raw.len() + n > CMDHIST_MAX_PLAINTEXT_BYTES {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "command history frame too large",
                            ));
                        }
                        raw.extend_from_slice(&buf[..n]);
                    }
                    Err(err) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("command history decode failed: {err}"),
                        ));
                    }
                }
            }
            Ok((frame_end, raw))
        })();

        match frame_res {
            Ok((frame_end, raw)) => {
                decode_cmdhist_records(&raw, &mut commands, &mut total_cmd_bytes)?;
                pos = frame_end;
                expected_seq = expected_seq.saturating_add(1);
            }
            Err(err) => {
                // If at least one frame verified cleanly and only a torn trailing frame remains,
                // keep the verified prefix (power-loss recovery); otherwise fail closed.
                if expected_seq > 0 {
                    crate::log::log_warn(format!(
                        "ignoring incomplete trailing command history frame for tab {tab_id}: {err}"
                    ));
                    break;
                }
                return Err(err);
            }
        }
    }

    if total_cmd_bytes > CMDHIST_MAX_PLAINTEXT_BYTES {
        trim_commands_to_budget(&mut commands);
    }

    Ok(LoadedCommandHistory {
        commands,
        next_frame_seq: expected_seq,
        valid_file_len: pos as u64,
    })
}

/// Load and verify all authenticated frames from a tab's `<tab_id>/history` file.
///
/// Returns `Ok(None)` when no history file exists yet. If a crash left a partial trailing frame
/// after at least one valid frame, keeps all verified leading frames and reports `valid_file_len`
/// so the next append truncates only the torn tail.
pub fn load_tab_cmdhist_in(
    state_home: &Path,
    session: &str,
    tab_id: u64,
    master: &MasterKey,
) -> io::Result<Option<LoadedCommandHistory>> {
    let path = super::paths::tab_cmdhist_path_in(state_home, session, tab_id);
    match load_cmdhist_file(&path, master, session, tab_id) {
        Ok(loaded) => Ok(Some(loaded)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

