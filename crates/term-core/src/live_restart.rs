//! Linux-only live restart retaining living PTY sessions via anonymous `memfd_create`
//! (strictly in RAM, never touching disk) and in-place `execve("--restore-fd=<N>")`.

#[cfg(target_os = "linux")]
use std::io;
use std::os::fd::RawFd;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::master_key::MasterKey;
use crate::terminal::VtSnapshot;

/// Envelope magic identifying the binary live-restart format.
#[cfg(target_os = "linux")]
const LIVE_RESTART_ENVELOPE_MAGIC: &[u8; 8] = b"FTTYRSTB";
/// Light zstd level: fast enough for a restart handoff while shrinking terminal replay data.
#[cfg(target_os = "linux")]
const LIVE_RESTART_ZSTD_LEVEL: i32 = 1;
#[cfg(target_os = "linux")]
const MAX_LIVE_RESTART_META_BYTES: usize = 16 * 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_LIVE_RESTART_BINARY_BYTES: u64 = 512 * 1024 * 1024;

/// Complete serializable window & session snapshot carried across an in-place Linux `execve`.
/// Remembered SSH signature decisions are intentionally excluded so they clear on restart.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LiveRestartState {
    pub version: u32,
    pub window_size: (f32, f32),
    pub sidebar_width: f32,
    pub split_ratio: f32,
    pub active_tab_id: u64,
    pub next_tab_id: u64,
    /// Optional named session selected with `--session`; enables session persistence & master key.
    pub session_name: Option<String>,
    pub runtime_dir: PathBuf,
    pub backing_agent_socket: PathBuf,
    pub managed_agent_pid: Option<i32>,
    pub askpass_listener_fd: Option<RawFd>,
    pub askpass_socket_path: PathBuf,
    /// Session lock FD kept open across `execve`; passed via `--restore-lock-fd=<N>` rather
    /// than the memfd metadata so even a failed state read can close it cleanly.
    #[serde(skip)]
    pub session_lock_fd: Option<RawFd>,
    /// Derived in-memory master key carried across the RAM-only memfd live restart.
    pub master_key: Option<MasterKey>,
    pub tabs: Vec<SavedTabState>,
}

/// Per-tab metadata, inherited FDs, and full VT snapshot carried across live restart.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedTabState {
    pub tab_id: u64,
    pub shell_pid: i32,
    pub pty_master_fd: RawFd,
    pub askpass_token: String,
    pub ssh_proxy_listener_fd: Option<RawFd>,
    pub ssh_proxy_socket_path: PathBuf,
    pub bell_unread: bool,
    #[serde(default)]
    pub shell_history: Option<crate::shell_history::TabShellHistory>,
    #[serde(skip)]
    pub scrollback_prefix: Vec<u8>,
    #[serde(skip)]
    pub pending_writes: Vec<u8>,
    pub vt: VtSnapshot,
}

pub const LIVE_RESTART_FORMAT_VERSION: u32 = 6;

fn parse_fd_arg(args: &[String], prefix: &str) -> Option<RawFd> {
    for arg in args {
        if let Some(val) = arg.strip_prefix(prefix)
            && let Ok(fd) = val.parse::<RawFd>()
                && fd >= 0 {
                    return Some(fd);
                }
    }
    None
}

/// Parse `--restore-fd=<N>` from CLI arguments if present.
pub fn parse_restore_fd_arg(args: &[String]) -> Option<RawFd> {
    parse_fd_arg(args, "--restore-fd=")
}

/// Parse `--restore-lock-fd=<N>` from CLI arguments if present.
pub fn parse_restore_lock_fd_arg(args: &[String]) -> Option<RawFd> {
    parse_fd_arg(args, "--restore-lock-fd=")
}

/// Resolve the executable path to `execve`, stripping Linux's `" (deleted)"` suffix
/// so an upgraded binary installed in-place is launched cleanly.
pub fn resolve_upgrade_exe_path(current_exe: PathBuf) -> PathBuf {
    let s = current_exe.to_string_lossy();
    if let Some(stripped) = s.strip_suffix(" (deleted)") {
        let candidate = PathBuf::from(stripped);
        if candidate.exists() {
            return candidate;
        }
    }
    current_exe
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use std::ffi::CString;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};

    use crate::pty::set_cloexec;
    use zeroize::Zeroizing;

    fn invalid_data(message: impl Into<String>) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message.into())
    }

    fn read_exact_checked<R: Read>(
        reader: &mut R,
        buf: &mut [u8],
        context: &str,
    ) -> io::Result<()> {
        match reader.read_exact(buf) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                Err(invalid_data(format!("truncated live restart {context}")))
            }
            Err(err) => Err(err),
        }
    }

    fn blob_len(data: &[u8]) -> io::Result<u32> {
        u32::try_from(data.len())
            .map_err(|_| invalid_data("live restart blob too large"))
    }

    fn write_blob<W: Write>(writer: &mut W, data: &[u8]) -> io::Result<()> {
        let len = blob_len(data)?;
        writer.write_all(&len.to_le_bytes())?;
        writer.write_all(data)?;
        Ok(())
    }

    fn read_blob<R: Read>(reader: &mut R, remaining: &mut u64) -> io::Result<Vec<u8>> {
        if *remaining < 4 {
            return Err(invalid_data("truncated live restart binary payload"));
        }
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf).map_err(|err| {
            invalid_data(format!("failed to read live restart binary payload: {err}"))
        })?;
        *remaining -= 4;
        let len = u64::from(u32::from_le_bytes(len_buf));
        if len > *remaining {
            return Err(invalid_data("invalid live restart blob length"));
        }
        let mut out = Vec::with_capacity(len.min(64 * 1024) as usize);
        let mut left = len;
        let mut buf = [0u8; 64 * 1024];
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            let n = loop {
                match reader.read(&mut buf[..want]) {
                    Ok(n) => break n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        return Err(invalid_data(format!(
                            "failed to read live restart binary payload: {err}"
                        )));
                    }
                }
            };
            if n == 0 {
                return Err(invalid_data("truncated live restart binary payload"));
            }
            out.extend_from_slice(&buf[..n]);
            left -= n as u64;
        }
        *remaining -= len;
        Ok(out)
    }

    fn raw_binary_len(tabs: &[SavedTabState]) -> io::Result<u64> {
        let mut len = 0u64;
        for tab in tabs {
            for blob in [&tab.scrollback_prefix, &tab.pending_writes, &tab.vt.vt_replay] {
                let blob_len = u64::from(blob_len(blob)?);
                len = len
                    .checked_add(4)
                    .and_then(|value| value.checked_add(blob_len))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "live restart binary payload too large",
                        )
                    })?;
            }
        }
        if len > MAX_LIVE_RESTART_BINARY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "live restart binary payload too large",
            ));
        }
        Ok(len)
    }

    /// Serialize `state` into a brand-new anonymous RAM `memfd_create` descriptor with
    /// `FD_CLOEXEC` cleared so it survives `execve`.
    ///
    /// Wire format:
    /// `[magic: 8][meta_len: u32 LE][meta_json][raw_len: u64 LE][compressed_len: u64 LE][zstd stream]`
    ///
    /// Byte fields (`scrollback_prefix`, `pending_writes`, and `vt_replay`) are omitted from
    /// the JSON metadata and carried in the zstd-compressed binary channel, in tab order.
    pub fn write_state_to_memfd(state: &LiveRestartState) -> io::Result<RawFd> {
        let raw_len = raw_binary_len(&state.tabs)?;
        let meta = Zeroizing::new(
            serde_json::to_vec(state)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        );
        if meta.len() > MAX_LIVE_RESTART_META_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "live restart metadata too large",
            ));
        }
        let meta_len = u32::try_from(meta.len())
            .map_err(|_| invalid_data("metadata too large"))?;

        let name = CString::new("fooltty-state").unwrap();
        let raw_fd = unsafe { libc::memfd_create(name.as_ptr(), 0) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // Keep FD_CLOEXEC cleared so the child image receives it on execve.
        if let Err(err) = set_cloexec(raw_fd, false) {
            unsafe { libc::close(raw_fd) };
            return Err(err);
        }

        let mut file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
        file.write_all(LIVE_RESTART_ENVELOPE_MAGIC)?;
        file.write_all(&meta_len.to_le_bytes())?;
        file.write_all(meta.as_slice())?;
        file.write_all(&raw_len.to_le_bytes())?;
        let compressed_len_pos = file.stream_position()?;
        file.write_all(&0u64.to_le_bytes())?;
        let compressed_start = file.stream_position()?;
        {
            let mut encoder =
                zstd::stream::write::Encoder::new(&mut file, LIVE_RESTART_ZSTD_LEVEL)?;
            for tab in &state.tabs {
                write_blob(&mut encoder, &tab.scrollback_prefix)?;
                write_blob(&mut encoder, &tab.pending_writes)?;
                write_blob(&mut encoder, &tab.vt.vt_replay)?;
            }
            let _ = encoder.finish()?;
        }
        let compressed_end = file.stream_position()?;
        let compressed_len = compressed_end - compressed_start;
        file.seek(SeekFrom::Start(compressed_len_pos))?;
        file.write_all(&compressed_len.to_le_bytes())?;
        file.flush()?;
        file.seek(SeekFrom::Start(0))?;

        Ok(file.into_raw_fd())
    }

    /// Read and close the inherited `memfd` descriptor from `--restore-fd=<N>`.
    ///
    /// # Safety
    /// `raw_fd` must be the valid `memfd` descriptor passed to this process via `--restore-fd`.
    pub unsafe fn read_state_from_memfd(raw_fd: RawFd) -> io::Result<LiveRestartState> {
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let mut file = std::fs::File::from(owned);
        file.seek(SeekFrom::Start(0))?;
        let mut magic = [0u8; 8];
        read_exact_checked(&mut file, &mut magic, "envelope magic")?;
        if &magic != LIVE_RESTART_ENVELOPE_MAGIC {
            return Err(invalid_data("invalid live restart envelope magic"));
        }
        let mut len_buf = [0u8; 4];
        read_exact_checked(&mut file, &mut len_buf, "metadata length")?;
        let meta_len = u32::from_le_bytes(len_buf) as usize;
        if meta_len > MAX_LIVE_RESTART_META_BYTES {
            return Err(invalid_data("live restart metadata too large"));
        }
        let mut meta = Zeroizing::new(vec![0u8; meta_len]);
        read_exact_checked(&mut file, &mut meta, "metadata")?;
        let mut state: LiveRestartState = serde_json::from_slice(meta.as_slice())
            .map_err(|err| invalid_data(err.to_string()))?;
        if state.version != LIVE_RESTART_FORMAT_VERSION {
            return Err(invalid_data(format!(
                "unsupported live restart version {}",
                state.version
            )));
        }
        let mut len_buf = [0u8; 8];
        read_exact_checked(&mut file, &mut len_buf, "binary lengths")?;
        let raw_len = u64::from_le_bytes(len_buf);
        read_exact_checked(&mut file, &mut len_buf, "binary lengths")?;
        let compressed_len = u64::from_le_bytes(len_buf);
        if raw_len > MAX_LIVE_RESTART_BINARY_BYTES {
            return Err(invalid_data("live restart binary payload too large"));
        }
        let file_pos = file.stream_position()?;
        let file_len = file.metadata()?.len();
        let remaining_file = file_len
            .checked_sub(file_pos)
            .ok_or_else(|| invalid_data("invalid live restart binary payload offset"))?;
        if compressed_len > remaining_file {
            return Err(invalid_data("truncated live restart binary payload"));
        }
        if compressed_len < remaining_file {
            return Err(invalid_data("trailing live restart binary payload"));
        }
        let bounded = (&mut file).take(compressed_len);
        let decoder = zstd::stream::read::Decoder::new(bounded)
            .map_err(|err| invalid_data(format!("invalid live restart binary stream: {err}")))?;
        let mut raw_reader = decoder.take(raw_len.saturating_add(1));
        let mut remaining = raw_len;
        for tab in &mut state.tabs {
            tab.scrollback_prefix = read_blob(&mut raw_reader, &mut remaining)?;
            tab.pending_writes = read_blob(&mut raw_reader, &mut remaining)?;
            tab.vt.vt_replay = read_blob(&mut raw_reader, &mut remaining)?;
        }
        if remaining != 0 {
            return Err(invalid_data("live restart binary payload length mismatch"));
        }
        let mut extra = [0u8; 1];
        let extra_n = loop {
            match raw_reader.read(&mut extra) {
                Ok(n) => break n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(invalid_data(format!(
                        "failed to read live restart binary payload: {err}"
                    )));
                }
            }
        };
        if extra_n != 0 {
            return Err(invalid_data("trailing live restart binary payload"));
        }
        // `reader` closes the memfd automatically on drop.
        Ok(state)
    }

    /// Replace the current process image in-place via `execve(exe, [exe, "--restore-fd=<N>",
    /// "--restore-lock-fd=<N>"], environ)`. Returns only on error, allowing the caller to stay
    /// alive without losing sessions.
    pub fn exec_in_place(memfd: RawFd, session_lock_fd: Option<RawFd>) -> io::Error {
        let exe = match std::env::current_exe() {
            Ok(p) => resolve_upgrade_exe_path(p),
            Err(e) => return e,
        };
        let Ok(c_exe) = CString::new(exe.as_os_str().as_encoded_bytes()) else {
            return io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in exe path");
        };
        let Ok(c_arg) = CString::new(format!("--restore-fd={memfd}")) else {
            return io::Error::new(io::ErrorKind::InvalidInput, "invalid restore-fd arg");
        };
        let c_lock_arg = match session_lock_fd {
            Some(fd) => match CString::new(format!("--restore-lock-fd={fd}")) {
                Ok(arg) => Some(arg),
                Err(_) => {
                    return io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid restore-lock-fd arg",
                    );
                }
            },
            None => None,
        };

        let mut argv: Vec<*const libc::c_char> = Vec::with_capacity(4);
        argv.push(c_exe.as_ptr());
        argv.push(c_arg.as_ptr());
        if let Some(arg) = &c_lock_arg {
            argv.push(arg.as_ptr());
        }
        argv.push(std::ptr::null());
        let env_cstrings: Vec<CString> = std::env::vars_os()
            .filter_map(|(k, v)| {
                let mut bytes = k.into_encoded_bytes();
                bytes.push(b'=');
                bytes.extend_from_slice(&v.into_encoded_bytes());
                CString::new(bytes).ok()
            })
            .collect();
        let mut envp: Vec<*const libc::c_char> = env_cstrings.iter().map(|s| s.as_ptr()).collect();
        envp.push(std::ptr::null());

        unsafe {
            libc::execve(c_exe.as_ptr(), argv.as_ptr(), envp.as_ptr());
        }
        io::Error::last_os_error()
    }
}

#[cfg(test)]
mod tests;
