//! Linux-only live restart retaining living PTY sessions via anonymous `memfd_create`
//! (strictly in RAM, never touching disk) and in-place `execve("--restore-fd=<N>")`.

#[cfg(target_os = "linux")]
use std::io;
use std::os::fd::RawFd;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::master_key::MasterKey;
use crate::terminal::VtSnapshot;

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
    pub scrollback_prefix: Vec<u8>,
    #[serde(default)]
    pub pending_writes: Vec<u8>,
    pub vt: VtSnapshot,
}

pub const LIVE_RESTART_FORMAT_VERSION: u32 = 4;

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

    /// Serialize `state` into a brand-new anonymous RAM `memfd_create` descriptor with
    /// `FD_CLOEXEC` cleared so it survives `execve`.
    ///
    /// Wire format: `[meta_len: u32 LE][meta_json][per-tab: replay_len: u32 LE, raw vt_replay bytes]`.
    pub fn write_state_to_memfd(state: &LiveRestartState) -> io::Result<RawFd> {
        let name = CString::new("fooltty-state").unwrap();
        let raw_fd = unsafe { libc::memfd_create(name.as_ptr(), 0) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // Keep FD_CLOEXEC cleared so the child image receives it on execve.
        set_cloexec(raw_fd, false)?;

        let mut file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
        let meta = Zeroizing::new(
            serde_json::to_vec(state)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        );
        let meta_len = u32::try_from(meta.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "metadata too large"))?;
        file.write_all(&meta_len.to_le_bytes())?;
        file.write_all(meta.as_slice())?;
        for tab in &state.tabs {
            let len = u32::try_from(tab.vt.vt_replay.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "vt replay too large"))?;
            file.write_all(&len.to_le_bytes())?;
            file.write_all(&tab.vt.vt_replay)?;
        }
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
        let mut len_buf = [0u8; 4];
        file.read_exact(&mut len_buf)?;
        let meta_len = u32::from_le_bytes(len_buf) as usize;
        let mut meta = Zeroizing::new(vec![0u8; meta_len]);
        file.read_exact(&mut meta)?;
        let mut state: LiveRestartState = serde_json::from_slice(meta.as_slice())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if state.version != LIVE_RESTART_FORMAT_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported live restart version {}", state.version),
            ));
        }
        for tab in &mut state.tabs {
            file.read_exact(&mut len_buf)?;
            let replay_len = u32::from_le_bytes(len_buf) as usize;
            let mut replay = vec![0u8; replay_len];
            file.read_exact(&mut replay)?;
            tab.vt.vt_replay = replay;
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
mod tests {
    use super::*;
    use crate::terminal::TerminalEngine;

    #[test]
    fn parses_restore_fd_and_resolves_deleted_suffix() {
        let args = vec!["fooltty".into(), "--restore-fd=17".into()];
        assert_eq!(parse_restore_fd_arg(&args), Some(17));
        assert_eq!(parse_restore_fd_arg(&["fooltty".into()]), None);
        assert_eq!(
            parse_restore_lock_fd_arg(&["fooltty".into(), "--restore-lock-fd=23".into()]),
            Some(23)
        );
        assert_eq!(parse_restore_lock_fd_arg(&["fooltty".into()]), None);

        let existing = std::env::current_exe().unwrap();
        let deleted_form = PathBuf::from(format!("{} (deleted)", existing.display()));
        assert_eq!(resolve_upgrade_exe_path(deleted_form), existing);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memfd_roundtrip_preserves_window_layout_and_vt_state() {
        let mut engine = TerminalEngine::new(80, 24);
        engine.feed(b"\x1b]0;live-session\x07hello from before restart\r\n");
        let state = LiveRestartState {
            version: LIVE_RESTART_FORMAT_VERSION,
            window_size: (1200.0, 800.0),
            sidebar_width: 240.0,
            split_ratio: 0.72,
            active_tab_id: 3,
            next_tab_id: 4,
            session_name: Some("work".into()),
            runtime_dir: PathBuf::from("/tmp/t-1000-1234"),
            backing_agent_socket: PathBuf::from("/tmp/t-1000-1234/agent"),
            managed_agent_pid: Some(5555),
            askpass_listener_fd: Some(9),
            askpass_socket_path: PathBuf::from("/tmp/t-1000-1234/a"),
            session_lock_fd: None,
            master_key: Some(MasterKey::from_bytes([0x5a; 32])),
            tabs: vec![SavedTabState {
                tab_id: 3,
                shell_pid: 4444,
                pty_master_fd: 11,
                askpass_token: "a".repeat(64),
                ssh_proxy_listener_fd: Some(12),
                ssh_proxy_socket_path: PathBuf::from("/tmp/t-1000-1234/s3"),
                bell_unread: true,
                scrollback_prefix: b"\x1b[24;1H".to_vec(),
                pending_writes: b"pending input".to_vec(),
                vt: engine.export_vt_snapshot(),
            }],
        };

        let fd = linux::write_state_to_memfd(&state).expect("write memfd");
        assert!(fd >= 0);
        let restored = unsafe { linux::read_state_from_memfd(fd) }.expect("read memfd");
        assert_eq!(restored.active_tab_id, 3);
        assert_eq!(restored.session_name.as_deref(), Some("work"));
        assert_eq!(restored.session_lock_fd, None);
        assert_eq!(restored.sidebar_width, 240.0);
        assert_eq!(restored.tabs.len(), 1);
        assert_eq!(restored.tabs[0].vt.title.as_deref(), Some("live-session"));
        assert!(restored.tabs[0].bell_unread);
        assert_eq!(restored.tabs[0].scrollback_prefix, b"\x1b[24;1H");
        assert_eq!(restored.tabs[0].pending_writes, b"pending input");
        assert_eq!(
            restored.master_key.as_ref().map(MasterKey::as_bytes),
            Some(&[0x5a; 32])
        );
    }
}
