//! Exclusive per-session `flock` and `execve` live-restart handoff.

use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use super::fs_util::create_private_dir_all;
use super::paths::{SESSION_LOCK_FILE, session_history_dir_in};

/// Acquire an exclusive non-blocking flock for a named session; held for process lifetime.
pub fn acquire_session_lock(state_home: &Path, session: &str) -> io::Result<fs::File> {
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
pub fn release_session_lock_for_exec(lock: &mut Option<fs::File>) -> Option<RawFd> {
    let file = lock.take()?;
    let fd = file.into_raw_fd();
    crate::pty::clear_cloexec_for_exec(fd);
    Some(fd)
}

/// Take ownership of a session lock FD inherited across `execve` and restore `FD_CLOEXEC`.
///
/// # Safety
/// `raw_fd` must be a valid, open file descriptor inherited from this process's live restart.
pub unsafe fn adopt_inherited_session_lock(raw_fd: RawFd) -> io::Result<fs::File> {
    let file = unsafe { fs::File::from_raw_fd(raw_fd) };
    crate::pty::set_cloexec(file.as_raw_fd(), true)?;
    Ok(file)
}
