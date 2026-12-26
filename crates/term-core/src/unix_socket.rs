//! Shared Unix-domain listener lifecycle and bounded accept-loop helpers.

use std::io;
use std::os::fd::{AsRawFd, IntoRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

pub use crate::conn_limit::{ConnectionLimit, ConnectionSlot};
use crate::pty::{set_cloexec, set_nonblocking};

/// Bind a Unix-domain listener at `path` with `0600` permissions and `FD_CLOEXEC`.
pub fn bind_private_unix_listener(path: &Path) -> io::Result<UnixListener> {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    set_cloexec(listener.as_raw_fd(), true)?;
    Ok(listener)
}

/// Nonblocking check for peer hangup (`POLLHUP | POLLERR | POLLNVAL`).
/// Does NOT treat half-closed clients (`shutdown(Write)`) as disconnected.
pub fn is_peer_hung_up(fd: RawFd) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLHUP | libc::POLLERR,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    rc > 0 && (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
}

/// Nonblocking check for peer hangup, error, or EOF via `MSG_PEEK | MSG_DONTWAIT`.
pub fn is_peer_disconnected_or_eof(fd: RawFd) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLHUP | libc::POLLERR | libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    if rc <= 0 {
        return false;
    }
    let hup = (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0;
    let eof = (pfd.revents & libc::POLLIN) != 0 && {
        let mut b = [0u8; 1];
        unsafe {
            libc::recv(
                fd,
                b.as_mut_ptr().cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            ) == 0
        }
    };
    hup || eof
}

/// Owns a bound listener's accept thread and socket path, cleaning up on drop or exec handoff.
pub struct AcceptThread {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    stop_tx: Option<UnixStream>,
    join: Option<JoinHandle<UnixListener>>,
}

impl AcceptThread {
    pub fn spawn(
        socket_path: PathBuf,
        thread_name: String,
        listener: UnixListener,
        limit: ConnectionLimit,
        mut on_accept: impl FnMut(UnixStream, ConnectionSlot) + Send + 'static,
    ) -> io::Result<Self> {
        let (stop_rx, stop_tx) = UnixStream::pair()?;
        set_nonblocking(stop_rx.as_raw_fd(), true)?;
        set_nonblocking(stop_tx.as_raw_fd(), true)?;
        set_cloexec(stop_rx.as_raw_fd(), true)?;
        set_cloexec(stop_tx.as_raw_fd(), true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let join = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                accept_connections(&listener, &stop_rx, &worker_stop, limit, &mut on_accept);
                listener
            })?;
        Ok(Self {
            socket_path,
            stop,
            stop_tx: Some(stop_tx),
            join: Some(join),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    fn signal_stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(mut tx) = self.stop_tx.take() {
            use std::io::Write;
            let _ = tx.write(&[1u8]);
        }
    }

    /// Stop the accept thread and transfer the owned listener FD for Linux `execve` live restart.
    /// Returns `None` when the accept thread is unavailable so restore can rebind cleanly.
    pub fn release_for_exec(mut self, context: &str) -> (Option<RawFd>, PathBuf) {
        self.signal_stop();
        let listener = self.join.take().and_then(|h| h.join().ok());
        // Prevent Drop from unlinking the socket path.
        let path = std::mem::take(&mut self.socket_path);
        match listener {
            Some(listener) => {
                let fd = listener.into_raw_fd();
                crate::pty::clear_cloexec_for_exec(fd);
                (Some(fd), path)
            }
            None => {
                crate::log::log_warn(format!(
                    "{context} accept thread unavailable during live restart"
                ));
                (None, path)
            }
        }
    }
}

impl Drop for AcceptThread {
    fn drop(&mut self) {
        self.signal_stop();
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
        if !self.socket_path.as_os_str().is_empty() {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

fn accept_connections(
    listener: &UnixListener,
    stop_rx: &UnixStream,
    stop: &AtomicBool,
    limit: ConnectionLimit,
    on_accept: &mut dyn FnMut(UnixStream, ConnectionSlot),
) {
    let fd = listener.as_raw_fd();
    let wake_fd = stop_rx.as_raw_fd();
    while !stop.load(Ordering::SeqCst) {
        let mut pfds = [
            libc::pollfd { fd, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: wake_fd, events: libc::POLLIN, revents: 0 },
        ];
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if rc == 0 {
            continue;
        }
        if pfds[1].revents != 0 || stop.load(Ordering::SeqCst) {
            break;
        }
        if (pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            break;
        }
        if (pfds[0].revents & libc::POLLIN) == 0 {
            continue;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if let Some(slot) = limit.try_acquire() {
                    on_accept(stream, slot);
                }
            }
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests;
