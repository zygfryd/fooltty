//! Shared Unix-domain listener lifecycle and bounded accept-loop helpers.

use std::io;
use std::os::fd::{AsRawFd, IntoRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use crate::conn_limit::{ConnectionLimit, ConnectionSlot};

const ACCEPT_POLL_MS: i32 = 80;

/// Owns a bound listener's accept thread and socket path, cleaning up on drop or exec handoff.
pub(crate) struct AcceptThread {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<UnixListener>>,
}

impl AcceptThread {
    pub(crate) fn spawn(
        socket_path: PathBuf,
        thread_name: String,
        listener: UnixListener,
        limit: ConnectionLimit,
        mut on_accept: impl FnMut(UnixStream, ConnectionSlot) + Send + 'static,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let join = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                accept_connections(&listener, &worker_stop, limit, &mut on_accept);
                listener
            })?;
        Ok(Self { socket_path, stop, join: Some(join) })
    }

    pub(crate) fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Stop the accept thread and transfer the owned listener FD for Linux `execve` live restart.
    /// Returns `None` when the accept thread is unavailable so restore can rebind cleanly.
    pub(crate) fn release_for_exec(mut self, context: &str) -> (Option<RawFd>, PathBuf) {
        self.stop.store(true, Ordering::SeqCst);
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
                eprintln!(
                    "fooltty: warning: {context} accept thread unavailable during live restart"
                );
                (None, path)
            }
        }
    }
}

impl Drop for AcceptThread {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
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
    stop: &AtomicBool,
    limit: ConnectionLimit,
    on_accept: &mut dyn FnMut(UnixStream, ConnectionSlot),
) {
    let fd = listener.as_raw_fd();
    while !stop.load(Ordering::SeqCst) {
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let rc = unsafe { libc::poll(&mut pfd, 1, ACCEPT_POLL_MS) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if rc == 0 {
            continue;
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            break;
        }
        if (pfd.revents & libc::POLLIN) == 0 {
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
