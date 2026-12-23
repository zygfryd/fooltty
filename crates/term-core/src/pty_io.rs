//! Background PTY reader/writer thread and bounded nonblocking input queue.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use zeroize::{Zeroize, Zeroizing};

use crate::pty::{PtySession, is_fd_termios_password_prompt};

/// Events delivered from a tab's background PTY reader thread to the UI poll loop.
pub enum PtyMsg {
    Output(Vec<u8>),
    /// Emitted when PTY `termios` `!ECHO && ICANON` transitions even without new stdout bytes.
    TermiosChanged,
    Exited,
}

const MAX_PTY_WRITE_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PTY_WRITE_CHUNKS: usize = 1024;
const PTY_WRITE_DRAIN_BUDGET_BYTES: usize = 64 * 1024;

struct QueuedChunk {
    data: Zeroizing<Vec<u8>>,
    offset: usize,
}

#[derive(Default)]
struct PtyWriteState {
    chunks: VecDeque<QueuedChunk>,
    queued_bytes: usize,
    pending_since: Option<Instant>,
}

struct PtyWriteQueue {
    state: Mutex<PtyWriteState>,
    wake_read: UnixStream,
    wake_write: UnixStream,
    overflow_reported: AtomicBool,
}

impl PtyWriteQueue {
    fn new() -> io::Result<Self> {
        let (wake_read, wake_write) = UnixStream::pair()?;
        wake_read.set_nonblocking(true)?;
        wake_write.set_nonblocking(true)?;
        Ok(Self {
            state: Mutex::new(PtyWriteState::default()),
            wake_read,
            wake_write,
            overflow_reported: AtomicBool::new(false),
        })
    }

    fn report_overflow(&self) {
        if !self.overflow_reported.swap(true, Ordering::Relaxed) {
            eprintln!("fooltty: warning: PTY input queue full; dropping input");
        }
    }

    fn signal_wake(&self) {
        let byte = 1u8;
        loop {
            let n = unsafe {
                libc::write(self.wake_write.as_raw_fd(), (&byte as *const u8).cast(), 1)
            };
            if n >= 0 {
                return;
            }
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return;
            }
        }
    }

    fn drain_wake(&self) {
        let mut buf = [0u8; 64];
        loop {
            let n = unsafe {
                libc::read(self.wake_read.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
            };
            if n > 0 {
                continue;
            }
            if n == 0 {
                return;
            }
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return;
            }
        }
    }

    fn enqueue(&self, pty: &PtySession, bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return true;
        }
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.queued_bytes > 0 {
                if bytes.len() > MAX_PTY_WRITE_QUEUE_BYTES
                    || state.queued_bytes.saturating_add(bytes.len()) > MAX_PTY_WRITE_QUEUE_BYTES
                    || state.chunks.len() >= MAX_PTY_WRITE_CHUNKS
                {
                    drop(state);
                    self.report_overflow();
                    return false;
                }
                state.chunks.push_back(QueuedChunk {
                    data: Zeroizing::new(bytes.to_vec()),
                    offset: 0,
                });
                state.queued_bytes += bytes.len();
                state.pending_since.get_or_insert_with(Instant::now);
                drop(state);
                self.signal_wake();
                return true;
            }
        }

        let mut remaining = bytes;
        let mut direct_written = 0usize;
        while !remaining.is_empty() && direct_written < MAX_PTY_WRITE_QUEUE_BYTES {
            match pty.try_write(remaining) {
                Ok(0) => return false,
                Ok(n) => {
                    direct_written += n;
                    remaining = &remaining[n..];
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        if remaining.is_empty() {
            self.overflow_reported.store(false, Ordering::Relaxed);
            return true;
        }
        if remaining.len() > MAX_PTY_WRITE_QUEUE_BYTES {
            self.report_overflow();
            return false;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.queued_bytes.saturating_add(remaining.len()) > MAX_PTY_WRITE_QUEUE_BYTES
            || state.chunks.len() >= MAX_PTY_WRITE_CHUNKS
        {
            drop(state);
            self.report_overflow();
            return false;
        }
        state.chunks.push_back(QueuedChunk {
            data: Zeroizing::new(remaining.to_vec()),
            offset: 0,
        });
        state.queued_bytes = state.queued_bytes.saturating_add(remaining.len());
        state.pending_since.get_or_insert_with(Instant::now);
        drop(state);
        self.signal_wake();
        true
    }

    /// Attempt to flush queued input; returns true while bytes still remain queued.
    fn drain(&self, fd: RawFd) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut written_this_call = 0usize;
        loop {
            let Some(chunk) = state.chunks.front() else {
                state.pending_since = None;
                self.overflow_reported.store(false, Ordering::Relaxed);
                return false;
            };
            let offset = chunk.offset;
            let remaining = chunk.data.len().saturating_sub(offset);
            if remaining == 0 {
                state.chunks.pop_front();
                continue;
            }
            let n = unsafe { libc::write(fd, chunk.data[offset..].as_ptr().cast(), remaining) };
            if n > 0 {
                let n = n as usize;
                let complete = {
                    let chunk = state.chunks.front_mut().expect("chunk present");
                    chunk.data[offset..offset + n].zeroize();
                    chunk.offset += n;
                    chunk.offset == chunk.data.len()
                };
                state.queued_bytes = state.queued_bytes.saturating_sub(n);
                if complete {
                    state.chunks.pop_front();
                }
                written_this_call += n;
                if written_this_call >= PTY_WRITE_DRAIN_BUDGET_BYTES && !state.chunks.is_empty() {
                    return true;
                }
                continue;
            }
            if n == 0 {
                state.chunks.clear();
                state.queued_bytes = 0;
                state.pending_since = None;
                return false;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return true;
            }
            // PTY is gone (EIO/EPIPE): drop pending input.
            state.chunks.clear();
            state.queued_bytes = 0;
            state.pending_since = None;
            return false;
        }
    }

    fn pending_elapsed(&self) -> Option<Duration> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.queued_bytes == 0 {
            return None;
        }
        state.pending_since.map(|since| since.elapsed())
    }

    fn pending_remaining(&self, threshold: Duration) -> Option<Duration> {
        self.pending_elapsed().map(|elapsed| threshold.saturating_sub(elapsed))
    }

    fn take_pending_bytes(&self) -> Vec<u8> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(state.queued_bytes);
        for chunk in state.chunks.drain(..) {
            out.extend_from_slice(&chunk.data[chunk.offset..]);
        }
        state.queued_bytes = 0;
        state.pending_since = None;
        self.overflow_reported.store(false, Ordering::Relaxed);
        out
    }
}

/// Handle for queuing PTY input without blocking the UI thread.
#[derive(Clone)]
pub struct PtyWriter {
    queue: Arc<PtyWriteQueue>,
}

impl PtyWriter {
    pub fn send(&self, pty: &PtySession, bytes: &[u8]) -> bool {
        self.queue.enqueue(pty, bytes)
    }

    pub fn pending_elapsed(&self) -> Option<Duration> {
        self.queue.pending_elapsed()
    }

    pub fn pending_remaining(&self, threshold: Duration) -> Option<Duration> {
        self.queue.pending_remaining(threshold)
    }

    pub fn take_pending_bytes(&self) -> Vec<u8> {
        self.queue.take_pending_bytes()
    }

    pub fn flush_nonblocking(&self, pty: &PtySession) {
        let _ = self.queue.drain(pty.master_raw_fd());
    }
}

/// Spawn a dedicated PTY reader/writer thread that streams output to the UI, drains queued
/// input without blocking, and proactively detects `termios` `!ECHO && ICANON` transitions.
pub fn spawn_pty_reader(
    pty: &PtySession,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> (mpsc::Receiver<PtyMsg>, Arc<AtomicBool>, JoinHandle<()>, PtyWriter) {
    let (tx, rx) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let dup_fd = pty.try_clone_master().ok();
    let write_queue = Arc::new(PtyWriteQueue::new().expect("create PTY wake pipe"));
    let queue_c = Arc::clone(&write_queue);
    let writer = PtyWriter { queue: write_queue };

    let handle = thread::Builder::new()
        .name(format!("fooltty-pty-{}", pty.child_pid()))
        .spawn(move || {
            let Some(owned) = dup_fd else {
                let _ = tx.send(PtyMsg::Exited);
                wake();
                return;
            };
            let fd = owned.as_raw_fd();
            let wake_fd = queue_c.wake_read.as_raw_fd();
            let mut buf = [0u8; 64 * 1024];
            let mut last_noecho = is_fd_termios_password_prompt(owned.as_fd());
            let mut writes_were_pending = false;

            while !stop_c.load(Ordering::SeqCst) {
                let writes_pending = queue_c.drain(fd);
                if writes_were_pending && !writes_pending {
                    wake();
                }
                writes_were_pending = writes_pending;
                let mut pfds = [
                    libc::pollfd {
                        fd,
                        events: libc::POLLIN | if writes_pending { libc::POLLOUT } else { 0 },
                        revents: 0,
                    },
                    libc::pollfd { fd: wake_fd, events: libc::POLLIN, revents: 0 },
                ];
                let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 50) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if rc == 0 {
                    let now_noecho = is_fd_termios_password_prompt(owned.as_fd());
                    if now_noecho != last_noecho {
                        last_noecho = now_noecho;
                        if tx.send(PtyMsg::TermiosChanged).is_err() {
                            return;
                        }
                        wake();
                    }
                    continue;
                }
                if (pfds[1].revents & libc::POLLIN) != 0 {
                    queue_c.drain_wake();
                }
                if (pfds[0].revents & libc::POLLIN) != 0 {
                    let mut sent_any = false;
                    // Drain immediately available bytes in one burst before waking the UI thread.
                    for _ in 0..8 {
                        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                        if n > 0 {
                            if tx.send(PtyMsg::Output(buf[..n as usize].to_vec())).is_err() {
                                return;
                            }
                            sent_any = true;
                            let mut check = libc::pollfd {
                                fd,
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            if unsafe { libc::poll(&mut check, 1, 0) } <= 0
                                || (check.revents & libc::POLLIN) == 0
                            {
                                break;
                            }
                        } else if n == 0 {
                            if sent_any {
                                wake();
                            }
                            let _ = tx.send(PtyMsg::Exited);
                            wake();
                            return;
                        } else {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            if err.kind() == io::ErrorKind::WouldBlock {
                                break;
                            }
                            if sent_any {
                                wake();
                            }
                            let _ = tx.send(PtyMsg::Exited);
                            wake();
                            return;
                        }
                    }
                    if sent_any {
                        wake();
                    }
                } else if (pfds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
                {
                    let _ = tx.send(PtyMsg::Exited);
                    wake();
                    return;
                }
            }
        })
        .expect("spawn PTY reader thread");

    (rx, stop, handle, writer)
}

#[cfg(test)]
mod tests;
