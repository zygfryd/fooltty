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
mod tests {
    use super::*;
    use crate::pty::PtySpawnConfig;
    use std::io::Read;

    fn wait_for_output(rx: &mpsc::Receiver<PtyMsg>, needle: &[u8], timeout: Duration) -> Vec<u8> {
        let deadline = Instant::now() + timeout;
        let mut out = Vec::new();
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remaining.min(Duration::from_millis(50))) {
                Ok(PtyMsg::Output(chunk)) => {
                    out.extend_from_slice(&chunk);
                    if out.windows(needle.len()).any(|w| w == needle) {
                        break;
                    }
                }
                Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        out
    }

    #[test]
    fn pty_writer_sends_input_through_reader_thread() {
        let pty = PtySession::spawn(&PtySpawnConfig {
            program: Some("/bin/sh".into()),
            args: vec![
                "-c".into(),
                "IFS= read -r line; printf 'GOT:%s\\n' \"$line\"".into(),
            ],
            ..PtySpawnConfig::default()
        })
        .expect("spawn shell");
        let (rx, stop, handle, writer) = spawn_pty_reader(&pty, Arc::new(|| {}));
        assert!(writer.send(&pty, b"hello writer\n"));

        let out = wait_for_output(&rx, b"GOT:hello writer", Duration::from_secs(3));
        assert!(
            String::from_utf8_lossy(&out).contains("GOT:hello writer"),
            "unexpected PTY output: {:?}",
            String::from_utf8_lossy(&out)
        );

        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
        drop(writer);
        drop(pty);
    }

    #[test]
    fn pty_writer_queues_remains_on_full_pty_and_flushes_nonblocking() {
        let pty = PtySession::spawn(&PtySpawnConfig {
            program: Some("/bin/sh".into()),
            args: vec!["-c".into(), "sleep 1".into()],
            ..PtySpawnConfig::default()
        })
        .expect("spawn shell");
        let queue = Arc::new(PtyWriteQueue::new().unwrap());
        let writer = PtyWriter { queue: Arc::clone(&queue) };

        let payload = vec![b'x'; 1024 * 1024];
        assert!(writer.send(&pty, &payload));
        let pending = writer.take_pending_bytes();
        assert!(!pending.is_empty(), "full PTY should queue the unwritten tail");
        assert!(payload.ends_with(&pending));
        assert!(writer.pending_elapsed().is_none());

        {
            let mut state = queue.state.lock().unwrap();
            state.chunks.push_back(QueuedChunk {
                data: Zeroizing::new(b"abc".to_vec()),
                offset: 0,
            });
            state.queued_bytes = 3;
            state.pending_since = Some(Instant::now());
        }
        assert!(writer.pending_elapsed().is_some());
        assert!(writer.pending_remaining(Duration::from_secs(10)).is_some());
        let fresh_pty = PtySession::spawn(&PtySpawnConfig {
            program: Some("/bin/sh".into()),
            args: vec!["-c".into(), "sleep 1".into()],
            ..PtySpawnConfig::default()
        })
        .expect("spawn fresh shell");
        writer.flush_nonblocking(&fresh_pty);
        // Fresh PTY input buffer accepts these bytes, so the queue drains immediately.
        assert!(writer.pending_elapsed().is_none());
        drop(fresh_pty);
        drop(writer);
        drop(pty);
    }

    #[test]
    fn write_queue_drains_chunks_in_order_and_wakes_reader() {
        let queue = PtyWriteQueue::new().unwrap();
        {
            let mut state = queue.state.lock().unwrap();
            state.chunks.push_back(QueuedChunk {
                data: Zeroizing::new(b"hello ".to_vec()),
                offset: 0,
            });
            state.chunks.push_back(QueuedChunk {
                data: Zeroizing::new(b"world".to_vec()),
                offset: 0,
            });
            state.queued_bytes = 11;
        }
        queue.signal_wake();
        let mut wake_buf = [0u8; 1];
        let wake_fd = queue.wake_read.as_raw_fd();
        assert_eq!(
            unsafe { libc::read(wake_fd, wake_buf.as_mut_ptr().cast(), wake_buf.len()) },
            1
        );

        let (writer, mut reader) = UnixStream::pair().unwrap();
        writer.set_nonblocking(true).unwrap();
        assert!(!queue.drain(writer.as_raw_fd()));

        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        while got.len() < 11 {
            let n = reader.read(&mut buf).unwrap();
            assert!(n > 0);
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"hello world");
        let state = queue.state.lock().unwrap();
        assert_eq!(state.queued_bytes, 0);
        assert!(state.chunks.is_empty());
    }

    #[test]
    fn write_queue_tracks_stall_time_until_drained() {
        let queue = PtyWriteQueue::new().unwrap();
        assert!(queue.pending_elapsed().is_none());
        {
            let mut state = queue.state.lock().unwrap();
            state.chunks.push_back(QueuedChunk {
                data: Zeroizing::new(b"x".to_vec()),
                offset: 0,
            });
            state.queued_bytes = 1;
            state.pending_since = Some(Instant::now() - Duration::from_millis(600));
        }
        assert!(queue.pending_elapsed().unwrap() >= Duration::from_millis(500));
        assert_eq!(queue.pending_remaining(Duration::from_millis(500)), Some(Duration::ZERO));

        let (writer, _reader) = UnixStream::pair().unwrap();
        writer.set_nonblocking(true).unwrap();
        assert!(!queue.drain(writer.as_raw_fd()));
        assert!(queue.pending_elapsed().is_none());

        {
            let mut state = queue.state.lock().unwrap();
            state.chunks.push_back(QueuedChunk {
                data: Zeroizing::new(b"abcdef".to_vec()),
                offset: 2,
            });
            state.queued_bytes = 4;
            state.pending_since = Some(Instant::now());
        }
        assert_eq!(queue.take_pending_bytes(), b"cdef");
        assert!(queue.pending_elapsed().is_none());
    }
}
