//! Background PTY reader/writer thread, pooled zero-copy output queue, and bounded
//! nonblocking input queue.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use zeroize::{Zeroize, Zeroizing};

use crate::pty::{PtySession, is_fd_termios_password_prompt};

/// Events delivered from a tab's background PTY reader thread to the UI poll loop.
pub enum PtyMsg {
    Output(Zeroizing<Vec<u8>>),
    /// Emitted when PTY `termios` `!ECHO && ICANON` transitions even without new stdout bytes.
    TermiosChanged,
    Exited,
}

const PTY_READ_CHUNK_BYTES: usize = 64 * 1024;
const PTY_READ_MIN_SPARE: usize = 16 * 1024;
const PTY_READ_BURST_MAX_BYTES: usize = 256 * 1024;
const MAX_PTY_READ_QUEUE_BYTES: usize = 16 * 1024 * 1024;
const PTY_READ_RESUME_BYTES: usize = 8 * 1024 * 1024;
const MAX_RECYCLED_READ_BUFS: usize = 4;
const MAX_RECYCLED_READ_BUF_CAP: usize = PTY_READ_BURST_MAX_BYTES;

const MAX_PTY_WRITE_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PTY_WRITE_CHUNKS: usize = 1024;
const PTY_WRITE_DRAIN_BUDGET_BYTES: usize = 64 * 1024;
const PTY_WRITE_COMPACT_MIN_CAP: usize = 256 * 1024;

#[derive(Default)]
struct PtyOutputState {
    chunks: VecDeque<Zeroizing<Vec<u8>>>,
    queued_bytes: usize,
    read_paused: bool,
    termios_changed: bool,
    exited: bool,
    exit_reported: bool,
    recycled: Vec<Vec<u8>>,
}

struct PtyOutputQueue {
    state: Mutex<PtyOutputState>,
}

impl PtyOutputQueue {
    fn new() -> Self {
        Self { state: Mutex::new(PtyOutputState::default()) }
    }

    fn take_read_buf(&self) -> Zeroizing<Vec<u8>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let buf = state
            .recycled
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(PTY_READ_CHUNK_BYTES));
        Zeroizing::new(buf)
    }

    fn recycle_read_buf(&self, mut buf: Zeroizing<Vec<u8>>) {
        buf.as_mut_slice().zeroize();
        buf.clear();
        let cap = buf.capacity();
        if cap == 0 || cap > MAX_RECYCLED_READ_BUF_CAP {
            return;
        }
        let inner = std::mem::take(&mut *buf);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.recycled.len() < MAX_RECYCLED_READ_BUFS {
            state.recycled.push(inner);
        }
    }

    fn push_output(&self, chunk: Zeroizing<Vec<u8>>) {
        if chunk.is_empty() {
            self.recycle_read_buf(chunk);
            return;
        }
        let len = chunk.len();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.chunks.push_back(chunk);
        state.queued_bytes = state.queued_bytes.saturating_add(len);
        if state.queued_bytes >= MAX_PTY_READ_QUEUE_BYTES {
            state.read_paused = true;
        }
    }

    fn mark_termios_changed(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.termios_changed = true;
    }

    fn mark_exited(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.exited = true;
    }

    fn try_recv(&self, wake_writer: Option<&PtyWriteQueue>) -> Option<PtyMsg> {
        let (msg, should_resume) = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(chunk) = state.chunks.pop_front() {
                state.queued_bytes = state.queued_bytes.saturating_sub(chunk.len());
                let resume = state.read_paused && state.queued_bytes <= PTY_READ_RESUME_BYTES;
                if resume {
                    state.read_paused = false;
                }
                (Some(PtyMsg::Output(chunk)), resume)
            } else if state.termios_changed {
                state.termios_changed = false;
                (Some(PtyMsg::TermiosChanged), false)
            } else if state.exited && !state.exit_reported {
                state.exit_reported = true;
                (Some(PtyMsg::Exited), false)
            } else {
                (None, false)
            }
        };
        if should_resume && let Some(writer) = wake_writer {
            writer.signal_wake();
        }
        msg
    }

    fn has_pending_events(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        !state.chunks.is_empty()
            || state.termios_changed
            || (state.exited && !state.exit_reported)
    }

    fn is_read_paused(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.read_paused
    }
}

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
    has_queued: AtomicBool,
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
            has_queued: AtomicBool::new(false),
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

    fn push_locked(&self, state: &mut PtyWriteState, data: Zeroizing<Vec<u8>>, offset: usize) -> bool {
        let remaining = data.len().saturating_sub(offset);
        if remaining == 0 {
            return true;
        }
        if remaining > MAX_PTY_WRITE_QUEUE_BYTES
            || state.queued_bytes.saturating_add(remaining) > MAX_PTY_WRITE_QUEUE_BYTES
            || state.chunks.len() >= MAX_PTY_WRITE_CHUNKS
        {
            return false;
        }
        state.chunks.push_back(QueuedChunk { data, offset });
        state.queued_bytes = state.queued_bytes.saturating_add(remaining);
        state.pending_since.get_or_insert_with(Instant::now);
        self.has_queued.store(true, Ordering::Release);
        true
    }

    fn enqueue(&self, pty: &PtySession, bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return true;
        }
        if self.has_queued.load(Ordering::Acquire) {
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
                let ok = self.push_locked(&mut state, Zeroizing::new(bytes.to_vec()), 0);
                drop(state);
                if ok {
                    self.signal_wake();
                } else {
                    self.report_overflow();
                }
                return ok;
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
        let ok = self.push_locked(&mut state, Zeroizing::new(remaining.to_vec()), 0);
        drop(state);
        if !ok {
            self.report_overflow();
            return false;
        }
        self.signal_wake();
        true
    }

    fn enqueue_owned(&self, pty: &PtySession, mut bytes: Zeroizing<Vec<u8>>) -> bool {
        if bytes.is_empty() {
            return true;
        }
        if self.has_queued.load(Ordering::Acquire) {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.queued_bytes > 0 {
                let ok = self.push_locked(&mut state, bytes, 0);
                drop(state);
                if ok {
                    self.signal_wake();
                } else {
                    self.report_overflow();
                }
                return ok;
            }
        }

        let mut written = 0usize;
        while written < bytes.len() && written < MAX_PTY_WRITE_QUEUE_BYTES {
            match pty.try_write(&bytes[written..]) {
                Ok(0) => return false,
                Ok(n) => {
                    written += n;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        if written == bytes.len() {
            self.overflow_reported.store(false, Ordering::Relaxed);
            return true;
        }
        let remaining = bytes.len() - written;
        if remaining > MAX_PTY_WRITE_QUEUE_BYTES {
            self.report_overflow();
            return false;
        }
        let (chunk_data, offset) =
            if bytes.capacity() > PTY_WRITE_COMPACT_MIN_CAP && remaining * 4 < bytes.capacity() {
                let compacted = Zeroizing::new(bytes[written..].to_vec());
                (compacted, 0)
            } else {
                if written > 0 {
                    bytes[..written].zeroize();
                }
                (bytes, written)
            };
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let ok = self.push_locked(&mut state, chunk_data, offset);
        drop(state);
        if !ok {
            self.report_overflow();
            return false;
        }
        self.signal_wake();
        true
    }

    /// Attempt to flush queued input; returns true while bytes still remain queued.
    fn drain(&self, fd: RawFd) -> bool {
        if !self.has_queued.load(Ordering::Acquire) {
            return false;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut written_this_call = 0usize;
        loop {
            let Some(chunk) = state.chunks.front() else {
                state.pending_since = None;
                self.has_queued.store(false, Ordering::Release);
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
                self.has_queued.store(false, Ordering::Release);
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
            self.has_queued.store(false, Ordering::Release);
            return false;
        }
    }

    fn pending_elapsed(&self) -> Option<Duration> {
        if !self.has_queued.load(Ordering::Acquire) {
            return None;
        }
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
        let out = if state.chunks.len() == 1 && state.chunks[0].offset == 0 {
            let mut chunk = state.chunks.pop_front().expect("chunk present");
            std::mem::take(&mut *chunk.data)
        } else {
            let mut out = Vec::with_capacity(state.queued_bytes);
            for chunk in state.chunks.drain(..) {
                out.extend_from_slice(&chunk.data[chunk.offset..]);
            }
            out
        };
        state.queued_bytes = 0;
        state.pending_since = None;
        self.has_queued.store(false, Ordering::Release);
        self.overflow_reported.store(false, Ordering::Relaxed);
        out
    }
}

/// Test-only sender for injecting PTY events into a headless [`PtyIo`] instance.
pub struct PtyTestSender {
    output: Arc<PtyOutputQueue>,
}

impl PtyTestSender {
    pub fn send(&self, msg: PtyMsg) {
        match msg {
            PtyMsg::Output(chunk) => self.output.push_output(chunk),
            PtyMsg::TermiosChanged => self.output.mark_termios_changed(),
            PtyMsg::Exited => self.output.mark_exited(),
        }
    }
}

/// Unified handle owning a tab's background PTY reader/writer thread, pooled output queue,
/// and bounded nonblocking input queue.
pub struct PtyIo {
    output: Arc<PtyOutputQueue>,
    write_queue: Arc<PtyWriteQueue>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl PtyIo {
    /// Spawn a dedicated PTY reader/writer thread that streams pooled output buffers to the UI,
    /// drains queued input without blocking, and proactively detects `termios` `!ECHO && ICANON`
    /// transitions.
    pub fn spawn(pty: &PtySession, wake: Arc<dyn Fn() + Send + Sync>) -> Self {
        let output = Arc::new(PtyOutputQueue::new());
        let output_c = Arc::clone(&output);
        let write_queue = Arc::new(PtyWriteQueue::new().expect("create PTY wake pipe"));
        let queue_c = Arc::clone(&write_queue);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let dup_fd = pty.try_clone_master().ok();

        let thread = thread::Builder::new()
            .name(format!("fooltty-pty-{}", pty.child_pid()))
            .spawn(move || {
                let Some(owned) = dup_fd else {
                    output_c.mark_exited();
                    wake();
                    return;
                };
                let fd = owned.as_raw_fd();
                let wake_fd = queue_c.wake_read.as_raw_fd();
                let mut last_noecho = is_fd_termios_password_prompt(owned.as_fd());
                let mut writes_were_pending = false;

                while !stop_c.load(Ordering::Acquire) {
                    let writes_pending = queue_c.drain(fd);
                    if writes_were_pending && !writes_pending {
                        wake();
                    }
                    writes_were_pending = writes_pending;
                    let read_paused = output_c.is_read_paused();
                    let pty_events = if read_paused {
                        0
                    } else {
                        libc::POLLIN | if writes_pending { libc::POLLOUT } else { 0 }
                    };
                    let mut pfds = [
                        libc::pollfd { fd, events: pty_events, revents: 0 },
                        libc::pollfd { fd: wake_fd, events: libc::POLLIN, revents: 0 },
                    ];
                    let rc = if read_paused {
                        // Poll only the wake pipe while paused: on Linux a hung-up PTY master still
                        // reports POLLHUP with events=0 even when unread output remains buffered.
                        unsafe { libc::poll(pfds.as_mut_ptr().add(1), 1, 50) }
                    } else {
                        unsafe { libc::poll(pfds.as_mut_ptr(), 2, 50) }
                    };
                    if rc < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        if !stop_c.load(Ordering::Acquire) {
                            output_c.mark_exited();
                            wake();
                        }
                        break;
                    }
                    if rc == 0 {
                        let now_noecho = is_fd_termios_password_prompt(owned.as_fd());
                        if now_noecho != last_noecho {
                            last_noecho = now_noecho;
                            output_c.mark_termios_changed();
                            wake();
                        }
                        continue;
                    }
                    if (pfds[1].revents & libc::POLLIN) != 0 {
                        queue_c.drain_wake();
                        if stop_c.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    if !read_paused && (pfds[0].revents & libc::POLLIN) != 0 {
                        let mut buf = output_c.take_read_buf();
                        let mut saw_exit = false;
                        // Fill a pooled buffer directly from the kernel in one burst before waking UI.
                        while buf.len() < PTY_READ_BURST_MAX_BYTES {
                            let remaining_burst = PTY_READ_BURST_MAX_BYTES - buf.len();
                            let min_spare = PTY_READ_MIN_SPARE.min(remaining_burst);
                            if buf.capacity() - buf.len() < min_spare {
                                buf.reserve(remaining_burst.min(PTY_READ_CHUNK_BYTES));
                            }
                            let spare = buf.spare_capacity_mut();
                            let read_cap = spare.len().min(remaining_burst);
                            let n = unsafe {
                                libc::read(fd, spare.as_mut_ptr().cast(), read_cap)
                            };
                            if n > 0 {
                                let n = n as usize;
                                // SAFETY: `libc::read` initialized the first `n` bytes of `spare`.
                                unsafe {
                                    let cur_len = buf.len();
                                    buf.set_len(cur_len + n);
                                }
                            } else if n == 0 {
                                saw_exit = true;
                                break;
                            } else {
                                let err = io::Error::last_os_error();
                                if err.kind() == io::ErrorKind::Interrupted {
                                    continue;
                                }
                                if err.kind() == io::ErrorKind::WouldBlock {
                                    break;
                                }
                                saw_exit = true;
                                break;
                            }
                        }
                        let had_output = !buf.is_empty();
                        if had_output {
                            output_c.push_output(buf);
                        } else {
                            output_c.recycle_read_buf(buf);
                        }
                        if saw_exit {
                            output_c.mark_exited();
                            wake();
                            return;
                        }
                        if had_output {
                            wake();
                        }
                    } else if !read_paused
                        && (pfds[0].revents
                            & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL))
                            != 0
                    {
                        output_c.mark_exited();
                        wake();
                        return;
                    }
                }
            })
            .expect("spawn PTY reader thread");

        Self {
            output,
            write_queue,
            stop,
            thread: Some(thread),
        }
    }

    /// Create a headless `PtyIo` with no background thread for UI tests.
    pub fn new_test() -> (Self, PtyTestSender) {
        let output = Arc::new(PtyOutputQueue::new());
        let sender = PtyTestSender { output: Arc::clone(&output) };
        let write_queue = Arc::new(PtyWriteQueue::new().expect("create test PTY wake pipe"));
        let io = Self {
            output,
            write_queue,
            stop: Arc::new(AtomicBool::new(true)),
            thread: None,
        };
        (io, sender)
    }

    pub fn try_recv(&self) -> Option<PtyMsg> {
        self.output.try_recv(Some(&self.write_queue))
    }

    pub fn recycle_buf(&self, buf: Zeroizing<Vec<u8>>) {
        self.output.recycle_read_buf(buf);
    }

    pub fn has_pending_events(&self) -> bool {
        self.output.has_pending_events()
    }

    pub fn send(&self, pty: &PtySession, bytes: &[u8]) -> bool {
        self.write_queue.enqueue(pty, bytes)
    }

    pub fn send_owned(&self, pty: &PtySession, bytes: Zeroizing<Vec<u8>>) -> bool {
        self.write_queue.enqueue_owned(pty, bytes)
    }

    pub fn pending_elapsed(&self) -> Option<Duration> {
        self.write_queue.pending_elapsed()
    }

    pub fn pending_remaining(&self, threshold: Duration) -> Option<Duration> {
        self.write_queue.pending_remaining(threshold)
    }

    pub fn take_pending_bytes(&self) -> Vec<u8> {
        self.write_queue.take_pending_bytes()
    }

    pub fn flush_nonblocking(&self, pty: &PtySession) {
        let _ = self.write_queue.drain(pty.master_raw_fd());
    }

    /// Wake and join the background reader/writer thread while keeping queued output and pending
    /// writes accessible for draining or live-restart handoff.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.write_queue.signal_wake();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PtyIo {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests;
