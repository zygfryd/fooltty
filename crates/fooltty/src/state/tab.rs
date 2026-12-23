//! Per-tab state (`TabState`), background PTY reader thread (with idle `termios` `!ECHO && ICANON`
//! detection), and FD-safe `AskpassTabBinding` construction.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rune::TextEdit;
use zeroize::{Zeroize, Zeroizing};
use term_core::askpass::{AskpassTabBinding, TabAskpassQueue};
use term_core::process_info::{CallerAttribution, inspect_termios_foreground_caller};
use term_core::pty::{PtySession, is_fd_termios_password_prompt};
use term_core::ssh_agent::{RememberDuration, TabSignQueue, TabSshAgentProxy};
use term_core::terminal::TerminalEngine;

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

/// Bounded nonblocking PTY input queue shared between the UI and the PTY reader thread.
pub(crate) struct PtyWriteQueue {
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
            let n = unsafe {
                libc::write(fd, chunk.data[offset..].as_ptr().cast(), remaining)
            };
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

/// Complete state of one terminal tab.
pub struct TabState {
    pub id: u64,
    pub engine: TerminalEngine,
    pub pty: Option<PtySession>,
    pub pty_rx: Option<mpsc::Receiver<PtyMsg>>,
    pub pty_stop: Option<Arc<AtomicBool>>,
    pub pty_thread: Option<JoinHandle<()>>,
    pub(crate) pty_write_queue: Option<Arc<PtyWriteQueue>>,
    pub pty_write_stall_active: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub ssh_proxy: Option<TabSshAgentProxy>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub askpass_token: String,
    pub fallback_title: String,
    pub bell_unread: bool,
    pub termios_password_active: bool,
    pub termios_dismissed: bool,
    pub termios_caller: Option<CallerAttribution>,
    pub askpass_queue: TabAskpassQueue,
    pub secure_edit: TextEdit,
    pub secure_show_plain: bool,
    pub ssh_sign_queue: TabSignQueue,
    pub ssh_remember: RememberDuration,
    pub exited: bool,
    pub scrollback_registered: bool,
    pub scrollback_pending_prefix: Zeroizing<Vec<u8>>,
}

impl TabState {
    /// Display title: OSC 0/2 title, falling back to foreground/shell process name.
    pub fn display_title(&self) -> String {
        if let Some(t) = self.engine.title() {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        if !self.fallback_title.is_empty() {
            return self.fallback_title.clone();
        }
        "shell".to_string()
    }

    /// Whether the tab currently displays the key status icon in the sidebar (Sections 2, 7, 8).
    pub fn has_key_icon(&self) -> bool {
        self.has_secure_input_overlay() || !self.ssh_sign_queue.is_empty()
    }

    /// Whether the centered Secure Input overlay should be displayed for this tab.
    pub fn has_secure_input_overlay(&self) -> bool {
        !self.askpass_queue.is_empty()
            || (self.termios_password_active
                && !self.termios_dismissed
                && !self.engine.is_alt_screen())
    }

    /// Whether the centered SSH Signature Request modal is active on this tab.
    pub fn has_ssh_sign_modal(&self) -> bool {
        !self.ssh_sign_queue.is_empty()
    }

    /// Queue raw bytes for this tab's PTY master without blocking the UI thread.
    pub fn write_pty(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if let (Some(pty), Some(queue)) = (&self.pty, &self.pty_write_queue) {
            let _ = queue.enqueue(pty, bytes);
        }
    }

    pub fn pty_write_stalled(&self, threshold: Duration) -> bool {
        self.pty_write_queue
            .as_ref()
            .is_some_and(|queue| queue.pending_elapsed().is_some_and(|elapsed| elapsed >= threshold))
    }

    pub fn pty_write_stall_remaining(&self, threshold: Duration) -> Option<Duration> {
        self.pty_write_queue.as_ref().and_then(|queue| queue.pending_remaining(threshold))
    }

    pub fn take_pending_pty_writes(&self) -> Vec<u8> {
        self.pty_write_queue.as_ref().map_or_else(Vec::new, |queue| queue.take_pending_bytes())
    }

    /// Reactively probe PTY `termios` state (`!ECHO && ICANON` in primary buffer) for local
    /// password prompts, updating `termios_password_active` and `termios_caller`.
    pub fn refresh_termios_state(&mut self) -> bool {
        let Some(pty) = &self.pty else {
            return false;
        };
        if self.engine.is_alt_screen() {
            if self.termios_password_active {
                self.clear_termios_overlay();
                return true;
            }
            return false;
        }
        let active = pty.is_termios_password_prompt();
        if active && !self.termios_password_active {
            self.termios_password_active = true;
            self.termios_dismissed = false;
            let fg = pty.foreground_pgrp().unwrap_or(pty.child_pid());
            self.termios_caller = Some(inspect_termios_foreground_caller(fg, pty.child_pid()));
            if self.askpass_queue.is_empty() {
                self.secure_show_plain = false;
                self.wipe_secure_edit();
            }
            true
        } else if !active && self.termios_password_active {
            self.clear_termios_overlay();
            true
        } else {
            false
        }
    }

    fn clear_termios_overlay(&mut self) {
        self.termios_password_active = false;
        self.termios_dismissed = false;
        self.termios_caller = None;
        if self.askpass_queue.is_empty() {
            self.wipe_secure_edit();
        }
    }

    /// Prune any disconnected askpass clients (`POLLHUP`/EOF) from the FIFO queue.
    pub fn prune_disconnected_askpass(&mut self) -> bool {
        let (pruned, front_changed) = self.askpass_queue.prune_disconnected();
        if front_changed {
            self.reset_secure_input_for_current_prompt();
        }
        pruned
    }

    /// Reset visibility mode and wipe the secure input buffer for whichever prompt is now active.
    pub fn reset_secure_input_for_current_prompt(&mut self) {
        self.secure_show_plain = self.askpass_queue.front().is_some_and(|r| r.non_secret);
        self.wipe_secure_edit();
    }

    /// Zeroize the in-memory secure input field text cleanly.
    pub fn wipe_secure_edit(&mut self) {
        self.secure_edit.replace_text("");
    }

    /// Current working directory for inheriting into new tabs (OSC 7 -> OS proc CWD -> $HOME).
    pub fn current_cwd(&self) -> Option<PathBuf> {
        if let Some(p) = self.engine.osc7_cwd()
            && p.is_dir() {
                return Some(p.clone());
            }
        if let Some(pty) = &self.pty
            && let Some(p) = pty.current_cwd()
                && p.is_dir() {
                    return Some(p);
                }
        std::env::var_os("HOME").map(PathBuf::from)
    }

    /// Stop the PTY reader thread cleanly without closing the underlying PTY master FD
    /// (used prior to Linux `execve` live restart).
    /// Stop the PTY reader thread, draining any already-queued output chunks into the engine.
    pub fn stop_reader_thread(&mut self) -> Vec<Vec<u8>> {
        if let Some(stop) = self.pty_stop.take() {
            stop.store(true, Ordering::SeqCst);
        }
        if let Some(h) = self.pty_thread.take() {
            let _ = h.join();
        }
        self.flush_pending_pty_writes();
        let mut drained = Vec::new();
        if let Some(rx) = self.pty_rx.take() {
            while let Ok(msg) = rx.try_recv() {
                if let PtyMsg::Output(chunk) = msg {
                    let events = self.engine.feed(&chunk);
                    for reply in events.pty_writes {
                        self.write_pty(&reply);
                    }
                    drained.push(chunk);
                }
            }
            self.refresh_termios_state();
        }
        self.flush_pending_pty_writes();
        drained
    }

    fn flush_pending_pty_writes(&self) {
        if let (Some(pty), Some(queue)) = (&self.pty, &self.pty_write_queue) {
            let _ = queue.drain(pty.master_raw_fd());
        }
    }

    /// Cancel any in-flight askpass / SSH signature modals cleanly (Section 9).
    pub fn cancel_inflight_modals(&mut self) {
        self.askpass_queue.cancel_all();
        self.wipe_secure_edit();
        self.ssh_sign_queue.cancel_all();
    }
}

impl Drop for TabState {
    fn drop(&mut self) {
        self.cancel_inflight_modals();
        let mut drained = self.stop_reader_thread();
        for chunk in &mut drained {
            chunk.zeroize();
        }
    }
}

/// Build an FD-safe `AskpassTabBinding` holding a dup'd `FD_CLOEXEC` `OwnedFd` of the PTY master
/// so concurrent askpass verification threads can never call `tcgetpgrp` on a closed/reused FD.
pub fn make_askpass_binding(tab_id: u64, token: String, pty: &PtySession) -> AskpassTabBinding {
    let dup_master = pty.try_clone_master().ok().map(Arc::new);
    AskpassTabBinding {
        tab_id,
        token,
        shell_pid: pty.child_pid(),
        slave_path: pty.slave_path().map(str::to_owned),
        fg_pgrp_fn: Arc::new(move || {
            let owned = dup_master.as_ref()?;
            let pg = unsafe { libc::tcgetpgrp(owned.as_raw_fd()) };
            if pg > 0 { Some(pg) } else { None }
        }),
        skip_tty_pgrp_check: false,
    }
}

/// Spawn a dedicated PTY reader/writer thread that streams output to the UI, drains queued
/// input without blocking, and proactively detects `termios` `!ECHO && ICANON` transitions.
pub fn spawn_pty_reader(
    pty: &PtySession,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> (mpsc::Receiver<PtyMsg>, Arc<AtomicBool>, JoinHandle<()>, Arc<PtyWriteQueue>) {
    let (tx, rx) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let dup_fd = pty.try_clone_master().ok();
    let write_queue = Arc::new(PtyWriteQueue::new().expect("create PTY wake pipe"));
    let queue_c = Arc::clone(&write_queue);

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

    (rx, stop, handle, write_queue)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixStream;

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
