//! Integrated SSH agent handler, per-tab `SSH_AUTH_SOCK` proxy with signature confirmation
//! queue, in-memory "Remember for" policy cache (never persisted to disk or carried across
//! restarts), and fail-closed peer/ancestry verification.

mod protocol;

use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::sys::wait::{WaitPidFlag, waitpid};
use nix::unistd::Pid;

use crate::conn_limit::ConnectionLimit;
use crate::process_info::{CallerAttribution, current_uid, inspect_caller, is_descendant_of, peer_credentials};
use crate::pty::{set_cloexec, set_nonblocking};

pub use protocol::{
    SSH_AGENT_CONSTRAIN_CONFIRM, SSH_AGENT_CONSTRAIN_EXTENSION, SSH_AGENT_CONSTRAIN_LIFETIME,
    SSH_AGENT_CONSTRAIN_MAXSIGN, SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER,
    SSH_AGENT_SIGN_RESPONSE, SSH_AGENT_SUCCESS, SSH_AGENTC_ADD_ID_CONSTRAINED,
    SSH_AGENTC_ADD_IDENTITY, SSH_AGENTC_ADD_SMARTCARD_KEY,
    SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED, SSH_AGENTC_REQUEST_IDENTITIES,
    SSH_AGENTC_SIGN_REQUEST, SshKeyDetails, parse_public_key_details, read_agent_frame,
    strip_confirm_constraint, write_agent_frame,
};
use protocol::{
    parse_sign_request, read_agent_frame_before, resolve_key_comment, snoop_identities_answer,
    write_agent_frame_before,
};

// Client frames are bounded tightly; upstream signing may legitimately wait on a hardware-key
// touch or pinentry prompt, so allow a longer bounded window there. Pending user confirmation
// is also bounded so a stalled modal cannot pin proxy slots forever.
const AGENT_CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(30);
const AGENT_CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const AGENT_UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const AGENT_UPSTREAM_READ_TIMEOUT: Duration = Duration::from_secs(300);
const AGENT_UPSTREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const AGENT_PENDING_DECISION_TIMEOUT: Duration = Duration::from_secs(300);
const CLAIMED_DECISION_GRACE: Duration = Duration::from_secs(1);

#[derive(Clone, Copy)]
struct AgentIoTimeouts {
    client_read: Duration,
    client_write: Duration,
    upstream_connect: Duration,
    upstream_read: Duration,
    upstream_write: Duration,
    pending_decision: Duration,
}

const AGENT_IO_TIMEOUTS: AgentIoTimeouts = AgentIoTimeouts {
    client_read: AGENT_CLIENT_READ_TIMEOUT,
    client_write: AGENT_CLIENT_WRITE_TIMEOUT,
    upstream_connect: AGENT_UPSTREAM_CONNECT_TIMEOUT,
    upstream_read: AGENT_UPSTREAM_READ_TIMEOUT,
    upstream_write: AGENT_UPSTREAM_WRITE_TIMEOUT,
    pending_decision: AGENT_PENDING_DECISION_TIMEOUT,
};

/// Remember-for policy durations for both Accept and Deny (Section 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RememberDuration {
    Once,
    OneMinute,
    OneHour,
    OneDay,
    OneWeek,
}

impl RememberDuration {
    pub const ALL: [Self; 5] = [
        Self::Once,
        Self::OneMinute,
        Self::OneHour,
        Self::OneDay,
        Self::OneWeek,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::OneMinute => "1m",
            Self::OneHour => "1h",
            Self::OneDay => "1d",
            Self::OneWeek => "1w",
        }
    }

    pub const fn duration(self) -> Option<Duration> {
        match self {
            Self::Once => None,
            Self::OneMinute => Some(Duration::from_secs(60)),
            Self::OneHour => Some(Duration::from_secs(3600)),
            Self::OneDay => Some(Duration::from_secs(86_400)),
            Self::OneWeek => Some(Duration::from_secs(7 * 86_400)),
        }
    }

    pub fn step(self, delta: isize) -> Self {
        let idx = Self::ALL.iter().position(|&d| d == self).unwrap_or(0) as isize;
        let next = (idx + delta).clamp(0, (Self::ALL.len() - 1) as isize) as usize;
        Self::ALL[next]
    }
}

/// Decision made by the user (or remembered policy) on a signature request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignDecision {
    pub allow: bool,
    pub remember: RememberDuration,
}

const PENDING_STATUS: u8 = 0;
const CLAIMED_STATUS: u8 = 1;
const CANCELLED_STATUS: u8 = 2;

struct PendingSignState {
    status: AtomicU8,
    client_disconnected: AtomicBool,
}

impl PendingSignState {
    fn new() -> Self {
        Self {
            status: AtomicU8::new(PENDING_STATUS),
            client_disconnected: AtomicBool::new(false),
        }
    }

    fn try_claim(&self) -> bool {
        self.status
            .compare_exchange(
                PENDING_STATUS,
                CLAIMED_STATUS,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    }

    fn cancel_if_pending(&self) -> bool {
        self.status
            .compare_exchange(
                PENDING_STATUS,
                CANCELLED_STATUS,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    }

    fn is_disconnected(&self) -> bool {
        self.client_disconnected.load(Ordering::SeqCst)
    }
}

/// A verified pending SSH signature request waiting in a tab's FIFO queue.
pub struct PendingSignRequest {
    pub id: u64,
    pub tab_id: u64,
    pub caller: CallerAttribution,
    pub key: SshKeyDetails,
    state: Arc<PendingSignState>,
    responder: Option<mpsc::Sender<bool>>,
}

impl PendingSignRequest {
    /// Construct a synthetic pending signature request for headless UI tests.
    pub fn new_for_test(
        id: u64,
        tab_id: u64,
        caller: CallerAttribution,
        key: SshKeyDetails,
    ) -> (Self, mpsc::Receiver<bool>) {
        let (tx, rx) = mpsc::channel();
        (
            Self {
                id,
                tab_id,
                caller,
                key,
                state: Arc::new(PendingSignState::new()),
                responder: Some(tx),
            },
            rx,
        )
    }

    pub fn is_client_disconnected(&self) -> bool {
        self.state.is_disconnected()
    }

    /// Atomically claim the decision so the worker cannot time out/cancel it concurrently, and
    /// so the UI knows it is allowed to record a remember-policy.
    pub fn try_claim_decision(&self) -> bool {
        self.state.try_claim()
    }

    /// Test helper for headless UI tests that need a stale front request.
    #[doc(hidden)]
    pub fn force_disconnected_for_test(&self) {
        self.state.cancel_if_pending();
        self.state.client_disconnected.store(true, Ordering::SeqCst);
    }

    pub fn respond(mut self, allow: bool) {
        let status = self.state.status.load(Ordering::SeqCst);
        let send_allow = if allow {
            self.state.try_claim() || status == CLAIMED_STATUS
        } else {
            self.state.try_claim();
            false
        };
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(send_allow);
        }
    }
}

impl Drop for PendingSignRequest {
    fn drop(&mut self) {
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(false);
        }
    }
}

/// Strictly in-memory cache of remembered Accept/Deny decisions scoped by key blob.
#[derive(Default)]
pub struct SignPolicyCache {
    entries: HashMap<Vec<u8>, (bool, Instant)>,
}

impl SignPolicyCache {
    pub fn lookup(&mut self, key_blob: &[u8]) -> Option<bool> {
        let now = Instant::now();
        if let Some(&(allow, expires_at)) = self.entries.get(key_blob) {
            if now < expires_at {
                return Some(allow);
            }
            self.entries.remove(key_blob);
        }
        None
    }

    pub fn record(&mut self, key_blob: Vec<u8>, allow: bool, remember: RememberDuration) {
        if let Some(dur) = remember.duration() {
            self.entries.insert(key_blob, (allow, Instant::now() + dur));
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Per-tab SSH agent proxy (`.../s<tab_id>`) forwarding frames to the backing agent while
/// intercepting `SSH_AGENTC_SIGN_REQUEST` and stripping upstream confirm constraints.
pub struct TabSshAgentProxy {
    tab_id: u64,
    socket_path: PathBuf,
    shell_pid: Arc<Mutex<i32>>,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<UnixListener>>,
}

/// Shared state across all per-tab SSH agent proxies in one window.
pub struct SshAgentHub {
    pub backing: BackingSshAgent,
    pub key_comments: Arc<Mutex<HashMap<Vec<u8>, String>>>,
    pub policy: Arc<Mutex<SignPolicyCache>>,
    pub pending_tx: mpsc::Sender<PendingSignRequest>,
    pub pending_rx: mpsc::Receiver<PendingSignRequest>,
    pub wake: Arc<dyn Fn() + Send + Sync>,
    next_req_id: Arc<AtomicU64>,
}

impl SshAgentHub {
    pub fn new(backing: BackingSshAgent, wake: Arc<dyn Fn() + Send + Sync>) -> Self {
        let (pending_tx, pending_rx) = mpsc::channel();
        Self {
            backing,
            key_comments: Arc::new(Mutex::new(HashMap::new())),
            policy: Arc::new(Mutex::new(SignPolicyCache::default())),
            pending_tx,
            pending_rx,
            wake,
            next_req_id: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn spawn_tab_proxy(
        &self,
        runtime_dir: &Path,
        tab_id: u64,
        shell_pid: i32,
        skip_ancestry_check: bool,
    ) -> io::Result<TabSshAgentProxy> {
        let socket_path = runtime_dir.join(format!("s{tab_id}"));
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path)?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
        set_cloexec(listener.as_raw_fd(), true)?;
        self.start_tab_proxy_from_listener(
            listener,
            socket_path,
            tab_id,
            shell_pid,
            skip_ancestry_check,
        )
    }

    /// Reattach a tab proxy to an inherited listener socket FD after Linux live restart.
    ///
    /// # Safety
    /// `raw_fd` must be a valid bound Unix domain listener socket FD.
    pub unsafe fn reattach_tab_proxy(
        &self,
        raw_fd: RawFd,
        socket_path: PathBuf,
        tab_id: u64,
        shell_pid: i32,
    ) -> io::Result<TabSshAgentProxy> {
        set_cloexec(raw_fd, true)?;
        let listener = unsafe { UnixListener::from_raw_fd(raw_fd) };
        self.start_tab_proxy_from_listener(listener, socket_path, tab_id, shell_pid, false)
    }

    fn start_tab_proxy_from_listener(
        &self,
        listener: UnixListener,
        socket_path: PathBuf,
        tab_id: u64,
        shell_pid: i32,
        skip_ancestry_check: bool,
    ) -> io::Result<TabSshAgentProxy> {
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let shell_pid_arc = Arc::new(Mutex::new(shell_pid));

        let backing_sock = self.backing.socket_path().to_path_buf();
        let comments = Arc::clone(&self.key_comments);
        let policy = Arc::clone(&self.policy);
        let pending_tx = self.pending_tx.clone();
        let wake = Arc::clone(&self.wake);
        let next_id = Arc::clone(&self.next_req_id);
        let stop_c = Arc::clone(&stop);
        let spid_c = Arc::clone(&shell_pid_arc);
        let limit = ConnectionLimit::new();

        let handle = thread::Builder::new()
            .name(format!("fooltty-ssh-tab-{tab_id}"))
            .spawn(move || {
                let fd = listener.as_raw_fd();
                while !stop_c.load(Ordering::SeqCst) {
                    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                    let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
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
                            let Some(slot) = limit.try_acquire() else {
                                continue;
                            };
                            let bs = backing_sock.clone();
                            let cm = Arc::clone(&comments);
                            let pol = Arc::clone(&policy);
                            let ptx = pending_tx.clone();
                            let wk = Arc::clone(&wake);
                            let nid = Arc::clone(&next_id);
                            let sp = *spid_c.lock().unwrap();
                            let _ = thread::Builder::new()
                                .name(format!("fooltty-ssh-conn-{tab_id}"))
                                .spawn(move || {
                                    let _slot = slot;
                                    handle_agent_client(
                                        stream,
                                        tab_id,
                                        sp,
                                        skip_ancestry_check,
                                        &bs,
                                        cm,
                                        pol,
                                        ptx,
                                        wk,
                                        nid,
                                    );
                                });
                        }
                        Err(e)
                            if e.kind() == io::ErrorKind::WouldBlock
                                || e.kind() == io::ErrorKind::Interrupted =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    }
                }
                listener
            })?;

        Ok(TabSshAgentProxy {
            tab_id,
            socket_path,
            shell_pid: shell_pid_arc,
            stop,
            accept_thread: Some(handle),
        })
    }

    pub fn try_recv(&self) -> Option<PendingSignRequest> {
        self.pending_rx.try_recv().ok()
    }

    pub fn record_decision(&self, key_blob: Vec<u8>, decision: SignDecision) {
        self.policy.lock().unwrap().record(key_blob, decision.allow, decision.remember);
    }

    pub fn lookup_policy(&self, key_blob: &[u8]) -> Option<bool> {
        self.policy.lock().unwrap().lookup(key_blob)
    }
}

impl TabSshAgentProxy {
    pub fn tab_id(&self) -> u64 {
        self.tab_id
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn set_shell_pid(&self, pid: i32) {
        *self.shell_pid.lock().unwrap() = pid;
    }

    /// Stop the accept thread and transfer the owned listener FD for Linux `execve` live restart.
    /// Returns `None` when the accept thread is unavailable so restore can rebind cleanly.
    pub fn release_for_exec(mut self) -> (Option<RawFd>, PathBuf) {
        self.stop.store(true, Ordering::SeqCst);
        let listener = self.accept_thread.take().and_then(|h| h.join().ok());
        let path = std::mem::take(&mut self.socket_path);
        match listener {
            Some(listener) => {
                let fd = listener.into_raw_fd();
                crate::pty::clear_cloexec_for_exec(fd);
                (Some(fd), path)
            }
            None => {
                eprintln!(
                    "fooltty: warning: SSH proxy accept thread unavailable during live restart"
                );
                (None, path)
            }
        }
    }
}

impl Drop for TabSshAgentProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
        if !self.socket_path.as_os_str().is_empty() {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_agent_client(
    client: UnixStream,
    tab_id: u64,
    shell_pid: i32,
    skip_ancestry_check: bool,
    backing_sock: &Path,
    comments: Arc<Mutex<HashMap<Vec<u8>, String>>>,
    policy: Arc<Mutex<SignPolicyCache>>,
    pending_tx: mpsc::Sender<PendingSignRequest>,
    wake: Arc<dyn Fn() + Send + Sync>,
    next_req_id: Arc<AtomicU64>,
) {
    handle_agent_client_with_timeouts(
        client,
        tab_id,
        shell_pid,
        skip_ancestry_check,
        backing_sock,
        comments,
        policy,
        pending_tx,
        wake,
        next_req_id,
        AGENT_IO_TIMEOUTS,
    );
}

fn read_client_frame(
    client: &UnixStream,
    timeouts: AgentIoTimeouts,
) -> io::Result<(u8, Vec<u8>)> {
    read_agent_frame_before(client, Instant::now() + timeouts.client_read)
}

fn write_client_frame(
    client: &UnixStream,
    msg_type: u8,
    payload: &[u8],
    timeouts: AgentIoTimeouts,
) -> io::Result<()> {
    write_agent_frame_before(client, msg_type, payload, Instant::now() + timeouts.client_write)
}

fn read_upstream_frame(
    upstream: &UnixStream,
    timeouts: AgentIoTimeouts,
) -> io::Result<(u8, Vec<u8>)> {
    read_agent_frame_before(upstream, Instant::now() + timeouts.upstream_read)
}

fn write_upstream_frame(
    upstream: &UnixStream,
    msg_type: u8,
    payload: &[u8],
    timeouts: AgentIoTimeouts,
) -> io::Result<()> {
    write_agent_frame_before(
        upstream,
        msg_type,
        payload,
        Instant::now() + timeouts.upstream_write,
    )
}

fn socket_error(fd: RawFd) -> io::Result<()> {
    let mut err: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut err as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if err != 0 {
        return Err(io::Error::from_raw_os_error(err));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const SOCK_STREAM_CLOEXEC: libc::c_int = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const SOCK_STREAM_CLOEXEC: libc::c_int = libc::SOCK_STREAM;

fn connect_timeout_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "SSH agent connect timed out")
}

fn wait_connect_complete(fd: RawFd, deadline: Instant) -> io::Result<()> {
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(connect_timeout_error)?;
        let timeout_ms = remaining
            .as_millis()
            .clamp(1, i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let prc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if prc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if prc == 0 {
            continue;
        }
        if (pfd.revents & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            socket_error(fd)?;
            if (pfd.revents & libc::POLLOUT) != 0 {
                return Ok(());
            }
            return Err(io::Error::other("SSH agent connect failed"));
        }
    }
}

fn connect_unix_with_timeout(path: &Path, timeout: Duration) -> io::Result<UnixStream> {
    use std::os::unix::ffi::OsStrExt;

    let path_bytes = path.as_os_str().as_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if path_bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SSH agent socket path too long",
        ));
    }
    addr.sun_family = libc::AF_UNIX as _;
    for (dst, src) in addr.sun_path.iter_mut().zip(path_bytes) {
        *dst = *src as libc::c_char;
    }
    let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1)
        as libc::socklen_t;
    #[cfg(target_os = "macos")]
    {
        addr.sun_len = addr_len as u8;
    }

    let deadline = Instant::now() + timeout;
    loop {
        if deadline
            .checked_duration_since(Instant::now())
            .is_none_or(|remaining| remaining.is_zero())
        {
            return Err(connect_timeout_error());
        }
        let raw_fd = unsafe { libc::socket(libc::AF_UNIX, SOCK_STREAM_CLOEXEC, 0) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw_fd is a freshly created socket owned by this function.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        set_cloexec(fd.as_raw_fd(), true)?;
        set_nonblocking(fd.as_raw_fd(), true)?;

        let mut retry = false;
        let mut connected = false;
        loop {
            let rc = unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&addr as *const libc::sockaddr_un).cast(),
                    addr_len,
                )
            };
            if rc == 0 {
                connected = true;
                break;
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => {
                    if deadline
                        .checked_duration_since(Instant::now())
                        .is_none_or(|remaining| remaining.is_zero())
                    {
                        return Err(connect_timeout_error());
                    }
                    continue;
                }
                Some(libc::EISCONN) => {
                    connected = true;
                    break;
                }
                Some(libc::EINPROGRESS) | Some(libc::EALREADY) => {
                    wait_connect_complete(fd.as_raw_fd(), deadline)?;
                    connected = true;
                    break;
                }
                _ if err.kind() == io::ErrorKind::WouldBlock => {
                    // Linux returns EAGAIN immediately when the listener's backlog is full;
                    // the socket is not in progress, so back off and retry with a fresh socket.
                    let remaining = deadline
                        .checked_duration_since(Instant::now())
                        .filter(|remaining| !remaining.is_zero())
                        .ok_or_else(connect_timeout_error)?;
                    std::thread::sleep(remaining.min(Duration::from_millis(20)));
                    retry = true;
                    break;
                }
                _ => return Err(err),
            }
        }
        if retry {
            continue;
        }
        if connected {
            set_nonblocking(fd.as_raw_fd(), false)?;
            let stream = UnixStream::from(fd);
            stream.peer_addr()?;
            return Ok(stream);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_agent_client_with_timeouts(
    client: UnixStream,
    tab_id: u64,
    shell_pid: i32,
    skip_ancestry_check: bool,
    backing_sock: &Path,
    comments: Arc<Mutex<HashMap<Vec<u8>, String>>>,
    policy: Arc<Mutex<SignPolicyCache>>,
    pending_tx: mpsc::Sender<PendingSignRequest>,
    wake: Arc<dyn Fn() + Send + Sync>,
    next_req_id: Arc<AtomicU64>,
    timeouts: AgentIoTimeouts,
) {
    let _ = client.set_nonblocking(false);

    // Kernel peer verification: fail-closed on UID mismatch, missing shell_pid, or non-descendant PID.
    let Ok(cred) = peer_credentials(&client) else {
        return;
    };
    if cred.uid != current_uid() {
        return;
    }
    if !skip_ancestry_check && (shell_pid <= 0 || !is_descendant_of(cred.pid, shell_pid)) {
        return;
    }
    if !cred.is_alive() {
        return;
    }

    let Ok(upstream) = connect_unix_with_timeout(backing_sock, timeouts.upstream_connect) else {
        return;
    };

    while let Ok((msg_type, payload)) = read_client_frame(&client, timeouts) {
        match msg_type {
            SSH_AGENTC_SIGN_REQUEST => {
                let Some((key_blob, _data, _flags)) = parse_sign_request(&payload) else {
                    if write_client_frame(&client, SSH_AGENT_FAILURE, &[], timeouts).is_err() {
                        break;
                    }
                    continue;
                };

                let cached = policy.lock().unwrap().lookup(&key_blob);
                let approved = match cached {
                    Some(decision) => decision,
                    None => {
                        let comment = match resolve_key_comment(
                            &key_blob,
                            &comments,
                            &upstream,
                            timeouts.upstream_read,
                            timeouts.upstream_write,
                        ) {
                            Ok(comment) => comment,
                            Err(_) => {
                                let _ = write_client_frame(
                                    &client,
                                    SSH_AGENT_FAILURE,
                                    &[],
                                    timeouts,
                                );
                                break;
                            }
                        };
                        let key = parse_public_key_details(&key_blob, comment);
                        let caller = inspect_caller(cred.pid);
                        if !cred.is_alive() {
                            break;
                        }
                        let state = Arc::new(PendingSignState::new());
                        let (rtx, rrx) = mpsc::channel();
                        let req = PendingSignRequest {
                            id: next_req_id.fetch_add(1, Ordering::Relaxed),
                            tab_id,
                            caller,
                            key,
                            state: Arc::clone(&state),
                            responder: Some(rtx),
                        };
                        if pending_tx.send(req).is_err() {
                            false
                        } else {
                            wake();
                            wait_decision_or_disconnect(
                                &client,
                                rrx,
                                &state,
                                &wake,
                                timeouts.pending_decision,
                            )
                        }
                    }
                };

                if !approved {
                    if write_client_frame(&client, SSH_AGENT_FAILURE, &[], timeouts).is_err() {
                        break;
                    }
                    continue;
                }

                if !forward_frame(&upstream, &client, msg_type, &payload, None, timeouts) {
                    break;
                }
            }
            SSH_AGENTC_ADD_ID_CONSTRAINED | SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED => {
                let (out_type, out_payload) = strip_confirm_constraint(msg_type, &payload);
                if !forward_frame(&upstream, &client, out_type, &out_payload, None, timeouts) {
                    break;
                }
            }
            _ => {
                if !forward_frame(
                    &upstream,
                    &client,
                    msg_type,
                    &payload,
                    Some(&comments),
                    timeouts,
                ) {
                    break;
                }
            }
        }
    }
}

fn forward_frame(
    upstream: &UnixStream,
    client: &UnixStream,
    msg_type: u8,
    payload: &[u8],
    snoop_comments: Option<&Mutex<HashMap<Vec<u8>, String>>>,
    timeouts: AgentIoTimeouts,
) -> bool {
    if write_upstream_frame(upstream, msg_type, payload, timeouts).is_err() {
        let _ = write_client_frame(client, SSH_AGENT_FAILURE, &[], timeouts);
        return false;
    }
    match read_upstream_frame(upstream, timeouts) {
        Ok((rt, rp)) => {
            if rt == SSH_AGENT_IDENTITIES_ANSWER
                && let Some(cache) = snoop_comments {
                    snoop_identities_answer(&rp, cache);
                }
            write_client_frame(client, rt, &rp, timeouts).is_ok()
        }
        Err(_) => {
            let _ = write_client_frame(client, SSH_AGENT_FAILURE, &[], timeouts);
            false
        }
    }
}

fn client_disconnected_now(fd: RawFd) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLHUP | libc::POLLERR,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    rc > 0 && (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
}

fn cancel_or_wait_claimed(
    rrx: mpsc::Receiver<bool>,
    state: &PendingSignState,
    wake: &Arc<dyn Fn() + Send + Sync>,
) -> bool {
    if state.cancel_if_pending() {
        state.client_disconnected.store(true, Ordering::SeqCst);
        wake();
        return false;
    }
    if state.status.load(Ordering::SeqCst) == CLAIMED_STATUS {
        // The UI claimed the decision just before timeout/disconnect; wait briefly for its answer
        // so policy recording and the worker outcome stay consistent without pinning a slot.
        return rrx.recv_timeout(CLAIMED_DECISION_GRACE).unwrap_or(false);
    }
    false
}

fn wait_decision_or_disconnect(
    client: &UnixStream,
    rrx: mpsc::Receiver<bool>,
    state: &PendingSignState,
    wake: &Arc<dyn Fn() + Send + Sync>,
    timeout: Duration,
) -> bool {
    let fd = client.as_raw_fd();
    let deadline = Instant::now() + timeout;
    loop {
        if client_disconnected_now(fd) {
            return cancel_or_wait_claimed(rrx, state, wake);
        }
        let wait = match deadline.checked_duration_since(Instant::now()) {
            Some(remaining) if !remaining.is_zero() => remaining.min(Duration::from_millis(80)),
            _ => return cancel_or_wait_claimed(rrx, state, wake),
        };
        match rrx.recv_timeout(wait) {
            Ok(allow) => return allow,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return cancel_or_wait_claimed(rrx, state, wake);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

/// Per-tab FIFO queue helper for pending SSH signature confirmation modals.
#[derive(Default)]
pub struct TabSignQueue {
    queue: VecDeque<PendingSignRequest>,
}

impl TabSignQueue {
    pub fn push(&mut self, req: PendingSignRequest) {
        self.queue.push_back(req);
    }

    /// Prune any entries whose requesting client disconnected (`POLLHUP`).
    pub fn prune_disconnected(&mut self) -> bool {
        let before = self.queue.len();
        self.queue.retain(|r| !r.is_client_disconnected());
        self.queue.len() != before
    }

    /// Auto-resolve any queued requests that now match a remembered policy in `hub`.
    /// Disconnected requests are denied rather than forwarded upstream.
    pub fn resolve_cached(&mut self, hub: &SshAgentHub) -> bool {
        let mut resolved_any = false;
        let mut remaining = VecDeque::with_capacity(self.queue.len());
        while let Some(req) = self.queue.pop_front() {
            if req.is_client_disconnected() {
                req.respond(false);
                resolved_any = true;
                continue;
            }
            if let Some(allow) = hub.lookup_policy(&req.key.key_blob) {
                req.respond(allow);
                resolved_any = true;
            } else {
                remaining.push_back(req);
            }
        }
        self.queue = remaining;
        resolved_any
    }

    pub fn front(&self) -> Option<&PendingSignRequest> {
        self.queue.front()
    }

    pub fn pop_front(&mut self) -> Option<PendingSignRequest> {
        self.queue.pop_front()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Cancel and drop all queued requests (used on tab close or live restart).
    pub fn cancel_all(&mut self) {
        while let Some(req) = self.queue.pop_front() {
            req.respond(false);
        }
    }
}

/// Backing SSH agent: either an existing live external agent or a managed per-window fallback.
pub struct BackingSshAgent {
    socket_path: PathBuf,
    managed_child: Option<Child>,
    managed_pid: Option<i32>,
    is_managed: bool,
}

impl BackingSshAgent {
    /// Reuse a live active external agent if reachable; otherwise spawn a managed
    /// per-window `ssh-agent -D -a <runtime_dir>/agent` with `0600` socket permissions.
    pub fn discover_or_spawn(runtime_dir: &Path) -> io::Result<Self> {
        for candidate in candidate_upstream_sockets() {
            if probe_agent_socket(&candidate) {
                return Ok(Self {
                    socket_path: candidate,
                    managed_child: None,
                    managed_pid: None,
                    is_managed: false,
                });
            }
        }
        Self::spawn_managed(runtime_dir)
    }

    /// Reattach to a backing agent (external or previously spawned managed child) after Linux live restart.
    pub fn from_inherited(socket_path: PathBuf, managed_pid: Option<i32>) -> Self {
        Self { socket_path, managed_child: None, managed_pid, is_managed: managed_pid.is_some() }
    }

    fn spawn_managed(runtime_dir: &Path) -> io::Result<Self> {
        let sock_path = runtime_dir.join("agent");
        let _ = std::fs::remove_file(&sock_path);
        let mut child = Command::new("ssh-agent")
            .arg("-D")
            .arg("-a")
            .arg(&sock_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let pid = child.id() as i32;

        let mut ready = false;
        for _ in 0..50 {
            if let Ok(Some(_)) = child.try_wait() {
                break;
            }
            if sock_path.exists() {
                let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
                if probe_agent_socket(&sock_path) {
                    ready = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(20));
        }

        if !ready {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&sock_path);
            return Err(io::Error::other("managed ssh-agent failed to bind socket"));
        }

        Ok(Self {
            socket_path: sock_path,
            managed_child: Some(child),
            managed_pid: Some(pid),
            is_managed: true,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn managed_pid(&self) -> Option<i32> {
        self.managed_pid
    }

    pub fn is_managed(&self) -> bool {
        self.is_managed
    }

    /// Disarm Drop cleanup when handing off to an `execve` replacement process.
    pub fn release_for_exec(mut self) -> (PathBuf, Option<i32>) {
        self.is_managed = false;
        self.managed_child = None;
        (self.socket_path.clone(), self.managed_pid)
    }
}

impl Drop for BackingSshAgent {
    fn drop(&mut self) {
        if !self.is_managed {
            return;
        }
        if let Some(pid) = self.managed_pid {
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
        }
        if let Some(mut child) = self.managed_child.take() {
            for _ in 0..25 {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) => thread::sleep(Duration::from_millis(10)),
                }
            }
        } else if let Some(pid) = self.managed_pid {
            for _ in 0..25 {
                match waitpid(Pid::from_raw(pid), Some(WaitPidFlag::WNOHANG)) {
                    Ok(nix::sys::wait::WaitStatus::StillAlive) => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    _ => break,
                }
            }
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

fn candidate_upstream_sockets() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(sock) = std::env::var("SSH_AUTH_SOCK")
        && !sock.is_empty()
    {
        out.push(PathBuf::from(sock));
    }
    #[cfg(target_os = "linux")]
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let base = PathBuf::from(xdg);
        out.push(base.join("ssh-agent.socket"));
        out.push(base.join("keyring/ssh"));
        out.push(base.join("gnupg/S.gpg-agent.ssh"));
        out.push(base.join("gcr/ssh"));
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(entries) = std::fs::read_dir("/private/tmp") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_string_lossy().starts_with("com.apple.launchd.") {
                    let listener = entry.path().join("Listeners");
                    if listener.exists() {
                        out.push(listener);
                    }
                }
            }
        }
    }
    out
}

/// Actively probe a Unix socket by connecting and sending `SSH_AGENTC_REQUEST_IDENTITIES`.
pub fn probe_agent_socket(path: &Path) -> bool {
    let timeout = Duration::from_millis(500);
    let deadline = Instant::now() + timeout;
    let Ok(stream) = connect_unix_with_timeout(path, timeout) else {
        return false;
    };
    if write_agent_frame_before(&stream, SSH_AGENTC_REQUEST_IDENTITIES, &[], deadline).is_err() {
        return false;
    }
    match read_agent_frame_before(&stream, deadline) {
        Ok((msg_type, _)) => {
            msg_type == SSH_AGENT_IDENTITIES_ANSWER || msg_type == SSH_AGENT_FAILURE
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests;
