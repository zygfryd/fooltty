//! Integrated SSH agent handler, per-tab `SSH_AUTH_SOCK` proxy with signature confirmation
//! queue, in-memory "Remember for" policy cache (never persisted to disk or carried across
//! restarts), and fail-closed peer/ancestry verification.

mod protocol;

use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::sys::wait::{WaitPidFlag, waitpid};
use nix::unistd::Pid;

use crate::conn_limit::ConnectionLimit;
use crate::process_info::{CallerAttribution, current_uid, inspect_caller, is_descendant_of, peer_credentials};
use crate::pty::set_cloexec;

pub use protocol::{
    SSH_AGENT_CONSTRAIN_CONFIRM, SSH_AGENT_CONSTRAIN_EXTENSION, SSH_AGENT_CONSTRAIN_LIFETIME,
    SSH_AGENT_CONSTRAIN_MAXSIGN, SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER,
    SSH_AGENT_SIGN_RESPONSE, SSH_AGENT_SUCCESS, SSH_AGENTC_ADD_ID_CONSTRAINED,
    SSH_AGENTC_ADD_IDENTITY, SSH_AGENTC_ADD_SMARTCARD_KEY,
    SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED, SSH_AGENTC_REQUEST_IDENTITIES,
    SSH_AGENTC_SIGN_REQUEST, SshKeyDetails, parse_public_key_details, read_agent_frame,
    strip_confirm_constraint, write_agent_frame,
};
use protocol::{parse_sign_request, resolve_key_comment, snoop_identities_answer};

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

/// A verified pending SSH signature request waiting in a tab's FIFO queue.
pub struct PendingSignRequest {
    pub id: u64,
    pub tab_id: u64,
    pub caller: CallerAttribution,
    pub key: SshKeyDetails,
    client_disconnected: Arc<AtomicBool>,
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
                client_disconnected: Arc::new(AtomicBool::new(false)),
                responder: Some(tx),
            },
            rx,
        )
    }

    pub fn is_client_disconnected(&self) -> bool {
        self.client_disconnected.load(Ordering::SeqCst)
    }

    pub fn respond(mut self, allow: bool) {
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(allow);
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
    listener: Arc<UnixListener>,
    shell_pid: Arc<Mutex<i32>>,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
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
        let listener = Arc::new(listener);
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
        let listener_c = Arc::clone(&listener);
        let limit = ConnectionLimit::new();

        let handle = thread::Builder::new()
            .name(format!("fooltty-ssh-tab-{tab_id}"))
            .spawn(move || {
                let fd = listener_c.as_raw_fd();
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
                    match listener_c.accept() {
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
            })?;

        Ok(TabSshAgentProxy {
            tab_id,
            socket_path,
            listener,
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

    pub fn release_for_exec(mut self) -> io::Result<(RawFd, PathBuf)> {
        self.stop.store(true, Ordering::SeqCst);
        let dup_fd = unsafe { libc::fcntl(self.listener.as_raw_fd(), libc::F_DUPFD, 0) };
        if dup_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        if let Err(err) = set_cloexec(dup_fd, false) {
            unsafe { libc::close(dup_fd) };
            return Err(err);
        }
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
        let path = self.socket_path.clone();
        self.socket_path = PathBuf::new();
        Ok((dup_fd, path))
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
    mut client: UnixStream,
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

    let Ok(mut upstream) = UnixStream::connect(backing_sock) else {
        return;
    };

    while let Ok((msg_type, payload)) = read_agent_frame(&mut client) {
        match msg_type {
            SSH_AGENTC_SIGN_REQUEST => {
                let Some((key_blob, _data, _flags)) = parse_sign_request(&payload) else {
                    let _ = write_agent_frame(&mut client, SSH_AGENT_FAILURE, &[]);
                    continue;
                };

                let cached = policy.lock().unwrap().lookup(&key_blob);
                let approved = match cached {
                    Some(decision) => decision,
                    None => {
                        let comment = resolve_key_comment(&key_blob, &comments, &mut upstream);
                        let key = parse_public_key_details(&key_blob, comment);
                        let caller = inspect_caller(cred.pid);
                        if !cred.is_alive() {
                            break;
                        }
                        let disconnected = Arc::new(AtomicBool::new(false));
                        let (rtx, rrx) = mpsc::channel();
                        let req = PendingSignRequest {
                            id: next_req_id.fetch_add(1, Ordering::Relaxed),
                            tab_id,
                            caller,
                            key,
                            client_disconnected: Arc::clone(&disconnected),
                            responder: Some(rtx),
                        };
                        if pending_tx.send(req).is_err() {
                            false
                        } else {
                            wake();
                            wait_decision_or_disconnect(&client, rrx, &disconnected, &wake)
                        }
                    }
                };

                if !approved {
                    if write_agent_frame(&mut client, SSH_AGENT_FAILURE, &[]).is_err() {
                        break;
                    }
                    continue;
                }

                if !forward_frame(&mut upstream, &mut client, msg_type, &payload, None) {
                    break;
                }
            }
            SSH_AGENTC_ADD_ID_CONSTRAINED | SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED => {
                let (out_type, out_payload) = strip_confirm_constraint(msg_type, &payload);
                if !forward_frame(&mut upstream, &mut client, out_type, &out_payload, None) {
                    break;
                }
            }
            _ => {
                if !forward_frame(&mut upstream, &mut client, msg_type, &payload, Some(&comments)) {
                    break;
                }
            }
        }
    }
}

fn forward_frame(
    upstream: &mut UnixStream,
    client: &mut UnixStream,
    msg_type: u8,
    payload: &[u8],
    snoop_comments: Option<&Mutex<HashMap<Vec<u8>, String>>>,
) -> bool {
    if write_agent_frame(upstream, msg_type, payload).is_err() {
        let _ = write_agent_frame(client, SSH_AGENT_FAILURE, &[]);
        return false;
    }
    match read_agent_frame(upstream) {
        Ok((rt, rp)) => {
            if rt == SSH_AGENT_IDENTITIES_ANSWER
                && let Some(cache) = snoop_comments {
                    snoop_identities_answer(&rp, cache);
                }
            write_agent_frame(client, rt, &rp).is_ok()
        }
        Err(_) => {
            let _ = write_agent_frame(client, SSH_AGENT_FAILURE, &[]);
            false
        }
    }
}

fn wait_decision_or_disconnect(
    client: &UnixStream,
    rrx: mpsc::Receiver<bool>,
    disconnected: &AtomicBool,
    wake: &Arc<dyn Fn() + Send + Sync>,
) -> bool {
    let fd = client.as_raw_fd();
    loop {
        match rrx.recv_timeout(Duration::from_millis(80)) {
            Ok(allow) => return allow,
            Err(mpsc::RecvTimeoutError::Disconnected) => return false,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLHUP | libc::POLLERR | libc::POLLIN,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
                if rc > 0 {
                    if (pfd.revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
                        disconnected.store(true, Ordering::SeqCst);
                        wake();
                        return false;
                    }
                    if (pfd.revents & libc::POLLIN) != 0 {
                        let mut b = [0u8; 1];
                        let n = unsafe {
                            libc::recv(
                                fd,
                                b.as_mut_ptr().cast(),
                                1,
                                libc::MSG_PEEK | libc::MSG_DONTWAIT,
                            )
                        };
                        if n == 0 {
                            disconnected.store(true, Ordering::SeqCst);
                            wake();
                            return false;
                        }
                    }
                }
            }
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
    pub fn resolve_cached(&mut self, hub: &SshAgentHub) -> bool {
        let mut resolved_any = false;
        let mut remaining = VecDeque::with_capacity(self.queue.len());
        while let Some(req) = self.queue.pop_front() {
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
    let Ok(mut stream) = UnixStream::connect(path) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    if write_agent_frame(&mut stream, SSH_AGENTC_REQUEST_IDENTITIES, &[]).is_err() {
        return false;
    }
    match read_agent_frame(&mut stream) {
        Ok((msg_type, _)) => {
            msg_type == SSH_AGENT_IDENTITIES_ANSWER || msg_type == SSH_AGENT_FAILURE
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_ssh_str(buf: &mut Vec<u8>, s: &[u8]) {
        buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
        buf.extend_from_slice(s);
    }

    #[test]
    fn parses_ed25519_and_rsa_key_details_and_fingerprints() {
        let mut ed_blob = Vec::new();
        push_ssh_str(&mut ed_blob, b"ssh-ed25519");
        push_ssh_str(&mut ed_blob, &[7u8; 32]);
        let d = parse_public_key_details(&ed_blob, "user@host".into());
        assert_eq!(d.key_type, "ssh-ed25519");
        assert!(d.sha256_fingerprint.starts_with("SHA256:"));
        assert_eq!(d.comment, "user@host");

        let mut rsa_blob = Vec::new();
        push_ssh_str(&mut rsa_blob, b"ssh-rsa");
        push_ssh_str(&mut rsa_blob, &[0x01, 0x00, 0x01]);
        let mut modulus = vec![0x00];
        modulus.push(0x80);
        modulus.extend(std::iter::repeat_n(0x11, 255));
        push_ssh_str(&mut rsa_blob, &modulus);
        let d_rsa = parse_public_key_details(&rsa_blob, "rsa-key".into());
        assert_eq!(d_rsa.key_type, "ssh-rsa (2048-bit)");
    }

    #[test]
    fn strips_confirm_constraint_and_downgrades_or_preserves_lifetime() {
        let mut base = Vec::new();
        push_ssh_str(&mut base, b"ssh-ed25519");
        push_ssh_str(&mut base, &[1u8; 32]);
        push_ssh_str(&mut base, &[2u8; 64]);
        push_ssh_str(&mut base, b"test-key");

        let mut confirm_only = base.clone();
        confirm_only.push(SSH_AGENT_CONSTRAIN_CONFIRM);
        let (t1, p1) = strip_confirm_constraint(SSH_AGENTC_ADD_ID_CONSTRAINED, &confirm_only);
        assert_eq!(t1, SSH_AGENTC_ADD_IDENTITY);
        assert_eq!(p1, base);

        let mut life_and_confirm = base.clone();
        life_and_confirm.push(SSH_AGENT_CONSTRAIN_LIFETIME);
        life_and_confirm.extend_from_slice(&300u32.to_be_bytes());
        life_and_confirm.push(SSH_AGENT_CONSTRAIN_CONFIRM);
        let (t2, p2) = strip_confirm_constraint(SSH_AGENTC_ADD_ID_CONSTRAINED, &life_and_confirm);
        assert_eq!(t2, SSH_AGENTC_ADD_ID_CONSTRAINED);
        let mut expected = base.clone();
        expected.push(SSH_AGENT_CONSTRAIN_LIFETIME);
        expected.extend_from_slice(&300u32.to_be_bytes());
        assert_eq!(p2, expected);
    }

    #[test]
    fn remember_policy_cache_handles_accept_and_deny() {
        let mut cache = SignPolicyCache::default();
        let k1 = b"key-1".to_vec();
        let k2 = b"key-2".to_vec();
        assert_eq!(cache.lookup(&k1), None);

        cache.record(k1.clone(), true, RememberDuration::Once);
        assert_eq!(cache.lookup(&k1), None, "Once must not cache");

        cache.record(k1.clone(), true, RememberDuration::OneMinute);
        assert_eq!(cache.lookup(&k1), Some(true));

        cache.record(k2.clone(), false, RememberDuration::OneHour);
        assert_eq!(cache.lookup(&k2), Some(false));
    }

    #[test]
    fn proxy_intercepts_sign_request_with_live_managed_ssh_agent() {
        let dir = std::env::temp_dir().join(format!("fooltty-ssh-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let backing = BackingSshAgent::spawn_managed(&dir).expect("spawn managed ssh-agent");
        assert!(probe_agent_socket(backing.socket_path()));

        let woken = Arc::new(AtomicBool::new(false));
        let w2 = Arc::clone(&woken);
        let hub = SshAgentHub::new(backing, Arc::new(move || w2.store(true, Ordering::SeqCst)));
        let proxy = hub
            .spawn_tab_proxy(&dir, 7, std::process::id() as i32, true)
            .expect("spawn proxy");

        let mut client = UnixStream::connect(proxy.socket_path()).expect("connect proxy");
        write_agent_frame(&mut client, SSH_AGENTC_REQUEST_IDENTITIES, &[]).unwrap();
        let (rt, _rp) = read_agent_frame(&mut client).unwrap();
        assert_eq!(rt, SSH_AGENT_IDENTITIES_ANSWER);

        let mut ed_blob = Vec::new();
        push_ssh_str(&mut ed_blob, b"ssh-ed25519");
        push_ssh_str(&mut ed_blob, &[9u8; 32]);
        let mut sign_payload = Vec::new();
        push_ssh_str(&mut sign_payload, &ed_blob);
        push_ssh_str(&mut sign_payload, b"data-to-sign");
        sign_payload.extend_from_slice(&0u32.to_be_bytes());

        let sock = proxy.socket_path().to_path_buf();
        let sign_thread = thread::spawn(move || {
            let mut c = UnixStream::connect(&sock).unwrap();
            write_agent_frame(&mut c, SSH_AGENTC_SIGN_REQUEST, &sign_payload).unwrap();
            read_agent_frame(&mut c).unwrap()
        });

        let mut req = None;
        for _ in 0..50 {
            if let Some(r) = hub.try_recv() {
                req = Some(r);
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let r = req.expect("expected intercepted sign request");
        assert!(woken.load(Ordering::SeqCst));
        assert_eq!(r.tab_id, 7);
        assert_eq!(r.key.key_type, "ssh-ed25519");
        r.respond(false);

        let (resp_type, _) = sign_thread.join().unwrap();
        assert_eq!(resp_type, SSH_AGENT_FAILURE);

        // Verify fail-closed when shell_pid == 0 and ancestry check is enabled
        let closed_proxy = hub.spawn_tab_proxy(&dir, 8, 0, false).expect("spawn closed proxy");
        let mut unauth = UnixStream::connect(closed_proxy.socket_path()).expect("connect");
        let _ = write_agent_frame(&mut unauth, SSH_AGENTC_REQUEST_IDENTITIES, &[]);
        assert!(read_agent_frame(&mut unauth).is_err(), "shell_pid=0 must fail closed");

        drop(client);
        drop(proxy);
        drop(closed_proxy);
        drop(hub);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
