//! Integrated SSH agent handler, managed per-window fallback `ssh-agent`, per-tab
//! `SSH_AUTH_SOCK` proxy with signature confirmation queue, upstream confirm-constraint
//! stripping, OpenSSH public key parsing + SHA-256 fingerprints, and in-memory
//! "Remember for" policy cache (never persisted to disk or carried across restarts).

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::process_info::{CallerAttribution, current_uid, inspect_caller, is_descendant_of, peer_credentials};
use crate::pty::set_cloexec;

// OpenSSH agent protocol message types (PROTOCOL.agent)
pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH_AGENTC_ADD_IDENTITY: u8 = 17;
pub const SSH_AGENTC_ADD_SMARTCARD_KEY: u8 = 20;
pub const SSH_AGENTC_ADD_ID_CONSTRAINED: u8 = 25;
pub const SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED: u8 = 26;

pub const SSH_AGENT_CONSTRAIN_LIFETIME: u8 = 1;
pub const SSH_AGENT_CONSTRAIN_CONFIRM: u8 = 2;
pub const SSH_AGENT_CONSTRAIN_MAXSIGN: u8 = 3;
pub const SSH_AGENT_CONSTRAIN_EXTENSION: u8 = 255;

const MAX_AGENT_MSG_LEN: usize = 256 * 1024;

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
}

/// Parsed SSH public key details displayed in the Signature Request modal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshKeyDetails {
    pub key_blob: Vec<u8>,
    pub key_type: String,
    pub sha256_fingerprint: String,
    pub comment: String,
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
        Self {
            socket_path,
            managed_child: None,
            managed_pid,
            is_managed: managed_pid.is_some(),
        }
    }

    fn spawn_managed(runtime_dir: &Path) -> io::Result<Self> {
        let sock_path = runtime_dir.join("agent");
        let _ = std::fs::remove_file(&sock_path);
        let child = Command::new("ssh-agent")
            .arg("-D")
            .arg("-a")
            .arg(&sock_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let pid = child.id() as i32;

        // Wait briefly for ssh-agent to create and bind the socket.
        for _ in 0..50 {
            if sock_path.exists() {
                let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
                if probe_agent_socket(&sock_path) {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(20));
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
            let _ = child.wait();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

fn candidate_upstream_sockets() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(sock) = std::env::var("SSH_AUTH_SOCK") {
        if !sock.is_empty() {
            out.push(PathBuf::from(sock));
        }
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

/// Per-tab SSH agent proxy (`.../s<tab_id>`) forwarding frames to the backing agent while
/// intercepting `SSH_AGENTC_SIGN_REQUEST` and stripping upstream confirm constraints.
pub struct TabSshAgentProxy {
    tab_id: u64,
    socket_path: PathBuf,
    listener_fd: RawFd,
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
    next_req_id: Arc<std::sync::atomic::AtomicU64>,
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
            next_req_id: Arc::new(std::sync::atomic::AtomicU64::new(1)),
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
        let listener_fd = listener.as_raw_fd();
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

        let handle = thread::Builder::new()
            .name(format!("fooltty-ssh-tab-{tab_id}"))
            .spawn(move || {
                let fd = listener.as_raw_fd();
                while !stop_c.load(Ordering::SeqCst) {
                    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                    let rc = unsafe { libc::poll(&mut pfd, 1, 80) };
                    if rc <= 0 || (pfd.revents & libc::POLLIN) == 0 {
                        continue;
                    }
                    match listener.accept() {
                        Ok((stream, _)) => {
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
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(_) => break,
                    }
                }
            })?;

        Ok(TabSshAgentProxy {
            tab_id,
            socket_path,
            listener_fd,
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
        let dup_fd = unsafe { libc::fcntl(self.listener_fd, libc::F_DUPFD, 0) };
        if dup_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        set_cloexec(dup_fd, false)?;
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
    next_req_id: Arc<std::sync::atomic::AtomicU64>,
) {
    let _ = client.set_nonblocking(false);

    // Kernel peer verification: peer_uid == getuid() and ancestry under tab's shell_pid
    let Ok(cred) = peer_credentials(&client) else {
        return;
    };
    if cred.uid != current_uid() {
        return;
    }
    if !skip_ancestry_check && shell_pid > 0 && !is_descendant_of(cred.pid, shell_pid) {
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

                // Check in-memory Remember-for policy cache first.
                let cached = policy.lock().unwrap().lookup(&key_blob);
                let approved = match cached {
                    Some(decision) => decision,
                    None => {
                        let comment = resolve_key_comment(&key_blob, &comments, &mut upstream);
                        let key = parse_public_key_details(&key_blob, comment);
                        let caller = inspect_caller(cred.pid);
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

                // Forward approved sign request to backing agent.
                if write_agent_frame(&mut upstream, msg_type, &payload).is_err() {
                    let _ = write_agent_frame(&mut client, SSH_AGENT_FAILURE, &[]);
                    break;
                }
                match read_agent_frame(&mut upstream) {
                    Ok((rt, rp)) => {
                        if write_agent_frame(&mut client, rt, &rp).is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = write_agent_frame(&mut client, SSH_AGENT_FAILURE, &[]);
                        break;
                    }
                }
            }
            SSH_AGENTC_ADD_ID_CONSTRAINED | SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED => {
                // Strip SSH_AGENT_CONSTRAIN_CONFIRM so backing agent never double-prompts.
                let (out_type, out_payload) = strip_confirm_constraint(msg_type, &payload);
                if write_agent_frame(&mut upstream, out_type, &out_payload).is_err() {
                    let _ = write_agent_frame(&mut client, SSH_AGENT_FAILURE, &[]);
                    break;
                }
                match read_agent_frame(&mut upstream) {
                    Ok((rt, rp)) => {
                        if write_agent_frame(&mut client, rt, &rp).is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = write_agent_frame(&mut client, SSH_AGENT_FAILURE, &[]);
                        break;
                    }
                }
            }
            _ => {
                if write_agent_frame(&mut upstream, msg_type, &payload).is_err() {
                    let _ = write_agent_frame(&mut client, SSH_AGENT_FAILURE, &[]);
                    break;
                }
                match read_agent_frame(&mut upstream) {
                    Ok((rt, rp)) => {
                        if rt == SSH_AGENT_IDENTITIES_ANSWER {
                            snoop_identities_answer(&rp, &comments);
                        }
                        if write_agent_frame(&mut client, rt, &rp).is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = write_agent_frame(&mut client, SSH_AGENT_FAILURE, &[]);
                        break;
                    }
                }
            }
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
                let mut pfd = libc::pollfd { fd, events: libc::POLLHUP | libc::POLLERR | libc::POLLIN, revents: 0 };
                let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
                if rc > 0 {
                    if (pfd.revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
                        disconnected.store(true, Ordering::SeqCst);
                        wake();
                        return false;
                    }
                    if (pfd.revents & libc::POLLIN) != 0 {
                        // Peek to see if client closed cleanly (EOF = 0 bytes).
                        let mut b = [0u8; 1];
                        let n = unsafe {
                            libc::recv(fd, b.as_mut_ptr().cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT)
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

// --- OpenSSH Agent Wire Parsing Helpers ---

pub fn read_agent_frame<R: Read>(r: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_AGENT_MSG_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid agent frame length"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    let msg_type = body[0];
    let payload = body.split_off(1);
    Ok((msg_type, payload))
}

pub fn write_agent_frame<W: Write>(w: &mut W, msg_type: u8, payload: &[u8]) -> io::Result<()> {
    let total_len = (1 + payload.len()) as u32;
    w.write_all(&total_len.to_be_bytes())?;
    w.write_all(&[msg_type])?;
    w.write_all(payload)?;
    w.flush()
}

struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_u32(&mut self) -> Option<u32> {
        let slice = self.data.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_be_bytes(slice.try_into().ok()?))
    }

    fn read_string(&mut self) -> Option<&'a [u8]> {
        let len = self.read_u32()? as usize;
        let slice = self.data.get(self.pos..self.pos + len)?;
        self.pos += len;
        Some(slice)
    }

    fn read_utf8_string(&mut self) -> Option<String> {
        let bytes = self.read_string()?;
        Some(String::from_utf8_lossy(bytes).into_owned())
    }
}

fn parse_sign_request(payload: &[u8]) -> Option<(Vec<u8>, Vec<u8>, u32)> {
    let mut r = WireReader::new(payload);
    let key_blob = r.read_string()?.to_vec();
    let data = r.read_string()?.to_vec();
    let flags = r.read_u32()?;
    Some((key_blob, data, flags))
}

fn snoop_identities_answer(payload: &[u8], cache: &Mutex<HashMap<Vec<u8>, String>>) {
    let mut r = WireReader::new(payload);
    let Some(nkeys) = r.read_u32() else {
        return;
    };
    let mut map = cache.lock().unwrap();
    for _ in 0..nkeys.min(1024) {
        let Some(blob) = r.read_string() else {
            break;
        };
        let Some(comment) = r.read_utf8_string() else {
            break;
        };
        map.insert(blob.to_vec(), comment);
    }
}

fn resolve_key_comment(
    key_blob: &[u8],
    comments: &Mutex<HashMap<Vec<u8>, String>>,
    upstream: &mut UnixStream,
) -> String {
    if let Some(c) = comments.lock().unwrap().get(key_blob) {
        return c.clone();
    }
    // Query backing agent once if this key wasn't previously snooped.
    if write_agent_frame(upstream, SSH_AGENTC_REQUEST_IDENTITIES, &[]).is_ok() {
        if let Ok((SSH_AGENT_IDENTITIES_ANSWER, rp)) = read_agent_frame(upstream) {
            snoop_identities_answer(&rp, comments);
        }
    }
    comments.lock().unwrap().get(key_blob).cloned().unwrap_or_default()
}

/// Parse public key type (including RSA bit length) and compute standard OpenSSH SHA-256 fingerprint.
pub fn parse_public_key_details(key_blob: &[u8], comment: String) -> SshKeyDetails {
    let digest = Sha256::digest(key_blob);
    let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest);
    let sha256_fingerprint = format!("SHA256:{b64}");

    let mut r = WireReader::new(key_blob);
    let raw_type = r.read_utf8_string().unwrap_or_else(|| "unknown".to_string());
    let key_type = match raw_type.as_str() {
        "ssh-rsa" => {
            // ssh-rsa wire format: string "ssh-rsa", mpint e, mpint n
            let _e = r.read_string();
            if let Some(n) = r.read_string() {
                let bits = mpint_bit_length(n);
                format!("ssh-rsa ({bits}-bit)")
            } else {
                raw_type
            }
        }
        "ssh-rsa-cert-v01@openssh.com" => {
            // cert format: string type, string nonce, mpint e, mpint n, ...
            let _nonce = r.read_string();
            let _e = r.read_string();
            if let Some(n) = r.read_string() {
                let bits = mpint_bit_length(n);
                format!("ssh-rsa-cert-v01@openssh.com ({bits}-bit)")
            } else {
                raw_type
            }
        }
        _ => raw_type,
    };

    SshKeyDetails {
        key_blob: key_blob.to_vec(),
        key_type,
        sha256_fingerprint,
        comment,
    }
}

fn mpint_bit_length(mpint: &[u8]) -> usize {
    let first_nonzero = mpint.iter().position(|&b| b != 0);
    let Some(idx) = first_nonzero else {
        return 0;
    };
    let significant = &mpint[idx..];
    let lead_bits = 8 - (significant[0].leading_zeros() as usize);
    lead_bits + (significant.len() - 1) * 8
}

/// Strip `SSH_AGENT_CONSTRAIN_CONFIRM` (`2`) from `SSH_AGENTC_ADD_ID_CONSTRAINED` (`25`)
/// or `SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED` (`26`). Preserves all other constraints,
/// or downgrades to unconstrained `17` / `20` when no other constraints remain.
pub fn strip_confirm_constraint(msg_type: u8, payload: &[u8]) -> (u8, Vec<u8>) {
    let Some(constraints_offset) = find_constraints_offset(msg_type, payload) else {
        return (msg_type, payload.to_vec());
    };
    let prefix = &payload[..constraints_offset];
    let mut r = WireReader::new(&payload[constraints_offset..]);
    let mut kept_constraints = Vec::new();
    let mut parse_ok = true;

    while r.remaining() > 0 {
        let Some(ctype) = r.read_u8() else {
            parse_ok = false;
            break;
        };
        match ctype {
            SSH_AGENT_CONSTRAIN_CONFIRM => {
                // No argument bytes; drop this constraint.
            }
            SSH_AGENT_CONSTRAIN_LIFETIME | SSH_AGENT_CONSTRAIN_MAXSIGN => {
                let Some(val) = r.read_u32() else {
                    parse_ok = false;
                    break;
                };
                kept_constraints.push(ctype);
                kept_constraints.extend_from_slice(&val.to_be_bytes());
            }
            SSH_AGENT_CONSTRAIN_EXTENSION => {
                let (Some(name), Some(ext_data)) = (r.read_string(), r.read_string()) else {
                    parse_ok = false;
                    break;
                };
                kept_constraints.push(ctype);
                kept_constraints.extend_from_slice(&(name.len() as u32).to_be_bytes());
                kept_constraints.extend_from_slice(name);
                kept_constraints.extend_from_slice(&(ext_data.len() as u32).to_be_bytes());
                kept_constraints.extend_from_slice(ext_data);
            }
            _ => {
                // Unknown constraint format; bail out safely and forward original untouched.
                parse_ok = false;
                break;
            }
        }
    }

    if !parse_ok {
        return (msg_type, payload.to_vec());
    }

    if kept_constraints.is_empty() {
        let downgraded = match msg_type {
            SSH_AGENTC_ADD_ID_CONSTRAINED => SSH_AGENTC_ADD_IDENTITY,
            SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED => SSH_AGENTC_ADD_SMARTCARD_KEY,
            other => other,
        };
        (downgraded, prefix.to_vec())
    } else {
        let mut out = Vec::with_capacity(prefix.len() + kept_constraints.len());
        out.extend_from_slice(prefix);
        out.extend_from_slice(&kept_constraints);
        (msg_type, out)
    }
}

fn find_constraints_offset(msg_type: u8, payload: &[u8]) -> Option<usize> {
    let mut r = WireReader::new(payload);
    if msg_type == SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED {
        // string id, string pin, constraints...
        r.read_string()?;
        r.read_string()?;
        return Some(r.pos);
    }
    if msg_type != SSH_AGENTC_ADD_ID_CONSTRAINED {
        return None;
    }

    let key_type = r.read_utf8_string()?;
    match key_type.as_str() {
        "ssh-ed25519" => {
            // pk (string), sk (string), comment (string)
            r.read_string()?;
            r.read_string()?;
            r.read_string()?;
        }
        "ssh-ed25519-cert-v01@openssh.com" => {
            // cert (string), pk (string), sk (string), comment (string)
            r.read_string()?;
            r.read_string()?;
            r.read_string()?;
            r.read_string()?;
        }
        "ssh-rsa" => {
            // n, e, d, iqmp, p, q, comment (7 strings)
            for _ in 0..7 {
                r.read_string()?;
            }
        }
        "ssh-rsa-cert-v01@openssh.com" => {
            // cert, d, iqmp, p, q, comment (6 strings)
            for _ in 0..6 {
                r.read_string()?;
            }
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            // curve, q, d, comment (4 strings)
            for _ in 0..4 {
                r.read_string()?;
            }
        }
        "ecdsa-sha2-nistp256-cert-v01@openssh.com"
        | "ecdsa-sha2-nistp384-cert-v01@openssh.com"
        | "ecdsa-sha2-nistp521-cert-v01@openssh.com" => {
            // cert, d, comment (3 strings)
            for _ in 0..3 {
                r.read_string()?;
            }
        }
        "sk-ssh-ed25519@openssh.com" => {
            // pk, application, flags(u8), key_handle, reserved, comment
            r.read_string()?;
            r.read_string()?;
            r.read_u8()?;
            r.read_string()?;
            r.read_string()?;
            r.read_string()?;
        }
        "sk-ecdsa-sha2-nistp256@openssh.com" => {
            // curve, q, application, flags(u8), key_handle, reserved, comment
            r.read_string()?;
            r.read_string()?;
            r.read_string()?;
            r.read_u8()?;
            r.read_string()?;
            r.read_string()?;
            r.read_string()?;
        }
        _ => return None,
    }
    Some(r.pos)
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
        // Ed25519 blob
        let mut ed_blob = Vec::new();
        push_ssh_str(&mut ed_blob, b"ssh-ed25519");
        push_ssh_str(&mut ed_blob, &[7u8; 32]);
        let d = parse_public_key_details(&ed_blob, "user@host".into());
        assert_eq!(d.key_type, "ssh-ed25519");
        assert!(d.sha256_fingerprint.starts_with("SHA256:"));
        assert_eq!(d.comment, "user@host");

        // 2048-bit RSA blob (leading 0x00 + 256 bytes with MSB set -> 2048 bits)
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

        // Confirm only -> downgrades to SSH_AGENTC_ADD_IDENTITY (17)
        let mut confirm_only = base.clone();
        confirm_only.push(SSH_AGENT_CONSTRAIN_CONFIRM);
        let (t1, p1) = strip_confirm_constraint(SSH_AGENTC_ADD_ID_CONSTRAINED, &confirm_only);
        assert_eq!(t1, SSH_AGENTC_ADD_IDENTITY);
        assert_eq!(p1, base);

        // Lifetime + Confirm -> keeps SSH_AGENTC_ADD_ID_CONSTRAINED (25) with only Lifetime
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

        // Request identities through proxy
        let mut client = UnixStream::connect(proxy.socket_path()).expect("connect proxy");
        write_agent_frame(&mut client, SSH_AGENTC_REQUEST_IDENTITIES, &[]).unwrap();
        let (rt, _rp) = read_agent_frame(&mut client).unwrap();
        assert_eq!(rt, SSH_AGENT_IDENTITIES_ANSWER);

        // Send a synthetic SIGN_REQUEST and verify proxy intercepts it and sends Deny cleanly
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

        drop(client);
        drop(proxy);
        drop(hub);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
