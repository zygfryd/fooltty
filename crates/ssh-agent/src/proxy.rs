//! Per-tab `SSH_AUTH_SOCK` proxy, hub coordination, client frame loop, peer/ancestry
//! verification, and sign-decision wait handling.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use term_core::process_info::{current_uid, inspect_caller, is_descendant_of, peer_credentials};
use term_core::pty::set_cloexec;
use term_core::unix_socket::{
    AcceptThread, ConnectionLimit, bind_private_unix_listener, is_peer_hung_up,
};

use crate::policy::{PendingSignRequest, PendingSignState, SignDecision, SignPolicyCache};
use crate::protocol::{
    SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENTC_ADD_ID_CONSTRAINED,
    SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED, SSH_AGENTC_SIGN_REQUEST, parse_public_key_details,
    parse_sign_request, read_agent_frame_before, resolve_key_comment, snoop_identities_answer,
    strip_confirm_constraint, write_agent_frame_before,
};
use crate::upstream::{BackingSshAgent, connect_unix_with_timeout};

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
pub(crate) struct AgentIoTimeouts {
    pub(crate) client_read: Duration,
    pub(crate) client_write: Duration,
    pub(crate) upstream_connect: Duration,
    pub(crate) upstream_read: Duration,
    pub(crate) upstream_write: Duration,
    pub(crate) pending_decision: Duration,
}

const AGENT_IO_TIMEOUTS: AgentIoTimeouts = AgentIoTimeouts {
    client_read: AGENT_CLIENT_READ_TIMEOUT,
    client_write: AGENT_CLIENT_WRITE_TIMEOUT,
    upstream_connect: AGENT_UPSTREAM_CONNECT_TIMEOUT,
    upstream_read: AGENT_UPSTREAM_READ_TIMEOUT,
    upstream_write: AGENT_UPSTREAM_WRITE_TIMEOUT,
    pending_decision: AGENT_PENDING_DECISION_TIMEOUT,
};

/// Per-tab SSH agent proxy (`.../s<tab_id>`) forwarding frames to the backing agent while
/// intercepting `SSH_AGENTC_SIGN_REQUEST` and stripping upstream confirm constraints.
pub struct TabSshAgentProxy {
    tab_id: u64,
    listener: AcceptThread,
    shell_pid: Arc<AtomicI32>,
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
        let listener = bind_private_unix_listener(&socket_path)?;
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
        let shell_pid = Arc::new(AtomicI32::new(shell_pid));

        let backing_sock = self.backing.socket_path().to_path_buf();
        let comments = Arc::clone(&self.key_comments);
        let policy = Arc::clone(&self.policy);
        let pending_tx = self.pending_tx.clone();
        let wake = Arc::clone(&self.wake);
        let next_id = Arc::clone(&self.next_req_id);
        let shell_pid_worker = Arc::clone(&shell_pid);

        let listener = AcceptThread::spawn(
            socket_path,
            format!("fooltty-ssh-tab-{tab_id}"),
            listener,
            ConnectionLimit::new(),
            move |stream, slot| {
                let bs = backing_sock.clone();
                let cm = Arc::clone(&comments);
                let pol = Arc::clone(&policy);
                let ptx = pending_tx.clone();
                let wk = Arc::clone(&wake);
                let nid = Arc::clone(&next_id);
                let sp = shell_pid_worker.load(Ordering::Acquire);
                let _ = thread::Builder::new()
                    .name(format!("fooltty-ssh-conn-{tab_id}"))
                    .spawn(move || {
                        let _slot = slot;
                        handle_agent_client(
                            stream,
                            AgentClientContext {
                                tab_id,
                                shell_pid: sp,
                                skip_ancestry_check,
                                backing_sock: bs,
                                comments: cm,
                                policy: pol,
                                pending_tx: ptx,
                                wake: wk,
                                next_req_id: nid,
                            },
                            AGENT_IO_TIMEOUTS,
                        );
                    });
            },
        )?;

        Ok(TabSshAgentProxy { tab_id, listener, shell_pid })
    }

    pub fn try_recv(&self) -> Option<PendingSignRequest> {
        self.pending_rx.try_recv().ok()
    }

    pub fn record_decision(&self, tab_id: u64, key_blob: Vec<u8>, decision: SignDecision) {
        self.policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record(tab_id, key_blob, decision.allow, decision.remember);
    }

    pub fn lookup_policy(&self, tab_id: u64, key_blob: &[u8]) -> Option<bool> {
        self.policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lookup(tab_id, key_blob)
    }

    pub fn clear_tab_policy(&self, tab_id: u64) {
        self.policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear_tab(tab_id);
    }
}

impl TabSshAgentProxy {
    pub fn tab_id(&self) -> u64 {
        self.tab_id
    }

    pub fn socket_path(&self) -> &Path {
        self.listener.socket_path()
    }

    pub fn set_shell_pid(&self, pid: i32) {
        self.shell_pid.store(pid, Ordering::Release);
    }

    /// Stop the accept thread and transfer the owned listener FD for Linux `execve` live restart.
    /// Returns `None` when the accept thread is unavailable so restore can rebind cleanly.
    pub fn release_for_exec(self) -> (Option<RawFd>, PathBuf) {
        self.listener.release_for_exec("SSH proxy")
    }
}

pub(crate) struct AgentClientContext {
    pub(crate) tab_id: u64,
    pub(crate) shell_pid: i32,
    pub(crate) skip_ancestry_check: bool,
    pub(crate) backing_sock: PathBuf,
    pub(crate) comments: Arc<Mutex<HashMap<Vec<u8>, String>>>,
    pub(crate) policy: Arc<Mutex<SignPolicyCache>>,
    pub(crate) pending_tx: mpsc::Sender<PendingSignRequest>,
    pub(crate) wake: Arc<dyn Fn() + Send + Sync>,
    pub(crate) next_req_id: Arc<AtomicU64>,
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

pub(crate) fn handle_agent_client(
    client: UnixStream,
    ctx: AgentClientContext,
    timeouts: AgentIoTimeouts,
) {
    let _ = client.set_nonblocking(false);

    // Kernel peer verification: fail-closed on UID mismatch, missing shell PID, or non-descendant PID.
    let Ok(cred) = peer_credentials(&client) else {
        return;
    };
    if cred.uid != current_uid() {
        return;
    }
    if !ctx.skip_ancestry_check
        && (ctx.shell_pid <= 0 || !is_descendant_of(cred.pid, ctx.shell_pid))
    {
        return;
    }
    if !cred.is_alive() {
        return;
    }

    let Ok(upstream) =
        connect_unix_with_timeout(ctx.backing_sock.as_path(), timeouts.upstream_connect)
    else {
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

                let cached = ctx
                    .policy
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .lookup(ctx.tab_id, key_blob);
                let approved = match cached {
                    Some(decision) => decision,
                    None => {
                        let comment = match resolve_key_comment(
                            key_blob,
                            &ctx.comments,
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
                        let key = parse_public_key_details(key_blob, comment);
                        let caller = inspect_caller(cred.pid);
                        if !cred.is_alive() {
                            break;
                        }
                        let state = Arc::new(PendingSignState::new());
                        let (rtx, rrx) = mpsc::channel();
                        let req = PendingSignRequest::new(
                            ctx.next_req_id.fetch_add(1, Ordering::Relaxed),
                            ctx.tab_id,
                            caller,
                            key,
                            Arc::clone(&state),
                            rtx,
                        );
                        if ctx.pending_tx.send(req).is_err() {
                            false
                        } else {
                            (ctx.wake)();
                            wait_decision_or_disconnect(
                                &client,
                                rrx,
                                &state,
                                &ctx.wake,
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
                    Some(&ctx.comments),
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
                && let Some(cache) = snoop_comments
            {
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

fn cancel_or_wait_claimed(
    rrx: mpsc::Receiver<bool>,
    state: &PendingSignState,
    wake: &Arc<dyn Fn() + Send + Sync>,
) -> bool {
    if state.cancel_if_pending() {
        state.mark_disconnected();
        wake();
        return false;
    }
    if state.is_claimed() {
        // The UI claimed the decision just before timeout/disconnect; wait briefly for its answer
        // so policy recording and the worker outcome stay consistent without pinning a slot.
        return rrx.recv_timeout(CLAIMED_DECISION_GRACE).unwrap_or(false);
    }
    false
}

pub(crate) fn wait_decision_or_disconnect(
    client: &UnixStream,
    rrx: mpsc::Receiver<bool>,
    state: &PendingSignState,
    wake: &Arc<dyn Fn() + Send + Sync>,
    timeout: Duration,
) -> bool {
    let fd = client.as_raw_fd();
    let deadline = Instant::now() + timeout;
    loop {
        if is_peer_hung_up(fd) {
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
