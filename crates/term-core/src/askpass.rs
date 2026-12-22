//! Per-window `0600` Unix domain socket askpass daemon, defense-in-depth per-tab verification,
//! non-secret prompt detection, and `--askpass` helper client with `/dev/tty` fallback.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};

use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::conn_limit::ConnectionLimit;
use crate::process_info::{
    CallerAttribution, current_uid, inspect_caller, is_descendant_of, parent_pid,
    peer_credentials, process_pgrp, process_tty_matches,
};
use crate::pty::set_cloexec;

pub const ENV_ASKPASS_SOCK: &str = "FOOLTTY_ASKPASS_SOCK";
pub const ENV_ASKPASS_TOKEN: &str = "FOOLTTY_ASKPASS_TOKEN";
const MAX_ASKPASS_REQUEST_BYTES: usize = 16 * 1024;

/// Keep some room for socket names (`a`, `agent`, `s<tab-id>`) inside the 104-byte
/// macOS `UNIX_PATH_MAX` limit.
#[cfg(target_os = "linux")]
const RUNTIME_PARENT_MAX_LEN: usize = 48;
const RUNTIME_DIR_ATTEMPTS: usize = 16;

fn random_hex_suffix() -> io::Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::getrandom(&mut bytes)
        .map_err(|err| io::Error::other(format!("OS CSPRNG unavailable: {err}")))?;
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

/// Confirm `path` is a real directory owned by `uid` with no group/other permissions.
fn verify_private_dir(path: &Path, uid: u32) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "runtime path must be a real directory, not a symlink",
        ));
    }
    if meta.uid() != uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime directory is not owned by the current user",
        ));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime directory permissions are too broad",
        ));
    }
    Ok(())
}

fn create_private_runtime_dir(parent: &Path, uid: u32) -> io::Result<PathBuf> {
    let pid = std::process::id();
    for _ in 0..RUNTIME_DIR_ATTEMPTS {
        let suffix = random_hex_suffix()?;
        let candidate = parent.join(format!("t-{pid}-{suffix}"));
        match DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => {
                let verify = (|| -> io::Result<()> {
                    let file = OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
                        .open(&candidate)?;
                    let meta = file.metadata()?;
                    if !meta.is_dir() || meta.uid() != uid {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "runtime directory owner mismatch",
                        ));
                    }
                    let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o700) };
                    if rc != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let meta = file.metadata()?;
                    if meta.permissions().mode() & 0o077 != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "runtime directory permissions are too broad",
                        ));
                    }
                    Ok(())
                })();
                if let Err(err) = verify {
                    let _ = fs::remove_dir(&candidate);
                    return Err(err);
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique runtime directory",
    ))
}

/// Short `0700` per-window runtime directory keeping all Unix socket paths well under
/// macOS's 104-byte `UNIX_PATH_MAX`.
///
/// The directory name includes a CSPRNG random suffix and is created atomically with
/// mode `0700`, then verified via `O_NOFOLLOW | O_DIRECTORY` and `fstat`/`fchmod` so a
/// pre-created `/tmp` symlink or directory cannot redirect or hijack it.
pub fn window_runtime_dir() -> io::Result<PathBuf> {
    let uid = current_uid();
    let mut parents = Vec::new();
    #[cfg(target_os = "linux")]
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let xdg_path = PathBuf::from(&xdg);
        if !xdg.is_empty()
            && xdg.len() <= RUNTIME_PARENT_MAX_LEN
            && xdg_path.is_absolute()
            && verify_private_dir(&xdg_path, uid).is_ok()
        {
            parents.push(xdg_path);
        }
    }
    parents.push(PathBuf::from("/tmp"));

    let mut last_err = None;
    for parent in parents {
        match create_private_runtime_dir(&parent, uid) {
            Ok(dir) => return Ok(dir),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("no usable runtime directory parent")))
}

/// Generate a cryptographically random 256-bit hex capability token for a tab.
pub fn generate_tab_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).expect("OS CSPRNG unavailable");
    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Create a tiny `0700` executable wrapper script inside the `0700` runtime dir so
/// `SSH_ASKPASS`, `GIT_ASKPASS`, and `SUDO_ASKPASS` (which execute a path directly without
/// argument splitting) invoke `<current_exe> --askpass "$@"`.
pub fn ensure_askpass_helper_script(runtime_dir: &Path) -> io::Result<PathBuf> {
    verify_private_dir(runtime_dir, current_uid())?;
    let exe = crate::live_restart::resolve_upgrade_exe_path(std::env::current_exe()?);
    let script_path = runtime_dir.join("ask");
    let exe_escaped = exe.to_string_lossy().replace('\'', "'\\''");
    let content = format!("#!/bin/sh\nexec '{exe_escaped}' --askpass \"$@\"\n");

    for _ in 0..RUNTIME_DIR_ATTEMPTS {
        let temp_path = runtime_dir.join(format!(".ask-{}", random_hex_suffix()?));
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temp_path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        };
        let write_result = (|| -> io::Result<()> {
            file.write_all(content.as_bytes())?;
            file.flush()?;
            let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o700) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        drop(file);
        if let Err(err) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(err);
        }
        if let Err(err) = fs::rename(&temp_path, &script_path) {
            let _ = fs::remove_file(&temp_path);
            return Err(err);
        }
        return Ok(script_path);
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a temporary askpass script",
    ))
}

/// Detect non-secret askpass prompts (e.g. OpenSSH `(yes/no` host-key confirmations,
/// `git` `Username for` prompts) so they aren't awkwardly masked with asterisks by default.
pub fn is_non_secret_prompt(prompt: &str) -> bool {
    let lower = prompt.to_ascii_lowercase();
    lower.contains("(yes/no")
        || lower.contains("yes/no")
        || lower.starts_with("username for ")
        || lower.contains("login:")
        || lower.contains("continue connecting")
}

/// Per-tab verification record registered with the askpass daemon.
#[derive(Clone)]
pub struct AskpassTabBinding {
    pub tab_id: u64,
    pub token: String,
    pub shell_pid: i32,
    pub slave_path: Option<String>,
    pub fg_pgrp_fn: Arc<dyn Fn() -> Option<i32> + Send + Sync>,
    /// Optional test override to bypass strict TTY/pgrp checks in synthetic unit tests.
    pub skip_tty_pgrp_check: bool,
}

/// An incoming verified askpass request waiting for user submission or cancellation.
pub struct PendingAskpass {
    pub id: u64,
    pub tab_id: u64,
    pub prompt: String,
    pub caller: CallerAttribution,
    pub non_secret: bool,
    client_disconnected: Arc<AtomicBool>,
    responder: Option<mpsc::Sender<AskpassReply>>,
}

impl PendingAskpass {
    /// Construct a synthetic pending askpass request for headless UI/queue tests.
    /// The returned receiver yields `Some(secret)` on submit or `None` on cancel/drop.
    pub fn new_for_test(
        id: u64,
        tab_id: u64,
        prompt: String,
        caller: CallerAttribution,
    ) -> (Self, mpsc::Receiver<Option<String>>, Arc<AtomicBool>) {
        let (tx, rx) = mpsc::channel();
        let (out_tx, out_rx) = mpsc::channel();
        let disconnected = Arc::new(AtomicBool::new(false));
        let _ = thread::Builder::new().name("fooltty-askpass-test-rx".into()).spawn(move || {
            let reply = match rx.recv() {
                Ok(AskpassReply::Secret(s)) => Some((*s).clone()),
                _ => None,
            };
            let _ = out_tx.send(reply);
        });
        let non_secret = is_non_secret_prompt(&prompt);
        (
            Self {
                id,
                tab_id,
                prompt,
                caller,
                non_secret,
                client_disconnected: Arc::clone(&disconnected),
                responder: Some(tx),
            },
            out_rx,
            disconnected,
        )
    }

    pub fn is_client_disconnected(&self) -> bool {
        self.client_disconnected.load(Ordering::SeqCst)
    }

    pub fn submit(mut self, secret: Zeroizing<String>) {
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(AskpassReply::Secret(secret));
        }
    }

    pub fn cancel(mut self) {
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(AskpassReply::Cancel);
        }
    }
}

impl Drop for PendingAskpass {
    fn drop(&mut self) {
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(AskpassReply::Cancel);
        }
    }
}

/// Per-tab FIFO queue of verified pending askpass requests (mirroring `TabSignQueue`).
#[derive(Default)]
pub struct TabAskpassQueue {
    queue: VecDeque<PendingAskpass>,
}

impl TabAskpassQueue {
    pub fn push(&mut self, req: PendingAskpass) {
        self.queue.push_back(req);
    }

    pub fn front(&self) -> Option<&PendingAskpass> {
        self.queue.front()
    }

    pub fn pop_front(&mut self) -> Option<PendingAskpass> {
        self.queue.pop_front()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Prune any entries whose requesting askpass helper disconnected (`POLLHUP`/EOF).
    /// Returns `(pruned_any, front_changed)`.
    pub fn prune_disconnected(&mut self) -> (bool, bool) {
        let prev_front_id = self.queue.front().map(|r| r.id);
        let before = self.queue.len();
        self.queue.retain(|r| !r.is_client_disconnected());
        let pruned_any = self.queue.len() != before;
        let front_changed = self.queue.front().map(|r| r.id) != prev_front_id;
        (pruned_any, front_changed)
    }

    /// Cancel and drain all queued askpass requests cleanly (tab close / live restart).
    pub fn cancel_all(&mut self) {
        while let Some(req) = self.queue.pop_front() {
            req.cancel();
        }
    }
}

enum AskpassReply {
    Secret(Zeroizing<String>),
    Cancel,
}

#[derive(Serialize, Deserialize)]
struct WireAskpassReq {
    token: String,
    prompt: String,
}

#[derive(Serialize, Deserialize)]
struct WireAskpassResp {
    ok: bool,
    secret: String,
}

/// Per-window askpass listener owning `.../a` (`0600`) and routing verified requests to UI.
pub struct AskpassServer {
    socket_path: PathBuf,
    listener: Arc<UnixListener>,
    bindings: Arc<Mutex<HashMap<u64, AskpassTabBinding>>>,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
    rx: mpsc::Receiver<PendingAskpass>,
}

impl AskpassServer {
    pub fn bind(
        runtime_dir: &Path,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) -> io::Result<Self> {
        let socket_path = runtime_dir.join("a");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path)?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
        set_cloexec(listener.as_raw_fd(), true)?;
        Self::from_listener(listener, socket_path, wake)
    }

    /// Reattach to an inherited askpass listener socket FD after Linux live restart.
    ///
    /// # Safety
    /// `raw_fd` must be a valid bound Unix domain listener socket descriptor.
    pub unsafe fn from_inherited(
        raw_fd: RawFd,
        socket_path: PathBuf,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) -> io::Result<Self> {
        set_cloexec(raw_fd, true)?;
        let listener = unsafe { UnixListener::from_raw_fd(raw_fd) };
        Self::from_listener(listener, socket_path, wake)
    }

    fn from_listener(
        listener: UnixListener,
        socket_path: PathBuf,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        let listener = Arc::new(listener);
        let bindings = Arc::new(Mutex::new(HashMap::<u64, AskpassTabBinding>::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let next_id = Arc::new(std::sync::atomic::AtomicU64::new(1));
        let limit = ConnectionLimit::new();

        let listener_clone = Arc::clone(&listener);
        let b_clone = Arc::clone(&bindings);
        let stop_clone = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("fooltty-askpass".into())
            .spawn(move || {
                accept_loop(listener_clone, b_clone, tx, wake, stop_clone, next_id, limit);
            })?;

        Ok(Self {
            socket_path,
            listener,
            bindings,
            stop,
            accept_thread: Some(handle),
            rx,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn register_tab(&self, binding: AskpassTabBinding) {
        self.bindings.lock().unwrap().insert(binding.tab_id, binding);
    }

    pub fn unregister_tab(&self, tab_id: u64) {
        self.bindings.lock().unwrap().remove(&tab_id);
    }

    pub fn try_recv(&self) -> Option<PendingAskpass> {
        self.rx.try_recv().ok()
    }

    /// Stop the accept thread and keep the raw listener FD open (clearing `FD_CLOEXEC`)
    /// so it survives Linux `execve` live restart without removing the socket file.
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
        // Prevent Drop from unlinking the socket path.
        self.socket_path = PathBuf::new();
        Ok((dup_fd, path))
    }
}

impl Drop for AskpassServer {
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

fn accept_loop(
    listener: Arc<UnixListener>,
    bindings: Arc<Mutex<HashMap<u64, AskpassTabBinding>>>,
    ui_tx: mpsc::Sender<PendingAskpass>,
    wake: Arc<dyn Fn() + Send + Sync>,
    stop: Arc<AtomicBool>,
    next_id: Arc<std::sync::atomic::AtomicU64>,
    limit: ConnectionLimit,
) {
    let fd = listener.as_raw_fd();
    while !stop.load(Ordering::SeqCst) {
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let rc = unsafe { libc::poll(&mut pfd, 1, 80) };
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
                let b = Arc::clone(&bindings);
                let tx = ui_tx.clone();
                let w = Arc::clone(&wake);
                let req_id = next_id.fetch_add(1, Ordering::Relaxed);
                let _ = thread::Builder::new()
                    .name("fooltty-askpass-conn".into())
                    .spawn(move || {
                        let _slot = slot;
                        handle_askpass_conn(stream, req_id, b, tx, w);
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
}

fn handle_askpass_conn(
    mut stream: UnixStream,
    req_id: u64,
    bindings: Arc<Mutex<HashMap<u64, AskpassTabBinding>>>,
    ui_tx: mpsc::Sender<PendingAskpass>,
    wake: Arc<dyn Fn() + Send + Sync>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));

    // 1. Kernel-verified peer UID & PID
    let Ok(cred) = peer_credentials(&stream) else {
        return;
    };
    if cred.uid != current_uid() {
        return;
    }

    // 2. Read length-delimited or newline-delimited JSON request
    let mut line = String::new();
    {
        let mut reader = BufReader::new(
            (&stream).take((MAX_ASKPASS_REQUEST_BYTES + 1) as u64),
        );
        if reader.read_line(&mut line).is_err() || line.len() > MAX_ASKPASS_REQUEST_BYTES {
            return;
        }
    }
    let Ok(req) = serde_json::from_str::<WireAskpassReq>(line.trim()) else {
        return;
    };

    // 3. Match per-tab 256-bit capability token using constant-time comparison
    let matched_binding = {
        let map = bindings.lock().unwrap();
        map.values().find(|b| constant_time_eq(b.token.as_bytes(), req.token.as_bytes())).cloned()
    };
    let Some(binding) = matched_binding else {
        let _ = send_askpass_resp(&mut stream, false, "");
        return;
    };

    // 4. Process-tree, controlling TTY, and foreground process group checks (all fail-closed)
    if !is_descendant_of(cred.pid, binding.shell_pid) {
        let _ = send_askpass_resp(&mut stream, false, "");
        return;
    }
    if !binding.skip_tty_pgrp_check {
        if !process_tty_matches(cred.pid, binding.slave_path.as_deref()) {
            let _ = send_askpass_resp(&mut stream, false, "");
            return;
        }
        let Some(fg_pgrp) = (binding.fg_pgrp_fn)() else {
            let _ = send_askpass_resp(&mut stream, false, "");
            return;
        };
        let peer_pgrp = process_pgrp(cred.pid);
        let parent_pgrp = parent_pid(cred.pid).and_then(process_pgrp);
        if peer_pgrp != Some(fg_pgrp) && parent_pgrp != Some(fg_pgrp) {
            let _ = send_askpass_resp(&mut stream, false, "");
            return;
        }
    }

    // 5. Verified caller attribution: inspect parent (the ssh/git/sudo process invoking helper)
    // when it is also a descendant of the tab's shell, otherwise inspect peer_pid.
    let attr_pid = parent_pid(cred.pid)
        .filter(|&ppid| ppid != binding.shell_pid && is_descendant_of(ppid, binding.shell_pid))
        .unwrap_or(cred.pid);
    let caller = inspect_caller(attr_pid);
    if !cred.is_alive() {
        let _ = send_askpass_resp(&mut stream, false, "");
        return;
    }

    let disconnected = Arc::new(AtomicBool::new(false));
    let (resp_tx, resp_rx) = mpsc::channel();
    let pending = PendingAskpass {
        id: req_id,
        tab_id: binding.tab_id,
        non_secret: is_non_secret_prompt(&req.prompt),
        prompt: req.prompt,
        caller,
        client_disconnected: Arc::clone(&disconnected),
        responder: Some(resp_tx),
    };
    if ui_tx.send(pending).is_err() {
        let _ = send_askpass_resp(&mut stream, false, "");
        return;
    }
    wake();

    // Wait for UI response while also detecting client disconnect via poll + MSG_PEEK EOF.
    let fd = stream.as_raw_fd();
    loop {
        match resp_rx.recv_timeout(std::time::Duration::from_millis(80)) {
            Ok(AskpassReply::Secret(secret)) => {
                let _ = send_askpass_resp(&mut stream, true, &secret);
                return;
            }
            Ok(AskpassReply::Cancel) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = send_askpass_resp(&mut stream, false, "");
                return;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLHUP | libc::POLLERR | libc::POLLIN,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
                if rc > 0 {
                    let hup = (pfd.revents & (libc::POLLHUP | libc::POLLERR)) != 0;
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
                    if hup || eof {
                        disconnected.store(true, Ordering::SeqCst);
                        wake();
                        return;
                    }
                }
            }
        }
    }
}

fn send_askpass_resp(stream: &mut UnixStream, ok: bool, secret: &str) -> io::Result<()> {
    let mut resp = WireAskpassResp { ok, secret: secret.to_string() };
    let mut payload = Zeroizing::new(serde_json::to_string(&resp).unwrap_or_default());
    use zeroize::Zeroize as _;
    resp.secret.zeroize();
    payload.push('\n');
    stream.write_all(payload.as_bytes())?;
    stream.flush()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Entrypoint for `fooltty --askpass [prompt...]`.
/// Connects to the parent window's askpass Unix socket with the per-tab token;
/// falls back seamlessly to prompting directly on `/dev/tty` if the socket or token
/// is unavailable (e.g., detached `tmux` session or stripped environment).
pub fn run_askpass_helper(args: &[String]) -> i32 {
    let prompt = if args.is_empty() {
        "Password:".to_string()
    } else {
        args.join(" ")
    };

    if let (Ok(sock), Ok(token)) =
        (std::env::var(ENV_ASKPASS_SOCK), std::env::var(ENV_ASKPASS_TOKEN))
        && !sock.is_empty() && !token.is_empty()
            && let Ok(mut stream) = UnixStream::connect(&sock) {
                let req = WireAskpassReq { token, prompt: prompt.clone() };
                if let Ok(mut line) = serde_json::to_string(&req) {
                    line.push('\n');
                    if stream.write_all(line.as_bytes()).is_ok() && stream.flush().is_ok() {
                        let mut resp_line = Zeroizing::new(String::new());
                        let mut reader = BufReader::new(&stream);
                        if reader.read_line(&mut resp_line).is_ok()
                            && let Ok(resp) =
                                serde_json::from_str::<WireAskpassResp>(resp_line.trim())
                            {
                                if resp.ok {
                                    let secret = Zeroizing::new(resp.secret);
                                    let mut stdout = io::stdout().lock();
                                    let _ = writeln!(stdout, "{}", *secret);
                                    let _ = stdout.flush();
                                    return 0;
                                } else {
                                    return 1;
                                }
                            }
                    }
                }
            }

    // Fallback: prompt directly on `/dev/tty` so `ssh` / `git` never break when detached.
    prompt_dev_tty(&prompt)
}

fn prompt_dev_tty(prompt: &str) -> i32 {
    let Ok(mut tty) = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty") else {
        return 1;
    };
    let non_secret = is_non_secret_prompt(prompt);
    let _ = write!(tty, "{prompt} ");
    let _ = tty.flush();

    let saved_termios = if !non_secret {
        if let Ok(mut t) = tcgetattr(&tty) {
            let orig = t.clone();
            t.local_flags.remove(LocalFlags::ECHO);
            let _ = tcsetattr(&tty, SetArg::TCSANOW, &t);
            Some(orig)
        } else {
            None
        }
    } else {
        None
    };

    let mut input = Zeroizing::new(Vec::<u8>::new());
    let mut byte = [0u8; 1];
    let mut ok = false;
    while let Ok(n) = tty.read(&mut byte) {
        if n == 0 {
            break;
        }
        if byte[0] == b'\n' || byte[0] == b'\r' {
            ok = true;
            break;
        }
        input.push(byte[0]);
    }

    if let Some(orig) = saved_termios {
        let _ = tcsetattr(&tty, SetArg::TCSANOW, &orig);
        let _ = writeln!(tty);
    }

    if !ok {
        return 1;
    }
    let text = Zeroizing::new(String::from_utf8_lossy(&input).into_owned());
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "{}", *text);
    let _ = stdout.flush();
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_secret_prompt_detection() {
        assert!(is_non_secret_prompt("Are you sure you want to continue connecting (yes/no/[fingerprint])?"));
        assert!(is_non_secret_prompt("Username for 'https://github.com':"));
        assert!(!is_non_secret_prompt("Enter passphrase for key '/home/u/.ssh/id_ed25519':"));
        assert!(!is_non_secret_prompt("[sudo] password for user:"));
    }

    #[test]
    fn askpass_server_verifies_token_and_delivers_secret() {
        let dir = std::env::temp_dir().join(format!("fooltty-askpass-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let woken = Arc::new(AtomicBool::new(false));
        let w2 = Arc::clone(&woken);
        let server = AskpassServer::bind(&dir, Arc::new(move || w2.store(true, Ordering::SeqCst)))
            .expect("bind askpass");

        let token = generate_tab_token();
        assert_eq!(token.len(), 64);

        server.register_tab(AskpassTabBinding {
            tab_id: 42,
            token: token.clone(),
            shell_pid: std::process::id() as i32,
            slave_path: None,
            fg_pgrp_fn: Arc::new(|| None),
            skip_tty_pgrp_check: true,
        });

        let sock = server.socket_path().to_path_buf();
        let bad_client = thread::spawn(move || {
            let mut s = UnixStream::connect(&sock).unwrap();
            let req = WireAskpassReq {
                token: "0".repeat(64),
                prompt: "spoofed".into(),
            };
            writeln!(s, "{}", serde_json::to_string(&req).unwrap()).unwrap();
            let mut resp = String::new();
            BufReader::new(&s).read_line(&mut resp).unwrap();
            serde_json::from_str::<WireAskpassResp>(resp.trim()).unwrap()
        });
        assert!(!bad_client.join().unwrap().ok, "wrong token must be rejected");

        let sock2 = server.socket_path().to_path_buf();
        let tok2 = token.clone();
        let good_client = thread::spawn(move || {
            let mut s = UnixStream::connect(&sock2).unwrap();
            let req = WireAskpassReq {
                token: tok2,
                prompt: "Enter passphrase for key:".into(),
            };
            writeln!(s, "{}", serde_json::to_string(&req).unwrap()).unwrap();
            let mut resp = String::new();
            BufReader::new(&s).read_line(&mut resp).unwrap();
            serde_json::from_str::<WireAskpassResp>(resp.trim()).unwrap()
        });

        // Poll for pending askpass on server side
        let mut pending = None;
        for _ in 0..50 {
            if let Some(p) = server.try_recv() {
                pending = Some(p);
                break;
            }
            thread::sleep(std::time::Duration::from_millis(20));
        }
        let p = pending.expect("expected verified askpass request");
        assert!(woken.load(Ordering::SeqCst));
        assert_eq!(p.tab_id, 42);
        assert!(!p.non_secret);
        p.submit(Zeroizing::new("hunter2".into()));

        let resp = good_client.join().unwrap();
        assert!(resp.ok);
        assert_eq!(resp.secret, "hunter2");

        drop(server);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn askpass_server_fails_closed_when_tty_or_fg_pgrp_missing() {
        let dir = std::env::temp_dir().join(format!("fooltty-askpass-fc-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let server = AskpassServer::bind(&dir, Arc::new(|| {})).expect("bind askpass");
        let token = generate_tab_token();

        server.register_tab(AskpassTabBinding {
            tab_id: 7,
            token: token.clone(),
            shell_pid: std::process::id() as i32,
            slave_path: None,
            fg_pgrp_fn: Arc::new(|| None),
            skip_tty_pgrp_check: false,
        });

        let sock = server.socket_path().to_path_buf();
        let client = thread::spawn(move || {
            let mut s = UnixStream::connect(&sock).unwrap();
            let req = WireAskpassReq { token, prompt: "Password:".into() };
            writeln!(s, "{}", serde_json::to_string(&req).unwrap()).unwrap();
            let mut resp = String::new();
            BufReader::new(&s).read_line(&mut resp).unwrap();
            serde_json::from_str::<WireAskpassResp>(resp.trim()).unwrap()
        });
        assert!(!client.join().unwrap().ok, "missing slave_path/fg_pgrp must fail closed");
        assert!(server.try_recv().is_none());

        drop(server);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tab_askpass_queue_preserves_fifo_order_and_prunes_disconnected() {
        let caller = CallerAttribution {
            pid: 100,
            exe_path: "/usr/bin/ssh".into(),
            cmdline: "ssh host".into(),
            is_setuid_fallback: false,
        };
        let (r1, rx1, _d1) = PendingAskpass::new_for_test(1, 1, "Pass 1:".into(), caller.clone());
        let (r2, rx2, d2) = PendingAskpass::new_for_test(2, 1, "Pass 2:".into(), caller.clone());
        let (r3, rx3, _d3) = PendingAskpass::new_for_test(3, 1, "Pass 3:".into(), caller);

        let mut q = TabAskpassQueue::default();
        q.push(r1);
        q.push(r2);
        q.push(r3);
        assert_eq!(q.len(), 3);
        assert_eq!(q.front().unwrap().id, 1);

        // Disconnect middle request -> pruned cleanly without disturbing front!
        d2.store(true, Ordering::SeqCst);
        let (pruned, front_changed) = q.prune_disconnected();
        assert!(pruned);
        assert!(!front_changed);
        assert_eq!(q.len(), 2);
        assert_eq!(rx2.recv().unwrap(), None);

        // Submit front -> advances FIFO to request 3
        q.pop_front().unwrap().submit(Zeroizing::new("pw1".into()));
        assert_eq!(rx1.recv().unwrap().as_deref(), Some("pw1"));
        assert_eq!(q.front().unwrap().id, 3);

        // cancel_all drains remaining requests cleanly
        q.cancel_all();
        assert!(q.is_empty());
        assert_eq!(rx3.recv().unwrap(), None);
    }

    fn private_test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    #[test]
    fn runtime_dir_is_unique_private_and_rejects_symlinks_or_broad_dirs() {
        let base = private_test_dir("fooltty-runtime-dir-test");
        let uid = current_uid();

        let d1 = create_private_runtime_dir(&base, uid).unwrap();
        let d2 = create_private_runtime_dir(&base, uid).unwrap();
        assert_ne!(d1, d2);
        verify_private_dir(&d1, uid).unwrap();
        verify_private_dir(&d2, uid).unwrap();
        let meta = fs::symlink_metadata(&d1).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        assert_eq!(meta.uid(), uid);

        let link = base.join("linked");
        std::os::unix::fs::symlink(&d1, &link).unwrap();
        assert!(verify_private_dir(&link, uid).is_err());

        let broad = base.join("broad");
        DirBuilder::new().mode(0o755).create(&broad).unwrap();
        fs::set_permissions(&broad, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(verify_private_dir(&broad, uid).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn askpass_helper_script_is_private_and_replaces_symlink_without_following_it() {
        let base = private_test_dir("fooltty-askpass-script-test");
        let target = base.join("target");
        fs::write(&target, b"do-not-overwrite").unwrap();
        let script_link = base.join("ask");
        std::os::unix::fs::symlink(&target, &script_link).unwrap();

        let script = ensure_askpass_helper_script(&base).unwrap();
        assert_eq!(script, script_link);
        assert_eq!(fs::read(&target).unwrap(), b"do-not-overwrite");
        let meta = fs::symlink_metadata(&script).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        let contents = fs::read_to_string(&script).unwrap();
        assert!(contents.starts_with("#!/bin/sh\nexec '"));
        assert!(contents.contains("--askpass \"$@\""));

        let broad = base.join("broad");
        DirBuilder::new().mode(0o755).create(&broad).unwrap();
        fs::set_permissions(&broad, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ensure_askpass_helper_script(&broad).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn askpass_rejects_oversized_request_line_without_queueing() {
        let dir = private_test_dir("fooltty-askpass-oversize-test");
        let server = AskpassServer::bind(&dir, Arc::new(|| {})).expect("bind askpass");
        let token = generate_tab_token();
        server.register_tab(AskpassTabBinding {
            tab_id: 1,
            token: token.clone(),
            shell_pid: std::process::id() as i32,
            slave_path: None,
            fg_pgrp_fn: Arc::new(|| None),
            skip_tty_pgrp_check: true,
        });

        let sock = server.socket_path().to_path_buf();
        let client = thread::spawn(move || {
            let mut stream = UnixStream::connect(&sock).unwrap();
            let mut request = serde_json::to_string(&WireAskpassReq {
                token,
                prompt: "x".repeat(MAX_ASKPASS_REQUEST_BYTES),
            })
            .unwrap();
            request.push('\n');
            assert!(request.len() > MAX_ASKPASS_REQUEST_BYTES + 1);
            let _ = stream.write_all(request.as_bytes());
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0u8; 1];
            stream.read(&mut buf)
        });
        match client.join().unwrap() {
            Ok(0) => {}
            Ok(n) => panic!("expected EOF after rejected request, got {n} bytes"),
            Err(err) if err.kind() == io::ErrorKind::ConnectionReset => {}
            Err(err) => panic!("expected EOF or connection reset, got {err}"),
        }
        assert!(server.try_recv().is_none());

        drop(server);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn release_for_exec_dups_listener_after_accept_thread_stops() {
        let dir = private_test_dir("fooltty-askpass-release-test");
        let mut server = AskpassServer::bind(&dir, Arc::new(|| {})).expect("bind askpass");
        server.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = server.accept_thread.take() {
            thread.join().unwrap();
        }

        let (fd, path) = server.release_for_exec().unwrap();
        assert_eq!(path, dir.join("a"));
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(flags >= 0);
        assert_eq!(flags & libc::FD_CLOEXEC, 0);
        unsafe { libc::close(fd) };

        let _ = fs::remove_dir_all(&dir);
    }
}
