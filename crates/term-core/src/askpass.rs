//! Per-window `0600` Unix domain socket askpass daemon, defense-in-depth per-tab verification,
//! non-secret prompt detection, and `--askpass` helper client with `/dev/tty` fallback.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};

use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::process_info::{
    CallerAttribution, current_uid, inspect_caller, is_descendant_of, parent_pid,
    peer_credentials, process_pgrp, process_tty_matches,
};
use crate::pty::set_cloexec;

pub const ENV_ASKPASS_SOCK: &str = "FOOLTTY_ASKPASS_SOCK";
pub const ENV_ASKPASS_TOKEN: &str = "FOOLTTY_ASKPASS_TOKEN";

/// Short `0700` per-window runtime directory keeping all Unix socket paths well under
/// macOS's 104-byte `UNIX_PATH_MAX`.
pub fn window_runtime_dir() -> io::Result<PathBuf> {
    let pid = std::process::id();
    let uid = current_uid();
    let dir = {
        #[cfg(target_os = "linux")]
        {
            if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
                if !xdg.is_empty() && xdg.len() < 64 && Path::new(&xdg).is_dir() {
                    PathBuf::from(xdg).join(format!("t-{pid}"))
                } else {
                    PathBuf::from(format!("/tmp/t-{uid}-{pid}"))
                }
            } else {
                PathBuf::from(format!("/tmp/t-{uid}-{pid}"))
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            PathBuf::from(format!("/tmp/t-{uid}-{pid}"))
        }
    };
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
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
    let exe = crate::live_restart::resolve_upgrade_exe_path(std::env::current_exe()?);
    let script_path = runtime_dir.join("ask");
    let exe_escaped = exe.to_string_lossy().replace('\'', "'\\''");
    let content = format!("#!/bin/sh\nexec '{exe_escaped}' --askpass \"$@\"\n");
    std::fs::write(&script_path, content)?;
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o700))?;
    Ok(script_path)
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
    listener_fd: RawFd,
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
        let listener_fd = listener.as_raw_fd();
        let bindings = Arc::new(Mutex::new(HashMap::<u64, AskpassTabBinding>::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let next_id = Arc::new(std::sync::atomic::AtomicU64::new(1));

        let b_clone = Arc::clone(&bindings);
        let stop_clone = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("fooltty-askpass".into())
            .spawn(move || {
                accept_loop(listener, b_clone, tx, wake, stop_clone, next_id);
            })?;

        Ok(Self {
            socket_path,
            listener_fd,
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
        // Duplicate listener FD BEFORE joining so accept_loop dropping its listener doesn't close it!
        let dup_fd = unsafe { libc::fcntl(self.listener_fd, libc::F_DUPFD, 0) };
        if dup_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        set_cloexec(dup_fd, false)?;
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
    listener: UnixListener,
    bindings: Arc<Mutex<HashMap<u64, AskpassTabBinding>>>,
    ui_tx: mpsc::Sender<PendingAskpass>,
    wake: Arc<dyn Fn() + Send + Sync>,
    stop: Arc<AtomicBool>,
    next_id: Arc<std::sync::atomic::AtomicU64>,
) {
    let fd = listener.as_raw_fd();
    while !stop.load(Ordering::SeqCst) {
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let rc = unsafe { libc::poll(&mut pfd, 1, 80) };
        if rc <= 0 || (pfd.revents & libc::POLLIN) == 0 {
            continue;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let b = Arc::clone(&bindings);
                let tx = ui_tx.clone();
                let w = Arc::clone(&wake);
                let req_id = next_id.fetch_add(1, Ordering::Relaxed);
                let _ = thread::Builder::new()
                    .name("fooltty-askpass-conn".into())
                    .spawn(move || handle_askpass_conn(stream, req_id, b, tx, w));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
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
        let mut reader = BufReader::new(&stream);
        if reader.read_line(&mut line).is_err() || line.len() > 16 * 1024 {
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

    // 4. Process-tree, controlling TTY, and foreground process group checks
    if !is_descendant_of(cred.pid, binding.shell_pid) {
        let _ = send_askpass_resp(&mut stream, false, "");
        return;
    }
    if !binding.skip_tty_pgrp_check {
        if !process_tty_matches(cred.pid, binding.slave_path.as_deref()) {
            let _ = send_askpass_resp(&mut stream, false, "");
            return;
        }
        if let Some(fg_pgrp) = (binding.fg_pgrp_fn)() {
            let peer_pgrp = process_pgrp(cred.pid);
            let parent_pgrp = parent_pid(cred.pid).and_then(process_pgrp);
            if peer_pgrp != Some(fg_pgrp) && parent_pgrp != Some(fg_pgrp) {
                let _ = send_askpass_resp(&mut stream, false, "");
                return;
            }
        }
    }

    // 5. Verified caller attribution: inspect parent (the ssh/git/sudo process invoking helper)
    // when it is also a descendant of the tab's shell, otherwise inspect peer_pid.
    let attr_pid = parent_pid(cred.pid)
        .filter(|&ppid| ppid != binding.shell_pid && is_descendant_of(ppid, binding.shell_pid))
        .unwrap_or(cred.pid);
    let caller = inspect_caller(attr_pid);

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
}
