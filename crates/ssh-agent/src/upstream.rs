//! Backing SSH agent discovery, managed fallback lifecycle, probing, and nonblocking
//! Unix-domain socket connection with timeout.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::wait::{WaitPidFlag, waitpid};
use nix::unistd::Pid;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use term_core::pty::set_cloexec;
use term_core::pty::set_nonblocking;

use crate::protocol::{
    SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENTC_REQUEST_IDENTITIES,
    read_agent_frame_before, write_agent_frame_before,
};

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

pub(crate) fn connect_unix_with_timeout(path: &Path, timeout: Duration) -> io::Result<UnixStream> {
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

    pub(crate) fn spawn_managed(runtime_dir: &Path) -> io::Result<Self> {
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
