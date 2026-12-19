//! Backing SSH agent lifecycle: actively probes an existing external agent or spawns
//! a managed per-window `ssh-agent -D -a <runtime_dir>/agent` with `0600` permissions.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use nix::sys::wait::{WaitPidFlag, waitpid};
use nix::unistd::Pid;

use super::protocol::{
    SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENTC_REQUEST_IDENTITIES,
    read_agent_frame, write_agent_frame,
};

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

        // Wait briefly for ssh-agent to create and bind the socket.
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
            let _ = child.wait();
        } else if let Some(pid) = self.managed_pid {
            // Reap inherited child after Linux execve live restart so no zombie lingers.
            for _ in 0..10 {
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
