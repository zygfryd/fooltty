//! Direct POSIX PTY management via `nix::pty::openpty` with master FD control for
//! `TIOCSWINSZ`, `tcgetattr` (local password prompt detection), `tcgetpgrp`, `FD_CLOEXEC`,
//! and cross-platform (Linux/macOS) process CWD & process name queries.

use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
use nix::pty::{Winsize, openpty};
use nix::sys::termios::{LocalFlags, tcgetattr};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{Pid, tcgetpgrp};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PtyError {
    #[error("failed to open PTY: {0}")]
    OpenPty(#[source] nix::Error),
    #[error("failed to configure PTY: {0}")]
    Config(#[source] io::Error),
    #[error("failed to spawn child process: {0}")]
    Spawn(#[source] io::Error),
}

/// Configuration for spawning a new PTY session.
#[derive(Clone, Debug)]
pub struct PtySpawnConfig {
    pub program: Option<String>,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub cols: u16,
    pub rows: u16,
    pub pixel_width: u16,
    pub pixel_height: u16,
    pub env: HashMap<String, String>,
    pub login_shell: bool,
}

impl Default for PtySpawnConfig {
    fn default() -> Self {
        Self {
            program: None,
            args: Vec::new(),
            cwd: None,
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
            env: HashMap::new(),
            login_shell: true,
        }
    }
}

/// Live PTY master handle and associated child shell PID.
pub struct PtySession {
    master: OwnedFd,
    child_pid: i32,
    slave_path: Option<String>,
    /// Retained only when spawned by this process (absent after `execve` live restart).
    child: Option<Child>,
}

impl PtySession {
    /// Open a new PTY and spawn a shell (or explicit program) attached to the slave TTY.
    pub fn spawn(cfg: &PtySpawnConfig) -> Result<Self, PtyError> {
        let ws = Winsize {
            ws_row: cfg.rows.max(1),
            ws_col: cfg.cols.max(1),
            ws_xpixel: cfg.pixel_width,
            ws_ypixel: cfg.pixel_height,
        };
        let pty = openpty(Some(&ws), None).map_err(PtyError::OpenPty)?;

        // Ensure master FD is FD_CLOEXEC so the child shell does not inherit it, and
        // nonblocking so UI-driven writes never block.
        set_cloexec(pty.master.as_raw_fd(), true).map_err(PtyError::Config)?;
        set_nonblocking(pty.master.as_raw_fd(), true).map_err(PtyError::Config)?;
        let slave_path = ptsname_for_master(pty.master.as_raw_fd());

        let (program, is_default_shell) = match &cfg.program {
            Some(p) => (p.clone(), false),
            None => (default_shell(), true),
        };

        let mut cmd = Command::new(&program);
        if is_default_shell && cfg.login_shell && cfg.args.is_empty() {
            // Set argv[0] with leading '-' so shells start as login shells inside the
            // native Aqua session on macOS (enabling Touch ID sudo) and standard login shells on Linux.
            let basename = Path::new(&program)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("sh");
            cmd.arg0(format!("-{basename}"));
        } else {
            cmd.args(&cfg.args);
        }

        if let Some(dir) = &cfg.cwd {
            if dir.is_dir() {
                cmd.current_dir(dir);
            }
        } else if let Some(home) = std::env::var_os("HOME") {
            let p = PathBuf::from(home);
            if p.is_dir() {
                cmd.current_dir(p);
            }
        }

        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        cmd.env("TERM_PROGRAM", "fooltty");
        cmd.env("TERM_PROGRAM_VERSION", env!("CARGO_PKG_VERSION"));
        for (k, v) in &cfg.env {
            cmd.env(k, v);
        }

        let slave_fd = pty.slave.into_raw_fd();
        // SAFETY: `slave_fd` is a valid open PTY slave descriptor; dup'd for stdin/stdout/stderr
        // and closed after `setsid` + `TIOCSCTTY` in `pre_exec`.
        let (stdin_fd, stdout_fd, stderr_fd) = unsafe {
            let s1 = libc::dup(slave_fd);
            let s2 = libc::dup(slave_fd);
            if s1 < 0 || s2 < 0 {
                let err = io::Error::last_os_error();
                if s1 >= 0 {
                    libc::close(s1);
                }
                if s2 >= 0 {
                    libc::close(s2);
                }
                libc::close(slave_fd);
                return Err(PtyError::Config(err));
            }
            (
                Stdio::from_raw_fd(slave_fd),
                Stdio::from_raw_fd(s1),
                Stdio::from_raw_fd(s2),
            )
        };
        cmd.stdin(stdin_fd).stdout(stdout_fd).stderr(stderr_fd);

        // SAFETY: Only async-signal-safe syscalls (`setsid`, `ioctl`, `signal`) are called.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                #[allow(clippy::useless_conversion)]
                if libc::ioctl(0, libc::TIOCSCTTY.into(), 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                // Reset default signal handlers inherited from parent GUI process.
                for sig in [
                    libc::SIGINT,
                    libc::SIGQUIT,
                    libc::SIGTSTP,
                    libc::SIGTTIN,
                    libc::SIGTTOU,
                    libc::SIGPIPE,
                    libc::SIGCHLD,
                    libc::SIGHUP,
                ] {
                    libc::signal(sig, libc::SIG_DFL);
                }
                Ok(())
            });
        }

        let child = cmd.spawn().map_err(PtyError::Spawn)?;
        let child_pid = child.id() as i32;

        Ok(Self {
            master: pty.master,
            child_pid,
            slave_path,
            child: Some(child),
        })
    }

    /// Reattach to an inherited PTY master FD after Linux `execve` live restart.
    ///
    /// # Safety
    /// `raw_fd` must be a valid, uniquely owned PTY master file descriptor.
    pub unsafe fn from_inherited(raw_fd: RawFd, child_pid: i32) -> io::Result<Self> {
        let master = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        set_cloexec(master.as_raw_fd(), true)?;
        set_nonblocking(master.as_raw_fd(), true)?;
        let slave_path = ptsname_for_master(master.as_raw_fd());
        Ok(Self { master, child_pid, slave_path, child: None })
    }

    /// Release ownership of the master FD (with `FD_CLOEXEC` cleared) for `execve` live restart.
    pub fn release_for_exec(self) -> io::Result<RawFd> {
        let mut this = std::mem::ManuallyDrop::new(self);
        // SAFETY: `this` is wrapped in `ManuallyDrop`, so `this.master` is read exactly once
        // and never dropped here; `this.child` is intentionally forgotten for exec handoff.
        let master = unsafe { std::ptr::read(&this.master) };
        let fd = master.into_raw_fd();
        set_cloexec(fd, false)?;
        let _ = this.child.take();
        let _ = this.slave_path.take();
        Ok(fd)
    }

    #[inline]
    pub fn master_raw_fd(&self) -> RawFd {
        self.master.as_raw_fd()
    }

    #[inline]
    pub fn master_fd(&self) -> BorrowedFd<'_> {
        self.master.as_fd()
    }

    /// Duplicate the master FD (with `FD_CLOEXEC`) for a dedicated reader thread.
    pub fn try_clone_master(&self) -> io::Result<OwnedFd> {
        let dup_fd = unsafe { libc::fcntl(self.master.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(dup_fd) })
    }

    #[inline]
    pub fn child_pid(&self) -> i32 {
        self.child_pid
    }

    #[inline]
    pub fn slave_path(&self) -> Option<&str> {
        self.slave_path.as_deref()
    }

    /// Attempt a single nonblocking write to the PTY master.
    pub fn try_write(&self, data: &[u8]) -> io::Result<usize> {
        let fd = self.master.as_raw_fd();
        loop {
            let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    /// Write raw bytes to the PTY master, waiting via `poll` when the buffer is full.
    pub fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
        let fd = self.master.as_raw_fd();
        while !data.is_empty() {
            let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
            if n > 0 {
                data = &data[n as usize..];
                continue;
            }
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "PTY master write returned 0"));
            }
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => {
                    let mut pfd = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
                    let rc = unsafe { libc::poll(&mut pfd, 1, -1) };
                    if rc < 0 {
                        let poll_err = io::Error::last_os_error();
                        if poll_err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(poll_err);
                    }
                }
                _ => return Err(err),
            }
        }
        Ok(())
    }

    /// Resize the PTY via `TIOCSWINSZ`, triggering `SIGWINCH` for the foreground process group.
    pub fn resize(&self, cols: u16, rows: u16, pixel_w: u16, pixel_h: u16) -> io::Result<()> {
        let ws = Winsize {
            ws_row: rows.max(1),
            ws_col: cols.max(1),
            ws_xpixel: pixel_w,
            ws_ypixel: pixel_h,
        };
        #[allow(clippy::useless_conversion)]
        let rc = unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ.into(), &ws) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Detect active local password prompts strictly via PTY `termios`:
    /// echo disabled (`!ECHO`) in canonical mode (`ICANON`).
    pub fn is_termios_password_prompt(&self) -> bool {
        is_fd_termios_password_prompt(self.master.as_fd())
    }

    /// Return the current foreground process group ID on this PTY (`tcgetpgrp`).
    pub fn foreground_pgrp(&self) -> Option<i32> {
        tcgetpgrp(self.master.as_fd()).ok().map(|p| p.as_raw())
    }

    /// Non-blocking check for whether the child shell has exited.
    pub fn try_wait_exited(&mut self) -> Option<i32> {
        if let Some(child) = &mut self.child {
            match child.try_wait() {
                Ok(Some(status)) => return Some(status.code().unwrap_or(-1)),
                Ok(None) => return None,
                Err(_) => return None,
            }
        }
        match waitpid(Pid::from_raw(self.child_pid), Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(_, code)) => Some(code),
            Ok(WaitStatus::Signaled(_, sig, _)) => Some(128 + sig as i32),
            Err(nix::errno::Errno::ECHILD) => Some(0),
            _ => None,
        }
    }

    /// Inspect current working directory of the foreground process (or shell fallback).
    pub fn current_cwd(&self) -> Option<PathBuf> {
        if let Some(fg) = self.foreground_pgrp()
            && let Some(p) = process_cwd(fg) {
                return Some(p);
            }
        process_cwd(self.child_pid)
    }

    /// Fallback process title (foreground process name or shell process name).
    pub fn fallback_title(&self) -> String {
        if let Some(fg) = self.foreground_pgrp()
            && let Some(name) = process_name(fg)
                && !name.is_empty() {
                    return name;
                }
        process_name(self.child_pid).unwrap_or_else(|| "shell".to_string())
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        // Let `self.master` close naturally after this returns so the kernel delivers `SIGHUP`
        // to the controlling session, matching standard terminal behavior. Only reap the child
        // shell if/when it exits — never force-kill it by hand and never block the UI thread.
        if let Some(mut child) = self.child.take() {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            let _ = std::thread::Builder::new()
                .name(format!("fooltty-pty-reap-{}", self.child_pid))
                .spawn(move || {
                    let _ = child.wait();
                });
        }
    }
}

/// Toggle `FD_CLOEXEC` on a file descriptor.
pub fn set_cloexec(fd: RawFd, cloexec: bool) -> io::Result<()> {
    loop {
        let flags = match fcntl(fd, FcntlArg::F_GETFD) {
            Ok(flags) => flags,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(err) => return Err(err.into()),
        };
        let mut fd_flags = FdFlag::from_bits_truncate(flags);
        fd_flags.set(FdFlag::FD_CLOEXEC, cloexec);
        match fcntl(fd, FcntlArg::F_SETFD(fd_flags)) {
            Ok(_) => return Ok(()),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(err) => return Err(err.into()),
        }
    }
}

fn set_nonblocking(fd: RawFd, nonblocking: bool) -> io::Result<()> {
    loop {
        let flags = match fcntl(fd, FcntlArg::F_GETFL) {
            Ok(flags) => flags,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(err) => return Err(err.into()),
        };
        let mut oflags = OFlag::from_bits_truncate(flags);
        oflags.set(OFlag::O_NONBLOCK, nonblocking);
        match fcntl(fd, FcntlArg::F_SETFL(oflags)) {
            Ok(_) => return Ok(()),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(err) => return Err(err.into()),
        }
    }
}

/// Resolve the user's preferred shell.
pub fn default_shell() -> String {
    if let Ok(sh) = std::env::var("SHELL")
        && !sh.is_empty() && Path::new(&sh).exists() {
            return sh;
        }
    if Path::new("/bin/bash").exists() {
        "/bin/bash".to_string()
    } else {
        "/bin/sh".to_string()
    }
}

fn ptsname_for_master(master_fd: RawFd) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let mut buf = [0u8; 128];
        let rc = unsafe { libc::ptsname_r(master_fd, buf.as_mut_ptr().cast(), buf.len()) };
        if rc == 0 {
            let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            return std::str::from_utf8(&buf[..len]).ok().map(str::to_owned);
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        let ptr = unsafe { libc::ptsname(master_fd) };
        if ptr.is_null() {
            return None;
        }
        let cstr = unsafe { std::ffi::CStr::from_ptr(ptr) };
        cstr.to_str().ok().map(str::to_owned)
    }
}

/// Query the current working directory of `pid` using OS proc interfaces.
pub fn process_cwd(pid: i32) -> Option<PathBuf> {
    if pid <= 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
    }
    #[cfg(target_os = "macos")]
    {
        // PROC_PIDVNODEPATHINFO = 9; struct proc_vnodepathinfo has pvi_cdir.vip_path at offset 152 (MAXPATHLEN = 1024).
        #[repr(C)]
        struct VnodePathInfoRaw {
            data: [u8; 2352],
        }
        unsafe extern "C" {
            fn proc_pidinfo(
                pid: libc::c_int,
                flavor: libc::c_int,
                arg: u64,
                buffer: *mut libc::c_void,
                buffersize: libc::c_int,
            ) -> libc::c_int;
        }
        let mut info = VnodePathInfoRaw { data: [0u8; 2352] };
        let rc = unsafe {
            proc_pidinfo(
                pid,
                9, // PROC_PIDVNODEPATHINFO
                0,
                info.data.as_mut_ptr().cast(),
                std::mem::size_of::<VnodePathInfoRaw>() as libc::c_int,
            )
        };
        if rc <= 152 {
            return None;
        }
        let path_slice = &info.data[152..152 + 1024];
        let end = path_slice.iter().position(|&b| b == 0).unwrap_or(path_slice.len());
        let s = std::str::from_utf8(&path_slice[..end]).ok()?;
        if s.is_empty() { None } else { Some(PathBuf::from(s)) }
    }
}

/// Query the short process name of `pid`.
pub fn process_name(pid: i32) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn proc_name(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
        }
        let mut buf = [0u8; 256];
        let n = unsafe { proc_name(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n <= 0 {
            return None;
        }
        let len = (n as usize).min(buf.len());
        std::str::from_utf8(&buf[..len])
            .ok()
            .map(|s| s.trim_end_matches('\0').to_string())
            .filter(|s| !s.is_empty())
    }
}

/// Detect active local password prompts (`!ECHO && ICANON`) on any PTY master `BorrowedFd`.
pub fn is_fd_termios_password_prompt(fd: BorrowedFd<'_>) -> bool {
    match tcgetattr(fd) {
        Ok(t) => {
            t.local_flags.contains(LocalFlags::ICANON)
                && !t.local_flags.contains(LocalFlags::ECHO)
        }
        Err(_) => false,
    }
}

/// Helper to spawn a new independent process of the current binary (Section 1: one window per process).
pub fn spawn_new_window_process() -> io::Result<()> {
    let exe = crate::live_restart::resolve_upgrade_exe_path(std::env::current_exe()?);
    let mut cmd = Command::new(exe);
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    let _ = CString::new("fooltty");
    let mut child = cmd.spawn()?;
    let pid = child.id();
    let _ = std::thread::Builder::new()
        .name(format!("fooltty-win-reap-{pid}"))
        .spawn(move || {
            let _ = child.wait();
        });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::fd::FromRawFd;
    use std::time::{Duration, Instant};

    fn read_until(fd: RawFd, needle: &str, timeout: Duration) -> String {
        let mut acc = Vec::new();
        let start = Instant::now();
        let mut buf = [0u8; 4096];
        while start.elapsed() < timeout {
            let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
            if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    acc.extend_from_slice(&buf[..n as usize]);
                    if String::from_utf8_lossy(&acc).contains(needle) {
                        break;
                    }
                } else {
                    break;
                }
            } else if rc > 0 && (pfd.revents & libc::POLLHUP) != 0 {
                break;
            }
        }
        String::from_utf8_lossy(&acc).into_owned()
    }

    #[test]
    fn pty_spawns_and_detects_termios_noecho_password_prompt() {
        let cfg = PtySpawnConfig {
            program: Some("/bin/sh".into()),
            args: vec![
                "-c".into(),
                "stty -echo; printf 'READY_NOECHO\\n'; read pw; stty echo; printf 'GOT:%s\\n' \"$pw\"".into(),
            ],
            ..PtySpawnConfig::default()
        };
        let pty = PtySession::spawn(&cfg).expect("spawn sh");
        let out = read_until(pty.master_raw_fd(), "READY_NOECHO", Duration::from_secs(3));
        assert!(out.contains("READY_NOECHO"), "got: {out:?}");
        assert!(pty.is_termios_password_prompt(), "expected !ECHO && ICANON to be detected");

        pty.write_all(b"s3cr3t\n").expect("write pw");
        let out2 = read_until(pty.master_raw_fd(), "GOT:s3cr3t", Duration::from_secs(3));
        assert!(out2.contains("GOT:s3cr3t"), "got: {out2:?}");
        // Ensure cloned master FD works cleanly too
        let cloned = pty.try_clone_master().expect("clone master");
        let mut file = unsafe { std::fs::File::from_raw_fd(cloned.into_raw_fd()) };
        let mut _tmp = [0u8; 1];
        let _ = file.read(&mut _tmp);
    }

    #[test]
    fn pty_master_try_write_does_not_block_on_full_input() {
        let cfg = PtySpawnConfig {
            program: Some("/bin/sh".into()),
            args: vec!["-c".into(), "sleep 1".into()],
            ..PtySpawnConfig::default()
        };
        let pty = PtySession::spawn(&cfg).expect("spawn sleep");
        let chunk = [b'x'; 4096];
        let mut saw_would_block = false;
        for _ in 0..1024 {
            match pty.try_write(&chunk) {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    saw_would_block = true;
                    break;
                }
                Err(err) => panic!("unexpected PTY write error: {err}"),
            }
        }
        assert!(saw_would_block, "PTY master must be nonblocking when input buffer is full");
    }

    #[test]
    fn pty_resize_updates_child_dimensions() {
        let cfg = PtySpawnConfig {
            program: Some("/bin/sh".into()),
            args: vec!["-c".into(), "stty size; sleep 0.2; stty size".into()],
            cols: 95,
            rows: 31,
            ..PtySpawnConfig::default()
        };
        let pty = PtySession::spawn(&cfg).expect("spawn sh");
        let out1 = read_until(pty.master_raw_fd(), "31 95", Duration::from_secs(3));
        assert!(out1.contains("31 95"), "initial size mismatch: {out1:?}");
        pty.resize(120, 42, 0, 0).expect("resize");
        let out2 = read_until(pty.master_raw_fd(), "42 120", Duration::from_secs(3));
        assert!(out2.contains("42 120"), "resized dimensions mismatch: {out2:?}");
    }
}
