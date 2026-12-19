//! Kernel-verified Unix domain socket peer credentials, process-tree & TTY checks,
//! and verified caller attribution (binary path, PID, full command line with setuid-root fallback).

use std::io;
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Kernel-verified peer credentials on a connected Unix domain socket.
/// On Linux (kernel 6.18+), holds the `SO_PEERPIDFD` handle so the peer's `struct pid`
/// stays pinned across verification and `/proc` inspection, eliminating PID-reuse races.
#[derive(Debug)]
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
    #[cfg(target_os = "linux")]
    pidfd: OwnedFd,
}

impl PeerCred {
    /// Confirm the peer process pinned by `SO_PEERPIDFD` has not exited (and thus `pid`
    /// cannot have been recycled) since the socket connected.
    pub fn is_alive(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            let mut pfd = libc::pollfd {
                fd: self.pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
            rc == 0
        }
        #[cfg(not(target_os = "linux"))]
        {
            true
        }
    }
}

/// Verified caller process attribution displayed in Secure Input and SSH Signature modals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerAttribution {
    pub pid: i32,
    pub exe_path: String,
    pub cmdline: String,
    pub is_setuid_fallback: bool,
}

impl CallerAttribution {
    pub fn display_header(&self) -> String {
        if self.is_setuid_fallback {
            format!("{} (setuid root, pid {})", self.exe_path, self.pid)
        } else {
            format!("{} (pid {})", self.exe_path, self.pid)
        }
    }
}

/// Read kernel-verified peer UID and PID from a connected `UnixStream`.
/// On Linux (kernel 6.18+), obtains a race-free `pidfd` via `SO_PEERPIDFD` and queries
/// `PIDFD_GET_INFO` for atomic `tgid` + `euid` verification.
pub fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCred> {
    let fd = stream.as_raw_fd();

    #[cfg(target_os = "linux")]
    {
        let mut raw_pidfd: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERPIDFD,
                (&mut raw_pidfd as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        if rc != 0 || raw_pidfd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `SO_PEERPIDFD` returns a newly created pidfd owned by this process.
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw_pidfd) };
        let _ = crate::pty::set_cloexec(pidfd.as_raw_fd(), true);

        let mut info: libc::pidfd_info = unsafe { std::mem::zeroed() };
        info.mask = u64::from(libc::PIDFD_INFO_PID | libc::PIDFD_INFO_CREDS);
        let irc = unsafe { libc::ioctl(pidfd.as_raw_fd(), libc::PIDFD_GET_INFO, &mut info) };
        if irc != 0 {
            return Err(io::Error::last_os_error());
        }
        let required = u64::from(libc::PIDFD_INFO_PID | libc::PIDFD_INFO_CREDS);
        if (info.mask & required) != required || info.tgid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "incomplete PIDFD_GET_INFO peer credentials",
            ));
        }
        let pid = i32::try_from(info.tgid)
            .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "invalid peer pid"))?;
        if pid <= 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "invalid peer pid"));
        }
        Ok(PeerCred { pid, uid: info.euid, pidfd })
    }

    #[cfg(target_os = "macos")]
    {
        const SOL_LOCAL: libc::c_int = 0;
        const LOCAL_PEERPID: libc::c_int = 0x002;
        let mut pid: libc::pid_t = 0;
        let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let rc_pid = unsafe {
            libc::getsockopt(
                fd,
                SOL_LOCAL,
                LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast(),
                &mut pid_len,
            )
        };
        if rc_pid != 0 || pid <= 0 {
            return Err(io::Error::last_os_error());
        }
        let mut euid: libc::uid_t = u32::MAX;
        let mut egid: libc::gid_t = u32::MAX;
        let rc_eid = unsafe { libc::getpeereid(fd, &mut euid, &mut egid) };
        if rc_eid != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(PeerCred { pid, uid: euid })
    }
}

/// Current process effective UID.
pub fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

/// Return the parent PID (`PPID`) of `pid`.
pub fn parent_pid(pid: i32) -> Option<i32> {
    if pid <= 1 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rparen = stat.rfind(')')?;
        let rest = stat.get(rparen + 2..)?;
        let mut fields = rest.split_whitespace();
        let _state = fields.next()?;
        let ppid_str = fields.next()?;
        ppid_str.parse::<i32>().ok().filter(|&p| p > 0)
    }
    #[cfg(target_os = "macos")]
    {
        macos_kinfo_proc(pid).map(|k| k.kp_eproc.e_ppid)
    }
}

/// Return the process group ID (`PGID`) of `pid`.
pub fn process_pgrp(pid: i32) -> Option<i32> {
    if pid <= 0 {
        return None;
    }
    let pgid = unsafe { libc::getpgid(pid) };
    if pgid < 0 { None } else { Some(pgid) }
}

/// Return true if `pid` is `ancestor_pid` or descends from `ancestor_pid` via `PPID` links.
pub fn is_descendant_of(mut pid: i32, ancestor_pid: i32) -> bool {
    if pid <= 0 || ancestor_pid <= 0 {
        return false;
    }
    for _ in 0..64 {
        if pid == ancestor_pid {
            return true;
        }
        let Some(ppid) = parent_pid(pid) else {
            return false;
        };
        if ppid == pid {
            return false;
        }
        pid = ppid;
    }
    false
}

/// Check whether `pid`'s controlling TTY matches the PTY slave device path (e.g. `/dev/pts/3`).
/// Fails closed if `slave_path` is unavailable.
pub fn process_tty_matches(pid: i32, slave_path: Option<&str>) -> bool {
    let Some(slave_path) = slave_path else {
        return false;
    };
    let Ok(meta) = std::fs::metadata(Path::new(slave_path)) else {
        return false;
    };
    use std::os::unix::fs::MetadataExt;
    let target_rdev = meta.rdev();

    #[cfg(target_os = "linux")]
    {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        let Some(rparen) = stat.rfind(')') else {
            return false;
        };
        let Some(rest) = stat.get(rparen + 2..) else {
            return false;
        };
        let mut fields = rest.split_whitespace();
        let _state = fields.next();
        let _ppid = fields.next();
        let _pgrp = fields.next();
        let _session = fields.next();
        let Some(tty_nr_str) = fields.next() else {
            return false;
        };
        let Ok(tty_nr) = tty_nr_str.parse::<i64>() else {
            return false;
        };
        tty_nr >= 0 && (tty_nr as u64) == target_rdev
    }

    #[cfg(target_os = "macos")]
    {
        macos_kinfo_proc(pid).is_some_and(|k| (k.kp_eproc.e_tdev as u64) == target_rdev)
    }
}

/// Inspect verified binary path and full command line for `pid`, falling back gracefully
/// for setuid-root processes (`sudo`, `su`, `passwd`) where `/proc/<pid>/exe` or `KERN_PROCARGS2`
/// returns `EACCES`/`EPERM`.
pub fn inspect_caller(pid: i32) -> CallerAttribution {
    #[cfg(target_os = "linux")]
    {
        let mut is_setuid_fallback = false;
        let exe_path = match std::fs::read_link(format!("/proc/{pid}/exe")) {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(e) => {
                if matches!(e.kind(), io::ErrorKind::PermissionDenied) {
                    is_setuid_fallback = true;
                }
                std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("pid {pid}"))
            }
        };
        let cmdline = match std::fs::read(format!("/proc/{pid}/cmdline")) {
            Ok(bytes) if !bytes.is_empty() => format_nul_cmdline(&bytes),
            Err(e) => {
                if matches!(e.kind(), io::ErrorKind::PermissionDenied) {
                    is_setuid_fallback = true;
                }
                exe_path.clone()
            }
            _ => exe_path.clone(),
        };
        if !is_setuid_fallback && is_linux_euid_root(pid) {
            is_setuid_fallback = true;
        }
        CallerAttribution { pid, exe_path, cmdline, is_setuid_fallback }
    }

    #[cfg(target_os = "macos")]
    {
        let mut is_setuid_fallback = false;
        let exe_path = match macos_pidpath(pid) {
            Some(p) => p,
            None => {
                is_setuid_fallback = true;
                crate::pty::process_name(pid).unwrap_or_else(|| format!("pid {pid}"))
            }
        };
        let cmdline = match macos_procargs2(pid) {
            Some(c) if !c.is_empty() => c,
            _ => {
                if macos_kinfo_proc(pid).is_some_and(|k| k.kp_eproc.e_ucred.cr_uid == 0) {
                    is_setuid_fallback = true;
                }
                exe_path.clone()
            }
        };
        CallerAttribution { pid, exe_path, cmdline, is_setuid_fallback }
    }
}

/// Inspect the foreground process group leader (or descendant process inside `fg_pgrp`)
/// for local PTY `termios` password prompts.
pub fn inspect_termios_foreground_caller(fg_pgrp: i32, shell_pid: i32) -> CallerAttribution {
    let target_pid = if fg_pgrp > 0 { fg_pgrp } else { shell_pid };
    inspect_caller(target_pid)
}

#[cfg(target_os = "linux")]
fn is_linux_euid_root(pid: i32) -> bool {
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut parts = rest.split_whitespace();
            let _ruid = parts.next();
            let euid = parts.next();
            return euid == Some("0") && current_uid() != 0;
        }
    }
    false
}

fn format_nul_cmdline(bytes: &[u8]) -> String {
    bytes
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(target_os = "macos")]
fn macos_pidpath(pid: i32) -> Option<String> {
    unsafe extern "C" {
        fn proc_pidpath(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
    }
    let mut buf = [0u8; 4096];
    let n = unsafe { proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    std::str::from_utf8(&buf[..n as usize]).ok().map(str::to_owned)
}

#[cfg(target_os = "macos")]
fn macos_procargs2(pid: i32) -> Option<String> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut size: libc::size_t = 0;
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size < 4 {
        return None;
    }
    let mut buf = vec![0u8; size];
    let rc2 = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc2 != 0 || size < 4 {
        return None;
    }
    buf.truncate(size);
    let argc = i32::from_ne_bytes(buf[..4].try_into().ok()?).max(0) as usize;
    let mut i = 4;
    // Skip exec_path
    while i < buf.len() && buf[i] != 0 {
        i += 1;
    }
    // Skip trailing NUL padding after exec_path
    while i < buf.len() && buf[i] == 0 {
        i += 1;
    }
    let mut args = Vec::with_capacity(argc.min(64));
    for _ in 0..argc {
        if i >= buf.len() {
            break;
        }
        let start = i;
        while i < buf.len() && buf[i] != 0 {
            i += 1;
        }
        args.push(String::from_utf8_lossy(&buf[start..i]).into_owned());
        i += 1;
    }
    if args.is_empty() { None } else { Some(args.join(" ")) }
}

#[cfg(target_os = "macos")]
fn macos_kinfo_proc(pid: i32) -> Option<libc::kinfo_proc> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid];
    let mut info: libc::kinfo_proc = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::kinfo_proc>();
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            (&mut info as *mut libc::kinfo_proc).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && size == std::mem::size_of::<libc::kinfo_proc>() {
        Some(info)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn verifies_unix_socket_peer_credentials_and_ancestry() {
        let dir = std::env::temp_dir().join(format!("fooltty-proc-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("p.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind");
        let client = UnixStream::connect(&sock).expect("connect");
        let (server, _) = listener.accept().expect("accept");

        let cred = peer_credentials(&server).expect("peer cred");
        assert_eq!(cred.pid, std::process::id() as i32);
        assert_eq!(cred.uid, current_uid());
        assert!(cred.is_alive());
        assert!(is_descendant_of(cred.pid, cred.pid));
        assert!(
            !process_tty_matches(cred.pid, None),
            "missing PTY slave path must fail closed"
        );

        let attr = inspect_caller(cred.pid);
        assert_eq!(attr.pid, cred.pid);
        assert!(!attr.exe_path.is_empty());
        assert!(!attr.cmdline.is_empty());

        drop(client);
        drop(server);
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
