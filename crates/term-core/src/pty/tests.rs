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
fn restored_pty_reaps_inherited_child_on_drop() {
    let cfg = PtySpawnConfig {
        program: Some("/bin/sh".into()),
        args: vec!["-c".into(), "sleep 0.05".into()],
        ..PtySpawnConfig::default()
    };
    let pty = PtySession::spawn(&cfg).expect("spawn sh");
    let pid = pty.child_pid();
    let fd = pty.release_for_exec();
    let restored = unsafe { PtySession::from_inherited(fd, pid) }.expect("reattach PTY");
    drop(restored);

    let start = Instant::now();
    loop {
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        if !alive {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "restored child pid {pid} was not reaped (zombie left behind)"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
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
