use std::time::{Duration, Instant};

use super::*;

fn short_test_dir(tag: &str) -> PathBuf {
    let dir = PathBuf::from(format!("/tmp/ftu-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create test dir");
    dir
}

#[test]
fn idle_accept_thread_drops_immediately_via_wake_pipe() {
    let dir = short_test_dir("drop");
    let sock = dir.join("s");
    let listener = bind_private_unix_listener(&sock).expect("bind listener");
    listener.set_nonblocking(true).expect("set nonblocking");
    let accept = AcceptThread::spawn(
        sock.clone(),
        "test-accept-drop".into(),
        listener,
        ConnectionLimit::new(),
        |_, _| {},
    )
    .expect("spawn accept thread");

    let start = Instant::now();
    drop(accept);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(50),
        "expected instant wake-pipe shutdown, took {elapsed:?}"
    );
    assert!(!sock.exists(), "socket file should be removed on drop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn release_for_exec_returns_promptly_and_preserves_socket() {
    let dir = short_test_dir("exec");
    let sock = dir.join("s");
    let listener = bind_private_unix_listener(&sock).expect("bind listener");
    listener.set_nonblocking(true).expect("set nonblocking");
    let accept = AcceptThread::spawn(
        sock.clone(),
        "test-accept-exec".into(),
        listener,
        ConnectionLimit::new(),
        |_, _| {},
    )
    .expect("spawn accept thread");

    let start = Instant::now();
    let (fd, path) = accept.release_for_exec("test");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(50),
        "expected prompt release_for_exec, took {elapsed:?}"
    );
    let fd = fd.expect("listener fd transferred");
    assert_eq!(path, sock);
    assert!(sock.exists(), "socket file should remain for exec handoff");
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(flags >= 0);
    assert_eq!(flags & libc::FD_CLOEXEC, 0);
    unsafe { libc::close(fd) };
    let _ = std::fs::remove_dir_all(&dir);
}
