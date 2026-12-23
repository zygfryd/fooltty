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
