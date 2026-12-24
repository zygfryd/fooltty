use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use crate::runtime::{create_private_runtime_dir, verify_private_dir};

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
fn release_for_exec_transfers_listener_after_accept_thread_stops() {
    let dir = private_test_dir("fooltty-askpass-release-test");
    let server = AskpassServer::bind(&dir, Arc::new(|| {})).expect("bind askpass");

    let (fd, path) = server.release_for_exec();
    let fd = fd.expect("listener fd transferred");
    assert_eq!(path, dir.join("a"));
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(flags >= 0);
    assert_eq!(flags & libc::FD_CLOEXEC, 0);
    unsafe { libc::close(fd) };

    let _ = fs::remove_dir_all(&dir);
}
