use std::collections::HashMap;
use std::io::Cursor;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use term_core::process_info::CallerAttribution;
use term_core::unix_socket::is_peer_hung_up;

use crate::policy::{
    PendingSignRequest, PendingSignState, RememberDuration, SignDecision, SignPolicyCache,
    TabSignQueue,
};
use crate::protocol::{
    SSH_AGENT_CONSTRAIN_CONFIRM, SSH_AGENT_CONSTRAIN_LIFETIME, SSH_AGENT_FAILURE,
    SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENTC_ADD_ID_CONSTRAINED, SSH_AGENTC_ADD_IDENTITY,
    SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST, SshKeyDetails,
    parse_public_key_details, read_agent_frame, strip_confirm_constraint, write_agent_frame,
};
use crate::proxy::{
    AgentClientContext, AgentIoTimeouts, SshAgentHub, handle_agent_client,
    wait_decision_or_disconnect,
};
use crate::upstream::{BackingSshAgent, connect_unix_with_timeout, probe_agent_socket};

fn push_ssh_str(buf: &mut Vec<u8>, s: &[u8]) {
    buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
    buf.extend_from_slice(s);
}

fn short_test_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(format!("/tmp/fto-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn test_caller() -> CallerAttribution {
    CallerAttribution {
        pid: 1234,
        exe_path: "/usr/bin/ssh".into(),
        cmdline: "ssh test".into(),
        is_setuid_fallback: false,
    }
}

fn test_key(blob: &[u8]) -> SshKeyDetails {
    SshKeyDetails {
        key_blob: blob.to_vec(),
        key_type: "ssh-ed25519".into(),
        sha256_fingerprint: "SHA256:test".into(),
        comment: "test".into(),
    }
}

#[test]
fn agent_frame_round_trips_empty_and_non_empty_and_rejects_zero_length() {
    let mut buf = Vec::new();
    write_agent_frame(&mut buf, SSH_AGENTC_REQUEST_IDENTITIES, &[]).unwrap();
    write_agent_frame(&mut buf, SSH_AGENTC_SIGN_REQUEST, b"payload").unwrap();

    let mut cur = Cursor::new(buf);
    let (t1, p1) = read_agent_frame(&mut cur).unwrap();
    assert_eq!(t1, SSH_AGENTC_REQUEST_IDENTITIES);
    assert!(p1.is_empty());

    let (t2, p2) = read_agent_frame(&mut cur).unwrap();
    assert_eq!(t2, SSH_AGENTC_SIGN_REQUEST);
    assert_eq!(p2, b"payload");

    let mut zero = Cursor::new(0u32.to_be_bytes());
    assert!(read_agent_frame(&mut zero).is_err());
}

#[test]
fn parses_ed25519_and_rsa_key_details_and_fingerprints() {
    let mut ed_blob = Vec::new();
    push_ssh_str(&mut ed_blob, b"ssh-ed25519");
    push_ssh_str(&mut ed_blob, &[7u8; 32]);
    let d = parse_public_key_details(&ed_blob, "user@host".into());
    assert_eq!(d.key_type, "ssh-ed25519");
    assert!(d.sha256_fingerprint.starts_with("SHA256:"));
    assert_eq!(d.comment, "user@host");

    let mut rsa_blob = Vec::new();
    push_ssh_str(&mut rsa_blob, b"ssh-rsa");
    push_ssh_str(&mut rsa_blob, &[0x01, 0x00, 0x01]);
    let mut modulus = vec![0x00];
    modulus.push(0x80);
    modulus.extend(std::iter::repeat_n(0x11, 255));
    push_ssh_str(&mut rsa_blob, &modulus);
    let d_rsa = parse_public_key_details(&rsa_blob, "rsa-key".into());
    assert_eq!(d_rsa.key_type, "ssh-rsa (2048-bit)");
}

#[test]
fn strips_confirm_constraint_and_downgrades_or_preserves_lifetime() {
    let mut base = Vec::new();
    push_ssh_str(&mut base, b"ssh-ed25519");
    push_ssh_str(&mut base, &[1u8; 32]);
    push_ssh_str(&mut base, &[2u8; 64]);
    push_ssh_str(&mut base, b"test-key");

    let mut confirm_only = base.clone();
    confirm_only.push(SSH_AGENT_CONSTRAIN_CONFIRM);
    let (t1, p1) = strip_confirm_constraint(SSH_AGENTC_ADD_ID_CONSTRAINED, &confirm_only);
    assert_eq!(t1, SSH_AGENTC_ADD_IDENTITY);
    assert_eq!(p1, base);

    let mut life_and_confirm = base.clone();
    life_and_confirm.push(SSH_AGENT_CONSTRAIN_LIFETIME);
    life_and_confirm.extend_from_slice(&300u32.to_be_bytes());
    life_and_confirm.push(SSH_AGENT_CONSTRAIN_CONFIRM);
    let (t2, p2) = strip_confirm_constraint(SSH_AGENTC_ADD_ID_CONSTRAINED, &life_and_confirm);
    assert_eq!(t2, SSH_AGENTC_ADD_ID_CONSTRAINED);
    let mut expected = base.clone();
    expected.push(SSH_AGENT_CONSTRAIN_LIFETIME);
    expected.extend_from_slice(&300u32.to_be_bytes());
    assert_eq!(p2, expected);
}

#[test]
fn ssh_proxy_release_for_exec_transfers_listener() {
    let dir = short_test_dir("release");
    let _ = std::fs::create_dir_all(&dir);
    let backing = BackingSshAgent::from_inherited(dir.join("agent"), None);
    let hub = SshAgentHub::new(backing, Arc::new(|| {}));
    let proxy = hub.spawn_tab_proxy(&dir, 7, 0, false).expect("spawn proxy");
    let namespace = proxy.socket_path().to_path_buf();
    let (fd, path) = proxy.release_for_exec();
    let fd = fd.expect("listener fd transferred");
    assert_eq!(path, namespace);
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(flags >= 0);
    assert_eq!(flags & libc::FD_CLOEXEC, 0);
    unsafe { libc::close(fd) };
    let _ = std::fs::remove_dir_all(&dir);
}

fn short_timeouts() -> AgentIoTimeouts {
    AgentIoTimeouts {
        client_read: Duration::from_millis(150),
        client_write: Duration::from_millis(150),
        upstream_connect: Duration::from_millis(150),
        upstream_read: Duration::from_millis(150),
        upstream_write: Duration::from_millis(150),
        pending_decision: Duration::from_millis(150),
    }
}

fn spawn_timeout_test_proxy(
    dir: &std::path::Path,
    timeouts: AgentIoTimeouts,
) -> (UnixStream, JoinHandle<()>, UnixListener) {
    let _ = std::fs::create_dir_all(dir);
    let backing_path = dir.join("agent");
    let backing_listener = UnixListener::bind(&backing_path).expect("bind dummy backing agent");
    let proxy_path = dir.join("proxy");
    let proxy_listener = UnixListener::bind(&proxy_path).expect("bind test proxy");
    let client = UnixStream::connect(&proxy_path).expect("connect test proxy");
    let (server, _) = proxy_listener.accept().expect("accept test proxy client");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set client read timeout");
    let (pending_tx, _pending_rx) = mpsc::channel();
    let comments = Arc::new(Mutex::new(HashMap::new()));
    let policy = Arc::new(Mutex::new(SignPolicyCache::default()));
    let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
    let next_id = Arc::new(AtomicU64::new(1));
    let handle = thread::spawn(move || {
        handle_agent_client(
            server,
            AgentClientContext {
                tab_id: 7,
                shell_pid: std::process::id() as i32,
                skip_ancestry_check: true,
                backing_sock: backing_path,
                comments,
                policy,
                pending_tx,
                wake,
                next_req_id: next_id,
            },
            timeouts,
        );
    });
    (client, handle, backing_listener)
}

#[test]
fn ssh_proxy_closes_idle_client_connection_after_timeout() {
    use std::io::Read;

    let dir = short_test_dir("idle");
    let start = Instant::now();
    let (mut client, handle, _backing) = spawn_timeout_test_proxy(&dir, short_timeouts());
    let mut byte = [0u8; 1];
    let n = client.read(&mut byte).expect("read EOF from timed-out proxy");
    assert_eq!(n, 0, "idle SSH proxy connection should be closed");
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_millis(100), "closed too early: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(4));
    handle.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ssh_proxy_enforces_absolute_frame_deadline_against_slowloris() {
    use std::io::{Read, Write};

    let dir = short_test_dir("slow");
    let start = Instant::now();
    let (mut client, handle, _backing) = spawn_timeout_test_proxy(&dir, short_timeouts());
    let mut writer = client.try_clone().expect("clone client");
    let trickle = thread::spawn(move || {
        // Valid frame header (5-byte body) followed by its slow-trickled body bytes. The whole
        // frame spans ~360ms, exceeding the 150ms absolute frame deadline.
        for byte in [0u8, 0, 0, 5, 0, 0, 0, 0, 0] {
            if writer.write(&[byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(40));
        }
    });
    let mut byte = [0u8; 1];
    let n = client.read(&mut byte).expect("read EOF after frame deadline");
    assert_eq!(n, 0, "trickled partial frame must not keep connection open");
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_millis(100), "closed too early: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(4));
    handle.join().unwrap();
    trickle.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ssh_proxy_fails_fast_when_upstream_agent_stalls() {
    let dir = short_test_dir("upstream");
    let start = Instant::now();
    let (mut client, handle, _backing) = spawn_timeout_test_proxy(&dir, short_timeouts());
    write_agent_frame(&mut client, SSH_AGENTC_REQUEST_IDENTITIES, &[]).unwrap();
    let (resp_type, _) =
        read_agent_frame(&mut client).expect("receive FAILURE after upstream timeout");
    assert_eq!(resp_type, SSH_AGENT_FAILURE);
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_millis(100), "returned before timeout: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(4));
    handle.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pending_sign_decision_times_out_and_marks_client_disconnected() {
    let (client, _server) = UnixStream::pair().expect("socketpair");
    let (_tx, rx) = mpsc::channel();
    let state = PendingSignState::new();
    let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
    let start = Instant::now();
    let allow = wait_decision_or_disconnect(
        &client,
        rx,
        &state,
        &wake,
        Duration::from_millis(150),
    );
    assert!(!allow);
    assert!(state.is_disconnected());
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_millis(100), "timed out too early: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(4));
}

#[test]
fn half_closed_client_is_not_treated_as_disconnected() {
    use std::net::Shutdown;

    let (client, server) = UnixStream::pair().expect("socketpair");
    client.shutdown(Shutdown::Write).expect("shutdown write half");
    std::thread::sleep(Duration::from_millis(10));
    assert!(
        !is_peer_hung_up(server.as_raw_fd()),
        "half-closed client still waiting for a response must not be cancelled"
    );
    drop(client);
    let start = Instant::now();
    while !is_peer_hung_up(server.as_raw_fd()) && start.elapsed() < Duration::from_secs(1) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        is_peer_hung_up(server.as_raw_fd()),
        "fully closed peer must be detected"
    );
}

#[test]
fn pending_decision_claim_is_exclusive_between_ui_and_worker() {
    let ui_wins = PendingSignState::new();
    assert!(ui_wins.try_claim());
    assert!(!ui_wins.cancel_if_pending());

    let worker_wins = PendingSignState::new();
    assert!(worker_wins.cancel_if_pending());
    assert!(!worker_wins.try_claim());
    worker_wins.mark_disconnected();
    assert!(worker_wins.is_disconnected());
}

#[test]
fn resolve_cached_denies_disconnected_requests_instead_of_forwarding() {
    let hub = SshAgentHub::new(
        BackingSshAgent::from_inherited(PathBuf::from("/tmp/fto-nonexistent"), None),
        Arc::new(|| {}),
    );
    let blob = b"cached-key".to_vec();
    hub.record_decision(
        1,
        blob.clone(),
        SignDecision {
            allow: true,
            remember: RememberDuration::OneMinute,
        },
    );
    let (connected, connected_rx) =
        PendingSignRequest::new_for_test(1, 1, test_caller(), test_key(&blob));
    let (other_tab, other_tab_rx) =
        PendingSignRequest::new_for_test(3, 2, test_caller(), test_key(&blob));
    let disconnected_state = Arc::new(PendingSignState::new());
    assert!(disconnected_state.cancel_if_pending());
    disconnected_state.mark_disconnected();
    let (disconnected_tx, disconnected_rx) = mpsc::channel();
    let disconnected = PendingSignRequest::new(
        2,
        1,
        test_caller(),
        test_key(&blob),
        disconnected_state,
        disconnected_tx,
    );
    let mut queue = TabSignQueue::default();
    queue.push(connected);
    queue.push(disconnected);
    queue.push(other_tab);
    assert!(queue.resolve_cached(&hub));
    assert_eq!(queue.len(), 1, "different tab's request must not be resolved by tab 1's policy");
    assert!(connected_rx.recv().unwrap());
    assert!(!disconnected_rx.recv().unwrap());
    assert!(other_tab_rx.try_recv().is_err());
}

#[test]
fn upstream_agent_socket_has_cloexec() {
    let dir = short_test_dir("cloexec");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("agent");
    let listener = UnixListener::bind(&path).expect("bind listener");
    let stream = connect_unix_with_timeout(&path, Duration::from_secs(1)).expect("connect");
    let flags = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_GETFD) };
    assert!(flags >= 0);
    assert_ne!(flags & libc::FD_CLOEXEC, 0);
    drop(stream);
    drop(listener);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn remember_policy_cache_is_scoped_per_tab_and_handles_accept_deny_and_clear() {
    let mut cache = SignPolicyCache::default();
    let k1 = b"key-1".to_vec();
    let k2 = b"key-2".to_vec();
    assert_eq!(cache.lookup(1, &k1), None);

    cache.record(1, k1.clone(), true, RememberDuration::Once);
    assert_eq!(cache.lookup(1, &k1), None, "Once must not cache");

    cache.record(1, k1.clone(), true, RememberDuration::OneMinute);
    assert_eq!(cache.lookup(1, &k1), Some(true));
    assert_eq!(
        cache.lookup(2, &k1),
        None,
        "remembered accept on tab 1 must never apply to tab 2"
    );

    cache.record(2, k1.clone(), false, RememberDuration::OneHour);
    assert_eq!(cache.lookup(1, &k1), Some(true));
    assert_eq!(cache.lookup(2, &k1), Some(false));

    cache.record(1, k2.clone(), false, RememberDuration::OneHour);
    assert_eq!(cache.lookup(1, &k2), Some(false));

    cache.clear_tab(1);
    assert_eq!(cache.lookup(1, &k1), None);
    assert_eq!(cache.lookup(1, &k2), None);
    assert_eq!(
        cache.lookup(2, &k1),
        Some(false),
        "clearing tab 1 must not clear tab 2's policy"
    );
}

#[test]
fn proxy_intercepts_sign_request_with_live_managed_ssh_agent() {
    let dir = short_test_dir("proxy");
    let _ = std::fs::create_dir_all(&dir);
    let backing = BackingSshAgent::spawn_managed(&dir).expect("spawn managed ssh-agent");
    assert!(probe_agent_socket(backing.socket_path()));

    let woken = Arc::new(AtomicBool::new(false));
    let w2 = Arc::clone(&woken);
    let hub = SshAgentHub::new(backing, Arc::new(move || w2.store(true, Ordering::SeqCst)));
    let proxy = hub
        .spawn_tab_proxy(&dir, 7, std::process::id() as i32, true)
        .expect("spawn proxy");
    let other_proxy = hub
        .spawn_tab_proxy(&dir, 9, std::process::id() as i32, true)
        .expect("spawn second tab proxy");

    let mut client = UnixStream::connect(proxy.socket_path()).expect("connect proxy");
    write_agent_frame(&mut client, SSH_AGENTC_REQUEST_IDENTITIES, &[]).unwrap();
    let (rt, _rp) = read_agent_frame(&mut client).unwrap();
    assert_eq!(rt, SSH_AGENT_IDENTITIES_ANSWER);

    let mut ed_blob = Vec::new();
    push_ssh_str(&mut ed_blob, b"ssh-ed25519");
    push_ssh_str(&mut ed_blob, &[9u8; 32]);
    let mut sign_payload = Vec::new();
    push_ssh_str(&mut sign_payload, &ed_blob);
    push_ssh_str(&mut sign_payload, b"data-to-sign");
    sign_payload.extend_from_slice(&0u32.to_be_bytes());

    let sock = proxy.socket_path().to_path_buf();
    let payload_t7 = sign_payload.clone();
    let sign_thread = thread::spawn(move || {
        let mut c = UnixStream::connect(&sock).unwrap();
        write_agent_frame(&mut c, SSH_AGENTC_SIGN_REQUEST, &payload_t7).unwrap();
        read_agent_frame(&mut c).unwrap()
    });

    let mut req = None;
    for _ in 0..50 {
        if let Some(r) = hub.try_recv() {
            req = Some(r);
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let r = req.expect("expected intercepted sign request");
    assert!(woken.load(Ordering::SeqCst));
    assert_eq!(r.tab_id, 7);
    assert_eq!(r.key.key_type, "ssh-ed25519");
    r.respond(false);

    let (resp_type, _) = sign_thread.join().unwrap();
    assert_eq!(resp_type, SSH_AGENT_FAILURE);

    // Remembering a decision for tab 7 must NOT bypass confirmation for the same key on tab 9.
    hub.record_decision(
        7,
        ed_blob.clone(),
        SignDecision {
            allow: false,
            remember: RememberDuration::OneHour,
        },
    );
    let sock9 = other_proxy.socket_path().to_path_buf();
    let sign_thread9 = thread::spawn(move || {
        let mut c = UnixStream::connect(&sock9).unwrap();
        write_agent_frame(&mut c, SSH_AGENTC_SIGN_REQUEST, &sign_payload).unwrap();
        read_agent_frame(&mut c).unwrap()
    });
    let mut req9 = None;
    for _ in 0..50 {
        if let Some(r) = hub.try_recv() {
            req9 = Some(r);
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let r9 = req9.expect("tab 9 must still prompt even when tab 7 remembered the same key");
    assert_eq!(r9.tab_id, 9);
    r9.respond(false);
    let (resp9, _) = sign_thread9.join().unwrap();
    assert_eq!(resp9, SSH_AGENT_FAILURE);

    // Verify fail-closed when shell_pid == 0 and ancestry check is enabled
    let closed_proxy = hub.spawn_tab_proxy(&dir, 8, 0, false).expect("spawn closed proxy");
    let mut unauth = UnixStream::connect(closed_proxy.socket_path()).expect("connect");
    let _ = write_agent_frame(&mut unauth, SSH_AGENTC_REQUEST_IDENTITIES, &[]);
    assert!(read_agent_frame(&mut unauth).is_err(), "shell_pid=0 must fail closed");

    drop(client);
    drop(proxy);
    drop(other_proxy);
    drop(closed_proxy);
    drop(hub);
    let _ = std::fs::remove_dir_all(&dir);
}
