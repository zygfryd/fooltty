use super::*;

fn push_ssh_str(buf: &mut Vec<u8>, s: &[u8]) {
    buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
    buf.extend_from_slice(s);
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
    let dir = std::env::temp_dir().join(format!(
        "fooltty-ssh-release-test-{}",
        std::process::id()
    ));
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

#[test]
fn remember_policy_cache_handles_accept_and_deny() {
    let mut cache = SignPolicyCache::default();
    let k1 = b"key-1".to_vec();
    let k2 = b"key-2".to_vec();
    assert_eq!(cache.lookup(&k1), None);

    cache.record(k1.clone(), true, RememberDuration::Once);
    assert_eq!(cache.lookup(&k1), None, "Once must not cache");

    cache.record(k1.clone(), true, RememberDuration::OneMinute);
    assert_eq!(cache.lookup(&k1), Some(true));

    cache.record(k2.clone(), false, RememberDuration::OneHour);
    assert_eq!(cache.lookup(&k2), Some(false));
}

#[test]
fn proxy_intercepts_sign_request_with_live_managed_ssh_agent() {
    let dir = std::env::temp_dir().join(format!("fooltty-ssh-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let backing = BackingSshAgent::spawn_managed(&dir).expect("spawn managed ssh-agent");
    assert!(probe_agent_socket(backing.socket_path()));

    let woken = Arc::new(AtomicBool::new(false));
    let w2 = Arc::clone(&woken);
    let hub = SshAgentHub::new(backing, Arc::new(move || w2.store(true, Ordering::SeqCst)));
    let proxy = hub
        .spawn_tab_proxy(&dir, 7, std::process::id() as i32, true)
        .expect("spawn proxy");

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
    let sign_thread = thread::spawn(move || {
        let mut c = UnixStream::connect(&sock).unwrap();
        write_agent_frame(&mut c, SSH_AGENTC_SIGN_REQUEST, &sign_payload).unwrap();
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

    // Verify fail-closed when shell_pid == 0 and ancestry check is enabled
    let closed_proxy = hub.spawn_tab_proxy(&dir, 8, 0, false).expect("spawn closed proxy");
    let mut unauth = UnixStream::connect(closed_proxy.socket_path()).expect("connect");
    let _ = write_agent_frame(&mut unauth, SSH_AGENTC_REQUEST_IDENTITIES, &[]);
    assert!(read_agent_frame(&mut unauth).is_err(), "shell_pid=0 must fail closed");

    drop(client);
    drop(proxy);
    drop(closed_proxy);
    drop(hub);
    let _ = std::fs::remove_dir_all(&dir);
}
