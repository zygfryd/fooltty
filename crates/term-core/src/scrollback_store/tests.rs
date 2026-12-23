use super::*;

fn write_chunk(
    path: &Path,
    master: &MasterKey,
    session: &str,
    tab_id: u64,
    chunk_id: u64,
    parts: &[&[u8]],
) {
    let key = derive_tab_key(master, session, tab_id);
    let mac_key = derive_tab_mac_key(master, session, tab_id);
    let writer =
        create_chunk_writer(path, &key, &mac_key, session, tab_id, chunk_id).unwrap();
    let mut encoder = zstd::stream::write::Encoder::new(writer, 3).unwrap();
    for part in parts {
        encoder.write_all(part).unwrap();
        encoder.flush().unwrap();
        let w = encoder.get_ref();
        write_chunk_mac(path, w.ciphertext_len(), &w.mac_tag()).unwrap();
    }
    let writer = encoder.finish().unwrap();
    let tag = writer.mac_tag();
    let len = writer.ciphertext_len();
    writer.finish().unwrap();
    write_chunk_mac(path, len, &tag).unwrap();
}

#[test]
fn xdg_paths_encode_session_safely_and_use_tab_id() {
    let base = Path::new("/tmp/xdg-state");
    let dir = session_history_dir_in(base, "work-1");
    assert_eq!(dir, base.join("fooltty/sessions/work-1"));
    assert_eq!(
        tab_history_chunk_path_in(base, "work-1", 7, 3),
        base.join("fooltty/sessions/work-1/7/3.fthy")
    );
    assert_eq!(
        session_history_dir_in(base, "../escape/name"),
        base.join("fooltty/sessions/%2E%2E%2Fescape%2Fname")
    );
}

#[test]
fn tab_key_derivation_is_deterministic_and_session_tab_specific() {
    let master = MasterKey::from_bytes([0x11; 32]);
    let k1 = derive_tab_key(&master, "work", 1);
    let k1_again = derive_tab_key(&master, "work", 1);
    let k2 = derive_tab_key(&master, "work", 2);
    let k3 = derive_tab_key(&master, "other", 1);
    assert_eq!(k1.as_ref(), k1_again.as_ref());
    assert_ne!(k1.as_ref(), k2.as_ref());
    assert_ne!(k1.as_ref(), k3.as_ref());
    assert_eq!(k1.len(), 16);
}

#[test]
fn session_verifier_accepts_correct_password_and_rejects_wrong() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-verifier-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let master = MasterKey::from_bytes([0x24; 32]);
    let wrong = MasterKey::from_bytes([0x25; 32]);
    assert!(ensure_or_verify_session_verifier(&base, "work", &master).is_ok());
    assert!(ensure_or_verify_session_verifier(&base, "work", &master).is_ok());
    assert!(ensure_or_verify_session_verifier(&base, "work", &wrong).is_err());
    let verifier = verifier_path_in(&base, "work");
    let mut data = fs::read(&verifier).unwrap();
    let last = data.len() - 1;
    data[last] ^= 0xff;
    fs::write(&verifier, data).unwrap();
    assert!(ensure_or_verify_session_verifier(&base, "work", &master).is_err());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn malformed_verifier_falls_back_to_chunk_validation_and_repairs() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-verifier-repair-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let master = MasterKey::from_bytes([0x24; 32]);
    let wrong = MasterKey::from_bytes([0x25; 32]);
    let session = "work";
    let dir = tab_history_dir_in(&base, session, 1);
    fs::create_dir_all(&dir).unwrap();
    write_chunk(&dir.join("1.fthy"), &master, session, 1, 1, &[b"secret"]);
    let verifier = verifier_path_in(&base, session);
    fs::write(&verifier, b"garbage").unwrap();
    assert!(!session_requires_new_password_confirmation(&base, session));
    assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());
    assert_eq!(fs::read(&verifier).unwrap(), b"garbage");
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    assert!(verifier_format_valid(&fs::read(&verifier).unwrap()));
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());
    // Oversized verifier with valid chunks also recovers only after proving the key.
    let oversized = vec![0u8; 100];
    fs::write(&verifier, &oversized).unwrap();
    assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());
    assert_eq!(fs::read(&verifier).unwrap(), oversized);
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    assert!(verifier_format_valid(&fs::read(&verifier).unwrap()));
    let _ = fs::remove_dir_all(&base);

    // With no chunks there is no way to prove any key, so a malformed/oversized verifier
    // fails closed instead of being treated as a new session or silently rebound.
    let base = std::env::temp_dir().join(format!(
        "fooltty-verifier-corrupt-empty-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(session_history_dir_in(&base, session)).unwrap();
    let verifier = verifier_path_in(&base, session);
    let corrupt = vec![0u8; 100];
    fs::write(&verifier, &corrupt).unwrap();
    assert!(!session_requires_new_password_confirmation(&base, session));
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_err());
    assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());
    assert_eq!(fs::read(&verifier).unwrap(), corrupt);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn missing_verifier_with_existing_chunk_rejects_mistyped_password() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-verifier-existing-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let master = MasterKey::from_bytes([0x24; 32]);
    let wrong = MasterKey::from_bytes([0x25; 32]);
    let session = "work";
    let dir = tab_history_dir_in(&base, session, 1);
    fs::create_dir_all(&dir).unwrap();
    write_chunk(&dir.join("1.fthy"), &master, session, 1, 1, &[b"secret"]);
    assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());
    assert!(!verifier_path_in(&base, session).exists());
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    assert!(verifier_path_in(&base, session).exists());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn append_only_ctr_chunk_roundtrip_and_wrong_key_rejection() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-stream-chunk-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let master = MasterKey::from_bytes([0x42; 32]);
    let wrong = MasterKey::from_bytes([0x43; 32]);
    let path = base.join("1.fthy");
    write_chunk(&path, &master, "work", 1, 1, &[b"hello ", b"scrollback ", &[b'x'; 1024]]);
    let plaintext = load_chunk_plaintext(&path, &master, "work", 1, 1).unwrap();
    assert!(plaintext.starts_with(b"hello scrollback "));
    assert_eq!(plaintext.len(), 17 + 1024);
    assert!(load_chunk_plaintext(&path, &wrong, "work", 1, 1).is_err());
    let raw = fs::read(&path).unwrap();
    assert_eq!(raw[0], SCROLLBACK_FILE_VERSION);
    assert_eq!(&raw[1..9], SCROLLBACK_FILE_MAGIC);
    assert!(!raw.windows(8).any(|w| w == b"hello sc"));
    // Swapping in a MAC sidecar from another chunk id must fail authentication.
    write_chunk(&base.join("2.fthy"), &master, "work", 1, 2, &[b"other"]);
    fs::rename(base.join("2.fthy.mac"), base.join("1.fthy.mac")).unwrap();
    assert!(load_chunk_plaintext(&path, &master, "work", 1, 1).is_err());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn restore_limit_loads_newest_chunks_up_to_budget_in_order() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-scrollback-restore-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let master = MasterKey::from_bytes([0x24; 32]);
    let session = "work";
    let tab_id = 1;
    let dir = tab_history_dir_in(&base, session, tab_id);
    fs::create_dir_all(&dir).unwrap();
    write_chunk(&dir.join("1.fthy"), &master, session, tab_id, 1, &[b"aaaaaa"]);
    write_chunk(&dir.join("2.fthy"), &master, session, tab_id, 2, &[b"bbbbbb"]);
    write_chunk(&dir.join("3.fthy"), &master, session, tab_id, 3, &[b"cccccc"]);
    let loaded = load_tab_history_within_limit(&base, session, tab_id, &master, 9);
    assert_eq!(loaded.loaded_chunk_ids, vec![2, 3]);
    assert_eq!(loaded.loaded_bytes, 9);
    assert_eq!(&**loaded.bytes, b"bbbcccccc");
    assert_eq!(loaded.max_chunk_id, 3);

    let loaded = load_tab_history_within_limit(&base, session, tab_id, &master, 12);
    assert_eq!(loaded.loaded_chunk_ids, vec![2, 3]);
    assert_eq!(loaded.loaded_bytes, 12);
    assert_eq!(&**loaded.bytes, b"bbbbbbcccccc");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn prune_preserves_history_around_corrupt_chunks() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-scrollback-prune-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let master = MasterKey::from_bytes([0x24; 32]);
    let session = "work";
    let tab_id = 2;
    let key = derive_tab_key(&master, session, tab_id);
    let mac_key = derive_tab_mac_key(&master, session, tab_id);
    let dir = tab_history_dir_in(&base, session, tab_id);
    fs::create_dir_all(&dir).unwrap();
    write_chunk(&dir.join("1.6.fthy"), &master, session, tab_id, 1, &[b"aaaaaa"]);
    write_chunk(&dir.join("2.6.fthy"), &master, session, tab_id, 2, &[b"bbbbbb"]);
    prune_old_chunks_with_keys(&base, session, tab_id, &key, &mac_key, 6);
    let remaining: Vec<u64> = list_chunks_in(&base, session, tab_id)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(remaining, vec![2]);

    write_chunk(&dir.join("3.6.fthy"), &master, session, tab_id, 3, &[b"cccccc"]);
    fs::write(dir.join("4.fthy"), b"corrupt").unwrap();
    prune_old_chunks_with_keys(&base, session, tab_id, &key, &mac_key, 18);
    assert!(!dir.join("1.6.fthy").exists());
    assert!(dir.join("2.6.fthy").exists());
    assert!(dir.join("3.6.fthy").exists());
    assert!(dir.join("4.fthy").exists());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn chunk_stem_parsing_accepts_only_canonical_finalized_names() {
    assert_eq!(parse_chunk_stem("1"), Some((1, None)));
    assert_eq!(parse_chunk_stem("1.6"), Some((1, Some(6))));
    assert_eq!(parse_chunk_stem("1.0"), Some((1, Some(0))));
    assert_eq!(parse_chunk_stem("0"), None);
    assert_eq!(parse_chunk_stem("01"), None);
    assert_eq!(parse_chunk_stem("1.06"), None);
    assert_eq!(parse_chunk_stem("01.6"), None);
    assert_eq!(parse_chunk_stem("1.6.7"), None);
    assert_eq!(parse_chunk_stem("a.6"), None);
}

#[test]
fn prune_uses_finalized_filename_size_without_decrypting() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-scrollback-prune-name-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let dir = tab_history_dir_in(&base, "work", 2);
    fs::create_dir_all(&dir).unwrap();
    let path1 = dir.join("1.100.fthy");
    let path2 = dir.join("2.60.fthy");
    fs::write(&path1, vec![b'x'; 32]).unwrap();
    fs::write(&path2, vec![b'x'; 32]).unwrap();
    write_chunk_mac(&path1, 0, &[0; 32]).unwrap();
    write_chunk_mac(&path2, 0, &[0; 32]).unwrap();

    prune_old_chunks_with_keys(&base, "work", 2, &[0; 16], &[0; 32], 60);
    let ids: Vec<u64> = list_chunks_in(&base, "work", 2)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(ids, vec![2]);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn exclusive_create_fallback_writes_once_and_rejects_existing() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-verifier-fallback-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let path = base.join("verifier");
    assert!(write_private_create_new_fallback(&path, &base, b"first").unwrap());
    assert!(!write_private_create_new_fallback(&path, &base, b"second").unwrap());
    assert_eq!(fs::read(&path).unwrap(), b"first");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn next_tab_id_and_chunk_ids_ignore_noncanonical_names() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-scrollback-next-id-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    assert_eq!(next_tab_id_in(&base, "work"), Some(1));
    let dir = tab_history_dir_in(&base, "work", 4);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("2.fthy"), b"x").unwrap();
    fs::write(dir.join("02.fthy"), b"x").unwrap();
    fs::write(dir.join("+03.fthy"), b"x").unwrap();
    fs::write(dir.join("0.fthy"), b"x").unwrap();
    fs::write(dir.join("ignore.txt"), b"x").unwrap();
    fs::create_dir_all(session_history_dir_in(&base, "work").join("01")).unwrap();
    assert_eq!(next_tab_id_in(&base, "work"), Some(5));
    assert_eq!(max_chunk_id_in(&base, "work", 4), 2);
    assert_eq!(next_chunk_id_in(&base, "work", 4), Some(3));
    assert_eq!(list_session_tab_ids_in(&base, "work"), vec![4]);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn session_lock_stays_held_across_release_and_adopt_for_exec() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-session-lock-exec-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let lock = acquire_session_lock(&base, "work").unwrap();
    let mut slot = Some(lock);
    let fd = release_session_lock_for_exec(&mut slot).unwrap().expect("lock fd");
    assert!(slot.is_none());
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(flags >= 0);
    assert_eq!(flags & libc::FD_CLOEXEC, 0, "exec handoff must clear CLOEXEC");

    let err = acquire_session_lock(&base, "work").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

    let adopted = unsafe { adopt_inherited_session_lock(fd) }.unwrap();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(flags >= 0);
    assert_ne!(flags & libc::FD_CLOEXEC, 0, "adopted lock must restore CLOEXEC");
    let err = acquire_session_lock(&base, "work").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

    drop(adopted);
    let reacquired = acquire_session_lock(&base, "work").unwrap();
    drop(reacquired);
    let _ = fs::remove_dir_all(&base);
}
