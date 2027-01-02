use std::io::{self, Write};

use hmac::Mac;

use super::crypto::{CHUNK_HEADER_LEN, init_chunk_mac};
use super::paths::{SESSION_LOCK_FILE, parse_chunk_stem, verifier_path_in};
use super::verifier::verifier_format_valid;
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
        create_staged_chunk_writer(&key, &mac_key, session, tab_id, chunk_id).unwrap();
    let mut encoder = zstd::stream::write::Encoder::new(writer, 3).unwrap();
    for part in parts {
        encoder.write_all(part).unwrap();
        encoder.flush().unwrap();
        encoder.get_mut().sync_to_disk(path).unwrap();
    }
    let mut writer = encoder.finish().unwrap();
    writer.sync_to_disk(path).unwrap();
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
fn malformed_verifier_is_replaced() {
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
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    assert!(verifier_format_valid(&fs::read(&verifier).unwrap()));
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());

    // Oversized verifier is treated the same way.
    let oversized = vec![0u8; 100];
    fs::write(&verifier, &oversized).unwrap();
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    assert!(verifier_format_valid(&fs::read(&verifier).unwrap()));
    assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());
    let _ = fs::remove_dir_all(&base);

    // A malformed verifier is replaced even when there is no history yet.
    let base = std::env::temp_dir().join(format!(
        "fooltty-verifier-corrupt-empty-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(session_history_dir_in(&base, session)).unwrap();
    let verifier = verifier_path_in(&base, session);
    fs::write(&verifier, vec![0u8; 100]).unwrap();
    assert!(!session_requires_new_password_confirmation(&base, session));
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    assert!(verifier_format_valid(&fs::read(&verifier).unwrap()));
    assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn missing_verifier_is_created_and_password_checked_afterwards() {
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
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    assert!(verifier_path_in(&base, session).exists());
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());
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
fn unsupported_chunk_version_is_rejected() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-unsupported-chunk-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let path = base.join("1.fthy");
    let mut raw = vec![SCROLLBACK_FILE_VERSION.wrapping_sub(1)];
    raw.extend_from_slice(SCROLLBACK_FILE_MAGIC);
    fs::write(&path, raw).unwrap();
    let err = load_chunk_plaintext(&path, &MasterKey::from_bytes([0x24; 32]), "work", 1, 1)
        .expect_err("unsupported chunk version must be rejected");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("unsupported scrollback file version"));
    let _ = fs::remove_dir_all(&base);
}

fn write_unsupported_chunk(path: &Path) {
    let mut raw = vec![0u8; CHUNK_HEADER_LEN];
    raw[0] = SCROLLBACK_FILE_VERSION.wrapping_sub(1);
    raw[1..1 + SCROLLBACK_FILE_MAGIC.len()].copy_from_slice(SCROLLBACK_FILE_MAGIC);
    fs::write(path, raw).unwrap();
}

fn write_chunk_with_valid_mac_bad_payload(
    path: &Path,
    master: &MasterKey,
    session: &str,
    tab_id: u64,
    chunk_id: u64,
) {
    let mac_key = derive_tab_mac_key(master, session, tab_id);
    let mut header = vec![0u8; CHUNK_HEADER_LEN];
    header[0] = SCROLLBACK_FILE_VERSION;
    header[1..1 + SCROLLBACK_FILE_MAGIC.len()].copy_from_slice(SCROLLBACK_FILE_MAGIC);
    header[1 + SCROLLBACK_FILE_MAGIC.len()..].fill(0x42);
    let ciphertext = vec![0xAAu8; 32];
    let mut raw = header.clone();
    raw.extend_from_slice(&ciphertext);
    fs::write(path, raw).unwrap();
    let mut mac = init_chunk_mac(&mac_key, session, tab_id, chunk_id, &header).unwrap();
    mac.update(&ciphertext);
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&mac.finalize().into_bytes());
    write_chunk_mac(path, ciphertext.len() as u64, &tag).unwrap();
}

#[test]
fn unreadable_history_does_not_block_unlock() {
    let master = MasterKey::from_bytes([0x24; 32]);
    let wrong = MasterKey::from_bytes([0x25; 32]);
    let session = "work";

    // Missing verifier means pristine: stale tab history/logs are cleared and the verifier is
    // created from the entered password.
    let base = std::env::temp_dir().join(format!(
        "fooltty-missing-verifier-pristine-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let dir = tab_history_dir_in(&base, session, 1);
    fs::create_dir_all(&dir).unwrap();
    write_unsupported_chunk(&dir.join("1.fthy"));
    let session_dir = session_history_dir_in(&base, session);
    fs::write(session_dir.join(SESSION_LOCK_FILE), b"").unwrap();
    fs::write(session_dir.join("stale.log"), b"stale").unwrap();
    assert!(session_requires_new_password_confirmation(&base, session));
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    assert!(verifier_path_in(&base, session).exists());
    assert!(session_dir.join(SESSION_LOCK_FILE).exists());
    assert!(!dir.exists());
    assert!(!session_dir.join("stale.log").exists());
    assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());
    let _ = fs::remove_dir_all(&base);

    // Malformed verifier + unsupported chunk: unlock repairs the verifier and skips history.
    let base = std::env::temp_dir().join(format!(
        "fooltty-unreadable-malformed-verifier-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let dir = tab_history_dir_in(&base, session, 1);
    fs::create_dir_all(&dir).unwrap();
    write_unsupported_chunk(&dir.join("1.fthy"));
    fs::write(verifier_path_in(&base, session), b"garbage").unwrap();
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    assert!(verifier_format_valid(&fs::read(verifier_path_in(&base, session)).unwrap()));
    let loaded = load_tab_history_within_limit(&base, session, 1, &master, 64);
    assert!(loaded.bytes.is_empty());
    assert_eq!(loaded.failed_chunk_ids, vec![1]);
    let _ = fs::remove_dir_all(&base);

    // A chunk whose MAC sidecar is missing is skipped during history load.
    let base = std::env::temp_dir().join(format!(
        "fooltty-unreadable-partial-chunk-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    let dir = tab_history_dir_in(&base, session, 1);
    fs::create_dir_all(&dir).unwrap();
    write_chunk(&dir.join("1.fthy"), &master, session, 1, 1, &[b"secret"]);
    fs::remove_file(dir.join("1.fthy.mac")).unwrap();
    let loaded = load_tab_history_within_limit(&base, session, 1, &master, 64);
    assert!(loaded.bytes.is_empty());
    assert_eq!(loaded.failed_chunk_ids, vec![1]);
    let _ = fs::remove_dir_all(&base);

    // A malformed compressed payload is skipped during history load.
    let base = std::env::temp_dir().join(format!(
        "fooltty-valid-mac-bad-zstd-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    let dir = tab_history_dir_in(&base, session, 1);
    fs::create_dir_all(&dir).unwrap();
    write_chunk_with_valid_mac_bad_payload(&dir.join("1.fthy"), &master, session, 1, 1);
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    assert!(ensure_or_verify_session_verifier(&base, session, &wrong).is_err());
    let loaded = load_tab_history_within_limit(&base, session, 1, &master, 64);
    assert!(loaded.bytes.is_empty());
    assert_eq!(loaded.failed_chunk_ids, vec![1]);
    let _ = fs::remove_dir_all(&base);

    // Mixed valid + unreadable chunks: correct key loads the readable chunk and reports the
    // unreadable one as failed.
    let base = std::env::temp_dir().join(format!(
        "fooltty-mixed-chunks-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    assert!(ensure_or_verify_session_verifier(&base, session, &master).is_ok());
    let dir = tab_history_dir_in(&base, session, 1);
    fs::create_dir_all(&dir).unwrap();
    write_chunk(&dir.join("1.fthy"), &master, session, 1, 1, &[b"good"]);
    write_unsupported_chunk(&dir.join("2.fthy"));
    let loaded = load_tab_history_within_limit(&base, session, 1, &master, 64);
    assert_eq!(loaded.loaded_chunk_ids, vec![1]);
    assert_eq!(loaded.failed_chunk_ids, vec![2]);
    assert_eq!(&**loaded.bytes, b"good");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn finalized_chunks_reject_partial_zstd_streams() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-partial-zstd-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let master = MasterKey::from_bytes([0x24; 32]);
    let session = "work";
    let dir = tab_history_dir_in(&base, session, 1);
    fs::create_dir_all(&dir).unwrap();

    let write_partial = |path: &Path, chunk_id: u64| {
        let key = derive_tab_key(&master, session, 1);
        let mac_key = derive_tab_mac_key(&master, session, 1);
        let writer = create_staged_chunk_writer(&key, &mac_key, session, 1, chunk_id).unwrap();
        let mut encoder = zstd::stream::write::Encoder::new(writer, 3).unwrap();
        encoder.write_all(b"partial data").unwrap();
        encoder.flush().unwrap();
        encoder.get_mut().sync_to_disk(path).unwrap();
        drop(encoder);
    };

    let finalized = dir.join("1.6.fthy");
    write_partial(&finalized, 1);
    let err = load_chunk_plaintext(&finalized, &master, session, 1, 1)
        .expect_err("finalized chunk with incomplete zstd stream must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    let active = dir.join("2.fthy");
    write_partial(&active, 2);
    let plain = load_chunk_plaintext(&active, &master, session, 1, 2)
        .expect("active chunk may end at a flush boundary");
    assert_eq!(&**plain, b"partial data");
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
    let dir = tab_history_dir_in(&base, session, tab_id);
    fs::create_dir_all(&dir).unwrap();
    write_chunk(&dir.join("1.6.fthy"), &master, session, tab_id, 1, &[b"aaaaaa"]);
    write_chunk(&dir.join("2.6.fthy"), &master, session, tab_id, 2, &[b"bbbbbb"]);
    prune_old_chunks(&base, session, tab_id, 6);
    let remaining: Vec<u64> = list_chunks_in(&base, session, tab_id)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(remaining, vec![2]);

    write_chunk(&dir.join("3.6.fthy"), &master, session, tab_id, 3, &[b"cccccc"]);
    fs::write(dir.join("4.fthy"), b"corrupt").unwrap();
    prune_old_chunks(&base, session, tab_id, 18);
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

    prune_old_chunks(&base, "work", 2, 60);
    let ids: Vec<u64> = list_chunks_in(&base, "work", 2)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(ids, vec![2]);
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
    let fd = release_session_lock_for_exec(&mut slot).expect("lock fd");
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

#[test]
fn session_tab_order_roundtrips_reconciles_and_handles_corrupt_files() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-tab-order-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let session = "order-sess";

    // Create on-disk tab dirs 1, 2, 3, 4
    for id in [1u64, 2, 3, 4] {
        ensure_tab_history_dir(&tab_history_dir_in(&base, session, id)).unwrap();
    }

    // Without a saved order file, falls back to ascending numeric order with active=None.
    assert_eq!(
        list_ordered_session_tab_ids_in(&base, session),
        SessionTabOrder { tab_ids: vec![1, 2, 3, 4], active_tab_id: None }
    );

    // Save custom order [3, 1, 99 (non-existent), 3 (dup)] with active=1:
    // reconciliation drops missing 99, deduplicates 3, preserves [3, 1], and appends [2, 4].
    save_session_tab_order_in(
        &base,
        session,
        &SessionTabOrder { tab_ids: vec![3, 1, 99, 3], active_tab_id: Some(1) },
    )
    .unwrap();
    assert_eq!(
        list_ordered_session_tab_ids_in(&base, session),
        SessionTabOrder { tab_ids: vec![3, 1, 2, 4], active_tab_id: Some(1) }
    );

    // Active tab pointing to a removed/missing tab falls back to None.
    save_session_tab_order_in(
        &base,
        session,
        &SessionTabOrder { tab_ids: vec![4, 2, 99], active_tab_id: Some(99) },
    )
    .unwrap();
    assert_eq!(
        list_ordered_session_tab_ids_in(&base, session),
        SessionTabOrder { tab_ids: vec![4, 2, 1, 3], active_tab_id: None }
    );

    // Corrupt tab_order falls back cleanly to ascending disk order.
    let order_path = paths::tab_order_path_in(&base, session);
    assert_eq!(order_path.file_name().and_then(|n| n.to_str()), Some("tab_order"));
    fs::write(&order_path, b"corrupt-header\n3\n1\n").unwrap();
    assert_eq!(
        list_ordered_session_tab_ids_in(&base, session),
        SessionTabOrder { tab_ids: vec![1, 2, 3, 4], active_tab_id: None }
    );

    // Saving an empty tab order removes the tab_order file.
    save_session_tab_order_in(&base, session, &SessionTabOrder::default()).unwrap();
    assert!(!order_path.exists());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn session_window_layout_roundtrips_clamps_and_rejects_corrupt_files() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-window-layout-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);

    assert_eq!(load_session_window_layout_in(&base, "work"), None);

    // Invalid floating-point window inputs return None; valid values round and clamp cleanly.
    assert_eq!(SessionWindowLayout::from_logical(f32::NAN, 800.0, 216.0, 0.75), None);
    assert_eq!(SessionWindowLayout::from_logical(1000.0, f32::INFINITY, 216.0, 0.75), None);
    assert_eq!(SessionWindowLayout::from_logical(0.0, 800.0, 216.0, 0.75), None);
    assert_eq!(SessionWindowLayout::from_logical(-10.0, 800.0, 216.0, 0.75), None);
    assert_eq!(
        SessionWindowLayout::from_logical(1439.6, 900.2, 279.6, 0.625),
        Some(SessionWindowLayout {
            width: 1440,
            height: 900,
            sidebar_width: Some(280),
            split_ratio_bps: Some(6250),
        })
    );
    assert_eq!(
        SessionWindowLayout::from_logical(100.0, 50_000.0, 999.0, 0.99),
        Some(SessionWindowLayout {
            width: 320,
            height: 16_384,
            sidebar_width: Some(420),
            split_ratio_bps: Some(8800),
        })
    );
    assert_eq!(
        SessionWindowLayout::from_logical(1000.0, 700.0, 20.0, 0.05),
        Some(SessionWindowLayout {
            width: 1000,
            height: 700,
            sidebar_width: Some(120),
            split_ratio_bps: Some(2000),
        })
    );

    // Per-session isolation and atomic roundtrip.
    save_session_window_layout_in(
        &base,
        "work",
        SessionWindowLayout {
            width: 1440,
            height: 900,
            sidebar_width: Some(280),
            split_ratio_bps: Some(6250),
        },
    )
    .unwrap();
    save_session_window_layout_in(
        &base,
        "personal",
        SessionWindowLayout {
            width: 960,
            height: 640,
            sidebar_width: Some(160),
            split_ratio_bps: Some(4500),
        },
    )
    .unwrap();
    assert_eq!(
        load_session_window_layout_in(&base, "work"),
        Some(SessionWindowLayout {
            width: 1440,
            height: 900,
            sidebar_width: Some(280),
            split_ratio_bps: Some(6250),
        })
    );
    assert_eq!(
        load_session_window_layout_in(&base, "personal"),
        Some(SessionWindowLayout {
            width: 960,
            height: 640,
            sidebar_width: Some(160),
            split_ratio_bps: Some(4500),
        })
    );

    let wl_path = paths::window_layout_path_in(&base, "work");
    assert_eq!(
        wl_path.file_name().and_then(|n| n.to_str()),
        Some("window_layout")
    );

    // Missing or out-of-range optional fields still keep valid window size and default them.
    fs::write(
        &wl_path,
        b"v1\nwidth=1440\nheight=900\nsidebar_width=9999\nsplit_ratio=0.95\n",
    )
    .unwrap();
    assert_eq!(
        load_session_window_layout_in(&base, "work"),
        Some(SessionWindowLayout {
            width: 1440,
            height: 900,
            sidebar_width: None,
            split_ratio_bps: None,
        })
    );

    // Older files without split_ratio still load cleanly.
    fs::write(&wl_path, b"v1\nwidth=1440\nheight=900\nsidebar_width=240\n").unwrap();
    assert_eq!(
        load_session_window_layout_in(&base, "work"),
        Some(SessionWindowLayout {
            width: 1440,
            height: 900,
            sidebar_width: Some(240),
            split_ratio_bps: None,
        })
    );

    // Corrupt header, missing dimension, or out-of-bounds window size fall back cleanly to None.
    fs::write(&wl_path, b"v99\nwidth=1440\nheight=900\n").unwrap();
    assert_eq!(load_session_window_layout_in(&base, "work"), None);

    fs::write(&wl_path, b"v1\nwidth=1440\n").unwrap();
    assert_eq!(load_session_window_layout_in(&base, "work"), None);

    fs::write(&wl_path, b"v1\nwidth=50\nheight=900\n").unwrap();
    assert_eq!(load_session_window_layout_in(&base, "work"), None);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn tab_cwd_is_encrypted_authenticated_and_isolated_per_tab() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-tab-cwd-crypto-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let session = "cwd-sess";
    let master = MasterKey::from_bytes([0x42; 32]);
    let wrong_master = MasterKey::from_bytes([0x99; 32]);
    let secret_dir = std::path::PathBuf::from("/tmp/super-secret-project/acquisition-2026");

    save_tab_cwd_in(&base, session, 1, &master, &secret_dir).unwrap();
    let cwd_path = paths::tab_cwd_path_in(&base, session, 1);
    assert_eq!(cwd_path.file_name().and_then(|n| n.to_str()), Some("cwd"));
    assert!(cwd_path.exists());

    // Plaintext path must never appear on disk.
    let raw = fs::read(&cwd_path).unwrap();
    assert!(!raw.windows(12).any(|w| w == b"super-secret"));
    assert!(!raw.windows(11).any(|w| w == b"acquisition"));

    // Roundtrip succeeds with right key & tab/session.
    assert_eq!(load_tab_cwd_in(&base, session, 1, &master), Some(secret_dir.clone()));

    // Wrong master key, wrong tab id, and wrong session fail closed to None.
    assert_eq!(load_tab_cwd_in(&base, session, 1, &wrong_master), None);
    assert_eq!(load_tab_cwd_in(&base, session, 2, &master), None);
    assert_eq!(load_tab_cwd_in(&base, "other-sess", 1, &master), None);

    // Tampering with ciphertext fails HMAC verification.
    let mut tampered = raw.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0xff;
    fs::write(&cwd_path, &tampered).unwrap();
    assert_eq!(load_tab_cwd_in(&base, session, 1, &master), None);

    // Non-existent file returns None cleanly.
    assert_eq!(load_tab_cwd_in(&base, session, 99, &master), None);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn tab_cmdhist_is_append_only_encrypted_authenticated_and_crash_safe() {
    use std::os::unix::fs::MetadataExt;

    let base = std::env::temp_dir().join(format!(
        "fooltty-tab-cmdhist-crypto-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let session = "cmdhist-sess";
    let master = MasterKey::from_bytes([0x42; 32]);
    let wrong_master = MasterKey::from_bytes([0x99; 32]);

    let path = tab_cmdhist_path_in(&base, session, 1);
    assert_eq!(path.file_name().and_then(|n| n.to_str()), Some("history"));
    assert!(load_tab_cmdhist_in(&base, session, 1, &master).unwrap().is_none());

    // Append frame 0, then append frame 1 in place (must preserve inode, no rewrite).
    let mut appender = TabCmdHistAppender::new(&base, session, 1, &master, 0, 0);
    appender
        .append_commands(&[
            b"export SECRET_TOKEN=hunter2".as_slice(),
            b"echo super-secret-command".as_slice(),
        ])
        .unwrap();
    let ino0 = fs::metadata(&path).unwrap().ino();
    let len0 = fs::metadata(&path).unwrap().len();

    appender
        .append_commands(&[b"echo appended-in-place".as_slice()])
        .unwrap();
    let ino1 = fs::metadata(&path).unwrap().ino();
    let len1 = fs::metadata(&path).unwrap().len();
    assert_eq!(ino0, ino1, "incremental frame append must not rewrite/replace the file");
    assert!(len1 > len0);

    // Plaintext command content must never appear on disk.
    let raw = fs::read(&path).unwrap();
    assert!(!raw.windows(12).any(|w| w == b"super-secret"));
    assert!(!raw.windows(7).any(|w| w == b"hunter2"));
    assert!(!raw.windows(17).any(|w| w == b"appended-in-place"));

    // Roundtrip loads both frames in chronological order.
    let loaded = load_tab_cmdhist_in(&base, session, 1, &master)
        .unwrap()
        .expect("encrypted command history exists");
    assert_eq!(loaded.next_frame_seq, 2);
    assert_eq!(loaded.valid_file_len, len1);
    let cmds: Vec<&[u8]> = loaded.commands.iter().map(|c| c.as_slice()).collect();
    assert_eq!(
        cmds,
        vec![
            b"export SECRET_TOKEN=hunter2".as_slice(),
            b"echo super-secret-command".as_slice(),
            b"echo appended-in-place".as_slice(),
        ]
    );

    // Wrong master key fails authentication.
    assert!(load_tab_cmdhist_in(&base, session, 1, &wrong_master).is_err());

    // Cross-tab and cross-session copies fail domain-separated key & MAC check.
    let tab2_path = tab_cmdhist_path_in(&base, session, 2);
    ensure_tab_history_dir(tab2_path.parent().unwrap()).unwrap();
    fs::copy(&path, &tab2_path).unwrap();
    assert!(load_tab_cmdhist_in(&base, session, 2, &master).is_err());

    let other_sess_path = tab_cmdhist_path_in(&base, "other-sess", 1);
    ensure_tab_history_dir(other_sess_path.parent().unwrap()).unwrap();
    fs::copy(&path, &other_sess_path).unwrap();
    assert!(load_tab_cmdhist_in(&base, "other-sess", 1, &master).is_err());

    // Simulated power-loss torn trailing frame after frame 1: verified prefix recovers cleanly
    // and the next append truncates the torn tail and writes frame 2.
    let mut torn = raw.clone();
    torn.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03]);
    fs::write(&path, &torn).unwrap();
    let recovered = load_tab_cmdhist_in(&base, session, 1, &master)
        .unwrap()
        .expect("verified frames before torn tail must recover");
    assert_eq!(recovered.next_frame_seq, 2);
    assert_eq!(recovered.valid_file_len, len1);
    assert_eq!(recovered.commands.len(), 3);

    let mut resumed = TabCmdHistAppender::new(
        &base,
        session,
        1,
        &master,
        recovered.next_frame_seq,
        recovered.valid_file_len,
    );
    resumed
        .append_commands(&[b"echo after-crash-recovery".as_slice()])
        .unwrap();
    let after = load_tab_cmdhist_in(&base, session, 1, &master).unwrap().unwrap();
    assert_eq!(after.next_frame_seq, 3);
    assert_eq!(after.commands.len(), 4);
    assert_eq!(&**after.commands[3], b"echo after-crash-recovery");

    // Tampering with frame 0 fails closed (cannot recover when frame 0 is invalid).
    let mut bad_frame0 = raw.clone();
    bad_frame0[20] ^= 0xff;
    fs::write(&path, &bad_frame0).unwrap();
    assert!(load_tab_cmdhist_in(&base, session, 1, &master).is_err());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn tab_cmdhist_compaction_uses_delta_growth_not_large_base_size() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-tab-cmdhist-compact-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let session = "compact-sess";
    let master = MasterKey::from_bytes([0x55; 32]);

    // Simulate a large (>4 MiB) already-compacted base frame (`next_frame_seq = 1`) resumed on
    // disk, and verify small delta appends do NOT trigger compaction on every sync.
    let large_base_len = 5 * 1024 * 1024u64;
    let hist_path = tab_cmdhist_path_in(&base, session, 1);
    ensure_tab_history_dir(hist_path.parent().unwrap()).unwrap();
    fs::File::create(&hist_path).unwrap().set_len(large_base_len).unwrap();
    let mut appender = TabCmdHistAppender::new(&base, session, 1, &master, 1, large_base_len);
    assert!(!appender.should_compact());
    appender.append_commands(&[b"echo after-large-base".as_slice()]).unwrap();
    assert!(
        !appender.should_compact(),
        "small delta on top of >4 MiB base must not trigger compaction thrashing"
    );

    // Even after many small appends (under 2 MiB growth and < 1024 frames), compaction stays off.
    appender.rewrite_compacted(&[b"echo seed".as_slice()]).unwrap();
    assert!(!appender.should_compact());
    for i in 0..10u32 {
        let cmd = format!("echo cmd-{i}");
        appender.append_commands(&[cmd.as_bytes()]).unwrap();
    }
    assert!(!appender.should_compact());

    // Crossing the frame threshold triggers compaction once and resets cleanly after rewrite.
    for i in 10..1024u32 {
        let cmd = format!("echo cmd-{i}");
        appender.append_commands(&[cmd.as_bytes()]).unwrap();
    }
    assert!(appender.should_compact());
    appender.rewrite_compacted(&[b"echo compacted".as_slice()]).unwrap();
    assert!(!appender.should_compact());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn session_segment_decode_and_path_inference_roundtrip() {
    for name in ["work", "dev-1_2", "my work/team:42", "zażółć gęślą"] {
        let enc = encode_session_segment(name);
        assert_eq!(decode_session_segment(&enc).as_deref(), Some(name));
    }
    assert_eq!(decode_session_segment(""), None);
    assert_eq!(decode_session_segment("%"), None);
    assert_eq!(decode_session_segment("bad%2"), None);
    assert_eq!(decode_session_segment("bad%ZZ"), None);

    let base = std::env::temp_dir().join(format!(
        "fooltty-path-infer-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let tab_dir = tab_history_dir_in(&base, "my work/1", 7);
    ensure_tab_history_dir(&tab_dir).unwrap();
    let chunk_path = tab_history_finalized_chunk_path_in(&base, "my work/1", 7, 3, 512);
    let hist_path = tab_cmdhist_path_in(&base, "my work/1", 7);
    fs::write(&chunk_path, b"x").unwrap();
    fs::write(&hist_path, b"x").unwrap();

    assert_eq!(parse_chunk_id_from_path(&chunk_path), Some(3));
    assert_eq!(parse_chunk_id_from_path(&hist_path), None);
    assert_eq!(
        infer_session_and_tab_from_path(&chunk_path),
        (Some("my work/1".into()), Some(7))
    );
    assert_eq!(
        infer_session_and_tab_from_path(&hist_path),
        (Some("my work/1".into()), Some(7))
    );
    assert_eq!(
        infer_session_and_tab_from_path(&tab_dir),
        (Some("my work/1".into()), Some(7))
    );

    let outside = base.join("standalone.fthy");
    fs::write(&outside, b"x").unwrap();
    assert_eq!(infer_session_and_tab_from_path(&outside), (None, None));

    let master = MasterKey::from_bytes([0x11; 32]);
    let missing = base.join("does-not-exist");
    assert_eq!(
        load_cmdhist_file(&missing, &master, "work", 1).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );

    let _ = fs::remove_dir_all(&base);
}


