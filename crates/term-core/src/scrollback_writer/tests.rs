use super::*;
use std::fs;
use std::path::Path;

use crate::scrollback_store::{
    list_ordered_session_tab_ids_in, load_chunk_plaintext, load_session_window_layout_in,
    load_tab_cmdhist_in, load_tab_cwd_in, tab_cmdhist_path_in, tab_history_dir_in,
};
use crate::shell_history::SupportedShell;

const TEST_MASTER: [u8; 32] = [0x42; 32];

fn test_tab(state_home: &Path, session: &str, tab_id: u64) -> TabWriter {
    let master = MasterKey::from_bytes(TEST_MASTER);
    let key = derive_tab_key(&master, session, tab_id);
    let mac_key = crate::scrollback_store::derive_tab_mac_key(
        &master, session, tab_id,
    );
    TabWriter {
        state_home: state_home.to_path_buf(),
        session: session.to_string(),
        tab_id,
        key,
        mac_key,
        chunk_id: 1,
        chunk_uncompressed: 0,
        encoder: None,
        encoder_dirty: false,
        staged_finalized: Vec::new(),
        pending_prefix: Zeroizing::new(Vec::new()),
        batch_buf: Zeroizing::new(Vec::new()),
        batch_due: None,
        disk_sync_due: None,
        retry_buf: Zeroizing::new(Vec::new()),
        next_retry: None,
        retry_backoff: INITIAL_RETRY_BACKOFF,
        shell_history: None,
    }
}

#[test]
fn choose_write_len_prefers_newline_boundaries() {
    let data = b"aaaa\nbbbbbbbbbb";
    assert_eq!(choose_write_len(data, 8), 5);
    assert_eq!(choose_write_len(b"aaaaaaaaaaaaaaaaaaaa", 8), 8);
    assert_eq!(choose_write_len(b"short", 100), 5);
}

#[test]
fn keep_tail_is_bounded_and_inserts_reset_gap() {
    let huge = vec![7u8; MAX_PENDING_BYTES + 10];
    let kept = keep_tail(&huge);
    assert_eq!(kept.len(), MAX_PENDING_BYTES);
    assert!(kept.starts_with(GAP_RESET));
    assert!(kept[GAP_RESET.len()..].iter().all(|&b| b == 7));
}

#[test]
fn append_bounded_trims_with_gap() {
    let slot: ErrorSlot = Arc::new(Mutex::new(None));
    let mut buf = Zeroizing::new(vec![b'a'; MAX_PENDING_BYTES - 4]);
    append_bounded(&mut buf, b"bbbbbbbb", &slot);
    assert_eq!(buf.len(), MAX_PENDING_BYTES);
    assert!(buf.starts_with(GAP_RESET));
    assert!(buf.ends_with(b"bbbbbbbb"));
    assert!(slot.lock().unwrap().is_some());
}

#[test]
fn queue_or_write_batches_until_forced_flush() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-writer-batch-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let slot: ErrorSlot = Arc::new(Mutex::new(None));
    let mut tab = test_tab(&base, "work", 1);
    queue_or_write(&mut tab, Zeroizing::new(b"first ".to_vec()), &slot);
    queue_or_write(&mut tab, Zeroizing::new(b"second".to_vec()), &slot);
    assert_eq!(&**tab.batch_buf, b"first second");
    assert!(tab.encoder.is_none());
    let mut tabs = HashMap::new();
    tabs.insert(("work".to_string(), 1), tab);
    assert!(flush_due(&mut tabs, true, &slot));
    let tab = tabs.get(&("work".to_string(), 1)).unwrap();
    assert!(tab.batch_buf.is_empty());
    let path = tab_history_chunk_path_in(&base, "work", 1, 1);
    let plain =
        load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, 1)
            .unwrap();
    assert_eq!(&**plain, b"first second");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn finished_chunk_is_finalized_with_uncompressed_size_in_filename() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-writer-finalize-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let slot: ErrorSlot = Arc::new(Mutex::new(None));
    let mut tab = test_tab(&base, "work", 1);
    queue_or_write(&mut tab, Zeroizing::new(b"first second".to_vec()), &slot);
    let mut tabs = HashMap::new();
    tabs.insert(("work".to_string(), 1), tab);
    assert!(flush_due(&mut tabs, true, &slot));
    let mut tab = tabs.remove(&("work".to_string(), 1)).unwrap();
    assert!(sync_tab_to_disk(&mut tab, true, &slot));

    let active = tab_history_chunk_path_in(&base, "work", 1, 1);
    assert!(!active.exists());
    let finalized = tab_history_finalized_chunk_path_in(&base, "work", 1, 1, 12);
    assert!(finalized.exists());
    let plain =
        load_chunk_plaintext(&finalized, &MasterKey::from_bytes(TEST_MASTER), "work", 1, 1)
            .unwrap();
    assert_eq!(&**plain, b"first second");
    let listed = crate::scrollback_store::list_chunks_in(&base, "work", 1);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].1, finalized);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn queue_or_write_stages_in_memory_at_batch_deadline_without_disk_writes() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-writer-deadline-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let slot: ErrorSlot = Arc::new(Mutex::new(None));
    let mut tab = test_tab(&base, "work", 1);
    queue_or_write(&mut tab, Zeroizing::new(b"early".to_vec()), &slot);
    assert!(!tab.batch_buf.is_empty());
    tab.batch_due = Some(Instant::now() - Duration::from_secs(1));
    queue_or_write(&mut tab, Zeroizing::new(b"late".to_vec()), &slot);
    assert!(tab.batch_buf.is_empty());
    assert!(tab.encoder.is_some());
    assert!(tab.disk_sync_due.is_some());

    // Staging compresses and encrypts in RAM without creating any files on state_home yet.
    let path = tab_history_chunk_path_in(&base, "work", 1, 1);
    assert!(!path.exists());
    assert!(!tab_history_dir_in(&base, "work", 1).exists());

    // Once the coarse disk checkpoint timer expires, flush_due writes the chunk to disk.
    tab.disk_sync_due = Some(Instant::now() - Duration::from_secs(1));
    let mut tabs = HashMap::new();
    tabs.insert(("work".to_string(), 1), tab);
    assert!(flush_due(&mut tabs, false, &slot));
    let plain =
        load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, 1)
            .unwrap();
    assert_eq!(&**plain, b"earlylate");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn flush_due_stages_expired_batch_and_syncs_when_checkpoint_due() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-writer-timer-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let slot: ErrorSlot = Arc::new(Mutex::new(None));
    let mut tab = test_tab(&base, "work", 1);
    queue_or_write(&mut tab, Zeroizing::new(b"timer data".to_vec()), &slot);
    assert!(!tab.batch_buf.is_empty());
    tab.batch_due = Some(Instant::now() - Duration::from_secs(1));
    let mut tabs = HashMap::new();
    tabs.insert(("work".to_string(), 1), tab);

    // First pass stages the expired batch in memory without touching disk.
    assert!(flush_due(&mut tabs, false, &slot));
    let path = tab_history_chunk_path_in(&base, "work", 1, 1);
    assert!(!path.exists());
    {
        let tab = tabs.get_mut(&("work".to_string(), 1)).unwrap();
        assert!(tab.batch_buf.is_empty());
        assert!(has_unsynced_scrollback(tab));
        tab.disk_sync_due = Some(Instant::now() - Duration::from_secs(1));
    }

    // Second pass checkpoints the staged ciphertext to disk once disk_sync_due elapses.
    assert!(flush_due(&mut tabs, false, &slot));
    let tab = tabs.get(&("work".to_string(), 1)).unwrap();
    assert!(!has_unsynced_scrollback(tab));
    let plain =
        load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, 1)
            .unwrap();
    assert_eq!(&**plain, b"timer data");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn queue_or_write_stages_at_batch_threshold_and_flushes_on_sync() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-writer-threshold-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let slot: ErrorSlot = Arc::new(Mutex::new(None));
    let mut tab = test_tab(&base, "work", 1);
    let payload = vec![b'z'; BATCH_COMMIT_BYTES];
    queue_or_write(&mut tab, Zeroizing::new(payload.clone()), &slot);
    assert!(tab.batch_buf.is_empty());
    assert!(tab.encoder.is_some());
    let path = tab_history_chunk_path_in(&base, "work", 1, 1);
    assert!(!path.exists(), "batch threshold stages in RAM before disk checkpoint");

    assert!(sync_tab_to_disk(&mut tab, false, &slot));
    let plain =
        load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, 1)
            .unwrap();
    assert_eq!(&**plain, payload.as_slice());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn multi_chunk_burst_prunes_superseded_chunks_in_memory_without_disk_writes() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-writer-inmem-prune-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let slot: ErrorSlot = Arc::new(Mutex::new(None));
    let mut tab = test_tab(&base, "work", 1);

    // Stream two full 10 MiB chunks plus a trailing tail in memory. Because zstd compresses
    // repetitive lines well, ciphertext stays well below MAX_PENDING_BYTES, and the first
    // 10 MiB chunk is superseded by the second + tail and pruned purely in RAM.
    let chunk1 = vec![b'A'; SCROLLBACK_CHUNK_MAX_BYTES];
    let chunk2 = vec![b'B'; SCROLLBACK_CHUNK_MAX_BYTES];
    stage_stream(&mut tab, &chunk1).unwrap();
    stage_stream(&mut tab, &chunk2).unwrap();
    stage_stream(&mut tab, b"tail-marker").unwrap();

    // Nothing has been written to disk yet!
    assert!(!tab_history_dir_in(&base, "work", 1).exists());
    // Chunk 1 was pruned in memory once chunk 2 filled the 10 MiB restore budget.
    assert_eq!(tab.staged_finalized.len(), 1);
    assert_eq!(tab.staged_finalized[0].chunk_id, 2);

    // Syncing to disk only ever writes chunk 2 (finalized) and chunk 3 (active) — chunk 1
    // never touched the filesystem at all.
    assert!(sync_tab_to_disk(&mut tab, true, &slot));
    let listed = crate::scrollback_store::list_chunks_in(&base, "work", 1);
    let ids: Vec<u64> = listed.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, vec![2, 3]);
    let plain3 = load_chunk_plaintext(
        &listed[1].1,
        &MasterKey::from_bytes(TEST_MASTER),
        "work",
        1,
        3,
    )
    .unwrap();
    assert_eq!(&**plain3, b"tail-marker");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn failed_disk_sync_preserves_staged_data_and_recovers() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-writer-retry-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let blocked = base.join("blocked");
    fs::write(&blocked, b"not a directory").unwrap();
    let slot: ErrorSlot = Arc::new(Mutex::new(None));
    let mut tab = test_tab(&blocked, "work", 1);
    queue_or_write(&mut tab, Zeroizing::new(b"kept data".to_vec()), &slot);
    assert!(!sync_tab_to_disk(&mut tab, false, &slot));
    assert!(tab.batch_buf.is_empty());
    assert!(has_unsynced_scrollback(&tab));
    assert!(tab.next_retry.is_some());
    assert!(slot.lock().unwrap().is_some());

    // New output during disk-sync backoff stages cleanly alongside the unsynced chunk.
    queue_or_write(&mut tab, Zeroizing::new(b" more".to_vec()), &slot);
    assert!(tab.next_retry.is_some());

    tab.state_home = base.clone();
    tab.next_retry = Some(Instant::now() - Duration::from_secs(1));
    tab.batch_due = Some(Instant::now() - Duration::from_secs(1));
    let mut tabs = HashMap::new();
    tabs.insert(("work".to_string(), 1), tab);
    assert!(flush_due(&mut tabs, false, &slot));
    let tab = tabs.get(&("work".to_string(), 1)).unwrap();
    assert!(tab.retry_buf.is_empty());
    assert!(!has_unsynced_scrollback(tab));
    let path = tab_history_chunk_path_in(&base, "work", 1, tab.chunk_id);
    let plain =
        load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, tab.chunk_id)
            .unwrap();
    assert_eq!(&**plain, b"kept data more");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn stage_batch_reuses_batch_buffer_capacity_across_flushes() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-writer-reuse-cap-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let slot: ErrorSlot = Arc::new(Mutex::new(None));
    let mut tab = test_tab(&base, "work", 1);
    tab.batch_buf = Zeroizing::new(Vec::with_capacity(4096));
    let initial_cap = tab.batch_buf.capacity();

    queue_or_write(&mut tab, Zeroizing::new(b"first batch".to_vec()), &slot);
    assert!(stage_batch(&mut tab, &slot));
    assert!(tab.batch_buf.is_empty());
    assert_eq!(tab.batch_buf.capacity(), initial_cap);

    queue_or_write(&mut tab, Zeroizing::new(b"second".to_vec()), &slot);
    assert_eq!(&**tab.batch_buf, b"second");
    assert_eq!(tab.batch_buf.capacity(), initial_cap);

    assert!(sync_tab_to_disk(&mut tab, false, &slot));
    assert!(tab.batch_buf.is_empty());
    let path = tab_history_chunk_path_in(&base, "work", 1, 1);
    let plain =
        load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, 1)
            .unwrap();
    assert_eq!(&**plain, b"first batchsecond");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn pending_meta_coalesces_tab_order_and_cwd_writes_until_due() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-writer-meta-debounce-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let master = MasterKey::from_bytes(TEST_MASTER);
    let slot: ErrorSlot = Arc::new(Mutex::new(None));
    let mut meta = PendingMeta::default();

    crate::scrollback_store::ensure_tab_history_dir(&tab_history_dir_in(&base, "work", 1))
        .unwrap();
    crate::scrollback_store::ensure_tab_history_dir(&tab_history_dir_in(&base, "work", 2))
        .unwrap();

    meta.tab_orders.insert(
        (base.clone(), "work".into()),
        SessionTabOrder { tab_ids: vec![2, 1], active_tab_id: Some(2) },
    );
    meta.window_layouts.insert(
        (base.clone(), "work".into()),
        SessionWindowLayout {
            width: 1320,
            height: 840,
            sidebar_width: Some(260),
            split_ratio_bps: Some(6000),
        },
    );
    meta.tab_cwds.insert(
        (base.clone(), "work".into(), 1),
        (master.clone(), PathBuf::from("/tmp/final-cwd")),
    );
    meta.arm_due();

    // Before debounce deadline elapses, flush_if_due(false) writes nothing.
    assert!(meta.flush_if_due(false, &slot));
    assert_eq!(load_tab_cwd_in(&base, "work", 1, &master), None);
    assert_eq!(load_session_window_layout_in(&base, "work"), None);
    assert_eq!(
        list_ordered_session_tab_ids_in(&base, "work"),
        SessionTabOrder { tab_ids: vec![1, 2], active_tab_id: None }
    );

    // Once due, coalesced metadata commits to disk in one pass.
    meta.due = Some(Instant::now() - Duration::from_secs(1));
    assert!(meta.flush_if_due(false, &slot));
    assert!(meta.is_empty());
    assert_eq!(
        load_tab_cwd_in(&base, "work", 1, &master),
        Some(PathBuf::from("/tmp/final-cwd"))
    );
    assert_eq!(
        load_session_window_layout_in(&base, "work"),
        Some(SessionWindowLayout {
            width: 1320,
            height: 840,
            sidebar_width: Some(260),
            split_ratio_bps: Some(6000),
        })
    );
    assert_eq!(
        list_ordered_session_tab_ids_in(&base, "work"),
        SessionTabOrder { tab_ids: vec![2, 1], active_tab_id: Some(2) }
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn writer_mirrors_live_shell_history_and_respects_live_restart_cleanup_flag() {
    use std::fs::OpenOptions;
    use std::os::unix::fs::MetadataExt;

    let base = std::env::temp_dir().join(format!(
        "fooltty-writer-cmdhist-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let state_home = base.join("state");
    let runtime_dir = base.join("runtime");
    fs::create_dir_all(&runtime_dir).unwrap();
    let master = MasterKey::from_bytes(TEST_MASTER);

    // Case 1: incremental append keeps the same <tab_id>/history inode (no full rewrite),
    // and graceful shutdown unlinks the live histfile.
    let live1 = runtime_dir.join("t1.bash");
    fs::write(&live1, "echo secret-graceful\n").unwrap();
    let mut writer = ScrollbackWriter::new().unwrap();
    let sender = writer.sender();
    sender.register(
        state_home.clone(),
        "work",
        1,
        &master,
        Some(1),
        Zeroizing::new(Vec::new()),
    );
    sender.watch_shell_history(
        "work",
        1,
        &master,
        TabShellHistory {
            shell: SupportedShell::Bash,
            live_path: live1.clone(),
        },
        None,
    );
    assert!(sender.flush_sync());
    let enc1 = tab_cmdhist_path_in(&state_home, "work", 1);
    assert!(enc1.exists());
    assert!(live1.exists(), "flush must keep live histfile intact for running shell");
    let enc1_ino_before = fs::metadata(&enc1).unwrap().ino();
    let enc1_len_before = fs::metadata(&enc1).unwrap().len();

    // Append another command to live1 in place (like bash `history -a`), then shut down.
    {
        let mut f = OpenOptions::new().append(true).open(&live1).unwrap();
        f.write_all(b"echo second-cmd\n").unwrap();
    }
    writer.shutdown();
    assert!(!live1.exists(), "graceful shutdown must unlink live histfile");
    assert_eq!(
        fs::metadata(&enc1).unwrap().ino(),
        enc1_ino_before,
        "appending new commands must append a frame in place without rewriting <tab_id>/history"
    );
    assert!(fs::metadata(&enc1).unwrap().len() > enc1_len_before);
    let loaded1 = load_tab_cmdhist_in(&state_home, "work", 1, &master)
        .unwrap()
        .expect("encrypted history exists");
    assert_eq!(loaded1.next_frame_seq, 2);
    let cmds1: Vec<&[u8]> = loaded1.commands.iter().map(|c| c.as_slice()).collect();
    assert_eq!(
        cmds1,
        vec![b"echo secret-graceful".as_slice(), b"echo second-cmd".as_slice()]
    );

    // Case 2: live restart shutdown persists canonical commands and preserves the live file.
    let live2 = runtime_dir.join("t2.zsh");
    fs::write(&live2, ": 1700000000:0;echo survive-restart\n").unwrap();
    let mut writer2 = ScrollbackWriter::new().unwrap();
    let sender2 = writer2.sender();
    sender2.register(
        state_home.clone(),
        "work",
        2,
        &master,
        Some(1),
        Zeroizing::new(Vec::new()),
    );
    sender2.watch_shell_history(
        "work",
        2,
        &master,
        TabShellHistory {
            shell: SupportedShell::Zsh,
            live_path: live2.clone(),
        },
        None,
    );
    writer2.shutdown_for_live_restart();
    assert!(
        live2.exists(),
        "live restart shutdown must preserve live histfile for running shells"
    );
    let loaded2 = load_tab_cmdhist_in(&state_home, "work", 2, &master)
        .unwrap()
        .expect("encrypted history exists after live restart shutdown");
    assert_eq!(loaded2.commands.len(), 1);
    assert_eq!(&**loaded2.commands[0], b"echo survive-restart");

    // Case 3: pre-spawn InitialHistorySync catches edits written before WatchShellHistory arrives
    // and appends frame 1 in place without rewriting frame 0.
    crate::scrollback_store::save_tab_cmdhist_in(
        &state_home,
        "work",
        3,
        &master,
        &[b"echo restored".as_slice()],
    )
    .unwrap();
    let enc3 = tab_cmdhist_path_in(&state_home, "work", 3);
    let enc3_ino_before = fs::metadata(&enc3).unwrap().ino();
    let loaded3_init = load_tab_cmdhist_in(&state_home, "work", 3, &master)
        .unwrap()
        .unwrap();
    let live3 = runtime_dir.join("t3.bash");
    fs::write(&live3, "echo restored\n").unwrap();
    let initial_sync = Some(InitialHistorySync {
        live_stamp: stat_regular_file(&live3).unwrap(),
        next_frame_seq: loaded3_init.next_frame_seq,
        valid_file_len: loaded3_init.valid_file_len,
    });
    // Simulate shell appending a new command before WatchShellHistory reaches the worker.
    {
        let mut f = OpenOptions::new().append(true).open(&live3).unwrap();
        f.write_all(b"echo early-cmd-before-watch\n").unwrap();
    }
    let mut writer3 = ScrollbackWriter::new().unwrap();
    let sender3 = writer3.sender();
    sender3.register(
        state_home.clone(),
        "work",
        3,
        &master,
        Some(1),
        Zeroizing::new(Vec::new()),
    );
    sender3.watch_shell_history(
        "work",
        3,
        &master,
        TabShellHistory {
            shell: SupportedShell::Bash,
            live_path: live3.clone(),
        },
        initial_sync,
    );
    assert!(sender3.flush_sync());
    assert_eq!(
        fs::metadata(&enc3).unwrap().ino(),
        enc3_ino_before,
        "appending after restore must append frame 1 in place"
    );
    let loaded3 = load_tab_cmdhist_in(&state_home, "work", 3, &master)
        .unwrap()
        .expect("early edit before watch_shell_history must still be encrypted");
    assert_eq!(loaded3.next_frame_seq, 2);
    let cmds3: Vec<&[u8]> = loaded3.commands.iter().map(|c| c.as_slice()).collect();
    assert_eq!(
        cmds3,
        vec![
            b"echo restored".as_slice(),
            b"echo early-cmd-before-watch".as_slice(),
        ]
    );
    writer3.shutdown();

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn pruning_previously_synced_chunk_preserves_disk_file_until_replacement_publishes() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-writer-crashsafe-prune-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let slot: ErrorSlot = Arc::new(Mutex::new(None));
    let mut tab = test_tab(&base, "work", 1);

    // Sync chunk 1 partially to disk so 1.fthy is durable.
    stage_stream(&mut tab, &vec![b'A'; SCROLLBACK_CHUNK_MAX_BYTES / 2]).unwrap();
    assert!(sync_tab_to_disk(&mut tab, false, &slot));
    let chunk1_active = tab_history_chunk_path_in(&base, "work", 1, 1);
    assert!(chunk1_active.exists());

    // Finish chunk 1 and stream a full chunk 2 in RAM (evicting chunk 1 from staged_finalized).
    stage_stream(&mut tab, &vec![b'A'; SCROLLBACK_CHUNK_MAX_BYTES / 2]).unwrap();
    stage_stream(&mut tab, &vec![b'B'; SCROLLBACK_CHUNK_MAX_BYTES]).unwrap();
    assert_eq!(tab.staged_finalized.len(), 1);
    assert_eq!(tab.staged_finalized[0].chunk_id, 2);

    // Before chunk 2 hits disk, chunk 1's durable on-disk file must remain intact for crash safety.
    assert!(
        chunk1_active.exists(),
        "already-synced chunk 1 must stay on disk until chunk 2 publishes"
    );

    // Once chunk 2 publishes, prune_old_chunks removes the superseded chunk 1 from disk.
    assert!(sync_tab_to_disk(&mut tab, true, &slot));
    assert!(!chunk1_active.exists());
    let listed = crate::scrollback_store::list_chunks_in(&base, "work", 1);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0, 2);

    let _ = fs::remove_dir_all(&base);
}

