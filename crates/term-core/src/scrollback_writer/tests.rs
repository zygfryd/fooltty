use super::*;
use std::fs;
use std::path::Path;

use crate::scrollback_store::load_chunk_plaintext;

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
        pending_prefix: Zeroizing::new(Vec::new()),
        batch_buf: Zeroizing::new(Vec::new()),
        batch_due: None,
        retry_buf: Zeroizing::new(Vec::new()),
        next_retry: None,
        retry_backoff: INITIAL_RETRY_BACKOFF,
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
    finish_encoder(&mut tab).unwrap();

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
fn queue_or_write_flushes_when_batch_deadline_is_due() {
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
    let path = tab_history_chunk_path_in(&base, "work", 1, 1);
    let plain =
        load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, 1)
            .unwrap();
    assert_eq!(&**plain, b"earlylate");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn flush_due_commits_expired_batch_without_new_append() {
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
    assert!(flush_due(&mut tabs, false, &slot));
    let tab = tabs.get(&("work".to_string(), 1)).unwrap();
    assert!(tab.batch_buf.is_empty());
    let path = tab_history_chunk_path_in(&base, "work", 1, 1);
    let plain =
        load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, 1)
            .unwrap();
    assert_eq!(&**plain, b"timer data");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn queue_or_write_flushes_at_batch_threshold() {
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
    let path = tab_history_chunk_path_in(&base, "work", 1, 1);
    let plain =
        load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, 1)
            .unwrap();
    assert_eq!(&**plain, payload.as_slice());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn failed_batch_preserves_retry_data_and_recovers() {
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
    assert!(!write_batch(&mut tab, &slot));
    assert!(tab.batch_buf.is_empty());
    assert_eq!(&**tab.retry_buf, b"kept data");
    assert!(tab.next_retry.is_some());
    assert!(slot.lock().unwrap().is_some());

    // New output during backoff joins the retry buffer without being dropped or written.
    queue_or_write(&mut tab, Zeroizing::new(b" more".to_vec()), &slot);
    assert_eq!(&**tab.retry_buf, b"kept data more");
    assert!(tab.next_retry.is_some());

    tab.state_home = base.clone();
    tab.next_retry = Some(Instant::now() - Duration::from_secs(1));
    let mut tabs = HashMap::new();
    tabs.insert(("work".to_string(), 1), tab);
    assert!(flush_due(&mut tabs, false, &slot));
    let tab = tabs.get(&("work".to_string(), 1)).unwrap();
    assert!(tab.retry_buf.is_empty());
    let path = tab_history_chunk_path_in(&base, "work", 1, tab.chunk_id);
    let plain =
        load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, tab.chunk_id)
            .unwrap();
    assert_eq!(&**plain, b"kept data more");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn write_batch_reuses_batch_buffer_capacity_across_flushes() {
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
    assert!(write_batch(&mut tab, &slot));
    assert!(tab.batch_buf.is_empty());
    assert_eq!(tab.batch_buf.capacity(), initial_cap);

    queue_or_write(&mut tab, Zeroizing::new(b"second".to_vec()), &slot);
    assert_eq!(&**tab.batch_buf, b"second");
    assert_eq!(tab.batch_buf.capacity(), initial_cap);

    assert!(write_batch(&mut tab, &slot));
    assert!(tab.batch_buf.is_empty());
    let path = tab_history_chunk_path_in(&base, "work", 1, 1);
    let plain =
        load_chunk_plaintext(&path, &MasterKey::from_bytes(TEST_MASTER), "work", 1, 1)
            .unwrap();
    assert_eq!(&**plain, b"first batchsecond");
    let _ = fs::remove_dir_all(&base);
}
