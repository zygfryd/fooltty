use super::*;
use crate::terminal::TerminalEngine;

#[cfg(target_os = "linux")]
fn test_state(tabs: Vec<SavedTabState>) -> LiveRestartState {
    LiveRestartState {
        version: LIVE_RESTART_FORMAT_VERSION,
        window_size: (800.0, 600.0),
        sidebar_width: 200.0,
        split_ratio: 0.75,
        active_tab_id: 1,
        next_tab_id: 2,
        session_name: None,
        runtime_dir: PathBuf::from("/tmp/t-test"),
        backing_agent_socket: PathBuf::from("/tmp/t-test/agent"),
        managed_agent_pid: None,
        askpass_listener_fd: None,
        askpass_socket_path: PathBuf::from("/tmp/t-test/a"),
        session_lock_fd: None,
        master_key: None,
        tabs,
    }
}

#[cfg(target_os = "linux")]
fn test_tab(
    tab_id: u64,
    mut engine: TerminalEngine,
    scrollback_prefix: Vec<u8>,
    pending_writes: Vec<u8>,
) -> SavedTabState {
    SavedTabState {
        tab_id,
        shell_pid: 1000 + tab_id as i32,
        pty_master_fd: 10 + tab_id as i32,
        askpass_token: "c".repeat(64),
        ssh_proxy_listener_fd: None,
        ssh_proxy_socket_path: PathBuf::from(format!("/tmp/t-test/s{tab_id}")),
        bell_unread: false,
        shell_history: None,
        scrollback_prefix,
        pending_writes,
        vt: engine.export_vt_snapshot(),
    }
}

#[cfg(target_os = "linux")]
fn memfd_from_bytes(bytes: &[u8]) -> RawFd {
    use std::ffi::CString;

    let name = CString::new("fooltty-test-state").unwrap();
    let fd = unsafe { libc::memfd_create(name.as_ptr(), 0) };
    assert!(fd >= 0);
    let mut written = 0usize;
    while written < bytes.len() {
        let n = unsafe {
            libc::write(
                fd,
                bytes[written..].as_ptr().cast(),
                bytes.len() - written,
            )
        };
        assert!(n > 0);
        written += n as usize;
    }
    fd
}

#[cfg(target_os = "linux")]
fn read_fd_bytes(fd: RawFd) -> Vec<u8> {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::fd::FromRawFd;

    let dup_fd = unsafe { libc::dup(fd) };
    assert!(dup_fd >= 0);
    let mut file = unsafe { std::fs::File::from_raw_fd(dup_fd) };
    file.seek(SeekFrom::Start(0)).unwrap();
    let mut out = Vec::new();
    file.read_to_end(&mut out).unwrap();
    out
}

#[cfg(target_os = "linux")]
fn build_envelope(meta: &[u8], raw_len: u64, compressed: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(LIVE_RESTART_ENVELOPE_MAGIC);
    out.extend_from_slice(&(meta.len() as u32).to_le_bytes());
    out.extend_from_slice(meta);
    out.extend_from_slice(&raw_len.to_le_bytes());
    out.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
    out.extend_from_slice(compressed);
    out
}

#[cfg(target_os = "linux")]
fn zstd_compress(data: &[u8]) -> Vec<u8> {
    use std::io::Write;

    let mut encoder =
        zstd::stream::write::Encoder::new(Vec::new(), LIVE_RESTART_ZSTD_LEVEL).unwrap();
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn parses_restore_fd_and_resolves_deleted_suffix() {
    let args = vec!["fooltty".into(), "--restore-fd=17".into()];
    assert_eq!(parse_restore_fd_arg(&args), Some(17));
    assert_eq!(parse_restore_fd_arg(&["fooltty".into()]), None);
    assert_eq!(
        parse_restore_lock_fd_arg(&["fooltty".into(), "--restore-lock-fd=23".into()]),
        Some(23)
    );
    assert_eq!(parse_restore_lock_fd_arg(&["fooltty".into()]), None);

    let existing = std::env::current_exe().unwrap();
    let deleted_form = PathBuf::from(format!("{} (deleted)", existing.display()));
    assert_eq!(resolve_upgrade_exe_path(deleted_form), existing);
}

#[cfg(target_os = "linux")]
#[test]
fn memfd_roundtrip_preserves_window_layout_and_vt_state() {
    let mut engine = TerminalEngine::new(80, 24);
    engine.feed(b"\x1b]0;live-session\x07hello from before restart\r\n");
    let state = LiveRestartState {
        version: LIVE_RESTART_FORMAT_VERSION,
        window_size: (1200.0, 800.0),
        sidebar_width: 240.0,
        split_ratio: 0.72,
        active_tab_id: 3,
        next_tab_id: 4,
        session_name: Some("work".into()),
        runtime_dir: PathBuf::from("/tmp/t-1000-1234"),
        backing_agent_socket: PathBuf::from("/tmp/t-1000-1234/agent"),
        managed_agent_pid: Some(5555),
        askpass_listener_fd: Some(9),
        askpass_socket_path: PathBuf::from("/tmp/t-1000-1234/a"),
        session_lock_fd: None,
        master_key: Some(MasterKey::from_bytes([0x5a; 32])),
        tabs: vec![SavedTabState {
            tab_id: 3,
            shell_pid: 4444,
            pty_master_fd: 11,
            askpass_token: "a".repeat(64),
            ssh_proxy_listener_fd: Some(12),
            ssh_proxy_socket_path: PathBuf::from("/tmp/t-1000-1234/s3"),
            bell_unread: true,
            shell_history: Some(crate::shell_history::TabShellHistory {
                shell: crate::shell_history::SupportedShell::Bash,
                live_path: PathBuf::from("/tmp/t-1000-1234/h/t3.bash"),
            }),
            scrollback_prefix: b"\x1b[24;1H".to_vec(),
            pending_writes: b"pending input".to_vec(),
            vt: engine.export_vt_snapshot(),
        }],
    };

    let fd = linux::write_state_to_memfd(&state).expect("write memfd");
    assert!(fd >= 0);
    let restored = unsafe { linux::read_state_from_memfd(fd) }.expect("read memfd");
    assert_eq!(restored.active_tab_id, 3);
    assert_eq!(restored.session_name.as_deref(), Some("work"));
    assert_eq!(restored.session_lock_fd, None);
    assert_eq!(restored.sidebar_width, 240.0);
    assert_eq!(restored.tabs.len(), 1);
    assert_eq!(restored.tabs[0].vt.title.as_deref(), Some("live-session"));
    assert!(restored.tabs[0].bell_unread);
    assert_eq!(
        restored.tabs[0].shell_history,
        Some(crate::shell_history::TabShellHistory {
            shell: crate::shell_history::SupportedShell::Bash,
            live_path: PathBuf::from("/tmp/t-1000-1234/h/t3.bash"),
        })
    );
    assert_eq!(restored.tabs[0].scrollback_prefix, b"\x1b[24;1H");
    assert_eq!(restored.tabs[0].pending_writes, b"pending input");
    assert_eq!(
        restored.master_key.as_ref().map(MasterKey::as_bytes),
        Some(&[0x5a; 32])
    );

    // Restarting with no tabs must also round-trip through the compressed binary channel.
    let empty = LiveRestartState { tabs: Vec::new(), ..state };
    let fd = linux::write_state_to_memfd(&empty).expect("write empty memfd");
    let restored = unsafe { linux::read_state_from_memfd(fd) }.expect("read empty memfd");
    assert!(restored.tabs.is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn memfd_uses_binary_channel_and_light_zstd_compression() {
    use std::io::Read;
    use std::os::fd::FromRawFd;

    let mut engine = TerminalEngine::new(80, 24);
    let state = LiveRestartState {
        version: LIVE_RESTART_FORMAT_VERSION,
        window_size: (900.0, 600.0),
        sidebar_width: 200.0,
        split_ratio: 0.75,
        active_tab_id: 1,
        next_tab_id: 2,
        session_name: None,
        runtime_dir: PathBuf::from("/tmp/t-test"),
        backing_agent_socket: PathBuf::from("/tmp/t-test/agent"),
        managed_agent_pid: None,
        askpass_listener_fd: None,
        askpass_socket_path: PathBuf::from("/tmp/t-test/a"),
        session_lock_fd: None,
        master_key: None,
        tabs: vec![SavedTabState {
            tab_id: 1,
            shell_pid: 1234,
            pty_master_fd: 5,
            askpass_token: "b".repeat(64),
            ssh_proxy_listener_fd: None,
            ssh_proxy_socket_path: PathBuf::from("/tmp/t-test/s1"),
            bell_unread: false,
            shell_history: None,
            scrollback_prefix: vec![b'A'; 64 * 1024],
            pending_writes: vec![b'B'; 64 * 1024],
            vt: engine.export_vt_snapshot(),
        }],
    };

    let fd = linux::write_state_to_memfd(&state).expect("write memfd");
    let inspect_fd = unsafe { libc::dup(fd) };
    assert!(inspect_fd >= 0);
    let mut inspector = unsafe { std::fs::File::from_raw_fd(inspect_fd) };
    let mut magic = [0u8; 8];
    inspector.read_exact(&mut magic).unwrap();
    assert_eq!(&magic, LIVE_RESTART_ENVELOPE_MAGIC);
    let mut len_buf = [0u8; 4];
    inspector.read_exact(&mut len_buf).unwrap();
    let meta_len = u32::from_le_bytes(len_buf) as usize;
    let mut meta = vec![0u8; meta_len];
    inspector.read_exact(&mut meta).unwrap();
    let meta_json = String::from_utf8(meta).unwrap();
    assert!(!meta_json.contains("\"scrollback_prefix\""));
    assert!(!meta_json.contains("\"pending_writes\""));
    assert!(!meta_json.contains("\"vt_replay\""));
    let mut u64_buf = [0u8; 8];
    inspector.read_exact(&mut u64_buf).unwrap();
    let raw_len = u64::from_le_bytes(u64_buf);
    inspector.read_exact(&mut u64_buf).unwrap();
    let compressed_len = u64::from_le_bytes(u64_buf);
    assert!(raw_len >= 128 * 1024);
    assert!(
        compressed_len < raw_len / 4,
        "expected light zstd compression, raw={raw_len} compressed={compressed_len}"
    );
    drop(inspector);

    let restored = unsafe { linux::read_state_from_memfd(fd) }.expect("read memfd");
    assert_eq!(restored.tabs.len(), 1);
    assert_eq!(restored.tabs[0].scrollback_prefix, vec![b'A'; 64 * 1024]);
    assert_eq!(restored.tabs[0].pending_writes, vec![b'B'; 64 * 1024]);
    assert!(!restored.tabs[0].vt.vt_replay.is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn memfd_roundtrip_preserves_multiple_tabs_with_mixed_blob_lengths() {
    let mut engine1 = TerminalEngine::new(20, 4);
    engine1.feed(b"tab one\r\n");
    let mut engine2 = TerminalEngine::new(30, 5);
    engine2.feed(b"\x1b[31mtab two\x1b[0m\r\n");

    let state = test_state(vec![
        test_tab(1, engine1, Vec::new(), b"pending-a".to_vec()),
        test_tab(2, engine2, b"prefix-b".to_vec(), Vec::new()),
    ]);
    let fd = linux::write_state_to_memfd(&state).expect("write memfd");
    let restored = unsafe { linux::read_state_from_memfd(fd) }.expect("read memfd");
    assert_eq!(restored.tabs.len(), 2);
    assert_eq!(restored.tabs[0].tab_id, 1);
    assert!(restored.tabs[0].scrollback_prefix.is_empty());
    assert_eq!(restored.tabs[0].pending_writes, b"pending-a");
    assert!(!restored.tabs[0].vt.vt_replay.is_empty());
    assert_eq!(restored.tabs[1].tab_id, 2);
    assert_eq!(restored.tabs[1].scrollback_prefix, b"prefix-b");
    assert!(restored.tabs[1].pending_writes.is_empty());
    assert!(!restored.tabs[1].vt.vt_replay.is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn memfd_rejects_malformed_and_trailing_envelopes() {
    // Bad magic and truncated headers.
    for bytes in [b"BADMAGIC".to_vec(), b"FTTY".to_vec()] {
        let err = unsafe { linux::read_state_from_memfd(memfd_from_bytes(&bytes)) }.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
    let mut bytes = LIVE_RESTART_ENVELOPE_MAGIC.to_vec();
    bytes.extend_from_slice(&[0u8; 2]);
    let err = unsafe { linux::read_state_from_memfd(memfd_from_bytes(&bytes)) }.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // Oversized metadata length.
    let mut bytes = LIVE_RESTART_ENVELOPE_MAGIC.to_vec();
    bytes.extend_from_slice(&((MAX_LIVE_RESTART_META_BYTES + 1) as u32).to_le_bytes());
    let err = unsafe { linux::read_state_from_memfd(memfd_from_bytes(&bytes)) }.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // Unsupported state version.
    let mut state = test_state(Vec::new());
    state.version = LIVE_RESTART_FORMAT_VERSION - 1;
    let meta = serde_json::to_vec(&state).unwrap();
    let bytes = build_envelope(&meta, 0, &[]);
    let err = unsafe { linux::read_state_from_memfd(memfd_from_bytes(&bytes)) }.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // Oversized raw binary length.
    let meta = serde_json::to_vec(&test_state(Vec::new())).unwrap();
    let bytes = build_envelope(&meta, MAX_LIVE_RESTART_BINARY_BYTES + 1, &[]);
    let err = unsafe { linux::read_state_from_memfd(memfd_from_bytes(&bytes)) }.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // Trailing bytes after the compressed stream.
    let state = test_state(vec![test_tab(
        1,
        TerminalEngine::new(10, 2),
        b"x".to_vec(),
        Vec::new(),
    )]);
    let fd = linux::write_state_to_memfd(&state).expect("write memfd");
    let mut raw = read_fd_bytes(fd);
    unsafe { libc::close(fd) };
    raw.push(0xAA);
    let err = unsafe { linux::read_state_from_memfd(memfd_from_bytes(&raw)) }.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("trailing live restart binary payload"));

    // Blob length larger than the declared remaining payload.
    let state = test_state(vec![test_tab(
        1,
        TerminalEngine::new(10, 2),
        Vec::new(),
        Vec::new(),
    )]);
    let meta = serde_json::to_vec(&state).unwrap();
    let raw_payload = u32::MAX.to_le_bytes();
    let compressed = zstd_compress(&raw_payload);
    let bytes = build_envelope(&meta, raw_payload.len() as u64, &compressed);
    let err = unsafe { linux::read_state_from_memfd(memfd_from_bytes(&bytes)) }.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // Truncated compressed stream.
    let state = test_state(vec![test_tab(
        2,
        TerminalEngine::new(10, 2),
        vec![b'x'; 1024],
        Vec::new(),
    )]);
    let fd = linux::write_state_to_memfd(&state).expect("write memfd");
    let raw = read_fd_bytes(fd);
    unsafe { libc::close(fd) };
    let mut cursor = 8usize;
    let meta_len = u32::from_le_bytes(raw[cursor..cursor + 4].try_into().unwrap()) as usize;
    cursor += 4 + meta_len;
    cursor += 8;
    let compressed_len = u64::from_le_bytes(raw[cursor..cursor + 8].try_into().unwrap()) as usize;
    cursor += 8;
    let truncated_len = compressed_len / 2;
    let mut truncated = raw[..cursor].to_vec();
    truncated[cursor - 8..cursor].copy_from_slice(&(truncated_len as u64).to_le_bytes());
    truncated.extend_from_slice(&raw[cursor..cursor + truncated_len]);
    let err =
        unsafe { linux::read_state_from_memfd(memfd_from_bytes(&truncated)) }.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}
