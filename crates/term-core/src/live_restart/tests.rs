use super::*;
use crate::terminal::TerminalEngine;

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
    assert_eq!(restored.tabs[0].scrollback_prefix, b"\x1b[24;1H");
    assert_eq!(restored.tabs[0].pending_writes, b"pending input");
    assert_eq!(
        restored.master_key.as_ref().map(MasterKey::as_bytes),
        Some(&[0x5a; 32])
    );
}
