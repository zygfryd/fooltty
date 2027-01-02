use std::path::PathBuf;

use term_core::live_restart::LIVE_RESTART_FORMAT_VERSION;
use term_core::master_key::MasterKey;

use super::*;

#[test]
fn live_restart_restores_master_key_and_skips_startup_prompt() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-restart-state-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let mut lock = Some(acquire_session_lock(&base, "work").unwrap());
    let lock_fd = term_core::scrollback_store::release_session_lock_for_exec(&mut lock)
        .expect("lock fd");

    let mut state = AppState::new_headless_session(80, 24, "work");
    state.scrollback_state_home = Some(base.clone());
    assert!(state.is_startup_locked());

    let saved = LiveRestartState {
        version: LIVE_RESTART_FORMAT_VERSION,
        window_size: (800.0, 600.0),
        sidebar_width: 216.0,
        split_ratio: 0.75,
        active_tab_id: 1,
        next_tab_id: 2,
        session_name: Some("work".into()),
        runtime_dir: PathBuf::from(format!(
            "/tmp/fooltty-restart-test-{}",
            std::process::id()
        )),
        backing_agent_socket: PathBuf::from("/tmp/fooltty-restart-test-agent"),
        managed_agent_pid: None,
        askpass_listener_fd: None,
        askpass_socket_path: PathBuf::from("/tmp/fooltty-restart-test-askpass"),
        session_lock_fd: Some(lock_fd),
        master_key: Some(MasterKey::from_bytes([0x42; 32])),
        tabs: Vec::new(),
    };
    state.restore_from_live_restart(saved, Arc::new(|| {}));

    assert!(!state.is_startup_locked());
    assert!(state.startup_unlock.is_none());
    assert!(state.session_lock.is_some());
    assert_eq!(state.session_name.as_deref(), Some("work"));
    assert_eq!(state.window_app_name(), "work");
    assert_eq!(state.window_title("bash"), "bash — work");
    assert_eq!(
        state.master_key.as_ref().map(MasterKey::as_bytes),
        Some(&[0x42; 32])
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(target_os = "linux")]
#[test]
fn live_restart_hands_off_session_lock_fd_without_a_gap() {
    use std::os::fd::AsRawFd;

    let base = std::env::temp_dir().join(format!(
        "fooltty-restart-lock-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let mut state = AppState::new_headless_named_empty(80, 24, "work");
    state.scrollback_state_home = Some(base.clone());
    state.master_key = Some(MasterKey::from_bytes([0x42; 32]));
    let old_runtime_dir = std::mem::replace(&mut state.runtime_dir, base.join("runtime"));
    let _ = std::fs::remove_dir_all(old_runtime_dir);
    state.session_lock = Some(acquire_session_lock(&base, "work").unwrap());
    state.pending_live_restart = true;

    let saved = state.prepare_live_restart_state();
    let lock_fd = saved.session_lock_fd.expect("lock fd transferred");
    assert!(state.session_lock.is_none());
    let flags = unsafe { libc::fcntl(lock_fd, libc::F_GETFD) };
    assert!(flags >= 0);
    assert_eq!(flags & libc::FD_CLOEXEC, 0);
    let err = acquire_session_lock(&base, "work").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

    drop(state);
    let err = acquire_session_lock(&base, "work").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

    let mut restored = AppState::new_headless_named_empty(80, 24, "work");
    restored.scrollback_state_home = Some(base.clone());
    restored.restore_from_live_restart(saved, Arc::new(|| {}));
    assert!(restored.session_lock.is_some());
    assert!(restored.startup_unlock.is_none());
    let adopted_fd = restored.session_lock.as_ref().unwrap().as_raw_fd();
    let flags = unsafe { libc::fcntl(adopted_fd, libc::F_GETFD) };
    assert!(flags >= 0);
    assert_ne!(flags & libc::FD_CLOEXEC, 0);
    let err = acquire_session_lock(&base, "work").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

    restored.session_lock = None;
    drop(restored);
    let reacquired = acquire_session_lock(&base, "work").unwrap();
    drop(reacquired);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn named_session_unlock_fails_when_state_home_unavailable() {
    let mut state = AppState::new_headless_session(80, 24, "work");
    state.scrollback_state_home = Some(PathBuf::new());
    if let Some(unlock) = state.startup_unlock.as_mut() {
        unlock.password.replace_text("secret");
        unlock.confirm_password.replace_text("secret");
    }
    state.submit_startup_password();
    assert!(state.master_key.is_none());
    assert!(state.session_restore.is_none());
    let unlock = state.startup_unlock.as_ref().expect("startup prompt stays open");
    assert!(unlock.restore_stage.is_none());
    assert_eq!(unlock.error, Some("Failed to start session restore"));
}

#[test]
fn live_restart_fails_closed_without_inherited_session_lock() {
    let mut state = AppState::new_headless_named_empty(80, 24, "work");
    state.scrollback_state_home = Some(PathBuf::new());
    let saved = LiveRestartState {
        version: LIVE_RESTART_FORMAT_VERSION,
        window_size: (800.0, 600.0),
        sidebar_width: 216.0,
        split_ratio: 0.75,
        active_tab_id: 1,
        next_tab_id: 2,
        session_name: Some("work".into()),
        runtime_dir: PathBuf::from(format!(
            "/tmp/fooltty-restart-nohome-{}",
            std::process::id()
        )),
        backing_agent_socket: PathBuf::from("/tmp/fooltty-restart-nohome-agent"),
        managed_agent_pid: None,
        askpass_listener_fd: None,
        askpass_socket_path: PathBuf::from("/tmp/fooltty-restart-nohome-askpass"),
        session_lock_fd: None,
        master_key: Some(MasterKey::from_bytes([0x42; 32])),
        tabs: Vec::new(),
    };
    state.restore_from_live_restart(saved, Arc::new(|| {}));

    assert!(state.master_key.is_none());
    assert!(state.session_lock.is_none());
    let unlock = state.startup_unlock.as_ref().expect("startup prompt shown");
    assert_eq!(
        unlock.error,
        Some("Session lock was not inherited from the previous process")
    );
}

#[test]
fn session_restore_finalizes_osc133_command_for_alt_and_primary_screens() {
    use term_core::scrollback_store::{SessionTabOrder, ensure_or_verify_session_verifier};
    use term_core::scrollback_writer::ScrollbackWriter;
    use term_core::terminal::GridPos;

    let base = std::env::temp_dir().join(format!(
        "fooltty-osc133-alt-restore-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let session = "osc133-alt";
    let key = MasterKey::derive("pw");
    ensure_or_verify_session_verifier(&base, session, &key).expect("init session verifier");

    // Tab 1: command launched an alt-screen TUI and session exited while still in alt screen.
    let tab1_bytes = concat!(
        "\x1b]133;A\x07$ \x1b]133;B\x07less notes.txt\r\n",
        "\x1b]133;C\x07pre-tui-line\r\n",
        "\x1b[?1049h\x1b[HALT_SCREEN_FRAME_CONTENT",
    );
    // Tab 2: normal primary-screen command still running when session exited.
    let tab2_bytes = concat!(
        "\x1b]133;A\x07$ \x1b]133;B\x07tail -f app.log\r\n",
        "\x1b]133;C\x07line-one\r\nline-two\r\n",
    );

    let mut writer = ScrollbackWriter::new().expect("scrollback writer");
    let sender = writer.sender();
    sender.register(base.clone(), session, 1, &key, None, Zeroizing::new(Vec::new()));
    sender.append_owned(session, 1, Zeroizing::new(tab1_bytes.as_bytes().to_vec()));
    sender.register(base.clone(), session, 2, &key, None, Zeroizing::new(Vec::new()));
    sender.append_owned(session, 2, Zeroizing::new(tab2_bytes.as_bytes().to_vec()));
    sender.save_tab_order(
        base.clone(),
        session,
        SessionTabOrder {
            tab_ids: vec![1, 2],
            active_tab_id: Some(1),
        },
    );
    writer.shutdown();

    let cancel = Arc::new(AtomicBool::new(false));
    let (tx, _rx) = mpsc::channel();
    let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
    let mut restored = perform_session_restore(
        SessionRestoreJob {
            session: session.to_string(),
            state_home: base.clone(),
            restore_existing_tabs: true,
            password: Zeroizing::new("pw".to_string()),
            cols: 80,
            rows: 10,
            scrollback_lines: term_core::DEFAULT_SCROLLBACK_LINES,
            palette: ColorPalette::default(),
            cursor_shape: TermCursorShape::Block,
        },
        &tx,
        &wake,
        &cancel,
    )
    .expect("session restore succeeds");

    assert_eq!(restored.tabs.len(), 2);

    // Tab 1: alt-screen text is preserved on the visible screen, while the prior command block
    // was scrolled into scrollback and finalized BEFORE the alt-screen snapshot and new shell text.
    let mut tab1 = restored.tabs.remove(0).engine;
    assert!(!tab1.is_alt_screen());
    let _ = tab1.feed(b"POST_RESTORE_SHELL_TEXT\r\n");
    let tab1_prompt = tab1.next_prompt_line(i32::MIN).expect("tab 1 prompt");
    let p1 = GridPos::new(tab1_prompt, 0);
    assert_eq!(tab1.command_text_at(p1).as_deref(), Some("less notes.txt"));
    let out1 = tab1.output_text_at(p1).unwrap_or_default();
    assert_eq!(out1, "pre-tui-line");
    assert!(!out1.contains("ALT_SCREEN_FRAME_CONTENT"));
    assert!(!out1.contains("POST_RESTORE_SHELL_TEXT"));

    // Tab 2: primary-screen open command finalized at its true output end (not truncated to line 0).
    let mut tab2 = restored.tabs.remove(0).engine;
    let _ = tab2.feed(b"NEW_SHELL_OUTPUT\r\n");
    let tab2_prompt = tab2.next_prompt_line(i32::MIN).expect("tab 2 prompt");
    let p2 = GridPos::new(tab2_prompt, 0);
    assert_eq!(tab2.command_text_at(p2).as_deref(), Some("tail -f app.log"));
    assert_eq!(tab2.output_text_at(p2).as_deref(), Some("line-one\nline-two"));

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(target_os = "linux")]
#[test]
fn live_restart_syncs_pty_pixel_dimensions_and_cell_metrics() {
    use term_core::live_restart::SavedTabState;
    use term_core::pty::PtySpawnConfig;

    let base = std::env::temp_dir().join(format!(
        "fooltty-restart-px-dims-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    let pty = PtySession::spawn(&PtySpawnConfig {
        program: Some("/bin/sh".into()),
        args: vec!["-c".into(), "sleep 10".into()],
        login_shell: false,
        cols: 80,
        rows: 24,
        ..PtySpawnConfig::default()
    })
    .expect("spawn pty");
    let shell_pid = pty.child_pid();
    let pty_master_fd = pty.release_for_exec();

    let mut engine = TerminalEngine::new(80, 24);
    let saved = LiveRestartState {
        version: LIVE_RESTART_FORMAT_VERSION,
        window_size: (1160.0, 760.0),
        sidebar_width: 216.0,
        split_ratio: 0.75,
        active_tab_id: 1,
        next_tab_id: 2,
        session_name: None,
        runtime_dir: base.clone(),
        backing_agent_socket: base.join("agent.sock"),
        managed_agent_pid: None,
        askpass_listener_fd: None,
        askpass_socket_path: base.join("askpass.sock"),
        session_lock_fd: None,
        master_key: None,
        tabs: vec![SavedTabState {
            tab_id: 1,
            shell_pid,
            pty_master_fd,
            askpass_token: "tok".into(),
            ssh_proxy_listener_fd: None,
            ssh_proxy_socket_path: base.join("s1"),
            bell_unread: false,
            shell_history: None,
            scrollback_prefix: Vec::new(),
            pending_writes: Vec::new(),
            vt: engine.export_vt_snapshot(),
        }],
    };

    let mut state = AppState::new_live(base.clone());
    state.restore_from_live_restart(saved, Arc::new(|| {}));

    let (expected_cols, expected_rows, m) = state.compute_grid_dims();
    let expected_cw = (m.cell_w * state.scale).round().max(1.0) as u16;
    let expected_ch = (m.cell_h * state.scale).round().max(1.0) as u16;

    let tab = state.active_tab().expect("restored tab");
    assert_eq!(tab.last_cell_px, (expected_cw, expected_ch));
    assert_eq!(tab.engine.cols(), expected_cols);
    assert_eq!(tab.engine.rows(), expected_rows);

    let pty = tab.pty.as_ref().expect("restored pty");
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ioctl(pty.master_raw_fd(), libc::TIOCGWINSZ, &mut ws) };
    assert_eq!(rc, 0, "TIOCGWINSZ failed");
    assert_eq!(ws.ws_col, expected_cols);
    assert_eq!(ws.ws_row, expected_rows);
    assert_eq!(ws.ws_xpixel, expected_cols * expected_cw);
    assert_eq!(ws.ws_ypixel, expected_rows * expected_ch);
    assert!(ws.ws_xpixel > 0 && ws.ws_ypixel > 0);

    unsafe {
        libc::kill(shell_pid, libc::SIGKILL);
    }
    drop(state);
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(target_os = "linux")]
#[test]
fn live_restart_restores_termios_password_prompt_state() {
    use term_core::live_restart::SavedTabState;
    use term_core::pty::PtySpawnConfig;

    let base = std::env::temp_dir().join(format!(
        "fooltty-restart-termios-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    let pty = PtySession::spawn(&PtySpawnConfig {
        program: Some("/bin/sh".into()),
        args: vec![
            "-c".into(),
            "stty -echo icanon; printf READY; sleep 10".into(),
        ],
        login_shell: false,
        cols: 80,
        rows: 24,
        ..PtySpawnConfig::default()
    })
    .expect("spawn pty");

    // Wait until the child has disabled ECHO on the PTY.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !pty.is_termios_password_prompt() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for child stty -echo"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    let shell_pid = pty.child_pid();
    let pty_master_fd = pty.release_for_exec();

    let mut engine = TerminalEngine::new(80, 24);
    let saved = LiveRestartState {
        version: LIVE_RESTART_FORMAT_VERSION,
        window_size: (1160.0, 760.0),
        sidebar_width: 216.0,
        split_ratio: 0.75,
        active_tab_id: 1,
        next_tab_id: 2,
        session_name: None,
        runtime_dir: base.clone(),
        backing_agent_socket: base.join("agent.sock"),
        managed_agent_pid: None,
        askpass_listener_fd: None,
        askpass_socket_path: base.join("askpass.sock"),
        session_lock_fd: None,
        master_key: None,
        tabs: vec![SavedTabState {
            tab_id: 1,
            shell_pid,
            pty_master_fd,
            askpass_token: "tok".into(),
            ssh_proxy_listener_fd: None,
            ssh_proxy_socket_path: base.join("s1"),
            bell_unread: false,
            shell_history: None,
            scrollback_prefix: Vec::new(),
            pending_writes: Vec::new(),
            vt: engine.export_vt_snapshot(),
        }],
    };

    let mut state = AppState::new_live(base.clone());
    state.restore_from_live_restart(saved, Arc::new(|| {}));

    let tab = state.active_tab().expect("restored tab");
    assert!(
        tab.termios_password_active,
        "local no-echo password prompt overlay should be active immediately after live reload"
    );
    assert!(tab.termios_caller.is_some());
    assert_eq!(
        state.active_modal_id(),
        super::super::ActiveModalId::Termios { tab_id: 1 }
    );

    unsafe {
        libc::kill(shell_pid, libc::SIGKILL);
    }
    drop(state);
    let _ = std::fs::remove_dir_all(&base);
}
