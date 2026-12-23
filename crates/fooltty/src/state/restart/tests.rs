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
