use super::*;

#[test]
fn pty_drain_pending_set_when_output_exceeds_frame_budget() {
    use crate::state::PtyMsg;
    use term_core::pty_io::PtyIo;
    use zeroize::Zeroizing;

    let mut state = AppState::new_headless_unlocked(80, 24);
    let (io, tx) = PtyIo::new_test();
    state.tabs[0].pty_io = Some(io);
    // Exceed the 2 MiB per-frame byte budget with 3 MiB of queued PTY output.
    let pad = "x".repeat(64 * 1024);
    for i in 0..48 {
        tx.send(PtyMsg::Output(Zeroizing::new(
            format!("chunk-{i:03} {pad}\r\n").into_bytes(),
        )));
    }

    assert!(state.poll_background(1.0));
    assert!(
        state.pty_drain_pending,
        "hitting 2 MiB / 8 ms per-frame budget must request follow-up wake"
    );

    let mut t = 1.001;
    let mut drained = false;
    for _ in 0..50 {
        let _ = state.poll_background(t);
        t += 0.001;
        if !state.pty_drain_pending {
            drained = true;
            break;
        }
    }
    assert!(
        drained,
        "once all queued chunks are drained, pty_drain_pending must clear"
    );
    let rows = state.tabs[0].engine.snapshot_rows(0, 24);
    let text: String = rows
        .iter()
        .map(|r| r.cells.iter().map(|c| c.ch).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        text.contains("chunk-047") || state.tabs[0].engine.history_size() > 0,
        "final output must reach terminal engine after follow-up drain"
    );
}

#[test]
fn budget_break_preserves_followup_wake_for_exit_after_last_chunk() {
    use crate::state::PtyMsg;
    use term_core::pty_io::PtyIo;
    use zeroize::Zeroizing;

    let mut state = AppState::new_headless_unlocked(80, 24);
    let (io, tx) = PtyIo::new_test();
    state.tabs[0].pty_io = Some(io);
    for _ in 0..32 {
        tx.send(PtyMsg::Output(Zeroizing::new(vec![b'x'; 64 * 1024])));
    }
    tx.send(PtyMsg::Exited);

    assert!(state.poll_background(1.0));
    assert!(
        state.pty_drain_pending,
        "pending control events after the budget break must schedule a follow-up wake"
    );
    assert!(!state.should_close_window);

    let mut t = 1.001;
    for _ in 0..50 {
        if state.should_close_window {
            break;
        }
        let _ = state.poll_background(t);
        t += 0.001;
    }
    assert!(state.should_close_window, "queued Exited must be observed on follow-up poll");
}

#[test]
fn global_pty_drain_budget_prioritizes_active_tab_and_defers_noisy_background_tabs() {
    use crate::state::PtyMsg;
    use term_core::pty_io::PtyIo;
    use zeroize::Zeroizing;

    let mut state = AppState::new_headless_unlocked(80, 24);
    let bg_id = state.tabs[0].id;
    let active_id = state.spawn_tab_below_active(None).unwrap();
    assert_eq!(state.active_tab_id, active_id);

    let (bg_io, bg_tx) = PtyIo::new_test();
    let (act_io, act_tx) = PtyIo::new_test();
    state.tabs.iter_mut().find(|t| t.id == bg_id).unwrap().pty_io = Some(bg_io);
    state.tabs.iter_mut().find(|t| t.id == active_id).unwrap().pty_io = Some(act_io);

    // Flood the background tab with 3 MiB while sending a small prompt update to the active tab.
    for _ in 0..48 {
        bg_tx.send(PtyMsg::Output(Zeroizing::new(vec![b'b'; 64 * 1024])));
    }
    act_tx.send(PtyMsg::Output(Zeroizing::new(b"ACTIVE-READY\r\n".to_vec())));

    assert!(state.poll_background(1.0));
    assert!(
        state.pty_drain_pending,
        "noisy background tab exceeding global 2 MiB budget must defer remaining work"
    );
    let active_rows = state.active_tab().unwrap().engine.snapshot_rows(0, 2);
    let active_line: String = active_rows[0].cells.iter().map(|c| c.ch).collect();
    assert!(
        active_line.contains("ACTIVE-READY"),
        "active tab must be drained immediately before noisy background tabs, got {active_line:?}"
    );
}

#[cfg(unix)]
#[test]
fn live_pty_resize_defers_sigwinch_for_inactive_tabs_until_focus() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-lazy-pty-resize-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    struct Cleanup {
        base: std::path::PathBuf,
        pids: Vec<i32>,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for &pid in &self.pids {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    let mut cleanup = Cleanup { base: base.clone(), pids: Vec::new() };
    let mut state = AppState::new_live(base);
    state.config.terminal.shell = "/bin/sh".into();
    state.config.terminal.shell_args = vec!["-c".into(), "sleep 10".into()];
    state.config.terminal.login_shell = false;
    state.config.security.askpass = false;
    state.config.security.ssh_agent = false;
    state.config.session.isolate_shell_history = false;
    state.window_size = (1000.0, 640.0);
    state.observed_window.set((1000.0, 640.0, 1.0));

    let inactive_id = state.spawn_tab_below_active(None).unwrap();
    let active_id = state.spawn_tab_below_active(None).unwrap();
    for tab in &state.tabs {
        cleanup.pids.push(tab.pty.as_ref().unwrap().child_pid());
    }

    let get_winsize = |s: &AppState, tab_id: u64| -> (u16, u16) {
        let pty = s.tabs.iter().find(|t| t.id == tab_id).unwrap().pty.as_ref().unwrap();
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::ioctl(pty.master_raw_fd(), libc::TIOCGWINSZ, &mut ws) };
        assert_eq!(rc, 0, "TIOCGWINSZ failed");
        (ws.ws_col, ws.ws_row)
    };

    let (cols0, rows0, _) = state.compute_grid_dims();
    assert_eq!(get_winsize(&state, inactive_id), (cols0, rows0));
    assert_eq!(get_winsize(&state, active_id), (cols0, rows0));

    // Window resize updates active tab's PTY immediately while leaving inactive tab unchanged.
    state.observed_window.set((1300.0, 800.0, 1.0));
    assert!(state.poll_background(1.0));
    let (cols1, rows1, _) = state.compute_grid_dims();
    assert_ne!((cols1, rows1), (cols0, rows0));
    assert_eq!(get_winsize(&state, active_id), (cols1, rows1));
    assert_eq!(get_winsize(&state, inactive_id), (cols0, rows0));

    // Focusing the inactive tab updates its PTY geometry.
    state.focus_tab(inactive_id);
    assert_eq!(get_winsize(&state, inactive_id), (cols1, rows1));

    drop(state);
    drop(cleanup);
}
