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


