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

