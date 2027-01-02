use super::*;

#[test]
fn tab_management_bell_icon_and_ctrl_tab_cycling() {
    let mut rt = make_headless_app();
    assert_eq!(rt.state.tabs.len(), 1);
    let tab1_id = rt.state.tabs[0].id;

    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 2);
    let tab2_id = rt.state.active_tab_id;
    assert_ne!(tab1_id, tab2_id);

    rt.update(|s, _| s.tabs[0].bell_unread = true);
    rt.frame(1.0 / 60.0);
    assert!(rt.find(&format!("tab-bell-{tab1_id}")).is_some());

    // Ctrl+Tab from the last tab wraps into Status (virtual slot 0), then next Ctrl+Tab enters tab 1.
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::CTRL });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.status_open, "Ctrl+Tab from last tab should cycle into Status tab");
    assert!(rt.find("status-tab-view").is_some());

    rt.key(KeyEvent { key: Key::Tab, mods: Mods::CTRL });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.status_open);
    assert_eq!(rt.state.active_tab_id, tab1_id);
    assert!(!rt.state.tabs[0].bell_unread);
    assert!(rt.find(&format!("tab-bell-{tab1_id}")).is_none());

    // Ctrl+Shift+Tab from the first tab cycles back into Status, then wraps to the last tab.
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.status_open, "Ctrl+Shift+Tab from first tab should cycle into Status tab");

    rt.key(KeyEvent { key: Key::Tab, mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.status_open);
    assert_eq!(rt.state.active_tab_id, tab2_id);

    // Move back to tab 1, reorder it, and close it.
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab_id, tab1_id);

    rt.update(|s, _| s.move_tab(tab1_id, 1));
    assert_eq!(rt.state.tabs[1].id, tab1_id);

    rt.key(KeyEvent { key: Key::Command('w'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 1);
    assert_eq!(rt.state.active_tab_id, tab2_id);
}

#[test]
fn split_scrollback_activates_on_pageup_collapses_on_shift_end_and_alt_screen() {
    let mut rt = make_headless_app();
    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        for i in 0..120 {
            tab.engine.feed(format!("history-line-{i:03}\r\n").as_bytes());
        }
    });
    let (orig_cols, orig_rows) = {
        let tab = rt.state.active_tab().unwrap();
        (tab.engine.cols(), tab.engine.rows())
    };
    rt.frame(1.0 / 60.0);
    assert!(rt.find("live-grid").is_some());
    assert!(rt.find("scrollback-pane").is_none());

    let (_, total_rows, m) = rt.state.compute_grid_dims();
    let (top_rows, bottom_rows) = rt.state.compute_split_rows(total_rows, m.cell_h);
    let expected_seam_y = top_rows as f32 * m.cell_h;
    let unsplit_sb = rt
        .elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some("overlay-scrollbar"))
        .expect("overlay-scrollbar when unsplit");
    assert!(
        (unsplit_sb.rect[3] - expected_seam_y).abs() < 0.01,
        "unsplit scrollbar must stay at split length {expected_seam_y}, got {}",
        unsplit_sb.rect[3]
    );

    rt.key(KeyEvent { key: Key::PageUp, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.active_tab().unwrap().engine.display_offset() > 0);
    assert_eq!(rt.state.active_tab().unwrap().engine.cols(), orig_cols);
    assert_eq!(rt.state.active_tab().unwrap().engine.rows(), orig_rows);
    assert!(rt.find("scrollback-pane").is_some());
    assert!(rt.find("split-scrollback-divider").is_some());
    assert!(rt.find("live-tail-grid").is_some());
    assert!(rt.find("overlay-scrollbar-thumb").is_some());

    // Bottom live-tail rows must stay at the exact same Y coordinates as when unsplit.
    assert_eq!(top_rows + bottom_rows, usize::from(total_rows));
    let elements = rt.elements();
    let split_sb = elements
        .iter()
        .find(|e| e.key.as_deref() == Some("overlay-scrollbar"))
        .expect("overlay-scrollbar when split");
    assert!(
        (split_sb.rect[3] - expected_seam_y).abs() < 0.01,
        "split scrollbar must match split length {expected_seam_y}, got {}",
        split_sb.rect[3]
    );
    let bot_el = elements
        .iter()
        .find(|e| e.key.as_deref() == Some("live-tail-grid"))
        .expect("live-tail-grid element");
    assert!(
        (bot_el.rect[1] - expected_seam_y).abs() < 0.01,
        "live-tail-grid shifted off unsplit grid: actual_y={} expected_y={expected_seam_y}",
        bot_el.rect[1]
    );
    let div_el = elements
        .iter()
        .find(|e| e.key.as_deref() == Some("split-scrollback-divider"))
        .expect("split-scrollback-divider element");
    let div_center_y = div_el.rect[1] + div_el.rect[3] * 0.5;
    assert!(
        (div_center_y - expected_seam_y).abs() < 0.01,
        "divider center {div_center_y} should sit on seam {expected_seam_y}"
    );

    // Pixel-level check: bottom pane rows with a full terminal screen at multiple scales.
    for scale in [1.0_f32, 1.25_f32, 1.5_f32, 1.75_f32, 2.0_f32] {
        use rune::render::cpu_boot::{CpuPainter, Scene, Target};
        let (ww, wh) = (1000.0_f32, 760.0_f32);
        let mut spec = AppSpec::new(
            "split-px",
            (ww, wh),
            || AppState::new_headless_unlocked(80, 24),
            root_view,
        );
        spec.fonts = BUNDLED_FONTS;
        spec.families = (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY);
        let mut r = App::new(spec)
            .on_key_capture(on_key_capture)
            .headless_runtime((ww, wh), Env::new(true, scale));
        r.update(|s, _| {
            s.window_size = (ww, wh);
            s.scale = scale;
            s.observed_window.set((ww, wh, scale));
            s.sync_pty_dimensions();
            let tab = s.active_tab_mut().unwrap();
            for i in 0..120 {
                tab.engine.feed(format!("line-{i:03} ABCDEFGHIJKLMNOPQRSTUVWXYZ\r\n").as_bytes());
            }
            tab.engine.feed(b"PROMPT> _");
        });
        r.frame(0.0);

        let px_w = (ww * scale).round() as u32;
        let px_h = (wh * scale).round() as u32;
        let render = |r: &Runtime<AppState>| {
            let mut buf = vec![0u8; (px_w * px_h * 4) as usize];
            let scene = Scene::new(&r.instances, &r.text.atlas, &r.images, (px_w, px_h), [0.0; 4]);
            CpuPainter::new(1).paint(&scene, &mut Target::new(&mut buf, px_w, px_h)).unwrap();
            buf
        };

        let before = render(&r);
        r.key(KeyEvent { key: Key::PageUp, mods: Mods::NONE });
        r.frame(1.0 / 60.0);
        let after = render(&r);

        for e in r.elements() {
            if matches!(
                e.key.as_deref(),
                Some(
                    "scrollback-pane"
                        | "scrollback-grid"
                        | "live-tail-grid"
                        | "split-scrollback-divider"
                )
            ) {
                assert!(
                    (e.opacity - 1.0).abs() < 1e-4,
                    "scale={scale} element {:?} should appear at full opacity immediately, got {}",
                    e.key,
                    e.opacity
                );
            }
        }

        let (_, total_rows, m) = r.state.compute_grid_dims();
        let (top_rows, _) = r.state.compute_split_rows(total_rows, m.cell_h);
        let seam_px = ((top_rows as f32 * m.cell_h) * scale).round() as u32;
        let start_x =
            ((r.state.sidebar_width + crate::state::SIDEBAR_DIVIDER_W) * scale).round() as u32 + 4;
        let mut diffs = 0usize;
        for y in (seam_px + 3)..px_h {
            for x in start_x..(px_w - 20) {
                let o = ((y * px_w + x) * 4) as usize;
                let d = before[o]
                    .abs_diff(after[o])
                    .max(before[o + 1].abs_diff(after[o + 1]))
                    .max(before[o + 2].abs_diff(after[o + 2]));
                if d > 2 {
                    diffs += 1;
                }
            }
        }
        assert_eq!(
            diffs, 0,
            "scale={scale} seam_px={seam_px} total_rows={total_rows} top_rows={top_rows} cell_h={}",
            m.cell_h
        );
    }

    rt.key(KeyEvent { key: Key::End, mods: Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().engine.display_offset(), 0);
    assert!(rt.find("live-grid").is_some());
    assert!(rt.find("scrollback-pane").is_none());

    rt.key(KeyEvent { key: Key::PageUp, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.find("scrollback-pane").is_some());
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.feed(b"\x1b[?1049hALT SCREEN");
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.find("scrollback-pane").is_none());
    assert!(rt.find("overlay-scrollbar-thumb").is_none());
}

#[test]
fn ctrl_shift_r_sets_pending_live_restart_for_poll_without_premature_exit() {
    let mut rt = make_headless_app();
    rt.key(KeyEvent { key: Key::Command('r'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.pending_live_restart);
    assert!(!rt.state.should_close_window);
}

#[test]
fn poll_background_normalizes_out_of_range_window_once_without_looping() {
    let mut state = AppState::new_headless_unlocked(80, 24);
    state.window_size = (1000.0, 640.0);
    state.scale = 1.0;
    state.observed_window.set((0.0, 0.0, 0.0));

    assert!(state.poll_background(0.0));
    assert_eq!(state.window_size, (320.0, 200.0));
    assert_eq!(state.scale, 1.0);
    assert!(
        !state.poll_background(0.0),
        "normalized out-of-range observed window must not re-trigger sync every poll"
    );
}

#[test]
fn tab_shortcuts_use_ctrl_shift_and_ignore_cmd_t_and_cmd_w() {
    let mut rt = make_headless_app();
    assert_eq!(rt.state.tabs.len(), 1);

    // Cmd+T must NOT create a new tab (even if Meta/Cmd is pressed)
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CMD });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 1, "Cmd+T must not open a tab");

    // Ctrl+Shift+T creates a new tab
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 2);

    // Cmd+W must NOT close the tab
    rt.key(KeyEvent { key: Key::Command('w'), mods: Mods::CMD });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 2, "Cmd+W must not close a tab");

    // Ctrl+Shift+W closes the active tab
    rt.key(KeyEvent { key: Key::Command('w'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 1);
}

#[test]
fn sidebar_tooltip_tracks_scroll_offset_and_drag_autoscrolls() {
    let mut rt = make_headless_app();
    // Spawn enough tabs to overflow a 640px tall window (~24 tabs * 36px > 604px viewport)
    for i in 1..25 {
        rt.update(|s, _| {
            let id = s.spawn_tab_below_active(None).unwrap();
            let tab = s.tabs.iter_mut().find(|t| t.id == id).unwrap();
            tab.engine.feed(format!("\x1b]0;long-tab-name-{i:02}\x07").as_bytes());
        });
    }
    rt.frame(1.0 / 60.0);
    assert!(rt.state.sidebar_scroll_max > 100.0, "expected overflowing sidebar");

    // Scroll sidebar down 200px, then hover tab index 12 via real pointer_move -> tooltip Y tracks scroll!
    let target_tab_id = rt.state.tabs[12].id;
    rt.update(|_s, tx| {
        tx.scroll_to_y("sidebar-scroll", 200.0);
    });
    rt.frame(1.0 / 60.0);
    rt.frame(1.0 / 60.0);
    assert!(rt.state.sidebar_scroll_y > 150.0);

    let row_pos = rt.find(&format!("tab-row-{target_tab_id}")).expect("hovered tab row");
    rt.pointer_move(row_pos.0, row_pos.1);
    rt.frame(1.0 / 60.0);
    let tip_pos = rt.find("tab-hover-tooltip").unwrap_or_else(|| {
        panic!(
            "hover tooltip missing: hovered={:?} scroll_y={} row_pos={:?} window={:?}",
            rt.state.hovered_tab_id, rt.state.sidebar_scroll_y, row_pos, rt.state.window_size
        )
    });
    assert!(
        (tip_pos.1 - row_pos.1).abs() < 24.0,
        "tooltip y={} should align with scrolled tab row y={} (scroll_y={})",
        tip_pos.1,
        row_pos.1,
        rt.state.sidebar_scroll_y
    );

    // Drag a visible tab toward the bottom edge of the overflowing sidebar -> auto-scrolls down!
    rt.update(|s, tx| {
        s.hovered_tab_id = None;
        tx.scroll_to_y("sidebar-scroll", 0.0);
    });
    rt.frame(1.0 / 60.0);
    rt.frame(1.0 / 60.0);
    let first_id = rt.state.tabs[0].id;
    let start_row = rt.find(&format!("tab-row-{first_id}")).expect("first tab row");
    let start_scroll = rt.state.sidebar_scroll_y;
    rt.pointer_down(start_row.0, start_row.1);
    rt.frame(1.0 / 60.0);
    // Drag down into the bottom auto-scroll edge zone (window height 640, edge 36 -> y = 625)
    rt.pointer_move(start_row.0, 625.0);
    rt.frame(1.0 / 60.0);
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state.sidebar_scroll_y > start_scroll,
        "dragging near bottom edge must auto-scroll sidebar: before={start_scroll}, after={}",
        rt.state.sidebar_scroll_y
    );
    rt.pointer_up(start_row.0, 625.0);
    rt.frame(1.0 / 60.0);
}

#[test]
fn overlay_scrollbar_fades_out_smoothly_and_preserves_thumb_grab_offset() {
    use crate::state::{SCROLLBAR_FADE_SECS, SCROLLBAR_IDLE_SECS};

    let mut rt = make_headless_app();
    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        for i in 0..200 {
            tab.engine.feed(format!("scroll-line-{i:03}\r\n").as_bytes());
        }
    });
    rt.frame(1.0 / 60.0);

    // PageUp activates split scrollback and arms full-opacity overlay scrollbar
    rt.key(KeyEvent { key: Key::PageUp, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!((rt.state.scrollbar_opacity() - 1.0).abs() < 1e-4);
    assert!(rt.find("overlay-scrollbar-thumb").is_some());

    // Pressing inside the thumb (offset from thumb center) must NOT jump display_offset!
    let thumb_center = rt.find("overlay-scrollbar-thumb").expect("scrollbar thumb");
    let offset_before = rt.state.active_tab().unwrap().engine.display_offset();
    // Grab near the upper part of the thumb (8px above center)
    rt.pointer_down(thumb_center.0, thumb_center.1 - 8.0);
    rt.frame(1.0 / 60.0);
    let offset_on_down = rt.state.active_tab().unwrap().engine.display_offset();
    assert_eq!(
        offset_on_down, offset_before,
        "pressing inside scrollbar thumb must preserve grab offset without jumping"
    );
    // Dragging up by 30px moves further into scrollback history
    rt.pointer_move(thumb_center.0, thumb_center.1 - 38.0);
    rt.frame(1.0 / 60.0);
    let offset_after_drag = rt.state.active_tab().unwrap().engine.display_offset();
    assert!(
        offset_after_drag > offset_before,
        "dragging thumb up must increase scrollback offset: {offset_before} -> {offset_after_drag}"
    );
    rt.pointer_up(thumb_center.0, thumb_center.1 - 38.0);
    rt.pointer_leave();
    rt.frame(1.0 / 60.0);

    // Clicking on the track well above the thumb jumps directly to higher history
    rt.pointer_down(thumb_center.0, 20.0);
    rt.frame(1.0 / 60.0);
    let offset_after_track = rt.state.active_tab().unwrap().engine.display_offset();
    assert!(
        offset_after_track > offset_after_drag,
        "track click near top must jump near top of history"
    );
    rt.pointer_up(thumb_center.0, 20.0);
    rt.pointer_leave();
    rt.frame(1.0 / 60.0);

    // Smooth fade-out after SCROLLBAR_IDLE_SECS: midpoint has 0 < opacity < 1, end hides completely
    let mid_fade_t = rt.state.scrollbar_visible_until + SCROLLBAR_FADE_SECS * 0.5;
    rt.update(|s, _| {
        s.poll_background(mid_fade_t);
    });
    rt.frame(1.0 / 60.0);
    let mid_op = rt.state.scrollbar_opacity();
    assert!(
        mid_op > 0.05 && mid_op < 0.95,
        "expected intermediate fade opacity, got {mid_op}"
    );
    assert!(rt.find("overlay-scrollbar-thumb").is_some());

    let done_t = rt.state.scrollbar_visible_until + SCROLLBAR_FADE_SECS + 0.05;
    rt.update(|s, _| {
        assert!(s.poll_background(done_t));
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.scrollbar_opacity(), 0.0);
    assert!(rt.find("overlay-scrollbar-thumb").is_none());
    let _ = SCROLLBAR_IDLE_SECS;
}

#[test]
fn take_changed_window_title_deduplicates_unchanged_titles() {
    let mut state = AppState::new_headless_unlocked(80, 24);
    assert_eq!(
        state.take_changed_window_title().as_deref(),
        Some("bash — fooltty")
    );
    assert_eq!(state.take_changed_window_title(), None);

    state.tabs[0].engine.feed(b"\x1b]0;cargo test\x07");
    assert_eq!(
        state.take_changed_window_title().as_deref(),
        Some("cargo test — fooltty")
    );
    assert_eq!(state.take_changed_window_title(), None);
}

#[test]
fn poll_refreshes_window_title_even_when_background_idle() {
    let mut rt = make_headless_app();
    // Pre-populate window_size == observed_window (as live reload / startup does) with no pending
    // scroll or PTY activity so `poll_background` returns false.
    let mut changed = true;
    rt.update(|s, tx| {
        s.pending_scroll_active_tab = false;
        assert_eq!(s.last_window_title_for_test(), "");
        changed = crate::poll(s, 0.0, tx);
    });
    assert!(!changed, "idle poll with matching window_size should not claim background change");
    assert_eq!(rt.state.last_window_title_for_test(), "bash — fooltty");

    // Switching active tab or updating title without background change still refreshes OS title.
    rt.update(|s, tx| {
        s.tabs[0].engine.feed(b"\x1b]0;vim main.rs\x07");
        changed = crate::poll(s, 0.0, tx);
    });
    assert!(!changed);
    assert_eq!(rt.state.last_window_title_for_test(), "vim main.rs — fooltty");
}

#[test]
fn overlay_scrollbar_hit_zone_omitted_without_history() {
    let mut rt = make_headless_app();
    assert_eq!(rt.state.active_tab().unwrap().engine.history_size(), 0);
    assert!(
        rt.find("overlay-scrollbar").is_none(),
        "empty-history terminal must not mount an invisible scrollbar hit zone over right-edge cells"
    );

    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        for i in 0..80 {
            tab.engine.feed(format!("line {i}\r\n").as_bytes());
        }
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.active_tab().unwrap().engine.history_size() > 0);
    assert!(rt.find("overlay-scrollbar").is_some());
}

#[test]
fn status_tab_button_sits_left_of_new_tab_logs_internal_messages_and_isolates_input() {
    use term_core::log::LogLevel;

    let mut rt = make_headless_app();
    assert_eq!(rt.state.tabs.len(), 1);
    assert!(!rt.state.status_open);
    assert!(rt.find("status-tab-view").is_none());

    // Button must exist strictly to the left of the `+` new tab button on the same header row.
    let (status_x, status_y) = rt
        .find("status-tab-btn")
        .expect("status-tab-btn must be rendered");
    let (new_x, new_y) = rt
        .find("new-tab-btn")
        .expect("new-tab-btn must be rendered");
    assert!(
        status_x < new_x && (status_y - new_y).abs() < 1.0,
        "status button ({status_x}, {status_y}) must sit left of new-tab button ({new_x}, {new_y})"
    );

    // Record an internal warning via the shared term-core log hub and poll it into AppState.
    term_core::log::log_warn("status-ui-test-warning");
    rt.update(|s, _| {
        s.poll_background(1.0);
        s.log_status(LogLevel::Error, "status-ui-test-error");
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.status_unread_level, Some(LogLevel::Error));

    // Clicking the status button opens the status tab WITHOUT adding a sidebar tab row.
    rt.click("status-tab-btn");
    rt.frame(1.0 / 60.0);
    assert!(rt.state.status_open);
    assert_eq!(rt.state.tabs.len(), 1, "status tab must not create a tab bar entry");
    assert_eq!(rt.state.status_unread_level, None);
    assert!(rt.find("status-tab-view").is_some());
    assert!(rt.find("live-grid").is_none());
    assert_eq!(
        rt.state.take_changed_window_title().as_deref(),
        Some("Status — fooltty")
    );
    assert!(
        rt.tree
            .iter_nodes()
            .any(|n| n.text().is_some_and(|t| t.content.contains("status-ui-test-warning"))),
        "status view must display drained term_core::log messages"
    );
    assert!(
        rt.tree
            .iter_nodes()
            .any(|n| n.text().is_some_and(|t| t.content.contains("status-ui-test-error"))),
        "status view must display error log entries"
    );

    // Typing while viewing the status tab must NOT leak into the hidden terminal PTY.
    rt.state.tabs[0].test_pty_writes.borrow_mut().clear();
    rt.key(KeyEvent { key: Key::Text("x".into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state.tabs[0].test_pty_writes.borrow().is_empty(),
        "keys pressed in status tab must not leak to hidden PTY"
    );

    // Ctrl+Shift+W closes the status tab back to the terminal without closing the shell tab.
    rt.key(KeyEvent { key: Key::Command('w'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.status_open);
    assert_eq!(rt.state.tabs.len(), 1);
    assert!(rt.find("live-grid").is_some());

    // Reopen via status button, clear log, then close via Escape.
    rt.click("status-tab-btn");
    rt.frame(1.0 / 60.0);
    assert!(rt.state.status_open);
    rt.click("status-clear-btn");
    rt.frame(1.0 / 60.0);
    assert!(rt.state.status_entries.is_empty());
    assert!(rt.find("status-empty-label").is_some());

    rt.key(KeyEvent { key: Key::Escape, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.status_open);
    assert!(rt.find("live-grid").is_some());

    // Even with a single terminal tab, Ctrl+Tab / Ctrl+Shift+Tab cycles into and out of Status.
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::CTRL });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.status_open);
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.status_open);

    // Opening status tab and clicking `+` spawns a new tab directly below Status (index 0),
    // without inheriting the hidden terminal tab's CWD (consistent with spawning the first tab).
    let orig_tab_id = rt.state.tabs[0].id;
    let tab_cwd = std::env::temp_dir();
    rt.update(|s, _| {
        s.tabs[0].engine.set_osc7_cwd(Some(tab_cwd.clone()));
    });
    rt.click("status-tab-btn");
    rt.frame(1.0 / 60.0);
    assert!(rt.state.status_open);
    rt.click("new-tab-btn");
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.status_open);
    assert_eq!(rt.state.tabs.len(), 2);
    assert_eq!(
        rt.state.tabs[1].id, orig_tab_id,
        "tab spawned from Status must be inserted at index 0 (directly below Status)"
    );
    assert_eq!(rt.state.active_tab_id, rt.state.tabs[0].id);
    assert_eq!(
        rt.state.tabs[0].detected_cwd(),
        None,
        "tab spawned from Status must not inherit the previously active terminal tab's CWD"
    );
}

#[test]
fn resize_only_updates_visible_tab_and_lazily_resizes_inactive_tabs_on_focus() {
    let mut state = AppState::new_headless_unlocked(80, 24);
    state.window_size = (1000.0, 640.0);
    state.observed_window.set((1000.0, 640.0, 1.0));
    state.sync_pty_dimensions();

    let inactive_id = state.tabs[0].id;
    let active_id = state.spawn_tab_below_active(None).unwrap();
    assert_eq!(state.active_tab_id, active_id);

    let (cols0, rows0, _) = state.compute_grid_dims();
    for tab in &mut state.tabs {
        tab.engine.feed(b"some content to reflow\r\n");
    }
    let inactive_gen0 = state.tabs.iter().find(|t| t.id == inactive_id).unwrap().engine.generation();
    let active_gen0 = state.tabs.iter().find(|t| t.id == active_id).unwrap().engine.generation();
    assert_eq!(
        (
            state.tabs.iter().find(|t| t.id == inactive_id).unwrap().engine.cols(),
            state.tabs.iter().find(|t| t.id == inactive_id).unwrap().engine.rows(),
        ),
        (cols0, rows0)
    );
    assert_eq!(
        (
            state.tabs.iter().find(|t| t.id == active_id).unwrap().engine.cols(),
            state.tabs.iter().find(|t| t.id == active_id).unwrap().engine.rows(),
        ),
        (cols0, rows0)
    );

    // 1. Window resize immediately updates only the active tab.
    state.observed_window.set((1300.0, 800.0, 1.0));
    assert!(state.poll_background(1.0));
    let (cols1, rows1, _) = state.compute_grid_dims();
    assert_ne!((cols1, rows1), (cols0, rows0));

    let active = state.tabs.iter().find(|t| t.id == active_id).unwrap();
    assert_eq!((active.engine.cols(), active.engine.rows()), (cols1, rows1));
    assert!(active.engine.generation() > active_gen0);
    let active_gen1 = active.engine.generation();

    let inactive = state.tabs.iter().find(|t| t.id == inactive_id).unwrap();
    assert_eq!((inactive.engine.cols(), inactive.engine.rows()), (cols0, rows0));
    assert_eq!(inactive.engine.generation(), inactive_gen0);

    // 2. Sidebar resize while the status tab is open defers resizing both terminal tabs
    //    until the status tab is closed.
    state.open_status_tab();
    state.sidebar_width = (state.sidebar_width + 120.0).min(crate::state::MAX_SIDEBAR_WIDTH);
    let (cols2, rows2, _) = state.compute_grid_dims();
    assert_ne!(cols2, cols1);
    state.sync_pty_dimensions();

    let active = state.tabs.iter().find(|t| t.id == active_id).unwrap();
    assert_eq!((active.engine.cols(), active.engine.rows()), (cols1, rows1));
    assert_eq!(active.engine.generation(), active_gen1);
    let inactive = state.tabs.iter().find(|t| t.id == inactive_id).unwrap();
    assert_eq!((inactive.engine.cols(), inactive.engine.rows()), (cols0, rows0));
    assert_eq!(inactive.engine.generation(), inactive_gen0);

    state.close_status_tab();
    let active = state.tabs.iter().find(|t| t.id == active_id).unwrap();
    assert_eq!((active.engine.cols(), active.engine.rows()), (cols2, rows2));
    assert!(active.engine.generation() > active_gen1);
    let inactive = state.tabs.iter().find(|t| t.id == inactive_id).unwrap();
    assert_eq!((inactive.engine.cols(), inactive.engine.rows()), (cols0, rows0));
    assert_eq!(inactive.engine.generation(), inactive_gen0);

    // 3. Focusing the inactive tab lazily resizes it to the current dimensions.
    state.focus_tab(inactive_id);
    let inactive = state.tabs.iter().find(|t| t.id == inactive_id).unwrap();
    assert_eq!((inactive.engine.cols(), inactive.engine.rows()), (cols2, rows2));
    assert!(inactive.engine.generation() > inactive_gen0);
}

