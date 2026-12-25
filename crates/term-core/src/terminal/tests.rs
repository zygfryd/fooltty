use super::*;

#[test]
fn scrollback_holds_at_least_10000_lines_and_anchors_offset() {
    let mut engine = TerminalEngine::new(80, 10);
    for i in 0..10_050 {
        engine.feed(format!("line-{i:05}\r\n").as_bytes());
    }
    assert!(engine.history_size() >= 10_000, "history_size={}", engine.history_size());

    engine.scroll_delta(50);
    assert_eq!(engine.display_offset(), 50);
    engine.feed(b"new-live-line\r\n");
    assert!(engine.display_offset() >= 50);

    let ev = engine.feed(b"\x1b[?1049hALT");
    assert!(ev.entered_alt_screen);
    assert!(engine.is_alt_screen());
    assert_eq!(engine.display_offset(), 0);

    engine.feed(b"\x1b[?1049l");
    assert!(!engine.is_alt_screen());
    assert_eq!(engine.display_offset(), 0);
}

#[test]
fn scroll_and_selection_do_not_bump_content_generation() {
    let mut engine = TerminalEngine::new(20, 4);
    for i in 0..10 {
        engine.feed(format!("line{i}\r\n").as_bytes());
    }
    let before = engine.generation();
    engine.scroll_delta(3);
    engine.scroll_to_offset(1);
    engine.start_selection(GridPos::new(0, 0), SelectionKind::Simple);
    engine.update_selection(GridPos::new(0, 2));
    engine.clear_selection();
    engine.scroll_to_bottom();
    assert_eq!(engine.generation(), before);

    engine.feed(b"x");
    assert_eq!(engine.generation(), before.wrapping_add(1));
}

#[test]
fn search_supports_literal_regex_case_toggle_and_invalid_regex() {
    let mut engine = TerminalEngine::new(40, 5);
    for i in 0..20 {
        engine.feed(format!("Row {i}: Foo.Bar foo_bar FOO.BAR\r\n").as_bytes());
    }

    let lit_ci = engine.search(&SearchOptions {
        query: "Foo.Bar".into(),
        regex: false,
        match_case: false,
    });
    assert!(lit_ci.error.is_none());
    assert_eq!(lit_ci.matches.len(), 40);

    let lit_cs = engine.search(&SearchOptions {
        query: "Foo.Bar".into(),
        regex: false,
        match_case: true,
    });
    assert_eq!(lit_cs.matches.len(), 20);

    let lit_lower_cs = engine.search(&SearchOptions {
        query: "foo_bar".into(),
        regex: false,
        match_case: true,
    });
    assert_eq!(lit_lower_cs.matches.len(), 20);

    let re_ci = engine.search(&SearchOptions {
        query: "foo.bar".into(),
        regex: true,
        match_case: false,
    });
    assert!(re_ci.error.is_none());
    assert_eq!(re_ci.matches.len(), 60);

    let invalid = engine.search(&SearchOptions {
        query: "[unclosed".into(),
        regex: true,
        match_case: false,
    });
    assert!(invalid.error.is_some());
    assert!(invalid.matches.is_empty());
}

#[test]
fn detects_osc0_title_osc7_cwd_osc8_and_plain_urls_and_selection() {
    let mut engine = TerminalEngine::new(80, 10);
    let ev = engine.feed(
        b"\x1b]0;my-shell\x07\x1b]7;file://localhost/tmp/hello%20world\x07\x07visit https://example.com/a(b). and \x1b]8;;https://osc8.test/x\x1b\\click\x1b]8;;\x1b\\",
    );
    assert!(ev.bell);
    assert_eq!(engine.title(), Some("my-shell"));
    assert_eq!(engine.osc7_cwd(), Some(&PathBuf::from("/tmp/hello world")));
    assert_eq!(engine.link_at(0, 10).as_deref(), Some("https://example.com/a(b)"));
    assert_eq!(engine.link_at(0, 38).as_deref(), Some("https://osc8.test/x"));

    engine.start_selection(GridPos::new(0, 0), SelectionKind::Simple);
    engine.update_selection(GridPos::new(0, 4));
    assert_eq!(engine.selected_text().as_deref(), Some("visit"));
}

#[test]
fn word_and_line_selection_preserve_anchor_span_when_dragging_backward() {
    let mut engine = TerminalEngine::new(40, 5);
    engine.feed(b"alpha beta gamma\r\nsecond line here\r\n");

    // Double-click "gamma" (cols 11..=15), then drag left onto "beta" (col 7)
    engine.start_selection(GridPos::new(0, 13), SelectionKind::Word);
    assert_eq!(engine.selected_text().as_deref(), Some("gamma"));
    engine.update_selection(GridPos::new(0, 7));
    assert_eq!(engine.selected_text().as_deref(), Some("beta gamma"));

    // Triple-click line 1, then drag up onto line 0 -> both full lines remain selected
    engine.start_selection(GridPos::new(1, 3), SelectionKind::Line);
    assert_eq!(engine.selected_text().as_deref(), Some("second line here"));
    engine.update_selection(GridPos::new(0, 2));
    assert_eq!(engine.selected_text().as_deref(), Some("alpha beta gamma\nsecond line here"));
}

#[test]
fn vt_snapshot_roundtrip_preserves_scrollback_modes_cursor_and_alt_screen_primary_backup() {
    let mut engine = TerminalEngine::new(40, 6);
    for i in 0..12 {
        engine.feed(format!("\x1b[32mline-{i:02}\x1b[0m\r\n").as_bytes());
    }
    engine.feed(b"\x1b[?2004h\x1b[?1006h\x1b[?1h");
    engine.scroll_delta(3);
    let snap = engine.export_vt_snapshot();

    let mut restored = TerminalEngine::new(40, 6);
    restored.restore_vt_snapshot(&snap);
    assert!(restored.is_bracketed_paste());
    assert!(restored.is_sgr_mouse());
    assert!(restored.is_app_cursor());
    assert_eq!(restored.display_offset(), 3);
    assert!(restored.history_size() >= 6);

    // Now enter alt screen and snapshot -> exiting alt screen on restored engine must still
    // recover the underlying primary screen and scrollback!
    engine.feed(b"\x1b[?1049h\x1b[HALT_TUI_CONTENT");
    let alt_snap = engine.export_vt_snapshot();
    assert!(!alt_snap.primary_active);
    assert!(alt_snap.vt_replay.windows(8).any(|w| w == b"\x1b[?1049h"));

    let mut restored_alt = TerminalEngine::new(40, 6);
    restored_alt.restore_vt_snapshot(&alt_snap);
    assert!(restored_alt.is_alt_screen());
    let alt_row0: String =
        restored_alt.snapshot_rows(0, 1)[0].cells.iter().map(|c| c.ch).collect();
    assert!(alt_row0.contains("ALT_TUI_CONTENT"), "got: {alt_row0:?}");

    restored_alt.feed(b"\x1b[?1049l");
    assert!(!restored_alt.is_alt_screen());
    assert!(restored_alt.history_size() >= 6, "primary scrollback lost after alt-screen restart");
}

#[test]
fn osc7_scanner_fast_path_handles_plain_text_splits_bel_and_st() {
    let mut scanner = Osc7Scanner::default();
    assert_eq!(scanner.feed(b"plain text without any escape bytes"), None);
    assert_eq!(scanner.feed(b"prefix \x1b]7;file://host/first"), None);
    assert_eq!(
        scanner.feed(b"/dir%20one\x07 trailing \x1b]7;file://host/second\x1b\\done"),
        Some(PathBuf::from("/second"))
    );
    assert_eq!(scanner.feed(b"no esc here either"), None);
    assert_eq!(
        scanner.feed(b"\x1b]7;file://host/bel\x07"),
        Some(PathBuf::from("/bel"))
    );
    // Double ESC before ']' must still start OSC 7.
    assert_eq!(
        scanner.feed(b"\x1b\x1b]7;file://host/double\x07"),
        Some(PathBuf::from("/double"))
    );
}

#[test]
fn render_rows_matches_snapshot_rows_including_out_of_bounds() {
    let mut engine = TerminalEngine::new(12, 3);
    engine.feed(b"\x1b[31mhello\x1b[0m \x1b]8;;https://example.com\x1b\\hi\x1b]8;;\x1b\\");
    let snap = engine.snapshot_rows(-1, 5);
    let views: Vec<_> = engine.render_rows(-1, 5).collect();
    assert_eq!(snap.len(), views.len());
    for (r, v) in snap.iter().zip(views.iter()) {
        assert_eq!(r.grid_line, v.grid_line());
        assert_eq!(r.cells.len(), v.cols());
        assert_eq!(r.wraps, v.wraps());
        assert_eq!(r.has_wrap_spacer, v.has_wrap_spacer());
        let converted: Vec<_> = v.cells().map(CellView::to_render_cell).collect();
        assert_eq!(r.cells, converted);
    }
}

#[test]
fn tracks_mouse_modes_encodings_alternate_scroll_and_snapshot_roundtrip() {
    use crate::key_encode::MouseEncoding;

    let mut engine = TerminalEngine::new(80, 24);
    assert!(!engine.is_mouse_reporting());
    assert!(!engine.is_mouse_drag_reporting());
    assert!(!engine.is_mouse_motion_reporting());
    assert_eq!(engine.mouse_encoding(), MouseEncoding::Legacy);
    assert!(engine.is_alternate_scroll(), "DECSET 1007 defaults to enabled");

    // DECSET 1000 (click), 1002 (drag), 1003 (any-event motion)
    engine.feed(b"\x1b[?1000h");
    assert!(engine.is_mouse_reporting());
    assert!(!engine.is_mouse_drag_reporting());
    assert!(!engine.is_mouse_motion_reporting());

    engine.feed(b"\x1b[?1002h");
    assert!(engine.is_mouse_drag_reporting());
    assert!(!engine.is_mouse_motion_reporting());

    engine.feed(b"\x1b[?1003h");
    assert!(engine.is_mouse_drag_reporting());
    assert!(engine.is_mouse_motion_reporting());

    // DECSET 1005 (UTF-8) vs DECSET 1006 (SGR)
    engine.feed(b"\x1b[?1005h");
    assert!(engine.is_utf8_mouse());
    assert_eq!(engine.mouse_encoding(), MouseEncoding::Utf8);

    engine.feed(b"\x1b[?1006h");
    assert!(engine.is_sgr_mouse());
    assert_eq!(engine.mouse_encoding(), MouseEncoding::Sgr);

    // Disable 1006 -> falls back to 1005 (or Legacy if 1005 was replaced by alacritty_terminal)
    engine.feed(b"\x1b[?1006l\x1b[?1005h");
    assert_eq!(engine.mouse_encoding(), MouseEncoding::Utf8);

    // DECSET 1007 toggle
    engine.feed(b"\x1b[?1007l");
    assert!(!engine.is_alternate_scroll());

    // Snapshot roundtrip must preserve 1003, 1005, and disabled 1007
    let snap = engine.export_vt_snapshot();
    let mut restored = TerminalEngine::new(80, 24);
    restored.restore_vt_snapshot(&snap);
    assert!(restored.is_mouse_motion_reporting());
    assert_eq!(restored.mouse_encoding(), MouseEncoding::Utf8);
    assert!(!restored.is_alternate_scroll());

    restored.feed(b"\x1b[?1007h");
    assert!(restored.is_alternate_scroll());
}

#[test]
fn tracks_kitty_keyboard_modes_app_keypad_lnm_focus_and_snapshot_roundtrip() {
    use crate::key_encode::kitty_flags;

    let mut engine = TerminalEngine::new(80, 24);
    assert_eq!(engine.kitty_keyboard_flags(), 0);
    assert!(!engine.is_app_keypad());
    assert!(!engine.is_line_feed_new_line());
    assert!(!engine.is_focus_reporting());

    // Push Kitty keyboard flags (disambiguate + event types + alternate keys = 7) and query (?u)
    let ev = engine.feed(b"\x1b[>7u\x1b[?u");
    assert_eq!(
        engine.kitty_keyboard_flags(),
        kitty_flags::DISAMBIGUATE_ESC_CODES
            | kitty_flags::REPORT_EVENT_TYPES
            | kitty_flags::REPORT_ALTERNATE_KEYS
    );
    assert!(
        ev.pty_writes.iter().any(|w| w == b"\x1b[?7u"),
        "CSI ? u query must reply with active Kitty flags, got {:?}",
        ev.pty_writes
    );

    // Enable DECKPAM (ESC =), LNM (CSI 20 h), and DECSET 1004 focus reporting
    engine.feed(b"\x1b=\x1b[20h\x1b[?1004h");
    assert!(engine.is_app_keypad());
    assert!(engine.is_line_feed_new_line());
    assert!(engine.is_focus_reporting());

    // VT snapshot roundtrip preserves all keyboard & focus modes
    let snap = engine.export_vt_snapshot();
    let mut restored = TerminalEngine::new(80, 24);
    restored.restore_vt_snapshot(&snap);
    assert_eq!(restored.kitty_keyboard_flags(), 7);
    assert!(restored.is_app_keypad());
    assert!(restored.is_line_feed_new_line());
    assert!(restored.is_focus_reporting());

    // Pop/reset Kitty flags and DECKPNM (ESC >)
    restored.feed(b"\x1b[=0;1u\x1b>\x1b[20l\x1b[?1004l");
    assert_eq!(restored.kitty_keyboard_flags(), 0);
    assert!(!restored.is_app_keypad());
    assert!(!restored.is_line_feed_new_line());
    assert!(!restored.is_focus_reporting());
}
