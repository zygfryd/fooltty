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
fn vt_snapshot_roundtrip_preserves_primary_cursor_under_alt_screen() {
    // 1. Primary screen with no scrollback and cursor mid-screen (row 2, col 11).
    let mut engine = TerminalEngine::new(40, 10);
    engine.feed(b"first line\r\nsecond line\r\n$ vim notes");
    let (orig_col, orig_row, _, _) = engine.cursor();
    assert_eq!((orig_col, orig_row), (11, 2));

    engine.feed(b"\x1b[?1049h\x1b[5;8HALT_TUI");
    let (alt_col, alt_row, _, _) = engine.cursor();
    assert_eq!((alt_col, alt_row), (14, 4));

    let snap = engine.export_vt_snapshot();
    let mut restored = TerminalEngine::new(40, 10);
    restored.restore_vt_snapshot(&snap);
    assert!(restored.is_alt_screen());
    let (r_alt_col, r_alt_row, _, _) = restored.cursor();
    assert_eq!((r_alt_col, r_alt_row), (14, 4));

    restored.feed(b"\x1b[?1049l");
    assert!(!restored.is_alt_screen());
    let (r_pri_col, r_pri_row, _, _) = restored.cursor();
    assert_eq!((r_pri_col, r_pri_row), (11, 2));
    assert_eq!(restored.history_size(), 0);

    // 2. Primary screen with scrollback and cursor repositioned to (row 3, col 17).
    let mut engine2 = TerminalEngine::new(40, 6);
    for i in 0..12 {
        engine2.feed(format!("hist-{i:02}\r\n").as_bytes());
    }
    engine2.feed(b"\x1b[4;18H");
    let (orig_col2, orig_row2, _, _) = engine2.cursor();
    assert_eq!((orig_col2, orig_row2), (17, 3));
    let orig_hist = engine2.history_size();
    assert!(orig_hist >= 6);

    engine2.feed(b"\x1b[?1049h\x1b[2;3HEDITOR");
    let snap2 = engine2.export_vt_snapshot();
    let mut restored2 = TerminalEngine::new(40, 6);
    restored2.restore_vt_snapshot(&snap2);
    assert!(restored2.is_alt_screen());

    restored2.feed(b"\x1b[?1049l");
    assert!(!restored2.is_alt_screen());
    let (r_pri_col2, r_pri_row2, _, _) = restored2.cursor();
    assert_eq!((r_pri_col2, r_pri_row2), (17, 3));
    assert_eq!(restored2.history_size(), orig_hist);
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

#[test]
fn osc133_tracks_prompts_commands_output_exit_codes_and_chunk_splits() {
    let mut engine = TerminalEngine::new(20, 10);
    assert!(!engine.has_osc133_prompts());

    // Command 1: BEL terminators, split mid-sequence across feed() calls, plus continuation prompt k=s.
    let cmd1 = concat!(
        "\x1b]133;A\x07$ \x1b]133;B\x07echo hello world\r\n",
        "\x1b]133;A;k=s\x07> \x1b]133;B\x07",
        "\x1b]133;C\x07hello\r\nworld\r\n",
        "\x1b]133;D;0;aid=42\x07",
    );
    for chunk in cmd1.as_bytes().chunks(3) {
        engine.feed(chunk);
    }

    // Command 2: ST terminators, 133;C emitted BEFORE \r\n, output without trailing newline, exit 127.
    engine.feed(
        b"\x1b]133;A;k=i\x1b\\$ \x1b]133;B\x1b\\printf ok\x1b]133;C\x1b\\\r\nok\x1b]133;D;127\x1b\\\r\n",
    );

    // Command 3: Same-line prompt redraw (SIGWINCH / async prompt) must not duplicate the block.
    engine.feed(b"\x1b]133;A\x07$ \x1b]133;B\x07\r\x1b[K\x1b]133;A\x07[git] $ \x1b]133;B\x07draft");

    assert!(engine.has_osc133_prompts());
    let blocks = engine.command_blocks();
    assert_eq!(blocks.len(), 3, "blocks={blocks:?}");
    assert_eq!(blocks[0].exit_code, Some(0));
    assert_eq!(blocks[1].exit_code, Some(127));
    assert_eq!(blocks[2].exit_code, None);

    // Command 1 starts on line 0: command text and output text.
    assert_eq!(
        engine.command_text_at(GridPos::new(0, 0)).as_deref(),
        Some("echo hello world\n>")
    );
    assert_eq!(
        engine.output_text_at(GridPos::new(2, 1)).as_deref(),
        Some("hello\nworld")
    );

    // Command 2: 133;C before \r\n strips the single leading empty newline, preserves no-newline output.
    let cmd2_line = blocks[1].prompt_start.line;
    assert_eq!(
        engine.command_text_at(GridPos::new(cmd2_line, 3)).as_deref(),
        Some("printf ok")
    );
    assert_eq!(
        engine.output_text_at(GridPos::new(cmd2_line + 1, 0)).as_deref(),
        Some("ok")
    );

    // Command 3 (active open prompt): command text works, output is None, and last_command_output
    // skips the fresh prompt to return Command 2's output.
    let cmd3_line = blocks[2].prompt_start.line;
    assert_eq!(
        engine.command_text_at(GridPos::new(cmd3_line, 0)).as_deref(),
        Some("draft")
    );
    assert_eq!(engine.output_text_at(GridPos::new(cmd3_line, 0)), None);
    assert_eq!(engine.last_command_output().as_deref(), Some("ok"));

    // Blank viewport row below the latest prompt returns None.
    assert_eq!(engine.command_text_at(GridPos::new(9, 0)), None);
    assert_eq!(engine.output_text_at(GridPos::new(9, 0)), None);
}

#[test]
fn osc133_handles_full_width_input_needs_wrap_output() {
    let mut engine = TerminalEngine::new(5, 4);
    // Exact 5-char output with no trailing newline leaves cursor.input_needs_wrap == true when 133;D arrives.
    engine.feed(b"\x1b]133;A\x07$ \x1b]133;B\x07cat\r\n\x1b]133;C\x0712345\x1b]133;D;0\x07\r\n");
    assert_eq!(engine.last_command_output().as_deref(), Some("12345"));
    assert_eq!(
        engine.command_text_at(GridPos::new(0, 0)).as_deref(),
        Some("cat")
    );
}

#[test]
fn osc133_tracks_scrolling_prompt_jumps_clear_alt_screen_and_ring_buffer_eviction() {
    let mut engine = TerminalEngine::new(40, 6);

    // Emit 5 commands, each printing 4 lines so early prompts scroll into scrollback.
    for i in 0..5 {
        let s = format!(
            "\x1b]133;A\x07$ \x1b]133;B\x07cmd-{i}\r\n\x1b]133;C\x07out-{i}-a\r\nout-{i}-b\r\nout-{i}-c\r\n\x1b]133;D;0\x07"
        );
        engine.feed(s.as_bytes());
    }
    engine.feed(b"\x1b]133;A\x07$ \x1b]133;B\x07");

    let prompt_lines: Vec<i32> = engine
        .command_blocks()
        .iter()
        .map(|b| b.prompt_start.line)
        .collect();
    assert_eq!(prompt_lines.len(), 6);
    assert!(prompt_lines[0] < 0, "oldest prompt must be in scrollback: {prompt_lines:?}");

    // Verify command & output extraction from scrollback coordinates.
    assert_eq!(
        engine.command_text_at(GridPos::new(prompt_lines[0], 0)).as_deref(),
        Some("cmd-0")
    );
    assert_eq!(
        engine.output_text_at(GridPos::new(prompt_lines[0] + 1, 0)).as_deref(),
        Some("out-0-a\nout-0-b\nout-0-c")
    );

    // Jump backwards through every scrollback prompt.
    let neg_prompts: Vec<i32> = prompt_lines.iter().copied().filter(|&l| l < 0).collect();
    assert!(neg_prompts.len() >= 3);
    for &expected in neg_prompts.iter().rev() {
        assert!(engine.jump_prev_prompt());
        assert_eq!(engine.display_offset(), (-expected) as usize);
    }
    assert!(!engine.jump_prev_prompt(), "cannot jump above oldest prompt");

    // Jump forward through scrollback prompts and collapse back to live view.
    for &expected in neg_prompts.iter().skip(1) {
        assert!(engine.jump_next_prompt());
        assert_eq!(engine.display_offset(), (-expected) as usize);
    }
    assert!(engine.jump_next_prompt(), "final next-prompt must collapse to live view");
    assert_eq!(engine.display_offset(), 0);
    assert!(!engine.jump_next_prompt());

    // Alternate screen ignores alt-screen OSC 133 and preserves primary blocks.
    let count_before_alt = engine.command_blocks().len();
    engine.feed(b"\x1b[?1049h\x1b]133;A\x07alt\x1b]133;C\x07altout\x1b]133;D;0\x07");
    assert!(!engine.jump_prev_prompt());
    assert_eq!(engine.last_command_output(), None);
    engine.feed(b"\x1b[?1049l");
    assert_eq!(engine.command_blocks().len(), count_before_alt);
    assert_eq!(
        engine.last_command_output().as_deref(),
        Some("out-4-a\nout-4-b\nout-4-c")
    );

    // CSI 2J clears viewport by scrolling non-empty primary rows into scrollback.
    let p_last_before_clear = engine.command_blocks().back().unwrap().prompt_start.line;
    engine.feed(b"\x1b[2J\x1b[H");
    let p_last_after_clear = engine.command_blocks().back().unwrap().prompt_start.line;
    assert!(
        p_last_after_clear < p_last_before_clear,
        "CSI 2J must shift primary prompt into scrollback"
    );

    // Ring-buffer saturation: push > 10,000 lines after a fresh command, then emit another command.
    engine.feed(b"\x1b]133;A\x07$ \x1b]133;B\x07early-evicted\r\n\x1b]133;C\x07bye\r\n\x1b]133;D;0\x07");
    let bulk: String = (0..10_050).map(|i| format!("filler-{i:05}\r\n")).collect();
    engine.feed(bulk.as_bytes());
    engine.feed(b"\x1b]133;A\x07$ \x1b]133;B\x07after-overflow\r\n\x1b]133;C\x07survivor-1\r\nsurvivor-2\r\n\x1b]133;D;0\x07");
    // Push a few more lines past the full ring buffer to confirm shifts stay exact at capacity.
    for i in 0..10 {
        engine.feed(format!("tail-{i}\r\n").as_bytes());
    }
    let last_block = engine.command_blocks().back().unwrap();
    assert_eq!(
        engine.command_text_at(last_block.prompt_start).as_deref(),
        Some("after-overflow")
    );
    assert_eq!(
        engine.output_text_at(last_block.prompt_start).as_deref(),
        Some("survivor-1\nsurvivor-2")
    );
    assert!(
        engine.command_blocks().len() < 4,
        "evicted commands past 10k scrollback must be pruned"
    );

    // CSI 3J drops history blocks; RIS clears everything.
    engine.feed(b"\x1b[3J");
    assert!(engine.command_blocks().iter().all(|b| b.prompt_start.line >= 0));
    engine.feed(b"\x1b]133;A\x07$ \x1b]133;B\x07alive");
    assert!(engine.has_osc133_prompts());
    engine.feed(b"\x1bc");
    assert!(!engine.has_osc133_prompts());
}

#[test]
fn osc133_remaps_marks_across_width_reflow_and_height_resize() {
    let mut engine = TerminalEngine::new(40, 8);
    engine.feed(
        b"\x1b]133;A\x07$ \x1b]133;B\x07echo alpha beta gamma delta\r\n\x1b]133;C\x070123456789abcdefghij0123456789\r\n\x1b]133;D;0\x07",
    );
    engine.feed(
        b"\x1b]133;A\x07$ \x1b]133;B\x07second\r\n\x1b]133;C\x07second-out\r\n\x1b]133;D;0\x07",
    );

    // Narrow to 15 cols (wraps both command 1 and its output across multiple physical rows).
    engine.resize(15, 6, 9, 19);
    let b0 = engine.command_blocks()[0].clone();
    let b1 = engine.command_blocks()[1].clone();
    assert_eq!(
        engine.command_text_at(b0.prompt_start).as_deref(),
        Some("echo alpha beta gamma delta")
    );
    assert_eq!(
        engine.output_text_at(b0.prompt_start).as_deref(),
        Some("0123456789abcdefghij0123456789")
    );
    assert_eq!(
        engine.command_text_at(b1.prompt_start).as_deref(),
        Some("second")
    );
    assert_eq!(
        engine.output_text_at(b1.prompt_start).as_deref(),
        Some("second-out")
    );

    // Widen back to 50 cols and grow height to 12 rows (unwraps lines & pulls history back).
    engine.resize(50, 12, 9, 19);
    let b0 = engine.command_blocks()[0].clone();
    let b1 = engine.command_blocks()[1].clone();
    assert_eq!(
        engine.command_text_at(b0.prompt_start).as_deref(),
        Some("echo alpha beta gamma delta")
    );
    assert_eq!(
        engine.output_text_at(b0.prompt_start).as_deref(),
        Some("0123456789abcdefghij0123456789")
    );
    assert_eq!(
        engine.command_text_at(b1.prompt_start).as_deref(),
        Some("second")
    );
    assert_eq!(
        engine.output_text_at(b1.prompt_start).as_deref(),
        Some("second-out")
    );
}

#[test]
fn osc133_survives_vt_snapshot_roundtrip_primary_and_alt_screen() {
    let mut engine = TerminalEngine::new(40, 6);
    for i in 0..4 {
        let s = format!(
            "\x1b]133;A\x07$ \x1b]133;B\x07run-{i}\r\n\x1b]133;C\x07res-{i}-1\r\nres-{i}-2\r\n\x1b]133;D;{i}\x07"
        );
        engine.feed(s.as_bytes());
    }
    let snap = engine.export_vt_snapshot();
    assert_eq!(snap.command_blocks.len(), 4);

    let mut restored = TerminalEngine::new(40, 6);
    restored.restore_vt_snapshot(&snap);
    assert_eq!(restored.command_blocks().len(), 4);
    let first = restored.command_blocks()[0].clone();
    assert_eq!(
        restored.command_text_at(first.prompt_start).as_deref(),
        Some("run-0")
    );
    assert_eq!(
        restored.output_text_at(first.prompt_start).as_deref(),
        Some("res-0-1\nres-0-2")
    );
    assert!(restored.jump_prev_prompt());

    // Roundtrip while alternate screen is active: exiting alt screen must still have OSC 133 marks.
    engine.feed(b"\x1b[?1049hALT_VIEW");
    let alt_snap = engine.export_vt_snapshot();
    let mut restored_alt = TerminalEngine::new(40, 6);
    restored_alt.restore_vt_snapshot(&alt_snap);
    assert!(restored_alt.is_alt_screen());
    restored_alt.feed(b"\x1b[?1049l");
    assert_eq!(restored_alt.command_blocks().len(), 4);
    assert_eq!(
        restored_alt.last_command_output().as_deref(),
        Some("res-3-1\nres-3-2")
    );
}

#[test]
fn vt_snapshot_reapplies_new_palette_and_default_cursor_shape_on_reload() {
    let old_palette = ColorPalette::default();
    let mut new_palette = old_palette;
    new_palette.ansi[1] = RgbColor::new(0xaa, 0x22, 0x33); // custom red

    let mut engine =
        TerminalEngine::with_options(40, 6, DEFAULT_SCROLLBACK_LINES, old_palette, TermCursorShape::Block);
    engine.feed(b"\x1b[31mR\x1b[38;2;1;2;3mT\x1b[0m");
    let snap = engine.export_vt_snapshot();

    let mut restored = TerminalEngine::with_options(
        40,
        6,
        DEFAULT_SCROLLBACK_LINES,
        new_palette,
        TermCursorShape::Beam,
    );
    restored.restore_vt_snapshot(&snap);

    let row0 = restored.snapshot_rows(0, 1);
    assert_eq!(row0[0].cells[0].ch, 'R');
    assert_eq!(
        row0[0].cells[0].fg,
        RgbColor::new(0xaa, 0x22, 0x33),
        "ANSI named red must re-resolve against the reloaded palette"
    );
    assert_eq!(row0[0].cells[1].ch, 'T');
    assert_eq!(
        row0[0].cells[1].fg,
        RgbColor::new(1, 2, 3),
        "truecolor cells must remain unchanged across palette reload"
    );
    let (_, _, shape, _) = restored.cursor();
    assert_eq!(
        shape,
        TermCursorShape::Beam,
        "default cursor shape must update to the reloaded config default"
    );

    // Explicit DECSCUSR override (Underline) must be preserved across reload.
    engine.feed(b"\x1b[4 q");
    let override_snap = engine.export_vt_snapshot();
    let mut restored_override = TerminalEngine::with_options(
        40,
        6,
        DEFAULT_SCROLLBACK_LINES,
        new_palette,
        TermCursorShape::Beam,
    );
    restored_override.restore_vt_snapshot(&override_snap);
    let (_, _, override_shape, _) = restored_override.cursor();
    assert_eq!(
        override_shape,
        TermCursorShape::Underline,
        "explicit DECSCUSR override must survive live reload"
    );
}


