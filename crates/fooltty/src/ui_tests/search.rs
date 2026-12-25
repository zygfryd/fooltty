use super::*;

#[test]
fn search_bar_left_alt_toggles_ignore_altgr_and_invalid_regex_indicator() {
    let mut rt = make_headless_app();
    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        for i in 0..40 {
            tab.engine.feed(format!("Log {i}: Alpha alpha ALPHA\r\n").as_bytes());
        }
    });
    rt.frame(1.0 / 60.0);

    rt.key(KeyEvent { key: Key::Command('f'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.search.open);
    assert!(rt.find("search-bar").is_some());

    rt.update(|s, _| {
        s.search.edit = rune::TextEdit::new("Alpha");
        s.refresh_search(false);
    });
    assert_eq!(rt.state.search.matches.len(), 120);

    rt.key(KeyEvent {
        key: Key::Modifier { modifier: Modifier::AltLeft, pressed: true },
        mods: Mods::ALT,
    });
    rt.key(KeyEvent { key: Key::Text("c".into()), mods: Mods::ALT });
    rt.key(KeyEvent {
        key: Key::Modifier { modifier: Modifier::AltLeft, pressed: false },
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.search.match_case);
    assert_eq!(rt.state.search.matches.len(), 40);

    rt.key(KeyEvent {
        key: Key::Modifier { modifier: Modifier::AltRight, pressed: true },
        mods: Mods::ALT,
    });
    rt.key(KeyEvent { key: Key::Text("c".into()), mods: Mods::ALT });
    rt.key(KeyEvent {
        key: Key::Modifier { modifier: Modifier::AltRight, pressed: false },
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.search.match_case, "Right Alt must never toggle match case");

    rt.set_key_modifier_state(KeyModifierState::default().with_alt_graph(true));
    rt.key(KeyEvent { key: Key::Text("x".into()), mods: Mods::ALT });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.search.regex, "AltGr must never toggle regex");
    rt.set_key_modifier_state(KeyModifierState::default());

    rt.key(KeyEvent {
        key: Key::Modifier { modifier: Modifier::AltLeft, pressed: true },
        mods: Mods::ALT,
    });
    rt.key(KeyEvent { key: Key::Text("x".into()), mods: Mods::ALT });
    rt.key(KeyEvent {
        key: Key::Modifier { modifier: Modifier::AltLeft, pressed: false },
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.search.regex);

    rt.update(|s, _| {
        s.search.edit = rune::TextEdit::new("[unclosed");
        s.refresh_search(false);
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.search.error.is_some());
    assert!(rt.find("search-invalid-regex").is_some());

    rt.key(KeyEvent { key: Key::Escape, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.search.open);
    assert!(rt.find("search-bar").is_none());
}

#[test]
fn search_input_preserves_standard_os_selection_and_editing_shortcuts() {
    let mut rt = make_headless_app();
    rt.key(KeyEvent { key: Key::Command('f'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.search.open);

    rt.key(KeyEvent { key: Key::Text("hello world".into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.search.edit.text, "hello world");

    // Shift+Left selects "world" (5 chars) and Backspace deletes only the selection
    for _ in 0..5 {
        rt.key(KeyEvent { key: Key::Left, mods: Mods::SHIFT });
    }
    rt.key(KeyEvent { key: Key::Backspace, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.search.edit.text, "hello ");

    // Ctrl+A selects all, typing replaces cleanly
    rt.key(KeyEvent { key: Key::Command('a'), mods: Mods::CTRL });
    rt.key(KeyEvent { key: Key::Text("fooltty".into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.search.edit.text, "fooltty");
}

#[test]
fn search_refresh_is_debounced_across_content_changes() {
    let mut state = AppState::new_headless_unlocked(80, 24);
    state.search.open = true;
    state.search.edit = rune::TextEdit::new("needle");
    state.clock_secs = 0.0;
    state.refresh_search(false);
    assert_eq!(state.search.matches.len(), 0);

    state.tabs[0].engine.feed(b"needle\r\n");
    state.poll_background(0.02);
    assert_eq!(state.search.matches.len(), 0, "search refresh should be coalesced");

    state.poll_background(0.12);
    assert_eq!(state.search.matches.len(), 1);
}
#[test]
fn search_input_revert_clears_pending_refresh_scroll_state() {
    let mut state = AppState::new_headless_unlocked(80, 24);
    let tab = &mut state.tabs[0];
    tab.engine.feed(b"alpha\r\n");
    state.search.open = true;
    state.search.edit = rune::TextEdit::new("alpha");
    state.refresh_search(false);
    assert_eq!(state.search.matches.len(), 1);

    state.search.edit = rune::TextEdit::new("alphax");
    state.request_search_refresh(true);
    assert!(state.search.pending_scroll);
    assert!(state.search.refresh_due_secs.is_some());

    state.search.edit = rune::TextEdit::new("alpha");
    state.request_search_refresh(true);
    assert!(!state.search.pending_scroll);
    assert!(state.search.refresh_due_secs.is_none());

    state.search.edit = rune::TextEdit::new("alphax");
    state.request_search_refresh(true);
    state.close_search();
    assert!(!state.search.open);
    assert!(!state.search.pending_scroll);
    assert!(state.search.refresh_due_secs.is_none());
}

#[test]
fn empty_search_query_does_not_schedule_refreshes_on_terminal_output() {
    let mut state = AppState::new_headless_unlocked(80, 24);
    state.search.open = true;
    state.refresh_search(false);
    assert!(!state.search_refresh_pending());

    state.tabs[0].engine.feed(b"streaming output line\r\n");
    assert!(
        !state.search_refresh_pending(),
        "empty query should not re-trigger search refreshes on every PTY chunk"
    );
}

#[test]
fn refresh_and_jump_search_skips_rescan_when_up_to_date_and_rescans_when_stale() {
    let mut state = AppState::new_headless_unlocked(80, 24);
    state.tabs[0].engine.feed(b"needle 1\r\nneedle 2\r\nneedle 3\r\n");
    state.search.open = true;
    state.search.edit = rune::TextEdit::new("needle");
    state.clock_secs = 1.0;
    state.refresh_search(false);
    assert_eq!(state.search.matches.len(), 3);
    assert_eq!(state.search.active_match, Some(2));

    // Stepping through matches while query/content are unchanged must not re-run full search.
    state.clock_secs = 5.0;
    state.refresh_and_jump_search(true);
    assert_eq!(state.search.active_match, Some(0));
    assert_eq!(
        state.search.last_refresh_secs,
        Some(1.0),
        "jumping between fresh search results must not re-scan scrollback"
    );

    // Once new output arrives, jumping refreshes before advancing.
    state.tabs[0].engine.feed(b"needle 4\r\n");
    state.clock_secs = 6.0;
    state.refresh_and_jump_search(true);
    assert_eq!(state.search.matches.len(), 4);
    assert_eq!(state.search.last_refresh_secs, Some(6.0));
    assert_eq!(state.search.active_match, Some(1));

    // Closing and reopening with the retained query marks results stale so jump refreshes cleanly.
    state.close_search();
    state.search.open = true;
    state.clock_secs = 7.0;
    state.refresh_and_jump_search(true);
    assert_eq!(state.search.matches.len(), 4);
    assert_eq!(state.search.last_refresh_secs, Some(7.0));
}


