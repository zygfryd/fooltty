use super::*;

#[test]
fn named_session_persists_encrypted_zstd_scrollback_per_tab_and_unnamed_does_not() {
    use term_core::scrollback_store::{derive_tab_key, load_chunk_plaintext};

    let base = std::env::temp_dir().join(format!(
        "fooltty-session-history-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);

    let mut state = AppState::new_headless_session(80, 24, "work-1");
    state.scrollback_state_home = Some(base.clone());
    state.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("hunter2");
    state.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("hunter2");
    state.submit_startup_password();
    wait_for_session_restore(&mut state);
    assert!(!state.is_startup_locked());

    let tab1 = state.tabs[0].id;
    let path1 = state.tab_history_path(tab1).expect("named session tab path");
    assert_eq!(
        path1,
        base.join("fooltty")
            .join("sessions")
            .join("work-1")
            .join(tab1.to_string())
            .join("1.fthy")
    );
    assert!(!path1.exists(), "no empty chunk is created before new scrollback arrives");

    let make_history = |marker: &str| {
        let mut input = String::new();
        for i in 0..80 {
            if i == 10 {
                input.push_str(marker);
            } else {
                input.push_str(&format!("padding line {i}"));
            }
            input.push_str("\r\n");
        }
        input
    };
    let history1 = make_history("persisted line one");
    state.feed_tab_output(tab1, history1.as_bytes());
    state.persist_scrollback_now();

    let tab2 = state.spawn_tab_below_active(None).expect("spawn second tab");
    assert_ne!(tab2, tab1);
    assert!(tab2 > tab1);
    let history2 = make_history("second tab history");
    state.feed_tab_output(tab2, history2.as_bytes());
    state.persist_scrollback_now();
    let path2 = state.tab_history_path(tab2).expect("second tab path");
    assert!(path2.exists());
    assert_ne!(path1, path2);

    let master = state.master_key.as_ref().expect("master key");
    let key1 = derive_tab_key(master, "work-1", tab1);
    let key2 = derive_tab_key(master, "work-1", tab2);
    assert_ne!(*key1, *key2);

    let raw1 = std::fs::read(&path1).unwrap();
    assert_eq!(raw1[0], term_core::scrollback_store::SCROLLBACK_FILE_VERSION);
    assert!(!raw1.windows(10).any(|w| w == b"persisted "));
    let plaintext1 = load_chunk_plaintext(&path1, master, "work-1", tab1, 1)
        .expect("decrypt tab 1 history");
    assert!(String::from_utf8_lossy(&plaintext1).contains("persisted line one"));
    let wrong_master = term_core::master_key::MasterKey::from_bytes([0x55; 32]);
    assert!(
        load_chunk_plaintext(&path1, &wrong_master, "work-1", tab1, 1).is_err(),
        "a different password/key must not decrypt this tab's history"
    );

    let plaintext2 = load_chunk_plaintext(&path2, master, "work-1", tab2, 1)
        .expect("decrypt tab 2 history");
    assert!(
        String::from_utf8_lossy(&plaintext2).contains("second tab history"),
        "plaintext2={:?}",
        String::from_utf8_lossy(&plaintext2)
    );

    // Unnamed sessions must not touch disk at all.
    let unnamed_base = base.join("unnamed");
    let mut unnamed = AppState::new_headless(80, 24);
    unnamed.scrollback_state_home = Some(unnamed_base.clone());
    unnamed.feed_tab_output(unnamed.tabs[0].id, history1.as_bytes());
    unnamed.persist_scrollback_now();
    assert!(!unnamed_base.exists());
    assert!(
        unnamed.scrollback_writer.is_none(),
        "unnamed sessions must not start the persistence writer"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn named_session_restore_loads_history_and_logs_only_new_rows_to_new_chunk() {
    use term_core::scrollback_store::{
        derive_tab_key, load_chunk_plaintext, max_chunk_id_in, tab_history_chunk_path_in,
    };

    let base = std::env::temp_dir().join(format!(
        "fooltty-session-restore-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let session = "restore-work";

    let mut state = AppState::new_headless_named_empty(80, 24, session);
    state.scrollback_state_home = Some(base.clone());
    state.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("restore-pw");
    state.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("restore-pw");
    state.submit_startup_password();
    wait_for_session_restore(&mut state);
    assert_eq!(state.tabs.len(), 1);
    let tab_id = state.tabs[0].id;

    let mut old_input = String::new();
    for i in 0..60 {
        if i == 10 {
            old_input.push_str("OLD SCROLLBACK MARKER");
        } else {
            old_input.push_str(&format!("old padding {i}"));
        }
        old_input.push_str("\r\n");
    }
    state.feed_tab_output(tab_id, old_input.as_bytes());
    state.persist_scrollback_now();

    let old_max = max_chunk_id_in(&base, session, tab_id);
    assert!(old_max >= 1);
    let old_key = *derive_tab_key(state.master_key.as_ref().unwrap(), session, tab_id);
    let old_master = state.master_key.as_ref().unwrap().clone();
    let old_chunk_path = tab_history_chunk_path_in(&base, session, tab_id, old_max);
    assert!(old_chunk_path.exists());
    drop(state);
    let old_chunk_path = term_core::scrollback_store::list_chunks_in(&base, session, tab_id)
        .into_iter()
        .find(|(id, _)| *id == old_max)
        .map(|(_, path)| path)
        .expect("finalized old chunk exists after writer shutdown");
    assert_ne!(old_chunk_path, tab_history_chunk_path_in(&base, session, tab_id, old_max));

    // Wrong password must fail to unlock rather than silently restoring an empty tab.
    let mut wrong = AppState::new_headless_named_empty(80, 24, session);
    wrong.scrollback_state_home = Some(base.clone());
    wrong.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("wrong-pw");
    wrong.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("wrong-pw");
    wrong.submit_startup_password();
    wait_for_session_restore(&mut wrong);
    assert!(wrong.is_startup_locked());
    assert!(wrong.master_key.is_none());
    assert!(wrong.startup_unlock.as_ref().unwrap().error.is_some());

    // New process/startup in the same named session restores history after unlocking.
    let mut restored = AppState::new_headless_named_empty(80, 24, session);
    restored.scrollback_state_home = Some(base.clone());
    restored.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("restore-pw");
    restored.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("restore-pw");
    restored.submit_startup_password();
    wait_for_session_restore(&mut restored);
    assert_eq!(restored.tabs.len(), 1);
    assert_eq!(restored.tabs[0].id, tab_id);

    let hist = restored.tabs[0].engine.history_size();
    let restored_rows = restored.tabs[0]
        .engine
        .snapshot_rows(-(hist as i32), hist);
    let restored_text: String = restored_rows
        .iter()
        .map(|r| {
            r.cells
                .iter()
                .map(|c| c.ch)
                .collect::<String>()
                .trim_end()
                .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        restored_text.contains("OLD SCROLLBACK MARKER"),
        "existing history should be restored: {restored_text:?} old_plain={:?} chunks={:?}",
        String::from_utf8_lossy(
            &load_chunk_plaintext(&old_chunk_path, &old_master, session, tab_id, old_max).unwrap()
        ),
        term_core::scrollback_store::list_chunks_in(&base, session, tab_id)
    );
    let visible_rows = restored.tabs[0]
        .engine
        .snapshot_rows(0, usize::from(restored.tabs[0].engine.rows()));
    let visible_text: String = visible_rows
        .iter()
        .map(|r| {
            r.cells
                .iter()
                .map(|c| c.ch)
                .collect::<String>()
                .trim_end()
                .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        visible_text.contains("old padding 59"),
        "restored content must remain visible on the first page: {visible_text:?}"
    );
    assert_eq!(restored.tabs[0].engine.display_offset(), 0);
    let (cx, cy, _, _) = restored.tabs[0].engine.cursor();
    assert_eq!(cx, 0);
    assert_eq!(cy, restored.tabs[0].engine.rows() - 1);

    let new_key = *derive_tab_key(restored.master_key.as_ref().unwrap(), session, tab_id);
    assert_eq!(&new_key, &old_key);
    assert_eq!(
        max_chunk_id_in(&base, session, tab_id),
        old_max,
        "no empty chunk should be created until new scrollback arrives"
    );

    // Feed new output; only new bytes should go to a fresh chunk file.
    let mut new_input = String::new();
    for i in 0..80 {
        if i == 10 {
            new_input.push_str("NEW SCROLLBACK MARKER");
        } else {
            new_input.push_str(&format!("new padding {i}"));
        }
        new_input.push_str("\r\n");
    }
    restored.feed_tab_output(tab_id, new_input.as_bytes());
    restored.persist_scrollback_now();
    let new_max = max_chunk_id_in(&base, session, tab_id);
    assert_eq!(new_max, old_max + 1, "new scrollback opens a fresh chunk file");
    let new_chunk_path = tab_history_chunk_path_in(&base, session, tab_id, new_max);
    let new_plain = load_chunk_plaintext(&new_chunk_path, restored.master_key.as_ref().unwrap(), session, tab_id, new_max).unwrap();
    let new_text = String::from_utf8_lossy(&new_plain);
    assert!(new_text.contains("NEW SCROLLBACK MARKER"));
    assert!(
        !new_text.contains("OLD SCROLLBACK MARKER"),
        "old restored scrollback must not be re-logged into the new chunk"
    );
    let old_plain = load_chunk_plaintext(&old_chunk_path, &old_master, session, tab_id, old_max).unwrap();
    let old_text = String::from_utf8_lossy(&old_plain);
    assert!(old_text.contains("OLD SCROLLBACK MARKER"));
    assert!(!old_text.contains("NEW SCROLLBACK MARKER"));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn unreadable_scrollback_history_logs_warning_and_starts_session() {
    use term_core::scrollback_store::tab_history_dir_in;

    let base = std::env::temp_dir().join(format!(
        "fooltty-unreadable-history-start-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let session = "unreadable-start";
    let master = term_core::master_key::MasterKey::derive("pw");
    term_core::scrollback_store::ensure_or_verify_session_verifier(&base, session, &master)
        .unwrap();
    let dir = tab_history_dir_in(&base, session, 1);
    std::fs::create_dir_all(&dir).unwrap();
    let mut raw = vec![0u8; 25];
    raw[0] = term_core::scrollback_store::SCROLLBACK_FILE_VERSION.wrapping_sub(1);
    raw[1..9].copy_from_slice(term_core::scrollback_store::SCROLLBACK_FILE_MAGIC);
    std::fs::write(dir.join("1.fthy"), raw).unwrap();

    let mut state = AppState::new_headless_named_empty(80, 24, session);
    state.scrollback_state_home = Some(base.clone());
    state.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("pw");
    state.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("pw");
    state.submit_startup_password();
    wait_for_session_restore(&mut state);

    assert!(!state.is_startup_locked(), "app must start despite unreadable history");
    assert!(state.master_key.is_some());
    assert_eq!(state.tabs.len(), 1);
    let rows = state.tabs[0]
        .engine
        .snapshot_rows(0, usize::from(state.tabs[0].engine.rows()));
    let text: String = rows
        .iter()
        .map(|row| {
            row.cells
                .iter()
                .map(|c| c.ch)
                .collect::<String>()
                .trim_end()
                .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        text.contains("unreadable scrollback chunk"),
        "expected warning in new scrollback: {text:?}"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn closing_named_session_tab_removes_its_history_and_does_not_resurrect_it() {
    use term_core::scrollback_store::{
        list_session_tab_ids_in, tab_history_dir_in,
    };

    let base = std::env::temp_dir().join(format!(
        "fooltty-session-close-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let session = "close-work";

    let mut state = AppState::new_headless_named_empty(80, 24, session);
    state.scrollback_state_home = Some(base.clone());
    state.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("pw");
    state.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("pw");
    state.submit_startup_password();
    wait_for_session_restore(&mut state);
    assert_eq!(state.tabs.len(), 1);
    let tab_id = state.tabs[0].id;
    state.feed_tab_output(tab_id, b"closed tab history\r\n");
    state.persist_scrollback_now();
    let dir = tab_history_dir_in(&base, session, tab_id);
    assert!(dir.exists());

    state.close_tab(tab_id);
    state.persist_scrollback_now();
    assert!(!dir.exists(), "closing a tab removes its history directory");
    assert!(list_session_tab_ids_in(&base, session).is_empty());
    drop(state);

    let mut restored = AppState::new_headless_named_empty(80, 24, session);
    restored.scrollback_state_home = Some(base.clone());
    restored.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("pw");
    restored.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("pw");
    restored.submit_startup_password();
    wait_for_session_restore(&mut restored);
    assert_eq!(restored.tabs.len(), 1);
    assert!(
        restored.tabs[0].engine.history_size() == 0,
        "closed tab history must not be restored"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn restore_keeps_short_and_alt_screen_content_visible() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-session-restore-edge-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let session = "restore-edge";

    let mut state = AppState::new_headless_named_empty(80, 24, session);
    state.scrollback_state_home = Some(base.clone());
    state.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("edge-pw");
    state.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("edge-pw");
    state.submit_startup_password();
    wait_for_session_restore(&mut state);
    let tab1 = state.tabs[0].id;
    state.feed_tab_output(tab1, b"ONLY VISIBLE LINE\r\n");
    let tab2 = state.spawn_tab_below_active(None).expect("second tab");
    state.feed_tab_output(tab2, b"\x1b[?1049hALT FRAME MARKER");
    state.persist_scrollback_now();
    drop(state);

    let mut restored = AppState::new_headless_named_empty(80, 24, session);
    restored.scrollback_state_home = Some(base.clone());
    restored.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("edge-pw");
    restored.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("edge-pw");
    restored.submit_startup_password();
    wait_for_session_restore(&mut restored);
    assert_eq!(restored.tabs.len(), 2);

    let visible_text = |engine: &term_core::terminal::TerminalEngine| -> String {
        engine
            .snapshot_rows(0, usize::from(engine.rows()))
            .iter()
            .map(|r| {
                r.cells
                    .iter()
                    .map(|c| c.ch)
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let rtab1 = restored.tabs.iter().find(|t| t.id == tab1).expect("tab1 restored");
    let rtab2 = restored.tabs.iter().find(|t| t.id == tab2).expect("tab2 restored");
    assert!(
        visible_text(&rtab1.engine).contains("ONLY VISIBLE LINE"),
        "single-line restored content must stay visible: {:?}",
        visible_text(&rtab1.engine)
    );
    assert!(
        visible_text(&rtab2.engine).contains("ALT FRAME MARKER"),
        "alternate-screen restored content must stay visible: {:?}",
        visible_text(&rtab2.engine)
    );
    for tab in [rtab1, rtab2] {
        assert_eq!(tab.engine.display_offset(), 0);
        let (cx, cy, _, _) = tab.engine.cursor();
        assert_eq!(cx, 0);
        assert_eq!(cy, tab.engine.rows() - 1);
        let last = tab
            .engine
            .snapshot_rows(i32::from(tab.engine.rows() - 1), 1);
        assert!(
            last[0].cells.iter().all(|c| c.ch == ' '),
            "bottom prompt line should be blank"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn repeated_save_restore_does_not_expose_zsh_partial_line_marker() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-session-repeat-restore-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let session = "repeat-restore";

    let mut initial = AppState::new_headless_named_empty(80, 24, session);
    initial.scrollback_state_home = Some(base.clone());
    initial.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("pw");
    initial.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("pw");
    initial.submit_startup_password();
    wait_for_session_restore(&mut initial);
    let tab_id = initial.tabs[0].id;
    initial.feed_tab_output(tab_id, b"OLD PROMPT> ");
    initial.persist_scrollback_now();
    drop(initial);

    let mut previous_visible = String::new();
    for cycle in 0..3 {
        let mut restored = AppState::new_headless_named_empty(80, 24, session);
        restored.scrollback_state_home = Some(base.clone());
        restored.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("pw");
        restored.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("pw");
        restored.submit_startup_password();
        wait_for_session_restore(&mut restored);
        let tab = restored.tabs.iter().find(|t| t.id == tab_id).expect("tab restored");
        let hist = tab.engine.history_size();
        let all_rows = tab.engine.snapshot_rows(-(hist as i32), hist + usize::from(tab.engine.rows()));
        let all_text: String = all_rows
            .iter()
            .map(|r| {
                r.cells
                    .iter()
                    .map(|c| c.ch)
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !all_text.contains('%'),
            "cycle {cycle}: zsh PROMPT_SP marker leaked into restored terminal: {all_text:?}"
        );
        assert!(all_text.contains("PROMPT>"), "cycle {cycle}: prompt missing: {all_text:?}");
        // Simulate zsh's reverse-video partial-line marker before the next prompt.
        let prompt = format!("\x1b[7m%\x1b[0m\rCYCLE{cycle}> ");
        restored.feed_tab_output(tab_id, prompt.as_bytes());
        restored.persist_scrollback_now();
        let tab = restored.tabs.iter().find(|t| t.id == tab_id).unwrap();
        let rows = tab.engine.snapshot_rows(0, usize::from(tab.engine.rows()));
        let visible: String = rows
            .iter()
            .map(|r| {
                r.cells
                    .iter()
                    .map(|c| c.ch)
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!visible.contains('%'), "cycle {cycle}: marker visible after prompt overwrite: {visible:?}");
        assert!(visible.contains(&format!("CYCLE{cycle}>")));
        previous_visible = visible;
    }
    assert!(previous_visible.contains("CYCLE2>"));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn session_lock_blocks_second_instance_and_password_confirmation_mismatch_rejects() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-session-lock-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let session = "locked-session";

    let mut first = AppState::new_headless_named_empty(80, 24, session);
    first.scrollback_state_home = Some(base.clone());
    {
        let u = first.startup_unlock.as_mut().unwrap();
        u.password = rune::TextEdit::new("one");
        u.confirm_password = rune::TextEdit::new("different");
    }
    first.submit_startup_password();
    wait_for_session_restore(&mut first);
    assert!(first.is_startup_locked());
    assert_eq!(
        first.startup_unlock.as_ref().unwrap().error,
        Some("Passwords do not match")
    );
    {
        let u = first.startup_unlock.as_mut().unwrap();
        u.password = rune::TextEdit::new("one");
        u.confirm_password = rune::TextEdit::new("one");
    }
    first.submit_startup_password();
    first.set_session_name(Some(session.to_string()));
    wait_for_session_restore(&mut first);
    assert!(!first.is_startup_locked());

    let mut second = AppState::new_headless_named_empty(80, 24, session);
    second.scrollback_state_home = Some(base.clone());
    {
        let u = second.startup_unlock.as_mut().unwrap();
        u.password = rune::TextEdit::new("one");
        u.confirm_password = rune::TextEdit::new("one");
    }
    second.submit_startup_password();
    wait_for_session_restore(&mut second);
    assert!(second.is_startup_locked());
    assert_eq!(
        second.startup_unlock.as_ref().unwrap().error,
        Some("Session is already open in another window")
    );

    drop(first);
    {
        let u = second.startup_unlock.as_mut().unwrap();
        u.password = rune::TextEdit::new("one");
        u.confirm_password = rune::TextEdit::new("one");
    }
    second.submit_startup_password();
    wait_for_session_restore(&mut second);
    assert!(!second.is_startup_locked());

    drop(second);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn named_session_shell_history_seed_selection_rules() {
    use term_core::shell_history::HistorySeed;

    let live_path = std::path::Path::new("/tmp/fooltty-seed-rule-test/h/t7.bash");

    // Brand-new session (no active tab yet) seeds from global histfile.
    assert_eq!(
        crate::state::history_seed_for_spawn(None, None),
        HistorySeed::Global
    );

    // New tab spawned while tab 7 is active seeds from tab 7's isolated history.
    assert_eq!(
        crate::state::history_seed_for_spawn(None, Some((7, Some(live_path)))),
        HistorySeed::Tab { tab_id: 7, live_path: Some(live_path) }
    );
    assert_eq!(
        crate::state::history_seed_for_spawn(None, Some((7, None))),
        HistorySeed::Tab { tab_id: 7, live_path: None }
    );

    // Restoring an existing tab never seeds from global or another tab.
    assert_eq!(
        crate::state::history_seed_for_spawn(Some(2), Some((1, Some(live_path)))),
        HistorySeed::None
    );
    assert_eq!(
        crate::state::history_seed_for_spawn(Some(1), None),
        HistorySeed::None
    );
}

#[test]
fn named_session_restore_preserves_tab_order_and_active_tab() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-session-tab-order-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let session = "ordered-work";

    let mut state = AppState::new_headless_named_empty(80, 24, session);
    state.scrollback_state_home = Some(base.clone());
    state.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("order-pw");
    state.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("order-pw");
    state.submit_startup_password();
    wait_for_session_restore(&mut state);

    let tab1 = state.tabs[0].id;
    let tab2 = state.spawn_tab_below_active(None).unwrap();
    let tab3 = state.spawn_tab_below_active(None).unwrap();
    // Spawn tab4 directly below tab1 (in the middle) -> [tab1, tab4, tab2, tab3]
    state.focus_tab(tab1);
    let tab4 = state.spawn_tab_below_active(None).unwrap();
    assert_eq!(
        state.tabs.iter().map(|t| t.id).collect::<Vec<_>>(),
        vec![tab1, tab4, tab2, tab3]
    );

    // Drag tab3 to index 0 -> [tab3, tab1, tab4, tab2], and focus tab4
    state.move_tab(tab3, 0);
    state.focus_tab(tab4);
    assert_eq!(
        state.tabs.iter().map(|t| t.id).collect::<Vec<_>>(),
        vec![tab3, tab1, tab4, tab2]
    );
    assert_eq!(state.active_tab_id, tab4);

    for (id, marker) in [
        (tab1, "TAB1-MARKER\r\n"),
        (tab2, "TAB2-MARKER\r\n"),
        (tab3, "TAB3-MARKER\r\n"),
        (tab4, "TAB4-MARKER\r\n"),
    ] {
        state.feed_tab_output(id, marker.as_bytes());
    }
    state.persist_scrollback_now();
    drop(state);

    // Restore into a fresh session window -> must restore exact order [tab3, tab1, tab4, tab2] & active=tab4
    let mut restored = AppState::new_headless_named_empty(80, 24, session);
    restored.scrollback_state_home = Some(base.clone());
    restored.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("order-pw");
    restored.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("order-pw");
    restored.submit_startup_password();
    wait_for_session_restore(&mut restored);

    assert_eq!(
        restored.tabs.iter().map(|t| t.id).collect::<Vec<_>>(),
        vec![tab3, tab1, tab4, tab2]
    );
    assert_eq!(restored.active_tab_id, tab4);

    // Close tab1 and move tab2 to top -> [tab2, tab3, tab4], focus tab3, then restore again
    restored.close_tab(tab1);
    restored.move_tab(tab2, 0);
    restored.focus_tab(tab3);
    restored.persist_scrollback_now();
    drop(restored);

    let mut restored2 = AppState::new_headless_named_empty(80, 24, session);
    restored2.scrollback_state_home = Some(base.clone());
    restored2.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("order-pw");
    restored2.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("order-pw");
    restored2.submit_startup_password();
    wait_for_session_restore(&mut restored2);

    assert_eq!(
        restored2.tabs.iter().map(|t| t.id).collect::<Vec<_>>(),
        vec![tab2, tab3, tab4]
    );
    assert_eq!(restored2.active_tab_id, tab3);

    drop(restored2);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn named_session_restore_preserves_encrypted_per_tab_cwd_and_isolates_deleted_dirs() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-session-cwd-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let dir_a = base.join("proj-alpha-secret");
    let dir_b = base.join("proj-beta-secret");
    let dir_deleted = base.join("proj-deleted");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::create_dir_all(&dir_deleted).unwrap();
    let session = "cwd-work";

    let mut state = AppState::new_headless_named_empty(80, 24, session);
    state.scrollback_state_home = Some(base.clone());
    state.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("cwd-pw");
    state.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("cwd-pw");
    state.submit_startup_password();
    wait_for_session_restore(&mut state);

    let tab1 = state.tabs[0].id;
    let tab2 = state.spawn_tab_below_active(Some(dir_b.clone())).unwrap();
    let tab3 = state.spawn_tab_below_active(Some(dir_deleted.clone())).unwrap();

    // Tab 1 changes CWD via OSC 7; tabs 2 & 3 have explicit CWDs + scrollback output.
    let osc7_a = format!("\x1b]7;file://localhost{}\x07tab1\r\n", dir_a.display());
    state.feed_tab_output(tab1, osc7_a.as_bytes());
    state.feed_tab_output(tab2, b"tab2\r\n");
    state.feed_tab_output(tab3, b"tab3\r\n");
    state.persist_scrollback_now();

    // Verify encrypted cwd file does not leak directory names in plaintext.
    let cwd1_file = term_core::scrollback_store::tab_history_dir_in(&base, session, tab1).join("cwd");
    let raw1 = std::fs::read(&cwd1_file).expect("encrypted cwd file must exist for tab1");
    assert!(!raw1.windows(10).any(|w| w == b"proj-alpha"));
    drop(state);

    // Delete tab3's directory before restore: tab3 must NOT inherit tab2's dir_b!
    std::fs::remove_dir_all(&dir_deleted).unwrap();

    let mut restored = AppState::new_headless_named_empty(80, 24, session);
    restored.scrollback_state_home = Some(base.clone());
    restored.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("cwd-pw");
    restored.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("cwd-pw");
    restored.submit_startup_password();
    wait_for_session_restore(&mut restored);

    assert_eq!(restored.tabs.len(), 3);
    assert_eq!(restored.tabs[0].id, tab1);
    assert_eq!(restored.tabs[1].id, tab2);
    assert_eq!(restored.tabs[2].id, tab3);
    assert_eq!(restored.tabs[0].detected_cwd(), Some(dir_a.clone()));
    assert_eq!(restored.tabs[1].detected_cwd(), Some(dir_b.clone()));
    assert_eq!(
        restored.tabs[2].detected_cwd(),
        None,
        "deleted CWD must not inherit another tab's CWD during restore"
    );

    // Verify restoring with a real live PTY spawns the shell directly in the persisted CWD!
    drop(restored);
    let mut live_restored = AppState::new_live(base.join("runtime"));
    live_restored.scrollback_state_home = Some(base.clone());
    live_restored.set_session_name(Some(session.into()));
    live_restored.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("cwd-pw");
    live_restored.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("cwd-pw");
    live_restored.submit_startup_password();
    wait_for_session_restore(&mut live_restored);

    let live_cwd1 = live_restored.tabs[0]
        .pty
        .as_ref()
        .expect("live PTY for tab1")
        .current_cwd()
        .and_then(|p| std::fs::canonicalize(p).ok());
    let live_cwd2 = live_restored.tabs[1]
        .pty
        .as_ref()
        .expect("live PTY for tab2")
        .current_cwd()
        .and_then(|p| std::fs::canonicalize(p).ok());
    assert_eq!(live_cwd1, std::fs::canonicalize(&dir_a).ok());
    assert_eq!(live_cwd2, std::fs::canonicalize(&dir_b).ok());

    drop(live_restored);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn named_session_encrypts_live_shell_history_and_restores_across_cold_restart() {
    use std::os::unix::fs::DirBuilderExt;
    use term_core::scrollback_store::{tab_cmdhist_path_in, tab_history_dir_in};
    use term_core::shell_history::{SupportedShell, detect_shell};

    let base = std::env::temp_dir().join(format!(
        "fooltty-session-cmdhist-e2e-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let rt1 = base.join("rt1");
    let rt2 = base.join("rt2");
    std::fs::DirBuilder::new().mode(0o700).create(&rt1).unwrap();
    std::fs::DirBuilder::new().mode(0o700).create(&rt2).unwrap();
    let session = "cmdhist-e2e";

    let mut live = AppState::new_live(rt1.clone());
    live.scrollback_state_home = Some(base.clone());
    live.set_session_name(Some(session.into()));
    live.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("hist-pw");
    live.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("hist-pw");
    live.submit_startup_password();
    wait_for_session_restore(&mut live);

    let tab_id = live.tabs[0].id;
    let default_supported = detect_shell(&term_core::pty::default_shell()).is_some();
    let Some(sh) = live.tabs[0].shell_history.clone() else {
        assert!(
            !default_supported,
            "supported default shell should have configured tab shell_history"
        );
        drop(live);
        let _ = std::fs::remove_dir_all(&base);
        return;
    };
    let live_path = sh.live_path.clone();
    assert!(
        live_path.starts_with(&rt1),
        "live histfile must live inside runtime_dir: {}",
        live_path.display()
    );

    // Write a marker command into the live histfile as the running shell would.
    let marker_body = match sh.shell {
        SupportedShell::Bash => "echo SUPER_SECRET_E2E_CMD\n",
        SupportedShell::Zsh => ": 1700000000:0;echo SUPER_SECRET_E2E_CMD\n",
    };
    if let Some(parent) = live_path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&live_path, marker_body).unwrap();
    // Ensure a tab dir exists and flush/drop gracefully.
    live.feed_tab_output(tab_id, b"hello\r\n");
    live.persist_scrollback_now();
    drop(live);

    // After graceful shutdown: live file is gone, encrypted <tab_id>/history exists, no plaintext in tab_dir.
    assert!(
        !live_path.exists(),
        "graceful shutdown must unlink ephemeral live histfile"
    );
    let tab_dir = tab_history_dir_in(&base, session, tab_id);
    assert!(!tab_dir.join("bash_history").exists());
    assert!(!tab_dir.join("zsh_history").exists());
    let enc_path = tab_cmdhist_path_in(&base, session, tab_id);
    assert_eq!(enc_path.file_name().and_then(|n| n.to_str()), Some("history"));
    let raw = std::fs::read(&enc_path).expect("encrypted command history log must exist");
    assert!(
        !raw.windows(16).any(|w| w == b"SUPER_SECRET_E2E"),
        "encrypted command history must not leak plaintext on disk"
    );

    // Cold restore into a brand-new runtime_dir decrypts the snapshot into the new live histfile.
    let mut restored = AppState::new_live(rt2);
    restored.scrollback_state_home = Some(base.clone());
    restored.set_session_name(Some(session.into()));
    restored.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("hist-pw");
    restored.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("hist-pw");
    restored.submit_startup_password();
    wait_for_session_restore(&mut restored);

    let restored_sh = restored.tabs[0]
        .shell_history
        .as_ref()
        .expect("restored tab has shell_history");
    let restored_body = std::fs::read_to_string(&restored_sh.live_path)
        .expect("cold restore must materialize decrypted live histfile");
    assert!(
        restored_body.contains("SUPER_SECRET_E2E_CMD"),
        "restored live histfile missing command: {restored_body:?}"
    );

    drop(restored);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn named_session_persists_and_restores_window_layout_per_session() {
    use term_core::live_restart::{LIVE_RESTART_FORMAT_VERSION, LiveRestartState};
    use term_core::scrollback_store::{SessionWindowLayout, load_session_window_layout_in};

    let base = std::env::temp_dir().join(format!(
        "fooltty-session-window-layout-ui-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);

    // 1. Before unlock, resizing a locked named session must NOT write anything to disk.
    let mut locked = AppState::new_headless_named_empty(80, 24, "work");
    locked.scrollback_state_home = Some(base.clone());
    locked.observed_window.set((1500.0, 950.0, 1.0));
    locked.sidebar_width = 300.0;
    locked.poll_background(0.1);
    assert_eq!(load_session_window_layout_in(&base, "work"), None);

    // 2. Unlock "work", resize window and sidebar -> persisted cleanly to disk on flush.
    locked.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("pw-work");
    locked.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("pw-work");
    locked.submit_startup_password();
    wait_for_session_restore(&mut locked);
    locked.observed_window.set((1440.0, 920.0, 1.0));
    locked.poll_background(0.2);
    locked.sidebar_width = 310.0;
    locked.split_ratio = 0.625;
    locked.persist_window_layout_if_changed();
    locked.persist_scrollback_now();
    assert_eq!(
        load_session_window_layout_in(&base, "work"),
        Some(SessionWindowLayout {
            width: 1440,
            height: 920,
            sidebar_width: Some(310),
            split_ratio_bps: Some(6250),
        })
    );
    drop(locked);

    // 3. Separate session "personal" stores its own independent window size, sidebar width & split ratio.
    let mut other = AppState::new_headless_named_empty(80, 24, "personal");
    other.scrollback_state_home = Some(base.clone());
    other.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("pw-personal");
    other.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("pw-personal");
    other.submit_startup_password();
    wait_for_session_restore(&mut other);
    other.observed_window.set((960.0, 640.0, 1.0));
    other.sidebar_width = 160.0;
    other.split_ratio = 0.45;
    other.poll_background(0.2);
    other.persist_scrollback_now();
    drop(other);

    // 4. Startup layout resolution picks each session's saved layout,
    //    defaults for unnamed/new sessions, and gives LiveRestartState precedence on live restart.
    assert_eq!(
        crate::resolve_initial_window_layout(None, Some("work"), Some(&base)),
        ((1440.0, 920.0), 310.0, 0.625)
    );
    assert_eq!(
        crate::resolve_initial_window_layout(None, Some("personal"), Some(&base)),
        ((960.0, 640.0), 160.0, 0.45)
    );
    assert_eq!(
        crate::resolve_initial_window_layout(None, Some("brand-new"), Some(&base)),
        (
            crate::state::DEFAULT_WINDOW_SIZE,
            crate::state::DEFAULT_SIDEBAR_WIDTH,
            crate::state::DEFAULT_SPLIT_RATIO,
        )
    );
    assert_eq!(
        crate::resolve_initial_window_layout(None, None, Some(&base)),
        (
            crate::state::DEFAULT_WINDOW_SIZE,
            crate::state::DEFAULT_SIDEBAR_WIDTH,
            crate::state::DEFAULT_SPLIT_RATIO,
        )
    );

    let restart_state = LiveRestartState {
        version: LIVE_RESTART_FORMAT_VERSION,
        window_size: (1280.0, 800.0),
        sidebar_width: 264.0,
        split_ratio: 0.72,
        active_tab_id: 1,
        next_tab_id: 2,
        session_name: Some("work".into()),
        runtime_dir: base.clone(),
        backing_agent_socket: base.join("agent.sock"),
        managed_agent_pid: None,
        askpass_listener_fd: None,
        askpass_socket_path: base.join("askpass.sock"),
        session_lock_fd: None,
        master_key: None,
        tabs: Vec::new(),
    };
    assert_eq!(
        crate::resolve_initial_window_layout(Some(&restart_state), Some("work"), Some(&base)),
        ((1280.0, 800.0), 264.0, 0.72)
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn session_restore_scrolls_active_tab_into_view_in_sidebar() {
    use term_core::scrollback_store::{SessionTabOrder, ensure_or_verify_session_verifier};
    use term_core::scrollback_writer::ScrollbackWriter;
    use zeroize::Zeroizing;

    let base = std::env::temp_dir().join(format!(
        "fooltty-session-scroll-active-tab-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let session = "many-tabs";
    let key = term_core::master_key::MasterKey::derive("pw");
    ensure_or_verify_session_verifier(&base, session, &key).expect("init verifier");

    let tab_ids: Vec<u64> = (1..=26).collect();
    let active_id = 26u64;
    let mut writer = ScrollbackWriter::new().expect("scrollback writer");
    let sender = writer.sender();
    for &id in &tab_ids {
        sender.register(base.clone(), session, id, &key, None, Zeroizing::new(Vec::new()));
        sender.append_owned(
            session,
            id,
            Zeroizing::new(format!("tab-{id}\r\n").into_bytes()),
        );
    }
    sender.save_tab_order(
        base.clone(),
        session,
        SessionTabOrder {
            tab_ids: tab_ids.clone(),
            active_tab_id: Some(active_id),
        },
    );
    writer.shutdown();

    let base_for_init = base.clone();
    let mut spec = AppSpec::without_init("fooltty-test", (1000.0, 640.0), root_view);
    spec.fonts = BUNDLED_FONTS;
    spec.families = (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY);
    spec.poll = Some(crate::poll);
    let mut rt = spec
        .with_init(move || {
            let mut state = AppState::new_headless_unlocked(80, 24);
            state.tabs.clear();
            state.active_tab_id = 0;
            state.next_tab_id = 1;
            state.scrollback_state_home = Some(base_for_init.clone());
            state.set_session_name(Some(session.to_string()));
            state.window_size = (1000.0, 640.0);
            state.observed_window.set((1000.0, 640.0, 1.0));
            state
        })
        .headless_runtime((1000.0, 640.0), Env::new(true, 1.0));
    rt.frame(0.0);

    // Unlock the named session and wait for background restore to finish via real `poll`.
    rt.update(|s, _| {
        assert!(
            !s.startup_unlock.as_ref().unwrap().requires_confirmation,
            "existing session should not ask for new password confirmation"
        );
        s.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("pw");
        s.submit_startup_password();
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        rt.update(|s, tx| {
            crate::poll(s, 0.1, tx);
        });
        rt.frame(1.0 / 60.0);
        if !rt.state.is_startup_locked() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for session restore"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    // Pump an extra frame so Rune finishes applying the queued scroll_into_view_in offset.
    rt.frame(1.0 / 60.0);
    rt.frame(1.0 / 60.0);

    assert_eq!(rt.state.tabs.len(), 26);
    assert_eq!(rt.state.active_tab_id, active_id);
    assert!(
        rt.state.sidebar_scroll_max > 100.0,
        "expected overflowing sidebar, got scroll_max={}",
        rt.state.sidebar_scroll_max
    );
    assert!(
        rt.state.sidebar_scroll_y > 100.0,
        "expected restored active tab {active_id} to be scrolled into view, got scroll_y={} (max={})",
        rt.state.sidebar_scroll_y,
        rt.state.sidebar_scroll_max
    );

    // Also verify scrolling back to top and simulating a deferred live-reload scroll scrolls it back.
    rt.update(|_, tx| {
        tx.scroll_to_y("sidebar-scroll", 0.0);
    });
    rt.frame(1.0 / 60.0);
    rt.frame(1.0 / 60.0);
    assert!(rt.state.sidebar_scroll_y < 1.0);
    rt.update(|s, tx| {
        s.pending_scroll_active_tab = true;
        crate::poll(s, 0.2, tx);
    });
    rt.frame(1.0 / 60.0);
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state.sidebar_scroll_y > 100.0,
        "expected live-reload deferred scroll to reveal active tab {active_id}, got scroll_y={}",
        rt.state.sidebar_scroll_y
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn shell_launch_banner_formats_shell_config_and_omits_agent_askpass() {
    use std::collections::HashMap;
    use term_core::askpass::{ENV_ASKPASS_SOCK, ENV_ASKPASS_TOKEN};
    use term_core::pty::PtySpawnConfig;
    use term_core::shell_history::SupportedShell;

    let mut env = HashMap::new();
    env.insert("SSH_AUTH_SOCK".into(), "/tmp/agent.sock".into());
    env.insert("SSH_ASKPASS".into(), "/tmp/askpass".into());
    env.insert("GIT_ASKPASS".into(), "/tmp/askpass".into());
    env.insert("SUDO_ASKPASS".into(), "/tmp/askpass".into());
    env.insert("SSH_ASKPASS_REQUIRE".into(), "force".into());
    env.insert(ENV_ASKPASS_SOCK.into(), "/tmp/a.sock".into());
    env.insert(ENV_ASKPASS_TOKEN.into(), "secret-token-value".into());
    env.insert("HISTFILE".into(), "/run/user/1000/h/t1.bash".into());
    env.insert("ZDOTDIR".into(), "/tmp/my zdot\x1b[31m".into());
    env.insert("FOOLTTY_HISTFILE".into(), "/run/user/1000/h/t1.bash".into());
    env.insert("FOOLTTY_ZDOTDIR".into(), "/run/user/1000/zdot".into());
    env.insert("FOOLTTY_ORIG_ZDOTDIR".into(), "/home/user/.zsh".into());
    env.insert("FOOLTTY_HAD_ZDOTDIR".into(), "1".into());

    let cfg = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        args: vec!["--rcfile".into(), "/run/user/1000/bashrc".into()],
        env,
        ..PtySpawnConfig::default()
    };

    let banner = crate::state::format_shell_launch_banner(&cfg, Some(SupportedShell::Bash));
    assert!(banner.starts_with(
        "\x1b[0;94mShell detected: \x1b[96mBASH\x1b[94m. Individual tab command history enabled.\x1b[0m\r\n"
    ));
    assert!(banner.contains("\x1b[0;2;33mHISTFILE=\x1b[0;2;37m/run/user/1000/h/t1.bash\x1b[0m\r\n"));
    assert!(banner.contains("\x1b[0;2;33mZDOTDIR=\x1b[0;2;37m$'/tmp/my zdot\\u{1b}[31m'\x1b[0m\r\n"));
    assert!(banner.contains("\x1b[0;2;33m/bin/bash\x1b[0;2;37m --rcfile /run/user/1000/bashrc\x1b[0m\r\n"));
    assert!(!banner.contains("fooltty:"));
    for excluded in [
        "SSH_AUTH_SOCK",
        "SSH_ASKPASS",
        "GIT_ASKPASS",
        "SUDO_ASKPASS",
        "SSH_ASKPASS_REQUIRE",
        ENV_ASKPASS_SOCK,
        ENV_ASKPASS_TOKEN,
        "secret-token-value",
        "FOOLTTY_HISTFILE",
        "FOOLTTY_ZDOTDIR",
        "FOOLTTY_ORIG_ZDOTDIR",
        "FOOLTTY_HAD_ZDOTDIR",
    ] {
        assert!(
            !banner.contains(excluded),
            "banner must omit agent/askpass/internal env {excluded}: {banner:?}"
        );
    }

    // Unrecognized shell shows dim red warning line and colored executable.
    let fish_cfg = PtySpawnConfig {
        program: Some("/usr/bin/fish".into()),
        ..PtySpawnConfig::default()
    };
    let fish_banner = crate::state::format_shell_launch_banner(&fish_cfg, None);
    assert_eq!(
        fish_banner,
        concat!(
            "\x1b[0;2;31mShell unrecognized. Individual tab command history disabled.\x1b[0m\r\n",
            "\x1b[0;2;33m/usr/bin/fish\x1b[0m\r\n",
        )
    );

    // Default login shell without explicit args displays `exec -a -<basename> <program>`.
    let login_cfg = PtySpawnConfig::default();
    let (program, login_argv0, _) = login_cfg.resolved_command();
    let login_banner = crate::state::format_shell_launch_banner(&login_cfg, None);
    let expected_arg0 = login_argv0.expect("default shell uses login argv0");
    assert!(
        login_banner.contains(&format!(
            "\x1b[0;2;37mexec -a {expected_arg0} \x1b[0;2;33m{program}\x1b[0m\r\n"
        )),
        "unexpected login banner: {login_banner:?}"
    );
}

#[test]
fn live_tabs_output_shell_launch_banner_on_new_and_restored_tabs() {
    use std::os::unix::fs::DirBuilderExt;
    use term_core::shell_history::detect_shell;

    let base = std::env::temp_dir().join(format!(
        "fooltty-shell-launch-banner-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let rt1 = base.join("rt1");
    let rt2 = base.join("rt2");
    std::fs::DirBuilder::new().mode(0o700).create(&rt1).unwrap();
    std::fs::DirBuilder::new().mode(0o700).create(&rt2).unwrap();
    let session = "launch-banner";

    let screen_text = |state: &AppState| -> String {
        let engine = &state.tabs[0].engine;
        let hist = engine.history_size() as i32;
        let total = engine.history_size() + usize::from(engine.rows());
        engine
            .render_rows(-hist, total)
            .map(|r| r.cells().map(|c| c.ch).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    };

    let default_shell = term_core::pty::default_shell();
    let is_supported = detect_shell(&default_shell).is_some();

    // 1. Fresh named-session tab shows launch banner immediately before shell output is drained.
    let mut live = AppState::new_live(rt1);
    live.scrollback_state_home = Some(base.clone());
    live.set_session_name(Some(session.into()));
    live.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("banner-pw");
    live.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("banner-pw");
    live.submit_startup_password();
    wait_for_session_restore(&mut live);

    let text1 = screen_text(&live);
    assert!(
        text1.contains(&default_shell),
        "new tab must display shell commandline banner before shell output: {text1:?}"
    );
    if is_supported {
        assert!(
            text1.contains("Shell detected:") && text1.contains("Individual tab command history enabled."),
            "supported shell tab must display shell detection header: {text1:?}"
        );
        assert!(
            text1.contains("HISTFILE="),
            "supported shell tab must display injected HISTFILE env var: {text1:?}"
        );
    } else {
        assert!(
            text1.contains("Shell unrecognized. Individual tab command history disabled."),
            "unrecognized shell tab must display warning header: {text1:?}"
        );
    }
    assert!(!text1.contains("fooltty:"));
    assert!(!text1.contains("FOOLTTY_HISTFILE"));
    assert!(!text1.contains("SSH_AUTH_SOCK"));
    assert!(!text1.contains("SSH_ASKPASS"));
    assert!(!text1.contains("FOOLTTY_ASKPASS_TOKEN"));

    let tab_id = live.tabs[0].id;
    live.feed_tab_output(tab_id, b"PREV_SESSION_MARKER\r\n");
    live.persist_scrollback_now();
    drop(live);

    // 2. Cold-restored tab keeps restored scrollback AND outputs the fresh shell launch banner.
    let mut restored = AppState::new_live(rt2);
    restored.scrollback_state_home = Some(base.clone());
    restored.set_session_name(Some(session.into()));
    restored.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("banner-pw");
    restored.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("banner-pw");
    restored.submit_startup_password();
    wait_for_session_restore(&mut restored);

    let text2 = screen_text(&restored);
    assert!(
        text2.contains("PREV_SESSION_MARKER"),
        "restored tab must retain saved scrollback: {text2:?}"
    );
    assert!(
        text2.contains(&default_shell),
        "restored tab must display fresh shell commandline banner: {text2:?}"
    );
    if is_supported {
        assert!(
            text2.contains("Shell detected:") && text2.contains("Individual tab command history enabled."),
            "restored supported-shell tab must display shell detection header: {text2:?}"
        );
        assert!(
            text2.contains("HISTFILE="),
            "restored supported-shell tab must display injected HISTFILE env var: {text2:?}"
        );
    }
    assert!(!text2.contains("fooltty:"));
    assert!(!text2.contains("FOOLTTY_HISTFILE"));
    assert!(!text2.contains("SSH_AUTH_SOCK"));
    assert!(!text2.contains("SSH_ASKPASS"));

    drop(restored);
    let _ = std::fs::remove_dir_all(&base);
}


