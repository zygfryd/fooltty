use super::*;

#[test]
fn startup_password_prompt_blocks_input_and_derives_in_memory_key() {
    let (ww, wh) = (1000.0_f32, 640.0_f32);
    let mut spec = AppSpec::new(
        "fooltty-startup-test",
        (ww, wh),
        || {
            let mut state = AppState::new_headless_session(80, 24, "test-session");
            state.scrollback_state_home = Some(
                std::env::temp_dir()
                    .join(format!("fooltty-startup-test-home-{}", std::process::id())),
            );
            state.startup_unlock.as_mut().unwrap().requires_confirmation = true;
            state.window_size = (1000.0, 640.0);
            state.observed_window.set((1000.0, 640.0, 1.0));
            state
        },
        root_view,
    );
    spec.fonts = BUNDLED_FONTS;
    spec.families = (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY);
    spec.on_key = Some(on_modifier_key);
    let mut rt = App::new(spec)
        .modifier_keys()
        .on_key_capture(on_key_capture)
        .on_ime(on_ime)
        .on_focus(on_focus)
        .headless_runtime((ww, wh), Env::new(true, 1.0));
    rt.frame(0.0);

    assert!(rt.state.is_startup_locked());
    assert!(rt.state.master_key.is_none());
    assert!(rt.find("startup-password-card").is_some());

    // Global terminal/tab shortcuts must be blocked behind the startup prompt.
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 1, "startup prompt must block Ctrl+Shift+T");

    // Empty passwords are rejected without deriving a key.
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.is_startup_locked());
    assert!(rt.state.master_key.is_none());
    assert!(rt.find("startup-password-error").is_some());

    // Keyboard navigation cycles through modal controls; Toggle Visibility works.
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.startup_unlock.as_ref().unwrap().focus,
        crate::state::StartupModalFocus::ConfirmInput
    );
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.startup_unlock.as_ref().unwrap().focus,
        crate::state::StartupModalFocus::ToggleVisibility
    );
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.startup_unlock.as_ref().unwrap().show_plain);
    assert!(rt.find("startup-password-card").is_some());

    // Return focus to the password field and type the test-vector password.
    rt.key(KeyEvent { key: Key::Up, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    let password = "fooltty-master-key-test-vector";
    rt.key(KeyEvent { key: Key::Text(password.into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.startup_unlock.as_ref().unwrap().password.text,
        password
    );

    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.startup_unlock.as_ref().unwrap().focus,
        crate::state::StartupModalFocus::ConfirmInput
    );
    assert!(rt.find("startup-password-error").is_none());
    rt.key(KeyEvent { key: Key::Text(password.into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.startup_unlock.as_ref().unwrap().confirm_password.text,
        password
    );
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    // Unlock/restore runs off the UI thread, showing a throbber until the worker finishes.
    assert!(rt.state.is_startup_locked());
    assert!(rt.state.master_key.is_none());
    assert!(
        rt.state
            .startup_unlock
            .as_ref()
            .unwrap()
            .restore_stage
            .is_some()
    );
    assert!(rt.find("startup-restore-throbber").is_some());
    assert!(rt.find("startup-restore-status").is_some());
    assert!(rt.find("startup-password-input").is_none());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while rt
        .state
        .startup_unlock
        .as_ref()
        .is_some_and(|u| u.restore_stage.is_some())
    {
        rt.update(|s, _| {
            s.poll_background(0.0);
        });
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for background session restore"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.is_startup_locked());
    assert!(rt.state.startup_unlock.is_none());
    assert!(rt.find("startup-password-card").is_none());
    assert!(rt.find("startup-restore-throbber").is_none());
    let key = rt.state.master_key.as_ref().expect("derived in-memory master key");
    let mut hex = String::with_capacity(64);
    for b in key.as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    assert_eq!(
        hex, "df9c5c6d211203810eceb7bc3f0f22d3bf84a7364fb07879d06087ae385b0c58",
        "startup password must deterministically derive the v1 key"
    );
    let _ = std::fs::remove_dir_all(
        std::env::temp_dir().join(format!("fooltty-startup-test-home-{}", std::process::id())),
    );
}

#[test]
fn cli_args_parse_valid_modes_and_reject_unknown_or_malformed() {
    use std::path::PathBuf;

    use crate::{CliAction, DumpKind, parse_cli_args};

    let s = |vals: &[&str]| vals.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();

    assert_eq!(
        parse_cli_args(&s(&["fooltty"])).unwrap(),
        CliAction::Run { session: None, restore_fd: None, restore_lock_fd: None }
    );
    assert_eq!(
        parse_cli_args(&s(&["fooltty", "--session", "work"])).unwrap(),
        CliAction::Run { session: Some("work".into()), restore_fd: None, restore_lock_fd: None }
    );
    assert_eq!(
        parse_cli_args(&s(&["fooltty", "--session=dev"])).unwrap(),
        CliAction::Run { session: Some("dev".into()), restore_fd: None, restore_lock_fd: None }
    );
    assert_eq!(parse_cli_args(&s(&["fooltty", "-h"])).unwrap(), CliAction::Help);
    assert_eq!(parse_cli_args(&s(&["fooltty", "--help"])).unwrap(), CliAction::Help);
    assert_eq!(parse_cli_args(&s(&["fooltty", "-V"])).unwrap(), CliAction::Version);
    assert_eq!(parse_cli_args(&s(&["fooltty", "--version"])).unwrap(), CliAction::Version);
    assert_eq!(
        parse_cli_args(&s(&["fooltty", "--askpass", "-p", "Enter passphrase:"])).unwrap(),
        CliAction::Askpass(s(&["-p", "Enter passphrase:"]))
    );
    assert_eq!(
        parse_cli_args(&s(&["fooltty", "--dump-scrollback", "/tmp/1.fthy"])).unwrap(),
        CliAction::Dump {
            kind: DumpKind::Scrollback,
            path: Some(PathBuf::from("/tmp/1.fthy")),
            session: None,
            tab_id: None,
        }
    );
    assert_eq!(
        parse_cli_args(&s(&[
            "fooltty",
            "--dump-scrollback=/tmp/1.fthy",
            "--session=work",
            "--tab=3",
        ]))
        .unwrap(),
        CliAction::Dump {
            kind: DumpKind::Scrollback,
            path: Some(PathBuf::from("/tmp/1.fthy")),
            session: Some("work".into()),
            tab_id: Some(3),
        }
    );
    assert_eq!(
        parse_cli_args(&s(&["fooltty", "--session", "work", "--tab", "2", "--dump-history"]))
            .unwrap(),
        CliAction::Dump {
            kind: DumpKind::History,
            path: None,
            session: Some("work".into()),
            tab_id: Some(2),
        }
    );
    assert_eq!(
        parse_cli_args(&s(&["fooltty", "--dump-history", "--session", "work", "--tab", "2"]))
            .unwrap(),
        CliAction::Dump {
            kind: DumpKind::History,
            path: None,
            session: Some("work".into()),
            tab_id: Some(2),
        }
    );
    assert_eq!(
        parse_cli_args(&s(&["fooltty", "--dump-history=/tmp/history"])).unwrap(),
        CliAction::Dump {
            kind: DumpKind::History,
            path: Some(PathBuf::from("/tmp/history")),
            session: None,
            tab_id: None,
        }
    );

    #[cfg(target_os = "linux")]
    assert_eq!(
        parse_cli_args(&s(&["fooltty", "--restore-fd=17", "--restore-lock-fd=23"])).unwrap(),
        CliAction::Run { session: None, restore_fd: Some(17), restore_lock_fd: Some(23) }
    );

    // Reject unknown flags, typos, positional args, duplicates, and malformed values
    for bad in [
        &["fooltty", "--unknown"][..],
        &["fooltty", "-x"][..],
        &["fooltty", "unexpected-positional"][..],
        &["fooltty", "--sessoin", "work"][..],
        &["fooltty", "--session"][..],
        &["fooltty", "--session="][..],
        &["fooltty", "--session", "--other"][..],
        &["fooltty", "--session", "-h"][..],
        &["fooltty", "--session", "a", "--session", "b"][..],
        &["fooltty", "--session=a", "--askpass"][..],
        &["fooltty", "--help", "--bogus"][..],
        &["fooltty", "--restore-fd=abc"][..],
        &["fooltty", "--restore-fd=-1"][..],
        &["fooltty", "--restore-lock-fd=9"][..],
        &["fooltty", "--restore-fd=9", "--session=work"][..],
        &["fooltty", "--tab", "1"][..],
        &["fooltty", "--session", "work", "--tab", "1"][..],
        &["fooltty", "--dump-scrollback"][..],
        &["fooltty", "--dump-history"][..],
        &["fooltty", "--dump-scrollback", "--session", "work"][..],
        &["fooltty", "--dump-history", "--tab", "1"][..],
        &["fooltty", "--dump-scrollback="][..],
        &["fooltty", "--dump-history="][..],
        &["fooltty", "--dump-history", "/tmp/h", "--tab", "0"][..],
        &["fooltty", "--dump-history", "/tmp/h", "--tab=abc"][..],
        &["fooltty", "--dump-history", "/tmp/h", "--tab", "1", "--tab", "2"][..],
        &["fooltty", "--dump-scrollback", "/tmp/a.fthy", "--dump-history", "/tmp/h"][..],
        &["fooltty", "--dump-scrollback", "/tmp/a.fthy", "--restore-fd=9"][..],
    ] {
        assert!(
            parse_cli_args(&s(bad)).is_err(),
            "expected CLI args {bad:?} to be rejected"
        );
    }
}

#[test]
fn dump_scrollback_and_history_decrypt_files_dirs_and_session_tabs() {
    use std::fs;
    use term_core::master_key::MasterKey;
    use term_core::scrollback_store::{
        list_chunks_in, save_tab_cmdhist_in, tab_cmdhist_path_in, tab_history_dir_in,
    };
    use term_core::scrollback_writer::ScrollbackWriter;

    let base = std::env::temp_dir().join(format!(
        "fooltty-dump-unit-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let session = "my work/1";
    let tab_id = 4u64;
    let master = MasterKey::from_bytes([0x33; 32]);
    let wrong_master = MasterKey::from_bytes([0x44; 32]);

    // Write two scrollback chunks (chunk 1 finalized on shutdown, chunk 2 active on flush).
    let mut writer1 = ScrollbackWriter::new().unwrap();
    let tx1 = writer1.sender();
    tx1.register(base.clone(), session, tab_id, &master, None, Vec::new());
    tx1.append_owned(session, tab_id, b"\x1b[32mchunk-one\x1b[0m\r\n".to_vec());
    writer1.shutdown();

    let mut writer2 = ScrollbackWriter::new().unwrap();
    let tx2 = writer2.sender();
    tx2.register(base.clone(), session, tab_id, &master, None, Vec::new());
    tx2.append_owned(session, tab_id, b"chunk-two-line\r\n".to_vec());
    assert!(tx2.flush_sync());

    let chunks = list_chunks_in(&base, session, tab_id);
    assert_eq!(chunks.len(), 2);
    let tab_dir = tab_history_dir_in(&base, session, tab_id);

    // 1. Dump scrollback by --session + --tab (concatenates both chunks in order).
    let mut out = Vec::new();
    crate::dump::dump_scrollback_to(None, Some(session), Some(tab_id), &base, &master, &mut out)
        .unwrap();
    assert_eq!(out, b"\x1b[32mchunk-one\x1b[0m\r\nchunk-two-line\r\n");

    // 2. Dump scrollback by tab directory (infers percent-encoded session & tab id).
    let mut out_dir = Vec::new();
    crate::dump::dump_scrollback_to(Some(&tab_dir), None, None, &base, &master, &mut out_dir)
        .unwrap();
    assert_eq!(out_dir, out);

    // 3. Dump single scrollback chunk file (inferred session & tab id).
    let mut out_chunk1 = Vec::new();
    crate::dump::dump_scrollback_to(
        Some(&chunks[0].1),
        None,
        None,
        &base,
        &master,
        &mut out_chunk1,
    )
    .unwrap();
    assert_eq!(out_chunk1, b"\x1b[32mchunk-one\x1b[0m\r\n");

    // 4. Copied chunk outside sessions/ requires explicit --session and --tab.
    let copy_dir = base.join("exported");
    fs::create_dir_all(&copy_dir).unwrap();
    let copied_chunk = copy_dir.join(chunks[0].1.file_name().unwrap());
    let src_mac = format!("{}.mac", chunks[0].1.display());
    let dst_mac = format!("{}.mac", copied_chunk.display());
    fs::copy(&chunks[0].1, &copied_chunk).unwrap();
    fs::copy(&src_mac, &dst_mac).unwrap();
    assert!(
        crate::dump::dump_scrollback_to(
            Some(&copied_chunk),
            None,
            None,
            &base,
            &master,
            &mut Vec::new(),
        )
        .is_err()
    );
    let mut out_copied = Vec::new();
    crate::dump::dump_scrollback_to(
        Some(&copied_chunk),
        Some(session),
        Some(tab_id),
        &base,
        &master,
        &mut out_copied,
    )
    .unwrap();
    assert_eq!(out_copied, b"\x1b[32mchunk-one\x1b[0m\r\n");

    // 5. Wrong password fails authentication.
    assert!(
        crate::dump::dump_scrollback_to(
            Some(&chunks[0].1),
            None,
            None,
            &base,
            &wrong_master,
            &mut Vec::new(),
        )
        .is_err()
    );

    // 6. Dump command history by --session + --tab, direct path, and standalone copy.
    save_tab_cmdhist_in(
        &base,
        session,
        tab_id,
        &master,
        &[
            b"git status".as_slice(),
            b"echo \"za\xc5\xbc\xc3\xb3\xc5\x82\xc4\x87\"".as_slice(),
            b"if true; then\n  echo multi\nfi".as_slice(),
        ],
    )
    .unwrap();
    let hist_path = tab_cmdhist_path_in(&base, session, tab_id);
    let expected_hist = b"git status\necho \"za\xc5\xbc\xc3\xb3\xc5\x82\xc4\x87\"\nif true; then\n  echo multi\nfi\n";

    let mut hist_by_sess = Vec::new();
    crate::dump::dump_history_to(
        None,
        Some(session),
        Some(tab_id),
        &base,
        &master,
        &mut hist_by_sess,
    )
    .unwrap();
    assert_eq!(hist_by_sess, expected_hist);

    let mut hist_by_path = Vec::new();
    crate::dump::dump_history_to(Some(&hist_path), None, None, &base, &master, &mut hist_by_path)
        .unwrap();
    assert_eq!(hist_by_path, expected_hist);

    let copied_hist = copy_dir.join("history");
    fs::copy(&hist_path, &copied_hist).unwrap();
    assert!(
        crate::dump::dump_history_to(
            Some(&copied_hist),
            None,
            None,
            &base,
            &master,
            &mut Vec::new(),
        )
        .is_err()
    );
    let mut hist_copied = Vec::new();
    crate::dump::dump_history_to(
        Some(&copied_hist),
        Some(session),
        Some(tab_id),
        &base,
        &master,
        &mut hist_copied,
    )
    .unwrap();
    assert_eq!(hist_copied, expected_hist);

    assert!(
        crate::dump::dump_history_to(
            Some(&hist_path),
            None,
            None,
            &base,
            &wrong_master,
            &mut Vec::new(),
        )
        .is_err()
    );

    writer2.shutdown();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn no_named_session_skips_password_prompt_and_shows_default_app_name() {
    let rt = make_headless_app();
    assert!(!rt.state.is_startup_locked());
    assert!(rt.state.startup_unlock.is_none());
    assert!(rt.state.master_key.is_none());
    assert!(rt.find("startup-password-card").is_none());
    assert_eq!(rt.state.window_app_name(), "fooltty");
    assert_eq!(rt.state.window_title("bash"), "bash — fooltty");

    let mut state = AppState::new_headless(80, 24);
    assert!(!state.is_startup_locked());
    assert!(state.master_key.is_none());
    state.set_session_name(Some("   ".into()));
    assert!(!state.is_startup_locked());
}

#[test]
fn named_session_shows_session_name_and_prompts_for_password() {
    let (ww, wh) = (1000.0_f32, 640.0_f32);
    let mut spec = AppSpec::new(
        "fooltty-session-test",
        (ww, wh),
        || {
            let mut state = AppState::new_headless_session(80, 24, "work");
            state.window_size = (1000.0, 640.0);
            state.observed_window.set((1000.0, 640.0, 1.0));
            state
        },
        root_view,
    );
    spec.fonts = BUNDLED_FONTS;
    spec.families = (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY);
    let mut rt = App::new(spec)
        .modifier_keys()
        .on_key_capture(on_key_capture)
        .headless_runtime((ww, wh), Env::new(true, 1.0));
    rt.frame(0.0);

    assert!(rt.state.is_startup_locked());
    assert!(rt.state.master_key.is_none());
    assert!(rt.find("startup-password-card").is_some());
    assert_eq!(rt.state.window_app_name(), "work");
    assert_eq!(rt.state.window_title("bash"), "bash — work");
    assert!(
        rt.tree
            .nodes
            .iter()
            .any(|n| n.text().is_some_and(|t| t.content == "work")),
        "sidebar header should display the session name"
    );
}

#[test]
fn window_app_id_combines_fooltty_and_optional_session() {
    assert_eq!(crate::app_id_for_session(None), "fooltty");
    assert_eq!(crate::app_id_for_session(Some("   ")), "fooltty");
    assert_eq!(crate::app_id_for_session(Some("work")), "fooltty.work");
}

