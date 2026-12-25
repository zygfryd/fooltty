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
    use crate::{CliAction, parse_cli_args};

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
    ] {
        assert!(
            parse_cli_args(&s(bad)).is_err(),
            "expected CLI args {bad:?} to be rejected"
        );
    }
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

