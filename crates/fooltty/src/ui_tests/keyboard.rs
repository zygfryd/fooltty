use rune::{PhysicalInput, PhysicalKeyCode};

use super::*;

fn take_writes(rt: &Runtime<AppState>) -> Vec<Vec<u8>> {
    rt.state.active_tab().unwrap().take_test_pty_writes()
}

fn press_phys(
    rt: &mut Runtime<AppState>,
    code: PhysicalKeyCode,
    key: Key,
    mods: Mods,
    base: Option<char>,
    repeat: bool,
) {
    let text = match &key {
        Key::Text(s) => Some(s.clone()),
        _ => None,
    };
    rt.physical_key_input(
        PhysicalInput::Key {
            key: code,
            mods,
            pressed: true,
            repeat,
            text,
            consumed_mods: Mods::NONE,
        },
        KeyEvent { key, mods },
        base,
    );
    rt.frame(1.0 / 60.0);
}

fn release_phys(
    rt: &mut Runtime<AppState>,
    code: PhysicalKeyCode,
    key: Key,
    mods: Mods,
    base: Option<char>,
) {
    rt.physical_key_input(
        PhysicalInput::Key {
            key: code,
            mods,
            pressed: false,
            repeat: false,
            text: None,
            consumed_mods: Mods::NONE,
        },
        KeyEvent { key, mods },
        base,
    );
    rt.frame(1.0 / 60.0);
}

#[test]
fn left_alt_shift_preserves_shifted_chars_while_altgr_and_macos_option_work() {
    let mut rt = make_headless_app();

    // Left Alt + Shift + '.' -> '>' must send ESC '>' (Readline end-of-history), NOT ESC '.'
    press_phys(
        &mut rt,
        PhysicalKeyCode::Period,
        Key::Text(">".into()),
        Mods::ALT | Mods::SHIFT,
        Some('.'),
        false,
    );
    assert_eq!(take_writes(&rt), vec![b"\x1b>".to_vec()]);

    // Left Alt + Shift + 'a' -> 'A' must send ESC 'A', NOT ESC 'a'
    press_phys(
        &mut rt,
        PhysicalKeyCode::KeyA,
        Key::Text("A".into()),
        Mods::ALT | Mods::SHIFT,
        Some('a'),
        false,
    );
    assert_eq!(take_writes(&rt), vec![b"\x1bA".to_vec()]);

    // macOS Option-composed non-ASCII ('å') with ASCII key_base 'a' recovers ESC 'a'
    press_phys(
        &mut rt,
        PhysicalKeyCode::KeyA,
        Key::Text("å".into()),
        Mods::ALT,
        Some('a'),
        false,
    );
    assert_eq!(take_writes(&rt), vec![b"\x1ba".to_vec()]);

    // Right Alt / AltGr Polish 'ą' writes UTF-8 verbatim without ESC prefix
    rt.set_key_modifier_state(KeyModifierState::default().with_alt_graph(true));
    press_phys(
        &mut rt,
        PhysicalKeyCode::KeyA,
        Key::Text("ą".into()),
        Mods::ALT,
        Some('a'),
        false,
    );
    assert_eq!(take_writes(&rt), vec!["ą".as_bytes().to_vec()]);
}

#[test]
fn kitty_keyboard_protocol_disambiguates_repeats_releases_alternates_and_modifiers() {
    let mut rt = make_headless_app();
    // Enable all 5 Kitty flags (1 | 2 | 4 | 8 | 16 = 31)
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.feed(b"\x1b[>31u");
    });
    rt.frame(1.0 / 60.0);

    // Escape -> CSI 27 u, and Escape release -> CSI 27 ; 1 : 3 u
    press_phys(&mut rt, PhysicalKeyCode::Escape, Key::Escape, Mods::NONE, None, false);
    release_phys(&mut rt, PhysicalKeyCode::Escape, Key::Escape, Mods::NONE, None);
    assert_eq!(
        take_writes(&rt),
        vec![b"\x1b[27u".to_vec(), b"\x1b[27;1:3u".to_vec()]
    );

    // Shift+Enter -> CSI 13 ; 2 u; repeat -> CSI 13 ; 2 : 2 u
    press_phys(&mut rt, PhysicalKeyCode::Enter, Key::Enter, Mods::SHIFT, None, false);
    press_phys(&mut rt, PhysicalKeyCode::Enter, Key::Enter, Mods::SHIFT, None, true);
    assert_eq!(
        take_writes(&rt),
        vec![b"\x1b[13;2u".to_vec(), b"\x1b[13;2:2u".to_vec()]
    );

    // Shift + 'a' -> unshifted 97, shifted 65, mod 2, associated text 65
    press_phys(
        &mut rt,
        PhysicalKeyCode::KeyA,
        Key::Text("A".into()),
        Mods::SHIFT,
        Some('a'),
        false,
    );
    assert_eq!(take_writes(&rt), vec![b"\x1b[97:65;2;65u".to_vec()]);

    // Russian layout Ctrl+V (physical KeyV, layout 'м' = 1084, US Command('v') = 118)
    press_phys(
        &mut rt,
        PhysicalKeyCode::KeyV,
        Key::Command('v'),
        Mods::CTRL,
        Some('м'),
        false,
    );
    assert_eq!(take_writes(&rt), vec![b"\x1b[1084::118;5u".to_vec()]);

    // Standalone ShiftLeft modifier press and release under REPORT_ALL_KEYS_AS_ESC
    rt.key(KeyEvent {
        key: Key::Modifier { modifier: Modifier::ShiftLeft, pressed: true },
        mods: Mods::SHIFT,
    });
    rt.frame(1.0 / 60.0);
    rt.key(KeyEvent {
        key: Key::Modifier { modifier: Modifier::ShiftLeft, pressed: false },
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        take_writes(&rt),
        vec![b"\x1b[57441;2u".to_vec(), b"\x1b[57441;1:3u".to_vec()]
    );
}

#[test]
fn app_keypad_numpad_f13_to_f24_and_lnm_route_through_runtime() {
    let mut rt = make_headless_app();
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.feed(b"\x1b=\x1b[20h");
    });
    rt.frame(1.0 / 60.0);

    // NumpadEnter in DECKPAM mode (NumLock off) -> ESC O M
    press_phys(&mut rt, PhysicalKeyCode::NumpadEnter, Key::Enter, Mods::NONE, None, false);
    // Main Enter in LNM mode -> \r\n
    press_phys(&mut rt, PhysicalKeyCode::Enter, Key::Enter, Mods::NONE, None, false);
    // F13 in xterm-256color mode -> \x1b[1;2P
    rt.key(KeyEvent { key: Key::Function(13), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        take_writes(&rt),
        vec![b"\x1bOM".to_vec(), b"\r\n".to_vec(), b"\x1b[1;2P".to_vec()]
    );
}

#[test]
fn decset_1004_focus_reporting_emits_on_window_focus_and_tab_switch() {
    let mut rt = make_headless_app();
    let tab1_id = rt.state.tabs[0].id;
    rt.update(|s, _| {
        s.tabs[0].engine.feed(b"\x1b[?1004h");
    });
    rt.frame(1.0 / 60.0);

    // Window blur -> focus-out (\x1b[O); window focus -> focus-in (\x1b[I)
    rt.update(|s, _| {
        s.notify_window_focus(false);
        s.notify_window_focus(true);
    });
    assert_eq!(
        rt.state.tabs[0].take_test_pty_writes(),
        vec![b"\x1b[O".to_vec(), b"\x1b[I".to_vec()]
    );

    // Spawn second tab -> tab 1 receives focus-out (\x1b[O)
    rt.update(|s, _| {
        let tab2_id = s.spawn_tab_below_active(None).unwrap();
        s.tabs
            .iter_mut()
            .find(|t| t.id == tab2_id)
            .unwrap()
            .engine
            .feed(b"\x1b[?1004h");
    });
    assert_eq!(
        rt.state.tabs[0].take_test_pty_writes(),
        vec![b"\x1b[O".to_vec()]
    );

    // Switch back to tab 1 -> tab 2 receives \x1b[O, tab 1 receives \x1b[I
    rt.update(|s, _| s.focus_tab(tab1_id));
    assert_eq!(
        rt.state.tabs[0].take_test_pty_writes(),
        vec![b"\x1b[I".to_vec()]
    );
    assert_eq!(
        rt.state.tabs[1].take_test_pty_writes(),
        vec![b"\x1b[O".to_vec()]
    );
}

#[test]
fn osc133_prompt_jump_shortcuts_navigate_split_scrollback_and_respect_alt_screen() {
    let mut rt = make_headless_app();

    // Without any OSC 133 prompts, Ctrl+Shift+Up forwards to the PTY normally.
    rt.key(KeyEvent { key: Key::Up, mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(take_writes(&rt), vec![b"\x1b[1;6A".to_vec()]);

    // Feed enough OSC 133 commands to push earlier prompts into scrollback.
    rt.update(|s, _| {
        let engine = &mut s.active_tab_mut().unwrap().engine;
        for i in 0..12 {
            let chunk = format!(
                "\x1b]133;A\x07$ \x1b]133;B\x07cmd-{i}\r\n\x1b]133;C\x07line-{i}-a\r\nline-{i}-b\r\nline-{i}-c\r\n\x1b]133;D;0\x07"
            );
            engine.feed(chunk.as_bytes());
        }
        engine.feed(b"\x1b]133;A\x07$ \x1b]133;B\x07");
    });
    rt.frame(1.0 / 60.0);

    let neg_prompts: Vec<i32> = rt
        .state
        .active_tab()
        .unwrap()
        .engine
        .command_blocks()
        .iter()
        .map(|b| b.prompt_start.line)
        .filter(|&ln| ln < 0)
        .collect();
    assert!(neg_prompts.len() >= 2, "expected prompts in scrollback: {neg_prompts:?}");

    // Linux: Ctrl+Shift+Up jumps to newest scrollback prompt and opens split scrollback.
    rt.key(KeyEvent { key: Key::Up, mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert!(take_writes(&rt).is_empty(), "prompt jump must not leak to PTY");
    assert_eq!(
        rt.state.active_tab().unwrap().engine.display_offset(),
        (-neg_prompts[neg_prompts.len() - 1]) as usize
    );
    assert!(rt.find("scrollback-pane").is_some());

    // Ctrl+Shift+Up again jumps to the earlier prompt.
    rt.key(KeyEvent { key: Key::Up, mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.active_tab().unwrap().engine.display_offset(),
        (-neg_prompts[neg_prompts.len() - 2]) as usize
    );

    // Ctrl+Shift+Down steps forward, and a second press collapses back to live view.
    rt.key(KeyEvent { key: Key::Down, mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.active_tab().unwrap().engine.display_offset(),
        (-neg_prompts[neg_prompts.len() - 1]) as usize
    );
    rt.key(KeyEvent { key: Key::Down, mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().engine.display_offset(), 0);
    assert!(rt.find("scrollback-pane").is_none());

    // macOS: Cmd+Up / Cmd+Down jump prompts.
    let orig_platform = rt.key_platform();
    rt.set_key_platform(rune::KeyPlatform::Mac);
    rt.key(KeyEvent { key: Key::Up, mods: Mods::CMD });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.active_tab().unwrap().engine.display_offset(),
        (-neg_prompts[neg_prompts.len() - 1]) as usize
    );
    rt.key(KeyEvent { key: Key::Down, mods: Mods::CMD });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().engine.display_offset(), 0);

    // Alternate screen: Ctrl+Shift+Up forwards directly to the TUI app.
    rt.set_key_platform(orig_platform);
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.feed(b"\x1b[?1049h");
    });
    rt.frame(1.0 / 60.0);
    rt.key(KeyEvent { key: Key::Up, mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(take_writes(&rt), vec![b"\x1b[1;6A".to_vec()]);
}

#[test]
fn osc133_copy_last_output_shortcut_copies_output_without_leaking_to_pty() {
    let mut rt = make_headless_app();
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.feed(
            b"\x1b]133;A\x07$ \x1b]133;B\x07ls\r\n\x1b]133;C\x07alpha\r\nbeta\r\n\x1b]133;D;0\x07\x1b]133;A\x07$ \x1b]133;B\x07",
        );
    });
    rt.frame(1.0 / 60.0);

    // Linux: Ctrl+Shift+O copies the last executed command's output.
    rt.key(KeyEvent {
        key: Key::Command('o'),
        mods: Mods::CTRL | Mods::SHIFT,
    });
    rt.frame(1.0 / 60.0);
    assert!(take_writes(&rt).is_empty());
    let copied = rt
        .take_copy_request()
        .expect("Ctrl+Shift+O must copy last command output");
    assert_eq!(copied.content().text(), "alpha\nbeta");

    // macOS: Cmd+Shift+O copies the last executed command's output.
    rt.set_key_platform(rune::KeyPlatform::Mac);
    rt.key(KeyEvent {
        key: Key::Command('o'),
        mods: Mods::CMD | Mods::SHIFT,
    });
    rt.frame(1.0 / 60.0);
    let copied_mac = rt
        .take_copy_request()
        .expect("Cmd+Shift+O must copy last command output on macOS");
    assert_eq!(copied_mac.content().text(), "alpha\nbeta");
}

