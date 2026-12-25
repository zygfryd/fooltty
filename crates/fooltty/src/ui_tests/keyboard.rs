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
