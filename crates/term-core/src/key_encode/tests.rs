use super::*;

#[test]
fn encodes_arrows_home_end_normal_and_decckm() {
    assert_eq!(encode_key(TermKey::Up, KeyMods::NONE, false), b"\x1b[A");
    assert_eq!(encode_key(TermKey::Up, KeyMods::NONE, true), b"\x1bOA");
    assert_eq!(encode_key(TermKey::Down, KeyMods::NONE, false), b"\x1b[B");
    assert_eq!(encode_key(TermKey::Down, KeyMods::NONE, true), b"\x1bOB");
    assert_eq!(encode_key(TermKey::Right, KeyMods::NONE, false), b"\x1b[C");
    assert_eq!(encode_key(TermKey::Left, KeyMods::NONE, true), b"\x1bOD");
    assert_eq!(encode_key(TermKey::Home, KeyMods::NONE, false), b"\x1b[H");
    assert_eq!(encode_key(TermKey::Home, KeyMods::NONE, true), b"\x1bOH");
    assert_eq!(encode_key(TermKey::End, KeyMods::NONE, false), b"\x1b[F");
    assert_eq!(encode_key(TermKey::End, KeyMods::NONE, true), b"\x1bOF");
}

#[test]
fn encodes_modified_arrows_function_keys_and_ctrl_chords() {
    assert_eq!(encode_key(TermKey::Left, KeyMods::CTRL, false), b"\x1b[1;5D");
    assert_eq!(encode_key(TermKey::Right, KeyMods::CTRL, true), b"\x1b[1;5C");
    assert_eq!(
        encode_key(TermKey::Right, KeyMods { shift: true, ctrl: true, alt: false }, false),
        b"\x1b[1;6C"
    );
    assert_eq!(encode_key(TermKey::Left, KeyMods::SHIFT, false), b"\x1b[1;2D");
    assert_eq!(encode_key(TermKey::Function(3), KeyMods::NONE, false), b"\x1bOR");
    assert_eq!(encode_key(TermKey::Function(3), KeyMods::SHIFT, false), b"\x1b[1;2R");
    assert_eq!(encode_key(TermKey::PageUp, KeyMods::NONE, false), b"\x1b[5~");
    assert_eq!(encode_key(TermKey::PageDown, KeyMods::NONE, false), b"\x1b[6~");
    assert_eq!(encode_key(TermKey::Char('a'), KeyMods::CTRL, false), b"\x01");
    assert_eq!(encode_key(TermKey::Char('c'), KeyMods::CTRL, false), b"\x03");
    assert_eq!(encode_key(TermKey::Char('r'), KeyMods::CTRL, false), b"\x12");
    assert_eq!(encode_key(TermKey::Char('w'), KeyMods::CTRL, false), b"\x17");
}

#[test]
fn encodes_bracketed_paste_and_strips_escape_injection() {
    assert_eq!(encode_paste("", true), b"\x1b[200~\x1b[201~");
    assert_eq!(encode_paste("", false), b"");
    assert_eq!(encode_paste("echo hi\necho bye", true), b"\x1b[200~echo hi\necho bye\x1b[201~");
    assert_eq!(encode_paste("a\r\nb\rc\nd", true), b"\x1b[200~a\rb\rc\nd\x1b[201~");
    assert_eq!(encode_paste("a\x1b[201~b", true), b"\x1b[200~ab\x1b[201~");
    assert_eq!(encode_paste("\x1b[201~\x1b[201~", true), b"\x1b[200~\x1b[201~");
    assert_eq!(encode_paste("x\x1b[201y\x1b[201~z", true), b"\x1b[200~x\x1b[201yz\x1b[201~");
    assert_eq!(encode_paste("a\r\nb\nc\rd", false), b"a\rb\rc\rd");
    assert_eq!(encode_paste("a\x1b[201~b", false), b"a\x1b[201~b");
}

#[test]
fn encodes_sgr_mouse_events() {
    assert_eq!(
        encode_mouse(MouseButton::Left, MouseAction::Press, 0, 0, KeyMods::NONE, true),
        b"\x1b[<0;1;1M"
    );
    assert_eq!(
        encode_mouse(MouseButton::Left, MouseAction::Release, 4, 9, KeyMods::NONE, true),
        b"\x1b[<0;5;10m"
    );
    assert_eq!(
        encode_mouse(MouseButton::Middle, MouseAction::Press, 1, 2, KeyMods::NONE, true),
        b"\x1b[<1;2;3M"
    );
    assert_eq!(
        encode_mouse(MouseButton::Right, MouseAction::Release, 1, 2, KeyMods::NONE, true),
        b"\x1b[<2;2;3m"
    );
    assert_eq!(
        encode_mouse(MouseButton::Left, MouseAction::Motion, 10, 2, KeyMods::NONE, true),
        b"\x1b[<32;11;3M"
    );
    // Bare hover motion (DECSET 1003): button=3 (None) | 32 (motion) = 35
    assert_eq!(
        encode_mouse_with_encoding(
            MouseButton::None,
            MouseAction::Motion,
            5,
            6,
            KeyMods::NONE,
            MouseEncoding::Sgr,
        ),
        b"\x1b[<35;6;7M"
    );
    // Vertical & horizontal wheel + extra buttons + modifiers + large coordinates
    assert_eq!(
        encode_mouse(MouseButton::WheelUp, MouseAction::Press, 3, 4, KeyMods::NONE, true),
        b"\x1b[<64;4;5M"
    );
    assert_eq!(
        encode_mouse(MouseButton::WheelDown, MouseAction::Press, 3, 4, KeyMods::NONE, true),
        b"\x1b[<65;4;5M"
    );
    assert_eq!(
        encode_mouse_with_encoding(
            MouseButton::WheelLeft,
            MouseAction::Press,
            3,
            4,
            KeyMods::NONE,
            MouseEncoding::Sgr,
        ),
        b"\x1b[<66;4;5M"
    );
    assert_eq!(
        encode_mouse_with_encoding(
            MouseButton::WheelRight,
            MouseAction::Press,
            3,
            4,
            KeyMods::NONE,
            MouseEncoding::Sgr,
        ),
        b"\x1b[<67;4;5M"
    );
    assert_eq!(
        encode_mouse_with_encoding(
            MouseButton::Back,
            MouseAction::Press,
            300,
            250,
            KeyMods { shift: true, alt: true, ctrl: true },
            MouseEncoding::Sgr,
        ),
        b"\x1b[<156;301;251M"
    );
    assert_eq!(
        encode_mouse_with_encoding(
            MouseButton::Forward,
            MouseAction::Release,
            0,
            0,
            KeyMods::CTRL,
            MouseEncoding::Sgr,
        ),
        b"\x1b[<145;1;1m"
    );
}

#[test]
fn encodes_legacy_and_utf8_mouse_events() {
    // Legacy X10/Normal encoding: 6 bytes, coords <= 223, release uses code 3
    assert_eq!(
        encode_mouse_with_encoding(
            MouseButton::Left,
            MouseAction::Press,
            0,
            0,
            KeyMods::NONE,
            MouseEncoding::Legacy,
        ),
        b"\x1b[M !!"
    );
    assert_eq!(
        encode_mouse_with_encoding(
            MouseButton::Right,
            MouseAction::Release,
            4,
            9,
            KeyMods::CTRL,
            MouseEncoding::Legacy,
        ),
        vec![0x1b, b'[', b'M', 32 + 3 + 16, 32 + 5, 32 + 10]
    );
    // Out-of-range coordinate (> 223) returns empty in Legacy
    assert!(
        encode_mouse_with_encoding(
            MouseButton::Left,
            MouseAction::Press,
            223,
            0,
            KeyMods::NONE,
            MouseEncoding::Legacy,
        )
        .is_empty()
    );
    // Extended buttons (Back/Forward >= 128) cannot be encoded in Legacy or UTF-8
    assert!(
        encode_mouse_with_encoding(
            MouseButton::Back,
            MouseAction::Press,
            0,
            0,
            KeyMods::NONE,
            MouseEncoding::Legacy,
        )
        .is_empty()
    );
    assert!(
        encode_mouse_with_encoding(
            MouseButton::Forward,
            MouseAction::Press,
            0,
            0,
            KeyMods::NONE,
            MouseEncoding::Utf8,
        )
        .is_empty()
    );

    // UTF-8 (DECSET 1005) encoding: coords <= 95 are single-byte ASCII, > 95 are 2-byte UTF-8
    assert_eq!(
        encode_mouse_with_encoding(
            MouseButton::Middle,
            MouseAction::Press,
            0,
            0,
            KeyMods::NONE,
            MouseEncoding::Utf8,
        ),
        b"\x1b[M!!!"
    );
    let utf8_wide = encode_mouse_with_encoding(
        MouseButton::Left,
        MouseAction::Motion,
        100,
        250,
        KeyMods::ALT,
        MouseEncoding::Utf8,
    );
    let mut expected = b"\x1b[M".to_vec();
    let mut tmp = [0u8; 4];
    expected.extend_from_slice(char::from_u32(32 + 32 + 8).unwrap().encode_utf8(&mut tmp).as_bytes());
    expected.extend_from_slice(char::from_u32(32 + 101).unwrap().encode_utf8(&mut tmp).as_bytes());
    expected.extend_from_slice(char::from_u32(32 + 251).unwrap().encode_utf8(&mut tmp).as_bytes());
    assert_eq!(utf8_wide, expected);

    // UTF-8 max coordinate is 2015 (1-based); 2016 (0-based 2015) returns empty
    assert!(
        !encode_mouse_with_encoding(
            MouseButton::Left,
            MouseAction::Press,
            2014,
            2014,
            KeyMods::NONE,
            MouseEncoding::Utf8,
        )
        .is_empty()
    );
    assert!(
        encode_mouse_with_encoding(
            MouseButton::Left,
            MouseAction::Press,
            2015,
            0,
            KeyMods::NONE,
            MouseEncoding::Utf8,
        )
        .is_empty()
    );
}
