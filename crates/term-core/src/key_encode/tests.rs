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
        encode_mouse(MouseButton::Left, MouseAction::Motion, 10, 2, KeyMods::NONE, true),
        b"\x1b[<32;11;3M"
    );
    assert_eq!(
        encode_mouse(MouseButton::WheelUp, MouseAction::Press, 3, 4, KeyMods::NONE, true),
        b"\x1b[<64;4;5M"
    );
}
