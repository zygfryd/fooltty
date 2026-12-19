//! xterm-256color keyboard, bracketed paste, and SGR mouse input encoding.

use serde::{Deserialize, Serialize};

/// UI-independent logical key codes for terminal encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TermKey {
    Char(char),
    Enter,
    Tab,
    Backspace,
    Escape,
    Delete,
    Insert,
    Home,
    End,
    PageUp,
    PageDown,
    Up,
    Down,
    Left,
    Right,
    Function(u8),
}

/// Modifier flags for terminal key/mouse encoding.
/// `alt` represents Left Alt / Left Option only (Right Alt / AltGr is never passed as `alt`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeyMods {
    pub shift: bool,
    pub alt: bool,
    pub ctrl: bool,
}

impl KeyMods {
    pub const NONE: Self = Self { shift: false, alt: false, ctrl: false };
    pub const SHIFT: Self = Self { shift: true, alt: false, ctrl: false };
    pub const ALT: Self = Self { shift: false, alt: true, ctrl: false };
    pub const CTRL: Self = Self { shift: false, alt: false, ctrl: true };

    #[inline]
    pub const fn xterm_param(self) -> u8 {
        let mut p = 1u8;
        if self.shift {
            p += 1;
        }
        if self.alt {
            p += 2;
        }
        if self.ctrl {
            p += 4;
        }
        p
    }

    #[inline]
    pub const fn any(self) -> bool {
        self.shift || self.alt || self.ctrl
    }
}

/// Mouse button for SGR / X10 mouse reporting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
    WheelUp,
    WheelDown,
    None,
}

/// Mouse event action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MouseAction {
    Press,
    Release,
    Motion,
}

/// Encode a key press into `xterm-256color` byte sequences, honoring `DECCKM` (`app_cursor`).
pub fn encode_key(key: TermKey, mods: KeyMods, app_cursor: bool) -> Vec<u8> {
    let mod_param = mods.xterm_param();
    match key {
        TermKey::Up => encode_cursor_key(b'A', mod_param, app_cursor),
        TermKey::Down => encode_cursor_key(b'B', mod_param, app_cursor),
        TermKey::Right => encode_cursor_key(b'C', mod_param, app_cursor),
        TermKey::Left => encode_cursor_key(b'D', mod_param, app_cursor),
        TermKey::Home => encode_cursor_key(b'H', mod_param, app_cursor),
        TermKey::End => encode_cursor_key(b'F', mod_param, app_cursor),
        TermKey::Insert => encode_tilde_key(2, mod_param),
        TermKey::Delete => encode_tilde_key(3, mod_param),
        TermKey::PageUp => encode_tilde_key(5, mod_param),
        TermKey::PageDown => encode_tilde_key(6, mod_param),
        TermKey::Function(n) => encode_function_key(n, mod_param),
        TermKey::Enter => {
            if mods.alt {
                b"\x1b\r".to_vec()
            } else {
                b"\r".to_vec()
            }
        }
        TermKey::Escape => {
            if mods.alt {
                b"\x1b\x1b".to_vec()
            } else {
                b"\x1b".to_vec()
            }
        }
        TermKey::Tab => {
            if mods.shift {
                b"\x1b[Z".to_vec()
            } else if mods.alt {
                b"\x1b\t".to_vec()
            } else {
                b"\t".to_vec()
            }
        }
        TermKey::Backspace => {
            let byte = if mods.ctrl { 0x08 } else { 0x7f };
            if mods.alt {
                vec![0x1b, byte]
            } else {
                vec![byte]
            }
        }
        TermKey::Char(ch) => encode_char(ch, mods),
    }
}

fn encode_cursor_key(final_byte: u8, mod_param: u8, app_cursor: bool) -> Vec<u8> {
    if mod_param == 1 {
        if app_cursor {
            vec![0x1b, b'O', final_byte]
        } else {
            vec![0x1b, b'[', final_byte]
        }
    } else {
        format!("\x1b[1;{mod_param}{}", final_byte as char).into_bytes()
    }
}

fn encode_tilde_key(code: u8, mod_param: u8) -> Vec<u8> {
    if mod_param == 1 {
        format!("\x1b[{code}~").into_bytes()
    } else {
        format!("\x1b[{code};{mod_param}~").into_bytes()
    }
}

fn encode_function_key(n: u8, mod_param: u8) -> Vec<u8> {
    match n {
        1..=4 => {
            let ch = match n {
                1 => 'P',
                2 => 'Q',
                3 => 'R',
                4 => 'S',
                _ => unreachable!(),
            };
            if mod_param == 1 {
                format!("\x1bO{ch}").into_bytes()
            } else {
                format!("\x1b[1;{mod_param}{ch}").into_bytes()
            }
        }
        5 => encode_tilde_key(15, mod_param),
        6 => encode_tilde_key(17, mod_param),
        7 => encode_tilde_key(18, mod_param),
        8 => encode_tilde_key(19, mod_param),
        9 => encode_tilde_key(20, mod_param),
        10 => encode_tilde_key(21, mod_param),
        11 => encode_tilde_key(23, mod_param),
        12 => encode_tilde_key(24, mod_param),
        _ => Vec::new(),
    }
}

fn encode_char(ch: char, mods: KeyMods) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    if mods.ctrl {
        let ctrl_byte = match ch {
            '@' | ' ' | '2' => Some(0x00),
            'a'..='z' => Some((ch as u8) - b'a' + 1),
            'A'..='Z' => Some((ch as u8) - b'A' + 1),
            '[' | '3' => Some(0x1b),
            '\\' | '4' => Some(0x1c),
            ']' | '5' => Some(0x1d),
            '^' | '6' => Some(0x1e),
            '_' | '-' | '/' | '7' => Some(0x1f),
            '?' | '8' => Some(0x7f),
            _ => None,
        };
        if let Some(b) = ctrl_byte {
            if mods.alt {
                out.push(0x1b);
            }
            out.push(b);
            return out;
        }
    }
    if mods.alt {
        out.push(0x1b);
    }
    let mut buf = [0u8; 4];
    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    out
}

/// Encode pasted text, respecting `DECSET 2004` bracketed paste mode.
pub fn encode_paste(text: &str, bracketed: bool) -> Vec<u8> {
    if bracketed {
        // Strip any embedded bracketed-paste end sequences to prevent injection.
        let safe = text.replace("\x1b[201~", "").replace("\r\n", "\r");
        let mut out = Vec::with_capacity(safe.len() + 12);
        out.extend_from_slice(b"\x1b[200~");
        out.extend_from_slice(safe.as_bytes());
        out.extend_from_slice(b"\x1b[201~");
        out
    } else {
        text.replace("\r\n", "\r").replace('\n', "\r").into_bytes()
    }
}

/// Encode a mouse event for SGR (`DECSET 1006`) or legacy X10 mouse reporting.
/// `col` and `row` are 0-based cell coordinates.
pub fn encode_mouse(
    button: MouseButton,
    action: MouseAction,
    col: u16,
    row: u16,
    mods: KeyMods,
    sgr: bool,
) -> Vec<u8> {
    let mut cb: u8 = match button {
        MouseButton::Left => 0,
        MouseButton::Middle => 1,
        MouseButton::Right => 2,
        MouseButton::None => 3,
        MouseButton::WheelUp => 64,
        MouseButton::WheelDown => 65,
    };
    if matches!(action, MouseAction::Motion) {
        cb |= 32;
    }
    if mods.shift {
        cb |= 4;
    }
    if mods.alt {
        cb |= 8;
    }
    if mods.ctrl {
        cb |= 16;
    }

    let cx = col.saturating_add(1);
    let cy = row.saturating_add(1);

    if sgr {
        let suffix = match action {
            MouseAction::Release => 'm',
            MouseAction::Press | MouseAction::Motion => 'M',
        };
        format!("\x1b[<{cb};{cx};{cy}{suffix}").into_bytes()
    } else {
        let legacy_cb = if matches!(action, MouseAction::Release) {
            (cb & !3) | 3
        } else {
            cb
        };
        if cx <= 223 && cy <= 223 {
            vec![0x1b, b'[', b'M', legacy_cb.saturating_add(32), (cx as u8) + 32, (cy as u8) + 32]
        } else {
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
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
        assert_eq!(encode_paste("echo hi\necho bye", true), b"\x1b[200~echo hi\necho bye\x1b[201~");
        assert_eq!(encode_paste("a\x1b[201~b", true), b"\x1b[200~ab\x1b[201~");
        assert_eq!(encode_paste("a\r\nb\nc", false), b"a\rb\rc");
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
}
