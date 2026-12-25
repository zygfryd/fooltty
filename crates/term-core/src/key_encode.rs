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

/// Mouse button for SGR / UTF-8 / legacy X10 mouse reporting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
    WheelUp,
    WheelDown,
    WheelLeft,
    WheelRight,
    Back,
    Forward,
    None,
}

/// Wire encoding for terminal mouse reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MouseEncoding {
    /// Legacy X10 / normal single-byte coordinate encoding (`DECSET 1000`, cols/rows `<= 223`).
    Legacy,
    /// UTF-8 extended coordinate encoding (`DECSET 1005`, cols/rows `<= 2015`).
    Utf8,
    /// SGR extended decimal coordinate encoding (`DECSET 1006`, unlimited grid coordinates).
    Sgr,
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
    const PASTE_START: &[u8] = b"\x1b[200~";
    const PASTE_END: &[u8] = b"\x1b[201~";

    let src = text.as_bytes();
    let mut out = Vec::with_capacity(
        src.len() + if bracketed { PASTE_START.len() + PASTE_END.len() } else { 0 },
    );
    if bracketed {
        out.extend_from_slice(PASTE_START);
        let mut i = 0;
        while i < src.len() {
            if src[i] == 0x1b && src[i..].starts_with(PASTE_END) {
                // Strip any embedded bracketed-paste end sequences to prevent injection.
                i += PASTE_END.len();
            } else if src[i] == b'\r' && src.get(i + 1) == Some(&b'\n') {
                out.push(b'\r');
                i += 2;
            } else {
                out.push(src[i]);
                i += 1;
            }
        }
        out.extend_from_slice(PASTE_END);
    } else {
        let mut i = 0;
        while i < src.len() {
            if src[i] == b'\r' && src.get(i + 1) == Some(&b'\n') {
                out.push(b'\r');
                i += 2;
            } else if src[i] == b'\n' {
                out.push(b'\r');
                i += 1;
            } else {
                out.push(src[i]);
                i += 1;
            }
        }
    }
    out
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
    let encoding = if sgr { MouseEncoding::Sgr } else { MouseEncoding::Legacy };
    encode_mouse_with_encoding(button, action, col, row, mods, encoding)
}

/// Encode a mouse event using the active terminal [`MouseEncoding`] (`Sgr`, `Utf8`, or `Legacy`).
/// `col` and `row` are 0-based cell coordinates.
pub fn encode_mouse_with_encoding(
    button: MouseButton,
    action: MouseAction,
    col: u16,
    row: u16,
    mods: KeyMods,
    encoding: MouseEncoding,
) -> Vec<u8> {
    let mut cb: u8 = match button {
        MouseButton::Left => 0,
        MouseButton::Middle => 1,
        MouseButton::Right => 2,
        MouseButton::None => 3,
        MouseButton::WheelUp => 64,
        MouseButton::WheelDown => 65,
        MouseButton::WheelLeft => 66,
        MouseButton::WheelRight => 67,
        MouseButton::Back => 128,
        MouseButton::Forward => 129,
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

    match encoding {
        MouseEncoding::Sgr => {
            let suffix = match action {
                MouseAction::Release => 'm',
                MouseAction::Press | MouseAction::Motion => 'M',
            };
            format!("\x1b[<{cb};{cx};{cy}{suffix}").into_bytes()
        }
        MouseEncoding::Utf8 => {
            if matches!(button, MouseButton::Back | MouseButton::Forward) {
                return Vec::new();
            }
            // xterm DECSET 1005 encodes (coord + 32) as UTF-8 up to U+07FF (coord <= 2015).
            if cx > 2015 || cy > 2015 {
                return Vec::new();
            }
            let legacy_cb = if matches!(action, MouseAction::Release) {
                (cb & !3) | 3
            } else {
                cb
            };
            let mut out = Vec::with_capacity(9);
            out.extend_from_slice(b"\x1b[M");
            push_utf8_mouse_coord(&mut out, u32::from(legacy_cb));
            push_utf8_mouse_coord(&mut out, u32::from(cx));
            push_utf8_mouse_coord(&mut out, u32::from(cy));
            out
        }
        MouseEncoding::Legacy => {
            if matches!(button, MouseButton::Back | MouseButton::Forward) {
                return Vec::new();
            }
            let legacy_cb = if matches!(action, MouseAction::Release) {
                (cb & !3) | 3
            } else {
                cb
            };
            if cx <= 223 && cy <= 223 {
                vec![
                    0x1b,
                    b'[',
                    b'M',
                    legacy_cb.saturating_add(32),
                    (cx as u8) + 32,
                    (cy as u8) + 32,
                ]
            } else {
                Vec::new()
            }
        }
    }
}

fn push_utf8_mouse_coord(out: &mut Vec<u8>, val: u32) {
    if let Some(ch) = char::from_u32(val + 32) {
        let mut buf = [0u8; 4];
        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    }
}

#[cfg(test)]
mod tests;
