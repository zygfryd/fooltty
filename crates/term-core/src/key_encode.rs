//! xterm-256color keyboard, bracketed paste, and SGR mouse input encoding.

use serde::{Deserialize, Serialize};

/// Standalone modifier keys for Kitty keyboard protocol (`REPORT_ALL_KEYS_AS_ESC`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TermModifierKey {
    ShiftLeft,
    ControlLeft,
    AltLeft,
    SuperLeft,
    HyperLeft,
    MetaLeft,
    ShiftRight,
    ControlRight,
    AltRight,
    SuperRight,
    HyperRight,
    MetaRight,
}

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
    CapsLock,
    ScrollLock,
    NumLock,
    PrintScreen,
    Pause,
    Menu,
    NumpadDigit(u8),
    NumpadDecimal,
    NumpadDivide,
    NumpadMultiply,
    NumpadSubtract,
    NumpadAdd,
    NumpadEnter,
    NumpadEqual,
    NumpadComma,
    Modifier(TermModifierKey),
}

/// Key event lifecycle kind for Kitty keyboard protocol (`REPORT_EVENT_TYPES`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum KeyEventKind {
    #[default]
    Press,
    Repeat,
    Release,
}

/// Kitty keyboard protocol progressive enhancement flags (`CSI > flags u`).
pub mod kitty_flags {
    pub const DISAMBIGUATE_ESC_CODES: u8 = 1 << 0;
    pub const REPORT_EVENT_TYPES: u8 = 1 << 1;
    pub const REPORT_ALTERNATE_KEYS: u8 = 1 << 2;
    pub const REPORT_ALL_KEYS_AS_ESC: u8 = 1 << 3;
    pub const REPORT_ASSOCIATED_TEXT: u8 = 1 << 4;
}

/// Modifier flags for legacy terminal key/mouse encoding.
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

/// Full keyboard modifier and lock state for legacy xterm + Kitty Keyboard Protocol encoding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeyEncodeMods {
    pub shift: bool,
    pub alt: bool,
    pub ctrl: bool,
    pub super_key: bool,
    pub hyper: bool,
    pub meta: bool,
    pub caps_lock: bool,
    pub num_lock: bool,
}

impl KeyEncodeMods {
    pub const NONE: Self = Self {
        shift: false,
        alt: false,
        ctrl: false,
        super_key: false,
        hyper: false,
        meta: false,
        caps_lock: false,
        num_lock: false,
    };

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
    pub const fn kitty_param(self) -> u16 {
        let mut bits = 0u16;
        if self.shift {
            bits |= 1;
        }
        if self.alt {
            bits |= 2;
        }
        if self.ctrl {
            bits |= 4;
        }
        if self.super_key {
            bits |= 8;
        }
        if self.hyper {
            bits |= 16;
        }
        if self.meta {
            bits |= 32;
        }
        if self.caps_lock {
            bits |= 64;
        }
        if self.num_lock {
            bits |= 128;
        }
        1 + bits
    }

    /// Whether any non-lock modifier other than Shift is active.
    #[inline]
    pub const fn has_non_shift_mod(self) -> bool {
        self.alt || self.ctrl || self.super_key || self.hyper || self.meta
    }

    /// Whether any non-lock modifier (including Shift) is active.
    #[inline]
    pub const fn has_any_mod(self) -> bool {
        self.shift || self.has_non_shift_mod()
    }
}

impl From<KeyMods> for KeyEncodeMods {
    fn from(m: KeyMods) -> Self {
        Self { shift: m.shift, alt: m.alt, ctrl: m.ctrl, ..Self::NONE }
    }
}

/// Active terminal keyboard modes queried from `TerminalEngine`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeyEncodeModes {
    /// `DECCKM` (`DECSET 1`) application cursor keys.
    pub app_cursor: bool,
    /// `DECKPAM` (`ESC =`) application keypad mode.
    pub app_keypad: bool,
    /// `LNM` (`CSI 20 h`) line-feed/new-line mode (`Enter` emits `\r\n`).
    pub line_feed_new_line: bool,
    /// Kitty Keyboard Protocol 5-bit progressive enhancement flags.
    pub kitty_flags: u8,
}

/// Complete key event input for [`encode_key_ex`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyEncodeInput<'a> {
    pub key: TermKey,
    pub mods: KeyEncodeMods,
    pub event: KeyEventKind,
    /// Shifted character produced when Shift is held (used by Kitty `REPORT_ALTERNATE_KEYS`).
    pub shifted_key: Option<char>,
    /// Unmodified US/physical base-layout character when different from the active layout key.
    pub base_layout_key: Option<char>,
    /// Associated text generated by this key press/repeat (for plain typing and Kitty `REPORT_ASSOCIATED_TEXT`).
    pub text: Option<&'a str>,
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
    let input = KeyEncodeInput {
        key,
        mods: mods.into(),
        event: KeyEventKind::Press,
        shifted_key: None,
        base_layout_key: None,
        text: None,
    };
    encode_key_ex(&input, KeyEncodeModes { app_cursor, ..KeyEncodeModes::default() })
}

/// Encode a key press, repeat, or release honoring `DECCKM`, `DECKPAM`, `LNM`, and all 5 flags of
/// the Kitty Keyboard Protocol (`CSI u`).
pub fn encode_key_ex(input: &KeyEncodeInput<'_>, modes: KeyEncodeModes) -> Vec<u8> {
    if modes.kitty_flags != 0 {
        encode_kitty_key(input, modes)
    } else {
        encode_legacy_key(input, modes)
    }
}

fn encode_legacy_key(input: &KeyEncodeInput<'_>, modes: KeyEncodeModes) -> Vec<u8> {
    if input.event == KeyEventKind::Release {
        return Vec::new();
    }
    let mods = input.mods;
    let mod_param = mods.xterm_param();
    match input.key {
        TermKey::Up => encode_cursor_key(b'A', mod_param, modes.app_cursor),
        TermKey::Down => encode_cursor_key(b'B', mod_param, modes.app_cursor),
        TermKey::Right => encode_cursor_key(b'C', mod_param, modes.app_cursor),
        TermKey::Left => encode_cursor_key(b'D', mod_param, modes.app_cursor),
        TermKey::Home => encode_cursor_key(b'H', mod_param, modes.app_cursor),
        TermKey::End => encode_cursor_key(b'F', mod_param, modes.app_cursor),
        TermKey::Insert => encode_tilde_key(2, mod_param),
        TermKey::Delete => encode_tilde_key(3, mod_param),
        TermKey::PageUp => encode_tilde_key(5, mod_param),
        TermKey::PageDown => encode_tilde_key(6, mod_param),
        TermKey::Function(n) => encode_legacy_function_key(n, mods),
        TermKey::Enter => encode_legacy_enter(mods, modes.line_feed_new_line),
        TermKey::Escape => {
            if mods.alt {
                b"\x1b\x1b".to_vec()
            } else {
                b"\x1b".to_vec()
            }
        }
        TermKey::Tab => {
            if mods.shift {
                if mods.alt {
                    b"\x1b\x1b[Z".to_vec()
                } else {
                    b"\x1b[Z".to_vec()
                }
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
        TermKey::Char(ch) => {
            if !mods.ctrl && !mods.alt && let Some(text) = input.text && !text.is_empty() {
                return text.as_bytes().to_vec();
            }
            encode_legacy_char(ch, mods)
        }
        TermKey::NumpadEnter => {
            if modes.app_keypad && !mods.num_lock {
                encode_app_keypad_key(b'M', mod_param)
            } else {
                encode_legacy_enter(mods, modes.line_feed_new_line)
            }
        }
        TermKey::NumpadDigit(d) if d <= 9 => {
            if modes.app_keypad && !mods.num_lock {
                encode_app_keypad_key(b'p' + d, mod_param)
            } else {
                encode_legacy_char((b'0' + d) as char, mods)
            }
        }
        TermKey::NumpadDecimal => {
            if modes.app_keypad && !mods.num_lock {
                encode_app_keypad_key(b'n', mod_param)
            } else {
                encode_legacy_char('.', mods)
            }
        }
        TermKey::NumpadDivide => {
            if modes.app_keypad && !mods.num_lock {
                encode_app_keypad_key(b'o', mod_param)
            } else {
                encode_legacy_char('/', mods)
            }
        }
        TermKey::NumpadMultiply => {
            if modes.app_keypad && !mods.num_lock {
                encode_app_keypad_key(b'j', mod_param)
            } else {
                encode_legacy_char('*', mods)
            }
        }
        TermKey::NumpadSubtract => {
            if modes.app_keypad && !mods.num_lock {
                encode_app_keypad_key(b'm', mod_param)
            } else {
                encode_legacy_char('-', mods)
            }
        }
        TermKey::NumpadAdd => {
            if modes.app_keypad && !mods.num_lock {
                encode_app_keypad_key(b'k', mod_param)
            } else {
                encode_legacy_char('+', mods)
            }
        }
        TermKey::NumpadEqual => {
            if modes.app_keypad && !mods.num_lock {
                encode_app_keypad_key(b'X', mod_param)
            } else {
                encode_legacy_char('=', mods)
            }
        }
        TermKey::NumpadComma => {
            if modes.app_keypad && !mods.num_lock {
                encode_app_keypad_key(b'l', mod_param)
            } else {
                encode_legacy_char(',', mods)
            }
        }
        TermKey::NumpadDigit(_)
        | TermKey::CapsLock
        | TermKey::ScrollLock
        | TermKey::NumLock
        | TermKey::PrintScreen
        | TermKey::Pause
        | TermKey::Menu
        | TermKey::Modifier(_) => Vec::new(),
    }
}

fn encode_legacy_enter(mods: KeyEncodeMods, lnm: bool) -> Vec<u8> {
    match (mods.alt, lnm) {
        (true, true) => b"\x1b\r\n".to_vec(),
        (true, false) => b"\x1b\r".to_vec(),
        (false, true) => b"\r\n".to_vec(),
        (false, false) => b"\r".to_vec(),
    }
}

fn encode_app_keypad_key(final_byte: u8, mod_param: u8) -> Vec<u8> {
    if mod_param == 1 {
        vec![0x1b, b'O', final_byte]
    } else {
        format!("\x1b[1;{mod_param}{}", final_byte as char).into_bytes()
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

fn encode_legacy_function_key(n: u8, mods: KeyEncodeMods) -> Vec<u8> {
    // In `xterm-256color` terminfo, F13..F24 correspond to Shift+F1..Shift+F12.
    let (base_n, eff_mods) = if (13..=24).contains(&n) {
        let mut m = mods;
        m.shift = true;
        (n - 12, m)
    } else {
        (n, mods)
    };
    let mod_param = eff_mods.xterm_param();
    match base_n {
        1..=4 => {
            let ch = match base_n {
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

fn encode_legacy_char(ch: char, mods: KeyEncodeMods) -> Vec<u8> {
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

fn encode_kitty_key(input: &KeyEncodeInput<'_>, modes: KeyEncodeModes) -> Vec<u8> {
    let flags = modes.kitty_flags;
    let disambiguate = (flags & kitty_flags::DISAMBIGUATE_ESC_CODES) != 0;
    let report_events = (flags & kitty_flags::REPORT_EVENT_TYPES) != 0;
    let report_alt = (flags & kitty_flags::REPORT_ALTERNATE_KEYS) != 0;
    let report_all = (flags & kitty_flags::REPORT_ALL_KEYS_AS_ESC) != 0;
    let report_text = (flags & kitty_flags::REPORT_ASSOCIATED_TEXT) != 0;

    if input.event == KeyEventKind::Release && !report_events {
        return Vec::new();
    }

    let mods = input.mods;
    let mod_param = mods.kitty_param();
    let event_type = if report_events {
        match input.event {
            KeyEventKind::Press => None,
            KeyEventKind::Repeat => Some(2u8),
            KeyEventKind::Release => Some(3u8),
        }
    } else {
        None
    };

    // Standalone modifier keys are only reported when `REPORT_ALL_KEYS_AS_ESC` is active.
    if let TermKey::Modifier(m) = input.key {
        if !report_all {
            return Vec::new();
        }
        let code = kitty_modifier_code(m);
        return format_kitty_csi(code, None, None, mod_param, event_type, None, 'u');
    }

    let text_for_csi = if report_text && input.event != KeyEventKind::Release {
        input.text
    } else {
        None
    };

    match input.key {
        TermKey::Up => format_kitty_functional_letter('A', modes.app_cursor, mod_param, event_type),
        TermKey::Down => format_kitty_functional_letter('B', modes.app_cursor, mod_param, event_type),
        TermKey::Right => format_kitty_functional_letter('C', modes.app_cursor, mod_param, event_type),
        TermKey::Left => format_kitty_functional_letter('D', modes.app_cursor, mod_param, event_type),
        TermKey::Home => format_kitty_functional_letter('H', modes.app_cursor, mod_param, event_type),
        TermKey::End => format_kitty_functional_letter('F', modes.app_cursor, mod_param, event_type),
        TermKey::Insert => format_kitty_csi(2, None, None, mod_param, event_type, None, '~'),
        TermKey::Delete => format_kitty_csi(3, None, None, mod_param, event_type, None, '~'),
        TermKey::PageUp => format_kitty_csi(5, None, None, mod_param, event_type, None, '~'),
        TermKey::PageDown => format_kitty_csi(6, None, None, mod_param, event_type, None, '~'),
        TermKey::Function(n) => encode_kitty_function_key(n, mod_param, event_type, disambiguate || report_all),
        TermKey::Escape => {
            if disambiguate || report_all || mods.has_any_mod() || event_type.is_some() {
                format_kitty_csi(27, None, None, mod_param, event_type, None, 'u')
            } else {
                b"\x1b".to_vec()
            }
        }
        TermKey::Enter => {
            if report_all || mods.has_any_mod() || event_type.is_some() {
                format_kitty_csi(13, None, None, mod_param, event_type, None, 'u')
            } else {
                encode_legacy_enter(mods, modes.line_feed_new_line)
            }
        }
        TermKey::Tab => {
            if report_all || mods.has_any_mod() || event_type.is_some() {
                format_kitty_csi(9, None, None, mod_param, event_type, None, 'u')
            } else {
                b"\t".to_vec()
            }
        }
        TermKey::Backspace => {
            if report_all || mods.has_any_mod() || event_type.is_some() {
                format_kitty_csi(127, None, None, mod_param, event_type, None, 'u')
            } else {
                vec![0x7f]
            }
        }
        TermKey::CapsLock => {
            if report_all {
                format_kitty_csi(57358, None, None, mod_param, event_type, None, 'u')
            } else {
                Vec::new()
            }
        }
        TermKey::ScrollLock => {
            if report_all {
                format_kitty_csi(57359, None, None, mod_param, event_type, None, 'u')
            } else {
                Vec::new()
            }
        }
        TermKey::NumLock => {
            if report_all {
                format_kitty_csi(57360, None, None, mod_param, event_type, None, 'u')
            } else {
                Vec::new()
            }
        }
        TermKey::PrintScreen => format_kitty_csi(57361, None, None, mod_param, event_type, None, 'u'),
        TermKey::Pause => format_kitty_csi(57362, None, None, mod_param, event_type, None, 'u'),
        TermKey::Menu => format_kitty_csi(57363, None, None, mod_param, event_type, None, 'u'),
        TermKey::NumpadDigit(d) if d <= 9 => {
            if disambiguate || report_all || mods.has_non_shift_mod() || event_type.is_some() {
                format_kitty_csi(57399 + u32::from(d), None, None, mod_param, event_type, text_for_csi, 'u')
            } else {
                encode_legacy_key(input, KeyEncodeModes { kitty_flags: 0, ..modes })
            }
        }
        TermKey::NumpadDecimal => encode_kitty_numpad(57409, input, modes, mod_param, event_type, text_for_csi),
        TermKey::NumpadDivide => encode_kitty_numpad(57410, input, modes, mod_param, event_type, text_for_csi),
        TermKey::NumpadMultiply => encode_kitty_numpad(57411, input, modes, mod_param, event_type, text_for_csi),
        TermKey::NumpadSubtract => encode_kitty_numpad(57412, input, modes, mod_param, event_type, text_for_csi),
        TermKey::NumpadAdd => encode_kitty_numpad(57413, input, modes, mod_param, event_type, text_for_csi),
        TermKey::NumpadEnter => encode_kitty_numpad(57414, input, modes, mod_param, event_type, None),
        TermKey::NumpadEqual => encode_kitty_numpad(57415, input, modes, mod_param, event_type, text_for_csi),
        TermKey::NumpadComma => encode_kitty_numpad(57416, input, modes, mod_param, event_type, text_for_csi),
        TermKey::NumpadDigit(_) => Vec::new(),
        TermKey::Char(ch) => {
            let needs_csi_u = report_all || ((disambiguate || report_events) && mods.has_non_shift_mod());
            if !needs_csi_u {
                // Plain text key without `REPORT_ALL_KEYS_AS_ESC`: never emit release events,
                // and emit text directly on press/repeat.
                if input.event == KeyEventKind::Release {
                    return Vec::new();
                }
                if !mods.has_non_shift_mod()
                    && let Some(text) = input.text
                    && !text.is_empty()
                {
                    return text.as_bytes().to_vec();
                }
                return encode_legacy_char(ch, mods);
            }

            let base_ch = ch.to_lowercase().next().unwrap_or(ch);
            let shifted = if report_alt && mods.shift {
                input.shifted_key.filter(|&s| s != base_ch)
            } else {
                None
            };
            let base_layout = if report_alt {
                input.base_layout_key.filter(|&b| b != base_ch)
            } else {
                None
            };
            format_kitty_csi(
                u32::from(base_ch),
                shifted.map(u32::from),
                base_layout.map(u32::from),
                mod_param,
                event_type,
                text_for_csi,
                'u',
            )
        }
        TermKey::Modifier(_) => unreachable!("handled above"),
    }
}

fn encode_kitty_numpad(
    code: u32,
    input: &KeyEncodeInput<'_>,
    modes: KeyEncodeModes,
    mod_param: u16,
    event_type: Option<u8>,
    text_for_csi: Option<&str>,
) -> Vec<u8> {
    let flags = modes.kitty_flags;
    let use_csi = (flags & (kitty_flags::DISAMBIGUATE_ESC_CODES | kitty_flags::REPORT_ALL_KEYS_AS_ESC)) != 0
        || input.mods.has_non_shift_mod()
        || event_type.is_some();
    if use_csi {
        format_kitty_csi(code, None, None, mod_param, event_type, text_for_csi, 'u')
    } else {
        encode_legacy_key(input, KeyEncodeModes { kitty_flags: 0, ..modes })
    }
}

fn format_kitty_functional_letter(
    letter: char,
    app_cursor: bool,
    mod_param: u16,
    event_type: Option<u8>,
) -> Vec<u8> {
    if mod_param == 1 && event_type.is_none() {
        if app_cursor {
            format!("\x1bO{letter}").into_bytes()
        } else {
            format!("\x1b[{letter}").into_bytes()
        }
    } else if let Some(ev) = event_type {
        format!("\x1b[1;{mod_param}:{ev}{letter}").into_bytes()
    } else {
        format!("\x1b[1;{mod_param}{letter}").into_bytes()
    }
}

fn encode_kitty_function_key(
    n: u8,
    mod_param: u16,
    event_type: Option<u8>,
    disambiguate_f3: bool,
) -> Vec<u8> {
    match n {
        1 => format_kitty_functional_letter('P', true, mod_param, event_type),
        2 => format_kitty_functional_letter('Q', true, mod_param, event_type),
        3 => {
            // Kitty protocol mandates `13~` for F3 whenever modifiers/event types are present or
            // disambiguation is active, avoiding collision with Cursor Position Report (`CSI r;cR`).
            if disambiguate_f3 || mod_param != 1 || event_type.is_some() {
                format_kitty_csi(13, None, None, mod_param, event_type, None, '~')
            } else {
                b"\x1bOR".to_vec()
            }
        }
        4 => format_kitty_functional_letter('S', true, mod_param, event_type),
        5 => format_kitty_csi(15, None, None, mod_param, event_type, None, '~'),
        6 => format_kitty_csi(17, None, None, mod_param, event_type, None, '~'),
        7 => format_kitty_csi(18, None, None, mod_param, event_type, None, '~'),
        8 => format_kitty_csi(19, None, None, mod_param, event_type, None, '~'),
        9 => format_kitty_csi(20, None, None, mod_param, event_type, None, '~'),
        10 => format_kitty_csi(21, None, None, mod_param, event_type, None, '~'),
        11 => format_kitty_csi(23, None, None, mod_param, event_type, None, '~'),
        12 => format_kitty_csi(24, None, None, mod_param, event_type, None, '~'),
        13..=24 => {
            let code = 57376 + u32::from(n - 13);
            format_kitty_csi(code, None, None, mod_param, event_type, None, 'u')
        }
        _ => Vec::new(),
    }
}

fn kitty_modifier_code(m: TermModifierKey) -> u32 {
    match m {
        TermModifierKey::ShiftLeft => 57441,
        TermModifierKey::ControlLeft => 57442,
        TermModifierKey::AltLeft => 57443,
        TermModifierKey::SuperLeft => 57444,
        TermModifierKey::HyperLeft => 57445,
        TermModifierKey::MetaLeft => 57446,
        TermModifierKey::ShiftRight => 57447,
        TermModifierKey::ControlRight => 57448,
        TermModifierKey::AltRight => 57449,
        TermModifierKey::SuperRight => 57450,
        TermModifierKey::HyperRight => 57451,
        TermModifierKey::MetaRight => 57452,
    }
}

fn format_kitty_csi(
    code: u32,
    shifted: Option<u32>,
    base_layout: Option<u32>,
    mod_param: u16,
    event_type: Option<u8>,
    associated_text: Option<&str>,
    terminator: char,
) -> Vec<u8> {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(24);
    out.push_str("\x1b[");
    let _ = write!(out, "{code}");
    match (shifted, base_layout) {
        (Some(s), Some(b)) => {
            let _ = write!(out, ":{s}:{b}");
        }
        (Some(s), None) => {
            let _ = write!(out, ":{s}");
        }
        (None, Some(b)) => {
            let _ = write!(out, "::{b}");
        }
        (None, None) => {}
    }

    // Collect printable non-control associated text codepoints when requested.
    let text_cps: Vec<u32> = associated_text
        .map(|t| {
            t.chars()
                .filter(|c| !c.is_control())
                .map(u32::from)
                .collect()
        })
        .unwrap_or_default();

    let need_mod_field = mod_param != 1 || event_type.is_some() || !text_cps.is_empty();
    if need_mod_field {
        out.push(';');
        if mod_param != 1 || event_type.is_some() {
            let _ = write!(out, "{mod_param}");
            if let Some(ev) = event_type {
                let _ = write!(out, ":{ev}");
            }
        }
    }

    if !text_cps.is_empty() {
        out.push(';');
        for (idx, cp) in text_cps.iter().enumerate() {
            if idx > 0 {
                out.push(':');
            }
            let _ = write!(out, "{cp}");
        }
    }

    out.push(terminator);
    out.into_bytes()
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
