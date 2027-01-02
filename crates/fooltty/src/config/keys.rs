//! Keybinding configuration (`keys.toml`) using `action = "binding"` syntax.

use rune::{Key, KeyEvent, Tx};
use rune_toml::Value;

/// Configurable keyboard actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyAction {
    NewTab,
    CloseTab,
    NextTab,
    PrevTab,
    ToggleStatus,
    Copy,
    Paste,
    PastePrimary,
    CopyLastOutput,
    PrevPrompt,
    NextPrompt,
    ScrollPageUp,
    ScrollPageDown,
    ScrollToBottom,
    SearchOpen,
    SearchNext,
    SearchPrev,
    SearchToggleRegex,
    SearchToggleCase,
    LiveRestart,
}

impl KeyAction {
    const COUNT: usize = 20;

    #[inline]
    const fn index(self) -> usize {
        self as usize
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "new_tab" => Some(Self::NewTab),
            "close_tab" => Some(Self::CloseTab),
            "next_tab" => Some(Self::NextTab),
            "prev_tab" => Some(Self::PrevTab),
            "toggle_status" => Some(Self::ToggleStatus),
            "copy" => Some(Self::Copy),
            "paste" => Some(Self::Paste),
            "paste_primary" => Some(Self::PastePrimary),
            "copy_last_output" => Some(Self::CopyLastOutput),
            "prev_prompt" => Some(Self::PrevPrompt),
            "next_prompt" => Some(Self::NextPrompt),
            "scroll_page_up" => Some(Self::ScrollPageUp),
            "scroll_page_down" => Some(Self::ScrollPageDown),
            "scroll_to_bottom" => Some(Self::ScrollToBottom),
            "search_open" => Some(Self::SearchOpen),
            "search_next" => Some(Self::SearchNext),
            "search_prev" => Some(Self::SearchPrev),
            "search_toggle_regex" => Some(Self::SearchToggleRegex),
            "search_toggle_case" => Some(Self::SearchToggleCase),
            "live_restart" => Some(Self::LiveRestart),
            _ => None,
        }
    }
}

/// Key target for a parsed [`KeyBinding`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingKey {
    Char(char),
    Tab,
    Enter,
    Escape,
    Backspace,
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
    Space,
    Function(u8),
}

/// Parsed single keyboard shortcut chord.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyBinding {
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
    /// When true, requires Left Alt specifically (excluding Right Alt / AltGr).
    pub left_alt_only: bool,
    /// Command on macOS, Super/Logo on Linux.
    pub cmd: bool,
    pub key: BindingKey,
}

impl KeyBinding {
    pub fn matches(&self, ev: &KeyEvent, tx: &Tx, is_mac: bool, is_alt_gr: bool) -> bool {
        if is_alt_gr {
            return false;
        }
        let ev_cmd = if is_mac {
            ev.mods.cmd || ev.mods.logo
        } else {
            ev.mods.logo
        };
        if ev.mods.ctrl != self.ctrl || ev.mods.shift != self.shift || ev_cmd != self.cmd {
            return false;
        }
        let wants_alt = self.alt || self.left_alt_only;
        if ev.mods.alt != wants_alt {
            return false;
        }
        match self.key {
            BindingKey::Char(target) => key_ascii_char(ev, tx) == Some(target),
            BindingKey::Tab => ev.key == Key::Tab,
            BindingKey::Enter => ev.key == Key::Enter,
            BindingKey::Escape => ev.key == Key::Escape,
            BindingKey::Backspace => ev.key == Key::Backspace,
            BindingKey::Delete => ev.key == Key::Delete,
            BindingKey::Insert => ev.key == Key::Insert,
            BindingKey::Home => ev.key == Key::Home,
            BindingKey::End => ev.key == Key::End,
            BindingKey::PageUp => ev.key == Key::PageUp,
            BindingKey::PageDown => ev.key == Key::PageDown,
            BindingKey::Up => ev.key == Key::Up,
            BindingKey::Down => ev.key == Key::Down,
            BindingKey::Left => ev.key == Key::Left,
            BindingKey::Right => ev.key == Key::Right,
            BindingKey::Space => matches!(&ev.key, Key::Text(t) if t == " ") || ev.key == Key::Command(' '),
            BindingKey::Function(n) => ev.key == Key::Function(n),
        }
    }
}

fn key_ascii_char(ev: &KeyEvent, tx: &Tx) -> Option<char> {
    if let Some(base) = tx.key_base() {
        return Some(base.to_ascii_lowercase());
    }
    match &ev.key {
        Key::Command(c) => Some(c.to_ascii_lowercase()),
        Key::Text(t) => t.chars().next().map(|c| c.to_ascii_lowercase()),
        _ => None,
    }
}

/// Resolved binding table for all [`KeyAction`]s.
#[derive(Clone, Debug)]
pub struct KeyBindings {
    platform_mac: bool,
    bindings: [Vec<KeyBinding>; KeyAction::COUNT],
    overridden: [bool; KeyAction::COUNT],
}

impl PartialEq for KeyBindings {
    fn eq(&self, other: &Self) -> bool {
        self.bindings == other.bindings
    }
}

impl Eq for KeyBindings {}

impl Default for KeyBindings {
    fn default() -> Self {
        Self::defaults(cfg!(target_os = "macos"))
    }
}

impl KeyBindings {
    pub fn defaults(is_mac: bool) -> Self {
        let mut kb = Self {
            platform_mac: is_mac,
            bindings: std::array::from_fn(|_| Vec::new()),
            overridden: [false; KeyAction::COUNT],
        };
        let mut bind = |action: KeyAction, specs: &[&str]| {
            let parsed: Vec<KeyBinding> = specs
                .iter()
                .map(|s| parse_binding(s).expect("built-in keybinding must parse"))
                .collect();
            kb.bindings[action.index()] = parsed;
        };

        bind(KeyAction::NewTab, &["Ctrl+Shift+T"]);
        bind(KeyAction::CloseTab, &["Ctrl+Shift+W"]);
        bind(KeyAction::NextTab, &["Ctrl+Tab"]);
        bind(KeyAction::PrevTab, &["Ctrl+Shift+Tab"]);
        bind(KeyAction::ScrollPageUp, &["PageUp", "Shift+PageUp"]);
        bind(KeyAction::ScrollPageDown, &["PageDown", "Shift+PageDown"]);
        bind(KeyAction::ScrollToBottom, &["Shift+End"]);
        bind(KeyAction::SearchToggleRegex, &["LeftAlt+X"]);
        bind(KeyAction::SearchToggleCase, &["LeftAlt+C"]);

        if is_mac {
            bind(KeyAction::Copy, &["Cmd+C"]);
            bind(KeyAction::Paste, &["Cmd+V"]);
            bind(KeyAction::CopyLastOutput, &["Cmd+Shift+O"]);
            bind(KeyAction::PrevPrompt, &["Cmd+Up"]);
            bind(KeyAction::NextPrompt, &["Cmd+Down"]);
            bind(KeyAction::SearchOpen, &["Cmd+F"]);
            bind(KeyAction::SearchNext, &["Cmd+G", "F3"]);
            bind(KeyAction::SearchPrev, &["Cmd+Shift+G", "Shift+F3"]);
        } else {
            bind(KeyAction::Copy, &["Ctrl+Shift+C", "Ctrl+Insert"]);
            bind(KeyAction::Paste, &["Ctrl+Shift+V"]);
            bind(KeyAction::PastePrimary, &["Shift+Insert"]);
            bind(KeyAction::CopyLastOutput, &["Ctrl+Shift+O"]);
            bind(KeyAction::PrevPrompt, &["Ctrl+Shift+Up"]);
            bind(KeyAction::NextPrompt, &["Ctrl+Shift+Down"]);
            bind(KeyAction::SearchOpen, &["Ctrl+Shift+F"]);
            bind(KeyAction::SearchNext, &["F3"]);
            bind(KeyAction::SearchPrev, &["Shift+F3"]);
            bind(KeyAction::LiveRestart, &["Ctrl+Shift+R"]);
        }
        kb
    }

    pub fn set(&mut self, action: KeyAction, bindings: Vec<KeyBinding>) {
        let idx = action.index();
        self.bindings[idx] = bindings;
        self.overridden[idx] = true;
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn get(&self, action: KeyAction) -> &[KeyBinding] {
        &self.bindings[action.index()]
    }

    pub fn matches(&self, action: KeyAction, ev: &KeyEvent, tx: &Tx, is_mac: bool, is_alt_gr: bool) -> bool {
        let idx = action.index();
        if self.overridden[idx] || is_mac == self.platform_mac {
            self.bindings[idx]
                .iter()
                .any(|b| b.matches(ev, tx, is_mac, is_alt_gr))
        } else {
            Self::defaults(is_mac).bindings[idx]
                .iter()
                .any(|b| b.matches(ev, tx, is_mac, is_alt_gr))
        }
    }
}

/// Parse a shortcut chord like `"Ctrl+Shift+T"`, `"LeftAlt+X"`, `"Cmd+Up"`, or `"F3"`.
pub fn parse_binding(spec: &str) -> Result<KeyBinding, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty keybinding".into());
    }

    // Split on '+' while preserving a literal trailing '+' key (e.g. "Ctrl++").
    let mut parts: Vec<&str> = Vec::new();
    let mut rest = trimmed;
    while let Some(idx) = rest.find('+') {
        if idx == 0 && rest.len() == 1 {
            parts.push("+");
            rest = "";
            break;
        }
        parts.push(rest[..idx].trim());
        rest = &rest[idx + 1..];
        if rest == "+" {
            parts.push("+");
            rest = "";
            break;
        }
    }
    if !rest.is_empty() {
        parts.push(rest.trim());
    }
    let Some((key_tok, mod_toks)) = parts.split_last() else {
        return Err("missing key in keybinding".into());
    };

    let mut ctrl = false;
    let mut shift = false;
    let mut alt = false;
    let mut left_alt_only = false;
    let mut cmd = false;

    for tok in mod_toks {
        match tok.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => ctrl = true,
            "shift" => shift = true,
            "alt" | "option" => alt = true,
            "leftalt" | "left_alt" | "lalt" => left_alt_only = true,
            "cmd" | "command" | "super" | "meta" | "logo" => cmd = true,
            "" => return Err(format!("empty modifier in {spec:?}")),
            other => return Err(format!("unknown modifier {other:?} in {spec:?}")),
        }
    }

    let key = parse_key_token(key_tok).ok_or_else(|| format!("unknown key {key_tok:?} in {spec:?}"))?;
    Ok(KeyBinding {
        ctrl,
        shift,
        alt,
        left_alt_only,
        cmd,
        key,
    })
}

fn parse_key_token(tok: &str) -> Option<BindingKey> {
    let lower = tok.to_ascii_lowercase();
    match lower.as_str() {
        "tab" => return Some(BindingKey::Tab),
        "enter" | "return" => return Some(BindingKey::Enter),
        "escape" | "esc" => return Some(BindingKey::Escape),
        "backspace" | "bs" => return Some(BindingKey::Backspace),
        "delete" | "del" => return Some(BindingKey::Delete),
        "insert" | "ins" => return Some(BindingKey::Insert),
        "home" => return Some(BindingKey::Home),
        "end" => return Some(BindingKey::End),
        "pageup" | "page_up" | "pgup" => return Some(BindingKey::PageUp),
        "pagedown" | "page_down" | "pgdn" => return Some(BindingKey::PageDown),
        "up" => return Some(BindingKey::Up),
        "down" => return Some(BindingKey::Down),
        "left" => return Some(BindingKey::Left),
        "right" => return Some(BindingKey::Right),
        "space" => return Some(BindingKey::Space),
        "plus" => return Some(BindingKey::Char('+')),
        "minus" => return Some(BindingKey::Char('-')),
        _ => {}
    }
    if let Some(rest) = lower.strip_prefix('f')
        && !rest.is_empty()
        && let Ok(n) = rest.parse::<u8>()
        && (1..=24).contains(&n)
    {
        return Some(BindingKey::Function(n));
    }
    let mut chars = tok.chars();
    let ch = chars.next()?;
    if chars.next().is_none() && ch.is_ascii_graphic() {
        return Some(BindingKey::Char(ch.to_ascii_lowercase()));
    }
    None
}

/// Commented-out default `keys.toml` template for the current platform (does not reify defaults).
pub fn default_keys_toml(is_mac: bool) -> &'static str {
    if is_mac {
        DEFAULT_KEYS_TOML_MAC
    } else {
        DEFAULT_KEYS_TOML_LINUX
    }
}

const DEFAULT_KEYS_TOML_LINUX: &str = include_str!("../../../../assets/config/keys.linux.toml");
const DEFAULT_KEYS_TOML_MAC: &str = include_str!("../../../../assets/config/keys.macos.toml");

/// Parse `keys.toml` (`action = "binding"` or `action = [...]`), returning non-fatal warnings.
pub fn parse_keys_toml(src: &str, is_mac: bool) -> (KeyBindings, Vec<String>) {
    let mut kb = KeyBindings::defaults(is_mac);
    let mut warnings = Vec::new();
    let root = match rune_toml::parse(src) {
        Ok(v) => v,
        Err(err) => {
            warnings.push(format!("keys.toml: parse error: {err}"));
            return (kb, warnings);
        }
    };
    let Some(entries) = root.as_table() else {
        warnings.push("keys.toml: top-level value must be a table".into());
        return (kb, warnings);
    };

    for (key, val) in entries {
        let Some(action) = KeyAction::from_name(key) else {
            warnings.push(format!("keys.toml: unknown action {key:?}"));
            continue;
        };
        match val {
            Value::String(s) => {
                if s.trim().is_empty() {
                    kb.set(action, Vec::new());
                } else {
                    match parse_binding(s) {
                        Ok(b) => kb.set(action, vec![b]),
                        Err(err) => warnings.push(format!("keys.toml: {key}: {err}")),
                    }
                }
            }
            Value::Array(items) => {
                let mut parsed = Vec::with_capacity(items.len());
                let mut had_err = false;
                for item in items {
                    let Some(s) = item.as_str() else {
                        warnings.push(format!("keys.toml: {key} array entries must be strings"));
                        had_err = true;
                        continue;
                    };
                    if s.trim().is_empty() {
                        continue;
                    }
                    match parse_binding(s) {
                        Ok(b) => parsed.push(b),
                        Err(err) => {
                            warnings.push(format!("keys.toml: {key}: {err}"));
                            had_err = true;
                        }
                    }
                }
                if !had_err || !parsed.is_empty() || items.is_empty() {
                    kb.set(action, parsed);
                }
            }
            _ => {
                warnings.push(format!(
                    "keys.toml: {key} must be a binding string or array of strings"
                ));
            }
        }
    }

    (kb, warnings)
}
