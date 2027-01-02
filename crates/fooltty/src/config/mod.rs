//! User configuration loader for `$XDG_CONFIG_HOME/fooltty/{config,colors,keys}.toml`.
//!
//! Missing files are initialized with fully commented-out templates so future built-in default
//! updates continue to apply unless explicitly uncommented and overridden by the user.

pub mod colors;
pub mod keys;

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rune_toml::Value;
use ssh_agent::RememberDuration;
use term_core::DEFAULT_SCROLLBACK_LINES;
use term_core::terminal::TermCursorShape;

pub use colors::{ColorsConfig, DEFAULT_COLORS_TOML, parse_colors_toml};
pub use keys::{KeyAction, KeyBindings, default_keys_toml, parse_keys_toml};

const MAX_CONFIG_FILE_BYTES: u64 = 256 * 1024;

pub const DEFAULT_TERMINAL_FONT_SIZE: f32 = 16.0;
pub const DEFAULT_TERMINAL_LINE_HEIGHT: f32 = 20.0;
pub const DEFAULT_TAB_BAR_FONT_SIZE: f32 = 13.0;
pub const DEFAULT_TAB_HEIGHT: f32 = 32.0;
pub const DEFAULT_SPLIT_PERCENT: u8 = 25;

pub const MIN_FONT_SIZE: f32 = 6.0;
pub const MAX_FONT_SIZE: f32 = 96.0;
pub const MIN_TAB_HEIGHT: f32 = 20.0;
pub const MAX_TAB_HEIGHT: f32 = 72.0;
pub const MIN_SPLIT_LIVE_PERCENT: u8 = 12;
pub const MAX_SPLIT_LIVE_PERCENT: u8 = 80;
pub const MAX_SCROLLBACK_LINES: usize = 500_000;

/// Commented-out default `config.toml` template (does not reify defaults).
pub const DEFAULT_CONFIG_TOML: &str = include_str!("../../../../assets/config/config.toml");

/// Resolved terminal & tab-bar font preferences.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FontConfig {
    pub terminal: TerminalFontConfig,
    pub tab_bar: TabBarFontConfig,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TerminalFontConfig {
    pub family: String,
    pub size: f32,
    pub line_height: Option<f32>,
}

impl Default for TerminalFontConfig {
    fn default() -> Self {
        Self {
            family: "builtin".into(),
            size: DEFAULT_TERMINAL_FONT_SIZE,
            line_height: None,
        }
    }
}

impl TerminalFontConfig {
    pub fn is_builtin(&self) -> bool {
        let f = self.family.trim();
        f.is_empty() || f.eq_ignore_ascii_case("builtin")
    }

    pub fn effective_line_height(&self) -> f32 {
        match self.line_height {
            Some(lh) if lh.is_finite() && lh > 0.0 => lh.max(self.size),
            _ => (self.size * (DEFAULT_TERMINAL_LINE_HEIGHT / DEFAULT_TERMINAL_FONT_SIZE))
                .round()
                .max(self.size),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TabBarFontConfig {
    pub family: String,
    pub size: f32,
}

impl Default for TabBarFontConfig {
    fn default() -> Self {
        Self {
            family: "builtin".into(),
            size: DEFAULT_TAB_BAR_FONT_SIZE,
        }
    }
}

impl TabBarFontConfig {
    pub fn is_builtin(&self) -> bool {
        let f = self.family.trim();
        f.is_empty() || f.eq_ignore_ascii_case("builtin")
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct WindowConfig {
    pub width: f32,
    pub height: f32,
    pub confirm_close: bool,
    pub animation_speed: f32,
}

impl Default for WindowConfig {
    fn default() -> Self {
        Self {
            width: crate::state::DEFAULT_WINDOW_SIZE.0,
            height: crate::state::DEFAULT_WINDOW_SIZE.1,
            confirm_close: true,
            animation_speed: 2.0,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SidebarConfig {
    pub width: f32,
    pub tab_height: f32,
}

impl Default for SidebarConfig {
    fn default() -> Self {
        Self {
            width: crate::state::DEFAULT_SIDEBAR_WIDTH,
            tab_height: DEFAULT_TAB_HEIGHT,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrollbackConfig {
    /// Bottom live pane percentage (`0` = full-screen scrollback, `12..=80` = split).
    pub split_percent: u8,
    pub lines: usize,
}

impl Default for ScrollbackConfig {
    fn default() -> Self {
        Self {
            split_percent: DEFAULT_SPLIT_PERCENT,
            lines: DEFAULT_SCROLLBACK_LINES,
        }
    }
}

impl ScrollbackConfig {
    /// Convert bottom live-pane percentage (`0` or `12..=80`) into internal top scrollback pane ratio.
    pub fn default_split_ratio(&self) -> f32 {
        if self.split_percent == 0 {
            1.0
        } else {
            (1.0 - f32::from(self.split_percent) / 100.0)
                .clamp(crate::state::MIN_SPLIT_RATIO, crate::state::MAX_SPLIT_RATIO)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalConfig {
    pub shell: String,
    pub shell_args: Vec<String>,
    pub login_shell: bool,
    pub cursor_shape: TermCursorShape,
    pub show_launch_banner: bool,
    pub copy_on_select: bool,
    pub mouse_scroll_lines: i32,
}

impl Default for TerminalConfig {
    fn default() -> Self {
        Self {
            shell: String::new(),
            shell_args: Vec::new(),
            login_shell: true,
            cursor_shape: TermCursorShape::Block,
            show_launch_banner: true,
            copy_on_select: false,
            mouse_scroll_lines: 3,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityConfig {
    pub modal_grace_ms: u64,
    pub ssh_agent: bool,
    pub ssh_default_remember: RememberDuration,
    pub askpass: bool,
    pub termios_password_overlay: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            modal_grace_ms: 500,
            ssh_agent: true,
            ssh_default_remember: RememberDuration::Once,
            askpass: true,
            termios_password_overlay: true,
        }
    }
}

impl SecurityConfig {
    pub fn modal_grace_secs(&self) -> f64 {
        self.modal_grace_ms as f64 / 1000.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionConfig {
    pub isolate_shell_history: bool,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            isolate_shell_history: true,
        }
    }
}

/// Complete resolved application configuration from `config.toml`, `colors.toml`, and `keys.toml`.
#[derive(Clone, Debug, Default)]
pub struct AppConfig {
    pub font: FontConfig,
    pub window: WindowConfig,
    pub sidebar: SidebarConfig,
    pub scrollback: ScrollbackConfig,
    pub terminal: TerminalConfig,
    pub security: SecurityConfig,
    pub session: SessionConfig,
    pub colors: ColorsConfig,
    pub keys: KeyBindings,
}

/// Resolve `$XDG_CONFIG_HOME/fooltty` (falling back to `$HOME/.config/fooltty`).
pub fn xdg_config_dir() -> io::Result<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_absolute() {
                return Ok(p.join("fooltty"));
            }
        }
    }
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))?;
    Ok(home.join(".config").join("fooltty"))
}

/// Ensure `$dir/{config,colors,keys}.toml` exist, creating only missing files with commented-out
/// templates (`O_CREAT | O_EXCL`, mode `0600`) so existing user files are never overwritten.
pub fn ensure_default_config_files_in(dir: &Path, is_mac: bool) -> Vec<String> {
    let mut warnings = Vec::new();
    if let Err(err) = DirBuilder::new().recursive(true).mode(0o700).create(dir)
        && err.kind() != io::ErrorKind::AlreadyExists
    {
        warnings.push(format!(
            "could not create config directory {}: {err}",
            dir.display()
        ));
        return warnings;
    }

    let templates = [
        ("config.toml", DEFAULT_CONFIG_TOML),
        ("colors.toml", DEFAULT_COLORS_TOML),
        ("keys.toml", default_keys_toml(is_mac)),
    ];
    for (name, body) in templates {
        let path = dir.join(name);
        if path.symlink_metadata().is_ok() {
            continue;
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut f) => {
                if let Err(err) = f.write_all(body.as_bytes()) {
                    warnings.push(format!("could not write default {}: {err}", path.display()));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                warnings.push(format!("could not create default {}: {err}", path.display()));
            }
        }
    }
    warnings
}

fn read_bounded_utf8(path: &Path) -> io::Result<String> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(MAX_CONFIG_FILE_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds {MAX_CONFIG_FILE_BYTES} bytes"),
        ));
    }
    String::from_utf8(buf).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Initialize missing default config templates in `dir` and load `config.toml`, `colors.toml`,
/// and `keys.toml`. Non-fatal parse/validation issues are returned as warnings and logged.
pub fn load_or_init_config_in(dir: &Path, is_mac: bool) -> (AppConfig, Vec<String>) {
    let mut warnings = ensure_default_config_files_in(dir, is_mac);
    let (cfg, mut load_warnings) = load_config_in(dir, is_mac);
    warnings.append(&mut load_warnings);
    (cfg, warnings)
}

/// Load `config.toml`, `colors.toml`, and `keys.toml` from `dir` without creating files.
pub fn load_config_in(dir: &Path, is_mac: bool) -> (AppConfig, Vec<String>) {
    let mut cfg = AppConfig {
        keys: KeyBindings::defaults(is_mac),
        ..AppConfig::default()
    };
    let mut warnings = Vec::new();

    let config_path = dir.join("config.toml");
    if config_path.symlink_metadata().is_ok() {
        match read_bounded_utf8(&config_path) {
            Ok(src) => {
                let mut w = parse_config_toml_into(&src, &mut cfg);
                warnings.append(&mut w);
            }
            Err(err) => warnings.push(format!("could not read {}: {err}", config_path.display())),
        }
    }

    let colors_path = dir.join("colors.toml");
    if colors_path.symlink_metadata().is_ok() {
        match read_bounded_utf8(&colors_path) {
            Ok(src) => {
                let (colors, mut w) = parse_colors_toml(&src);
                cfg.colors = colors;
                warnings.append(&mut w);
            }
            Err(err) => warnings.push(format!("could not read {}: {err}", colors_path.display())),
        }
    }

    let keys_path = dir.join("keys.toml");
    if keys_path.symlink_metadata().is_ok() {
        match read_bounded_utf8(&keys_path) {
            Ok(src) => {
                let (keys, mut w) = parse_keys_toml(&src, is_mac);
                cfg.keys = keys;
                warnings.append(&mut w);
            }
            Err(err) => warnings.push(format!("could not read {}: {err}", keys_path.display())),
        }
    }

    (cfg, warnings)
}

/// Load (and create commented-out defaults if missing) from `$XDG_CONFIG_HOME/fooltty`.
pub fn load_or_init_config() -> (AppConfig, Vec<String>) {
    let is_mac = cfg!(target_os = "macos");
    match xdg_config_dir() {
        Ok(dir) => load_or_init_config_in(&dir, is_mac),
        Err(err) => (
            AppConfig::default(),
            vec![format!("could not locate config directory: {err}")],
        ),
    }
}

fn value_as_f32(val: &Value) -> Option<f32> {
    match *val {
        Value::Float(f) if f.is_finite() => Some(f as f32),
        Value::Integer(i) => Some(i as f32),
        _ => None,
    }
}

/// Parse `config.toml` into `cfg`, collecting non-fatal warnings for invalid or unknown fields.
pub fn parse_config_toml_into(src: &str, cfg: &mut AppConfig) -> Vec<String> {
    let mut warnings = Vec::new();
    let root = match rune_toml::parse(src) {
        Ok(v) => v,
        Err(err) => {
            warnings.push(format!("config.toml: parse error: {err}"));
            return warnings;
        }
    };
    let Some(entries) = root.as_table() else {
        warnings.push("config.toml: top-level value must be a table".into());
        return warnings;
    };

    for (section, val) in entries {
        let Some(table) = val.as_table() else {
            warnings.push(format!("config.toml: '{section}' must be a table"));
            continue;
        };
        match section.as_str() {
            "font" => parse_font_section(table, &mut cfg.font, &mut warnings),
            "window" => parse_window_section(table, &mut cfg.window, &mut warnings),
            "sidebar" => parse_sidebar_section(table, &mut cfg.sidebar, &mut warnings),
            "scrollback" => parse_scrollback_section(table, &mut cfg.scrollback, &mut warnings),
            "terminal" => parse_terminal_section(table, &mut cfg.terminal, &mut warnings),
            "security" => parse_security_section(table, &mut cfg.security, &mut warnings),
            "session" => parse_session_section(table, &mut cfg.session, &mut warnings),
            _ => warnings.push(format!("config.toml: unknown section [{section}]")),
        }
    }
    warnings
}

fn parse_font_section(table: &[(String, Value)], font: &mut FontConfig, warnings: &mut Vec<String>) {
    for (sub, val) in table {
        let Some(sub_table) = val.as_table() else {
            warnings.push(format!("config.toml: [font.{sub}] must be a table"));
            continue;
        };
        match sub.as_str() {
            "terminal" => {
                for (k, v) in sub_table {
                    match k.as_str() {
                        "family" => match v.as_str() {
                            Some(s) => font.terminal.family = s.trim().to_string(),
                            None => warnings.push("config.toml: [font.terminal].family must be a string".into()),
                        },
                        "size" => match value_as_f32(v) {
                            Some(s) if (MIN_FONT_SIZE..=MAX_FONT_SIZE).contains(&s) => {
                                font.terminal.size = s;
                            }
                            _ => warnings.push(format!(
                                "config.toml: [font.terminal].size must be between {MIN_FONT_SIZE} and {MAX_FONT_SIZE}"
                            )),
                        },
                        "line_height" => match value_as_f32(v) {
                            Some(lh) if (MIN_FONT_SIZE..=MAX_FONT_SIZE * 2.0).contains(&lh) => {
                                font.terminal.line_height = Some(lh);
                            }
                            _ => warnings.push(format!(
                                "config.toml: [font.terminal].line_height must be between {MIN_FONT_SIZE} and {}",
                                MAX_FONT_SIZE * 2.0
                            )),
                        },
                        _ => warnings.push(format!("config.toml: unknown key [font.terminal].{k}")),
                    }
                }
            }
            "tab_bar" => {
                for (k, v) in sub_table {
                    match k.as_str() {
                        "family" => match v.as_str() {
                            Some(s) => font.tab_bar.family = s.trim().to_string(),
                            None => warnings.push("config.toml: [font.tab_bar].family must be a string".into()),
                        },
                        "size" => match value_as_f32(v) {
                            Some(s) if (MIN_FONT_SIZE..=MAX_FONT_SIZE).contains(&s) => {
                                font.tab_bar.size = s;
                            }
                            _ => warnings.push(format!(
                                "config.toml: [font.tab_bar].size must be between {MIN_FONT_SIZE} and {MAX_FONT_SIZE}"
                            )),
                        },
                        _ => warnings.push(format!("config.toml: unknown key [font.tab_bar].{k}")),
                    }
                }
            }
            _ => warnings.push(format!("config.toml: unknown section [font.{sub}]")),
        }
    }
}

fn parse_window_section(table: &[(String, Value)], win: &mut WindowConfig, warnings: &mut Vec<String>) {
    for (k, v) in table {
        match k.as_str() {
            "width" => match value_as_f32(v) {
                Some(w) if (320.0..=16_384.0).contains(&w) => win.width = w,
                _ => warnings.push("config.toml: [window].width must be between 320 and 16384".into()),
            },
            "height" => match value_as_f32(v) {
                Some(h) if (200.0..=16_384.0).contains(&h) => win.height = h,
                _ => warnings.push("config.toml: [window].height must be between 200 and 16384".into()),
            },
            "confirm_close" => match v.as_bool() {
                Some(b) => win.confirm_close = b,
                None => warnings.push("config.toml: [window].confirm_close must be a boolean".into()),
            },
            "animation_speed" => match value_as_f32(v) {
                Some(s) if (0.0..=8.0).contains(&s) => win.animation_speed = s,
                _ => warnings.push("config.toml: [window].animation_speed must be between 0.0 and 8.0".into()),
            },
            _ => warnings.push(format!("config.toml: unknown key [window].{k}")),
        }
    }
}

fn parse_sidebar_section(
    table: &[(String, Value)],
    sb: &mut SidebarConfig,
    warnings: &mut Vec<String>,
) {
    for (k, v) in table {
        match k.as_str() {
            "width" => match value_as_f32(v) {
                Some(w)
                    if (crate::state::MIN_SIDEBAR_WIDTH..=crate::state::MAX_SIDEBAR_WIDTH)
                        .contains(&w) =>
                {
                    sb.width = w;
                }
                _ => warnings.push(format!(
                    "config.toml: [sidebar].width must be between {} and {}",
                    crate::state::MIN_SIDEBAR_WIDTH,
                    crate::state::MAX_SIDEBAR_WIDTH
                )),
            },
            "tab_height" => match value_as_f32(v) {
                Some(h) if (MIN_TAB_HEIGHT..=MAX_TAB_HEIGHT).contains(&h) => sb.tab_height = h,
                _ => warnings.push(format!(
                    "config.toml: [sidebar].tab_height must be between {MIN_TAB_HEIGHT} and {MAX_TAB_HEIGHT}"
                )),
            },
            _ => warnings.push(format!("config.toml: unknown key [sidebar].{k}")),
        }
    }
}

fn parse_scrollback_section(
    table: &[(String, Value)],
    sb: &mut ScrollbackConfig,
    warnings: &mut Vec<String>,
) {
    for (k, v) in table {
        match k.as_str() {
            "split_percent" => match v.as_integer() {
                Some(0) => sb.split_percent = 0,
                Some(p)
                    if (i64::from(MIN_SPLIT_LIVE_PERCENT)..=i64::from(MAX_SPLIT_LIVE_PERCENT))
                        .contains(&p) =>
                {
                    sb.split_percent = p as u8;
                }
                _ => warnings.push(format!(
                    "config.toml: [scrollback].split_percent must be 0 or between {MIN_SPLIT_LIVE_PERCENT} and {MAX_SPLIT_LIVE_PERCENT}"
                )),
            },
            "lines" => match v.as_integer() {
                Some(n) if (100..=MAX_SCROLLBACK_LINES as i64).contains(&n) => {
                    sb.lines = n as usize;
                }
                _ => warnings.push(format!(
                    "config.toml: [scrollback].lines must be between 100 and {MAX_SCROLLBACK_LINES}"
                )),
            },
            _ => warnings.push(format!("config.toml: unknown key [scrollback].{k}")),
        }
    }
}

fn parse_terminal_section(
    table: &[(String, Value)],
    term: &mut TerminalConfig,
    warnings: &mut Vec<String>,
) {
    for (k, v) in table {
        match k.as_str() {
            "shell" => match v.as_str() {
                Some(s) => term.shell = s.trim().to_string(),
                None => warnings.push("config.toml: [terminal].shell must be a string".into()),
            },
            "shell_args" => match v.as_array() {
                Some(arr) => {
                    let mut args = Vec::with_capacity(arr.len());
                    let mut ok = true;
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            args.push(s.to_string());
                        } else {
                            ok = false;
                        }
                    }
                    if ok {
                        term.shell_args = args;
                    } else {
                        warnings.push(
                            "config.toml: [terminal].shell_args entries must be strings".into(),
                        );
                    }
                }
                None => warnings.push("config.toml: [terminal].shell_args must be an array".into()),
            },
            "login_shell" => match v.as_bool() {
                Some(b) => term.login_shell = b,
                None => warnings.push("config.toml: [terminal].login_shell must be a boolean".into()),
            },
            "cursor_shape" => match v.as_str().map(str::to_ascii_lowercase).as_deref() {
                Some("block") => term.cursor_shape = TermCursorShape::Block,
                Some("underline") => term.cursor_shape = TermCursorShape::Underline,
                Some("beam" | "bar") => term.cursor_shape = TermCursorShape::Beam,
                _ => warnings.push(
                    "config.toml: [terminal].cursor_shape must be \"block\", \"underline\", or \"beam\""
                        .into(),
                ),
            },
            "show_launch_banner" => match v.as_bool() {
                Some(b) => term.show_launch_banner = b,
                None => warnings.push("config.toml: [terminal].show_launch_banner must be a boolean".into()),
            },
            "copy_on_select" => match v.as_bool() {
                Some(b) => term.copy_on_select = b,
                None => warnings.push("config.toml: [terminal].copy_on_select must be a boolean".into()),
            },
            "mouse_scroll_lines" => match v.as_integer() {
                Some(n) if (1..=50).contains(&n) => term.mouse_scroll_lines = n as i32,
                _ => warnings.push("config.toml: [terminal].mouse_scroll_lines must be between 1 and 50".into()),
            },
            _ => warnings.push(format!("config.toml: unknown key [terminal].{k}")),
        }
    }
}

fn parse_security_section(
    table: &[(String, Value)],
    sec: &mut SecurityConfig,
    warnings: &mut Vec<String>,
) {
    for (k, v) in table {
        match k.as_str() {
            "modal_grace_ms" => match v.as_integer() {
                Some(ms) if (0..=5_000).contains(&ms) => sec.modal_grace_ms = ms as u64,
                _ => warnings.push("config.toml: [security].modal_grace_ms must be between 0 and 5000".into()),
            },
            "ssh_agent" => match v.as_bool() {
                Some(b) => sec.ssh_agent = b,
                None => warnings.push("config.toml: [security].ssh_agent must be a boolean".into()),
            },
            "ssh_default_remember" => match v.as_str().map(str::to_ascii_lowercase).as_deref() {
                Some("once") => sec.ssh_default_remember = RememberDuration::Once,
                Some("1m") => sec.ssh_default_remember = RememberDuration::OneMinute,
                Some("1h") => sec.ssh_default_remember = RememberDuration::OneHour,
                Some("1d") => sec.ssh_default_remember = RememberDuration::OneDay,
                Some("1w") => sec.ssh_default_remember = RememberDuration::OneWeek,
                _ => warnings.push(
                    "config.toml: [security].ssh_default_remember must be \"once\", \"1m\", \"1h\", \"1d\", or \"1w\""
                        .into(),
                ),
            },
            "askpass" => match v.as_bool() {
                Some(b) => sec.askpass = b,
                None => warnings.push("config.toml: [security].askpass must be a boolean".into()),
            },
            "termios_password_overlay" => match v.as_bool() {
                Some(b) => sec.termios_password_overlay = b,
                None => warnings.push("config.toml: [security].termios_password_overlay must be a boolean".into()),
            },
            _ => warnings.push(format!("config.toml: unknown key [security].{k}")),
        }
    }
}

fn parse_session_section(
    table: &[(String, Value)],
    sess: &mut SessionConfig,
    warnings: &mut Vec<String>,
) {
    for (k, v) in table {
        match k.as_str() {
            "isolate_shell_history" => match v.as_bool() {
                Some(b) => sess.isolate_shell_history = b,
                None => warnings.push("config.toml: [session].isolate_shell_history must be a boolean".into()),
            },
            _ => warnings.push(format!("config.toml: unknown key [session].{k}")),
        }
    }
}

#[cfg(test)]
mod tests;
