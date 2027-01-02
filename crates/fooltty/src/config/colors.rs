//! Terminal palette, highlight, and UI chrome color configuration (`colors.toml`).

use rune::Color;
use rune_toml::Value;
use term_core::terminal::{ColorPalette, RgbColor};

use crate::view::ChromeColors;

pub const DEFAULT_SELECTION_BG_RGB: RgbColor = RgbColor::new(38, 79, 138);
pub const DEFAULT_SEARCH_MATCH_BG_RGB: RgbColor = RgbColor::new(120, 92, 22);
pub const DEFAULT_SEARCH_ACTIVE_BG_RGB: RgbColor = RgbColor::new(230, 148, 24);

/// Complete resolved color configuration loaded from `colors.toml`.
#[derive(Clone, Debug)]
pub struct ColorsConfig {
    pub palette: ColorPalette,
    pub selection_bg: RgbColor,
    pub search_match_bg: RgbColor,
    pub search_active_bg: RgbColor,
    pub chrome: ChromeColors,
}

impl Default for ColorsConfig {
    fn default() -> Self {
        Self {
            palette: ColorPalette::default(),
            selection_bg: DEFAULT_SELECTION_BG_RGB,
            search_match_bg: DEFAULT_SEARCH_MATCH_BG_RGB,
            search_active_bg: DEFAULT_SEARCH_ACTIVE_BG_RGB,
            chrome: ChromeColors::default(),
        }
    }
}

/// Commented-out default `colors.toml` template (does not reify defaults).
pub const DEFAULT_COLORS_TOML: &str = include_str!("../../../../assets/config/colors.toml");

/// Parse `#RRGGBB` into an [`RgbColor`].
pub fn parse_hex_rgb(raw: &str) -> Option<RgbColor> {
    let hex = raw.trim().strip_prefix('#')?;
    if hex.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some(RgbColor::new(r, g, b))
}

/// Parse `#RRGGBB` or `#RRGGBBAA` into a [`rune::Color`].
pub fn parse_hex_rgba(raw: &str) -> Option<Color> {
    let hex = raw.trim().strip_prefix('#')?;
    match hex.len() {
        6 => {
            let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
            let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
            let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
            Some(Color::srgb_u8(r, g, b))
        }
        8 => {
            let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
            let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
            let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
            let a = u8::from_str_radix(&hex[6..8], 16).ok()?;
            Some(Color::srgba_u8(r, g, b, a))
        }
        _ => None,
    }
}

fn read_rgb(section: &str, key: &str, val: &Value, warnings: &mut Vec<String>) -> Option<RgbColor> {
    let Some(s) = val.as_str() else {
        warnings.push(format!("colors.toml: [{section}].{key} must be a #RRGGBB string"));
        return None;
    };
    let Some(rgb) = parse_hex_rgb(s) else {
        warnings.push(format!(
            "colors.toml: invalid color [{section}].{key} = {s:?} (expected #RRGGBB)"
        ));
        return None;
    };
    Some(rgb)
}

fn read_rgba(section: &str, key: &str, val: &Value, warnings: &mut Vec<String>) -> Option<Color> {
    let Some(s) = val.as_str() else {
        warnings.push(format!(
            "colors.toml: [{section}].{key} must be a #RRGGBB or #RRGGBBAA string"
        ));
        return None;
    };
    let Some(c) = parse_hex_rgba(s) else {
        warnings.push(format!(
            "colors.toml: invalid color [{section}].{key} = {s:?} (expected #RRGGBB or #RRGGBBAA)"
        ));
        return None;
    };
    Some(c)
}

fn ansi_slot_index(name: &str) -> Option<usize> {
    match name {
        "black" => Some(0),
        "red" => Some(1),
        "green" => Some(2),
        "yellow" => Some(3),
        "blue" => Some(4),
        "magenta" => Some(5),
        "cyan" => Some(6),
        "white" => Some(7),
        _ => None,
    }
}

/// Parse `colors.toml` into [`ColorsConfig`], returning non-fatal warnings for invalid or unknown keys.
pub fn parse_colors_toml(src: &str) -> (ColorsConfig, Vec<String>) {
    let mut cfg = ColorsConfig::default();
    let mut warnings = Vec::new();
    let root = match rune_toml::parse(src) {
        Ok(v) => v,
        Err(err) => {
            warnings.push(format!("colors.toml: parse error: {err}"));
            return (cfg, warnings);
        }
    };
    let Some(entries) = root.as_table() else {
        warnings.push("colors.toml: top-level value must be a table".into());
        return (cfg, warnings);
    };

    for (section, val) in entries {
        let Some(table) = val.as_table() else {
            warnings.push(format!("colors.toml: '{section}' must be a table"));
            continue;
        };
        match section.as_str() {
            "primary" => {
                for (k, v) in table {
                    match k.as_str() {
                        "foreground" => {
                            if let Some(rgb) = read_rgb("primary", k, v, &mut warnings) {
                                cfg.palette.fg = rgb;
                            }
                        }
                        "dim_foreground" => {
                            if let Some(rgb) = read_rgb("primary", k, v, &mut warnings) {
                                cfg.palette.dim_fg = rgb;
                            }
                        }
                        "background" => {
                            if let Some(rgb) = read_rgb("primary", k, v, &mut warnings) {
                                cfg.palette.bg = rgb;
                            }
                        }
                        "cursor" => {
                            if let Some(rgb) = read_rgb("primary", k, v, &mut warnings) {
                                cfg.palette.cursor = rgb;
                            }
                        }
                        _ => warnings.push(format!("colors.toml: unknown key [primary].{k}")),
                    }
                }
            }
            "normal" => {
                for (k, v) in table {
                    if let Some(idx) = ansi_slot_index(k) {
                        if let Some(rgb) = read_rgb("normal", k, v, &mut warnings) {
                            cfg.palette.ansi[idx] = rgb;
                        }
                    } else {
                        warnings.push(format!("colors.toml: unknown key [normal].{k}"));
                    }
                }
            }
            "bright" => {
                for (k, v) in table {
                    if let Some(idx) = ansi_slot_index(k) {
                        if let Some(rgb) = read_rgb("bright", k, v, &mut warnings) {
                            cfg.palette.ansi[idx + 8] = rgb;
                        }
                    } else {
                        warnings.push(format!("colors.toml: unknown key [bright].{k}"));
                    }
                }
            }
            "dim" => {
                for (k, v) in table {
                    if let Some(idx) = ansi_slot_index(k) {
                        if let Some(rgb) = read_rgb("dim", k, v, &mut warnings) {
                            cfg.palette.dim_ansi[idx] = rgb;
                        }
                    } else {
                        warnings.push(format!("colors.toml: unknown key [dim].{k}"));
                    }
                }
            }
            "selection" => {
                for (k, v) in table {
                    match k.as_str() {
                        "background" => {
                            if let Some(rgb) = read_rgb("selection", k, v, &mut warnings) {
                                cfg.selection_bg = rgb;
                            }
                        }
                        "search_match" => {
                            if let Some(rgb) = read_rgb("selection", k, v, &mut warnings) {
                                cfg.search_match_bg = rgb;
                            }
                        }
                        "search_active" => {
                            if let Some(rgb) = read_rgb("selection", k, v, &mut warnings) {
                                cfg.search_active_bg = rgb;
                            }
                        }
                        _ => warnings.push(format!("colors.toml: unknown key [selection].{k}")),
                    }
                }
            }
            "ui" => {
                for (k, v) in table {
                    let slot = match k.as_str() {
                        "sidebar_bg" => &mut cfg.chrome.sidebar_bg,
                        "sidebar_border" => &mut cfg.chrome.sidebar_border,
                        "tab_active_bg" => &mut cfg.chrome.tab_active_bg,
                        "tab_hover_bg" => &mut cfg.chrome.tab_hover_bg,
                        "text_primary" => &mut cfg.chrome.text_primary,
                        "text_secondary" => &mut cfg.chrome.text_secondary,
                        "text_muted" => &mut cfg.chrome.text_muted,
                        "panel_bg" => &mut cfg.chrome.panel_bg,
                        "panel_border" => &mut cfg.chrome.panel_border,
                        "input_bg" => &mut cfg.chrome.input_bg,
                        "accent" => &mut cfg.chrome.accent,
                        "accent_bg" => &mut cfg.chrome.accent_bg,
                        "bell" => &mut cfg.chrome.bell_amber,
                        "security_key" => &mut cfg.chrome.key_cyan,
                        "danger" => &mut cfg.chrome.danger,
                        "danger_bg" => &mut cfg.chrome.danger_bg,
                        "success" => &mut cfg.chrome.success,
                        "success_bg" => &mut cfg.chrome.success_bg,
                        "divider" => &mut cfg.chrome.divider,
                        "scrollbar_thumb" => &mut cfg.chrome.scrollbar_thumb,
                        "scrollbar_track" => &mut cfg.chrome.scrollbar_track,
                        _ => {
                            warnings.push(format!("colors.toml: unknown key [ui].{k}"));
                            continue;
                        }
                    };
                    if let Some(c) = read_rgba("ui", k, v, &mut warnings) {
                        *slot = c;
                    }
                }
            }
            _ => warnings.push(format!("colors.toml: unknown section [{section}]")),
        }
    }

    (cfg, warnings)
}
