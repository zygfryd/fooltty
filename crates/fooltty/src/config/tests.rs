use super::*;

/// Strip a single leading `#` from commented TOML key/section lines (leaving prose comments intact).
fn uncomment_template(src: &str) -> String {
    let mut out = String::new();
    for line in src.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix('#')
            && (rest.starts_with('[')
                || rest
                    .split_once('=')
                    .is_some_and(|(k, _)| !k.trim().is_empty() && k.trim().chars().all(|c| c.is_ascii_alphanumeric() || c == '_')))
        {
            out.push_str(rest);
            out.push('\n');
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[test]
fn default_templates_are_commented_out_and_parse_cleanly_commented_or_uncommented() {
    let mut cfg = AppConfig::default();
    assert!(parse_config_toml_into(DEFAULT_CONFIG_TOML, &mut cfg).is_empty());
    assert_eq!(cfg.font.terminal.size, 16.0);
    assert_eq!(cfg.font.terminal.effective_line_height(), 20.0);
    assert_eq!(cfg.font.tab_bar.size, 13.0);
    assert_eq!(cfg.sidebar.tab_height, 32.0);
    assert_eq!(cfg.scrollback.split_percent, 25);
    assert_eq!(cfg.scrollback.default_split_ratio(), 0.75);

    let (_, color_w) = parse_colors_toml(DEFAULT_COLORS_TOML);
    assert!(color_w.is_empty(), "commented colors template warnings: {color_w:?}");

    let (_, keys_linux_w) = parse_keys_toml(default_keys_toml(false), false);
    assert!(keys_linux_w.is_empty(), "commented linux keys warnings: {keys_linux_w:?}");
    let (_, keys_mac_w) = parse_keys_toml(default_keys_toml(true), true);
    assert!(keys_mac_w.is_empty(), "commented mac keys warnings: {keys_mac_w:?}");

    // Uncommenting all settings in all three templates must parse with zero warnings and match defaults.
    let default_cfg = AppConfig::default();
    let mut uncommented_cfg = AppConfig::default();
    let w = parse_config_toml_into(&uncomment_template(DEFAULT_CONFIG_TOML), &mut uncommented_cfg);
    assert!(w.is_empty(), "uncommented config template warnings: {w:?}");
    assert_eq!(uncommented_cfg.font.terminal.family, default_cfg.font.terminal.family);
    assert_eq!(uncommented_cfg.font.terminal.size, default_cfg.font.terminal.size);
    assert_eq!(
        uncommented_cfg.font.terminal.effective_line_height(),
        default_cfg.font.terminal.effective_line_height()
    );
    assert_eq!(uncommented_cfg.font.tab_bar, default_cfg.font.tab_bar);
    assert_eq!(uncommented_cfg.window, default_cfg.window);
    assert_eq!(uncommented_cfg.sidebar, default_cfg.sidebar);
    assert_eq!(uncommented_cfg.scrollback, default_cfg.scrollback);
    assert_eq!(uncommented_cfg.terminal, default_cfg.terminal);
    assert_eq!(uncommented_cfg.security, default_cfg.security);
    assert_eq!(uncommented_cfg.session, default_cfg.session);

    let default_colors = ColorsConfig::default();
    let (uncommented_colors, cw) = parse_colors_toml(&uncomment_template(DEFAULT_COLORS_TOML));
    assert!(cw.is_empty(), "uncommented colors template warnings: {cw:?}");
    assert_eq!(uncommented_colors.palette, default_colors.palette);
    assert_eq!(uncommented_colors.selection_bg, default_colors.selection_bg);
    assert_eq!(uncommented_colors.search_match_bg, default_colors.search_match_bg);
    assert_eq!(uncommented_colors.search_active_bg, default_colors.search_active_bg);
    assert_eq!(
        uncommented_colors.chrome.cache_hash(),
        default_colors.chrome.cache_hash()
    );

    let (linux_keys, lkw) = parse_keys_toml(&uncomment_template(default_keys_toml(false)), false);
    assert!(lkw.is_empty(), "uncommented linux keys warnings: {lkw:?}");
    assert_eq!(linux_keys, KeyBindings::defaults(false));

    let (mac_keys, mkw) = parse_keys_toml(&uncomment_template(default_keys_toml(true)), true);
    assert!(mkw.is_empty(), "uncommented mac keys warnings: {mkw:?}");
    assert_eq!(mac_keys, KeyBindings::defaults(true));
}

#[test]
fn config_colors_and_keys_parse_overrides_and_warn_without_aborting() {
    let mut cfg = AppConfig::default();
    let warnings = parse_config_toml_into(
        r#"
[font.terminal]
family = "JetBrains Mono"
size = 18.0
line_height = 24.0

[font.tab_bar]
family = "Inter"
size = 14.0

[window]
width = 1400
height = 900
confirm_close = false
animation_speed = 0.0

[sidebar]
width = 260
tab_height = 28
unknown_sidebar_key = 123

[scrollback]
split_percent = 0
lines = 50000

[terminal]
shell = "/bin/zsh"
cursor_shape = "beam"
show_launch_banner = false
copy_on_select = true
mouse_scroll_lines = 5

[security]
modal_grace_ms = 250
ssh_agent = false
ssh_default_remember = "1h"
askpass = false
termios_password_overlay = false

[session]
isolate_shell_history = false
"#,
        &mut cfg,
    );
    assert_eq!(warnings.len(), 1, "expected 1 unknown-key warning, got {warnings:?}");
    assert!(warnings[0].contains("unknown_sidebar_key"));
    assert_eq!(cfg.font.terminal.family, "JetBrains Mono");
    assert!(!cfg.font.terminal.is_builtin());
    assert_eq!(cfg.font.terminal.size, 18.0);
    assert_eq!(cfg.font.terminal.effective_line_height(), 24.0);
    assert_eq!(cfg.font.tab_bar.family, "Inter");
    assert_eq!(cfg.font.tab_bar.size, 14.0);
    assert_eq!((cfg.window.width, cfg.window.height), (1400.0, 900.0));
    assert!(!cfg.window.confirm_close);
    assert_eq!(cfg.window.animation_speed, 0.0);
    assert_eq!(cfg.sidebar.width, 260.0);
    assert_eq!(cfg.sidebar.tab_height, 28.0);
    assert_eq!(cfg.scrollback.split_percent, 0);
    assert_eq!(cfg.scrollback.default_split_ratio(), 1.0);
    assert_eq!(cfg.scrollback.lines, 50_000);
    assert_eq!(cfg.terminal.shell, "/bin/zsh");
    assert_eq!(cfg.terminal.cursor_shape, TermCursorShape::Beam);
    assert!(!cfg.terminal.show_launch_banner);
    assert!(cfg.terminal.copy_on_select);
    assert_eq!(cfg.terminal.mouse_scroll_lines, 5);
    assert_eq!(cfg.security.modal_grace_ms, 250);
    assert!(!cfg.security.ssh_agent);
    assert_eq!(cfg.security.ssh_default_remember, RememberDuration::OneHour);
    assert!(!cfg.security.askpass);
    assert!(!cfg.security.termios_password_overlay);
    assert!(!cfg.session.isolate_shell_history);

    let (colors, cw) = parse_colors_toml(
        r##"
[primary]
background = "#101216"
foreground = "not-a-color"

[normal]
yellow = "#cc8800"

[selection]
background = "#112233"

[ui]
sidebar_bg = "#111213"
scrollbar_thumb = "#aabbcc80"
"##,
    );
    assert_eq!(cw.len(), 1);
    assert_eq!(colors.palette.bg, term_core::terminal::RgbColor::new(0x10, 0x12, 0x16));
    assert_eq!(colors.palette.fg, term_core::terminal::RgbColor::new(0xff, 0xff, 0xff));
    assert_eq!(colors.palette.ansi[3], term_core::terminal::RgbColor::new(0xcc, 0x88, 0x00));
    assert_eq!(colors.selection_bg, term_core::terminal::RgbColor::new(0x11, 0x22, 0x33));

    let (keys, kw) = parse_keys_toml(
        r#"
new_tab = "Ctrl+Alt+N"
copy = ["Ctrl+Shift+C", "Cmd+C"]
live_restart = ""
toggle_status = "Ctrl+Shift+L"
bogus_action = "Ctrl+Q"
"#,
        false,
    );
    assert_eq!(kw.len(), 1);
    assert_eq!(keys.get(KeyAction::NewTab).len(), 1);
    assert_eq!(keys.get(KeyAction::Copy).len(), 2);
    assert!(keys.get(KeyAction::LiveRestart).is_empty());
    assert_eq!(keys.get(KeyAction::ToggleStatus).len(), 1);
}

#[test]
fn load_or_init_creates_missing_templates_without_overwriting_existing_files() {
    let dir = std::env::temp_dir().join(format!("fooltty-config-init-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let (cfg1, w1) = load_or_init_config_in(&dir, false);
    assert!(w1.is_empty(), "unexpected init warnings: {w1:?}");
    assert_eq!(cfg1.font.terminal.size, 16.0);
    assert!(dir.join("config.toml").is_file());
    assert!(dir.join("colors.toml").is_file());
    assert!(dir.join("keys.toml").is_file());

    // User edits config.toml and colors.toml -> subsequent load_or_init preserves them verbatim.
    std::fs::write(dir.join("config.toml"), "[sidebar]\ntab_height = 26\n").unwrap();
    std::fs::write(dir.join("keys.toml"), "toggle_status = \"F12\"\n").unwrap();

    let (cfg2, w2) = load_or_init_config_in(&dir, false);
    assert!(w2.is_empty(), "unexpected reload warnings: {w2:?}");
    assert_eq!(cfg2.sidebar.tab_height, 26.0);
    assert_eq!(cfg2.keys.get(KeyAction::ToggleStatus).len(), 1);
    assert_eq!(
        std::fs::read_to_string(dir.join("config.toml")).unwrap(),
        "[sidebar]\ntab_height = 26\n"
    );

    // Broken symlink must not be overwritten and must emit a warning.
    let colors_path = dir.join("colors.toml");
    std::fs::remove_file(&colors_path).unwrap();
    std::os::unix::fs::symlink(dir.join("does-not-exist.toml"), &colors_path).unwrap();
    let (_, w3) = load_or_init_config_in(&dir, false);
    assert!(
        colors_path
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink(),
        "broken symlink must not be replaced"
    );
    assert!(
        w3.iter().any(|msg| msg.contains("colors.toml")),
        "expected warning for broken colors.toml symlink, got {w3:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
