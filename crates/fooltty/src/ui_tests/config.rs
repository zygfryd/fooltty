use rune::render::cpu_boot::{CpuPainter, Scene, Target};
use rune::{GesturePhase, QuitReason, QuitResponse, WheelEvent};
use term_core::terminal::TermCursorShape;

use crate::config::{AppConfig, parse_colors_toml, parse_config_toml_into, parse_keys_toml};
use crate::{on_quit_request, resolve_initial_window_layout_with_config};

use super::*;

fn make_headless_app_with_config(cfg: AppConfig) -> Runtime<AppState> {
    let win_size = (cfg.window.width, cfg.window.height);
    let mut spec = AppSpec::without_init("fooltty-config-test", win_size, root_view);
    spec.fonts = BUNDLED_FONTS;
    spec.families = (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY);
    spec.on_key = Some(on_modifier_key);
    let mut rt = spec
        .with_init(move || {
            let mut state = AppState::new_headless_with_config(80, 24, cfg.clone());
            state.window_size = win_size;
            state.observed_window.set((win_size.0, win_size.1, 1.0));
            state
        })
        .modifier_keys()
        .on_key_capture(on_key_capture)
        .on_key_up_capture(on_key_up_capture)
        .on_ime(on_ime)
        .on_focus(on_focus)
        .on_quit_request_with_reason(on_quit_request)
        .headless_runtime(win_size, Env::new(true, 1.0));
    rt.frame(0.0);
    rt
}

#[test]
fn custom_keys_rebind_unbind_and_toggle_status() {
    let mut cfg = AppConfig::default();
    let (keys, warnings) = parse_keys_toml(
        r#"
new_tab = "Ctrl+Alt+N"
close_tab = ""
toggle_status = "F12"
"#,
        false,
    );
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    cfg.keys = keys;

    let mut rt = make_headless_app_with_config(cfg);
    assert_eq!(rt.state.tabs.len(), 1);

    // Old Ctrl+Shift+T no longer opens a tab.
    rt.key(KeyEvent {
        key: Key::Command('t'),
        mods: Mods::CTRL | Mods::SHIFT,
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 1);

    // Rebound Ctrl+Alt+N spawns a new tab.
    rt.key(KeyEvent {
        key: Key::Command('n'),
        mods: Mods::CTRL | Mods::ALT,
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 2);

    // Unbound Ctrl+Shift+W does not close the active tab.
    rt.key(KeyEvent {
        key: Key::Command('w'),
        mods: Mods::CTRL | Mods::SHIFT,
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 2);

    // Custom F12 toggles the Status tab open and closed.
    assert!(!rt.state.status_open);
    rt.key(KeyEvent {
        key: Key::Function(12),
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.status_open);
    assert!(rt.find("status-tab-view").is_some());

    rt.key(KeyEvent {
        key: Key::Function(12),
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.status_open);
    assert!(rt.find("status-tab-view").is_none());
}

#[test]
fn scrollback_split_percent_zero_renders_fullscreen_scrollback_without_divider() {
    let mut cfg = AppConfig::default();
    let warnings = parse_config_toml_into(
        r#"
[scrollback]
split_percent = 0
"#,
        &mut cfg,
    );
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    assert_eq!(cfg.scrollback.default_split_ratio(), 1.0);

    let mut rt = make_headless_app_with_config(cfg.clone());
    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        for i in 0..80 {
            tab.engine.feed(format!("history-line-{i:02}\r\n").as_bytes());
        }
    });
    rt.frame(1.0 / 60.0);

    // PageUp enters full-screen scrollback: scrollback-grid present, no bottom live-tail or divider.
    rt.key(KeyEvent {
        key: Key::PageUp,
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.active_tab().unwrap().engine.display_offset() > 0);
    assert!(rt.find("scrollback-grid").is_some());
    assert!(rt.find("live-tail-grid").is_none());
    assert!(rt.find("split-scrollback-divider").is_none());

    // Shift+End returns to live viewport.
    rt.key(KeyEvent {
        key: Key::End,
        mods: Mods::SHIFT,
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().engine.display_offset(), 0);
    assert!(rt.find("live-grid").is_some());

    // Typing a character while scrolled up in full-screen scrollback snaps back to bottom.
    rt.key(KeyEvent {
        key: Key::PageUp,
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.active_tab().unwrap().engine.display_offset() > 0);
    rt.key(KeyEvent {
        key: Key::Text("a".into()),
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().engine.display_offset(), 0);
    assert!(rt.find("live-grid").is_some());

    // In default 25% split scrollback, typing keeps the scrollback pane pinned.
    let mut split_rt = make_headless_app();
    split_rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        for i in 0..80 {
            tab.engine.feed(format!("split-line-{i:02}\r\n").as_bytes());
        }
    });
    split_rt.frame(1.0 / 60.0);
    split_rt.key(KeyEvent {
        key: Key::PageUp,
        mods: Mods::NONE,
    });
    split_rt.frame(1.0 / 60.0);
    let offset_before = split_rt.state.active_tab().unwrap().engine.display_offset();
    assert!(offset_before > 0);
    split_rt.key(KeyEvent {
        key: Key::Text("a".into()),
        mods: Mods::NONE,
    });
    split_rt.frame(1.0 / 60.0);
    assert_eq!(
        split_rt.state.active_tab().unwrap().engine.display_offset(),
        offset_before
    );
    assert!(split_rt.find("scrollback-pane").is_some());

    // Persisted session window_layout preserves exact 1.0 full-screen scrollback ratio.
    let base = std::env::temp_dir().join(format!(
        "fooltty-fullscreen-split-layout-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let layout = term_core::scrollback_store::SessionWindowLayout::from_logical(
        1280.0, 800.0, 220.0, 1.0,
    )
    .expect("valid layout");
    assert_eq!(layout.split_ratio_bps, Some(10_000));
    term_core::scrollback_store::save_session_window_layout_in(&base, "fullsb", layout)
        .expect("save window layout");
    let (_, _, restored_split) =
        resolve_initial_window_layout_with_config(None, Some("fullsb"), Some(&base), &cfg);
    assert!((restored_split - 1.0).abs() < 1e-4);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn custom_tab_height_animation_speed_zero_and_confirm_close_disabled() {
    let mut cfg = AppConfig::default();
    let warnings = parse_config_toml_into(
        r#"
[window]
width = 1000
height = 640
confirm_close = false
animation_speed = 0.0

[sidebar]
width = 240
tab_height = 44
"#,
        &mut cfg,
    );
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

    let mut rt = make_headless_app_with_config(cfg);
    let row_el = rt
        .elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some("tab-row-1"))
        .expect("tab-row-1 must be laid out");
    assert!(
        (row_el.rect[3] - 44.0).abs() < 0.5,
        "expected configured tab height 44px, got {}",
        row_el.rect[3]
    );

    // With confirm_close = false, interactive window close quits directly without opening modal.
    let mut resp = None;
    rt.update(|s, tx| {
        resp = Some(on_quit_request(s, QuitReason::User, tx));
    });
    assert_eq!(resp, Some(QuitResponse::Quit));
    assert!(rt.state.close_confirm.is_none());
}

#[test]
fn custom_colors_cursor_shape_copy_on_select_and_mouse_scroll_lines() {
    let mut cfg = AppConfig::default();
    let w_cfg = parse_config_toml_into(
        r#"
[window]
width = 960
height = 600

[terminal]
cursor_shape = "beam"
copy_on_select = true
mouse_scroll_lines = 6
"#,
        &mut cfg,
    );
    assert!(w_cfg.is_empty(), "unexpected config warnings: {w_cfg:?}");
    let (colors, w_col) = parse_colors_toml(
        r##"
[primary]
background = "#112233"

[ui]
sidebar_bg = "#221133"
"##,
    );
    assert!(w_col.is_empty(), "unexpected color warnings: {w_col:?}");
    cfg.colors = colors;

    let mut rt = make_headless_app_with_config(cfg);
    assert_eq!(
        rt.state.active_tab().unwrap().engine.cursor().2,
        TermCursorShape::Beam
    );

    // Verify rendered CPU frame uses configured sidebar_bg and terminal primary.background.
    let (px_w, px_h) = (960u32, 600u32);
    let mut buf = vec![0u8; (px_w * px_h * 4) as usize];
    let scene = Scene::new(&rt.instances, &rt.text.atlas, &rt.images, (px_w, px_h), [0.0; 4]);
    CpuPainter::new(1)
        .paint(&scene, &mut Target::new(&mut buf, px_w, px_h))
        .unwrap();
    let sample_rgb = |x: u32, y: u32| -> [u8; 3] {
        let i = ((y * px_w + x) * 4) as usize;
        // CpuPainter writes BGRA.
        [buf[i + 2], buf[i + 1], buf[i]]
    };
    let sidebar_px = sample_rgb(20, 500);
    let term_px = sample_rgb(700, 500);
    assert_eq!(sidebar_px, [0x22, 0x11, 0x33], "sidebar should use configured sidebar_bg");
    assert_eq!(term_px, [0x11, 0x22, 0x33], "terminal should use configured primary.background");

    // Verify copy_on_select copies drag selection directly to clipboard.
    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        tab.engine.feed(b"hello world\r\n");
        for i in 0..60 {
            tab.engine.feed(format!("scroll-{i:02}\r\n").as_bytes());
        }
        tab.engine.feed(b"select_me_now");
    });
    rt.frame(1.0 / 60.0);

    let live_rect = rt
        .elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some("live-grid"))
        .expect("live-grid rect")
        .rect;
    let (_, total_rows, m) = rt.state.compute_grid_dims();
    let last_row = usize::from(total_rows.saturating_sub(1));
    let y = live_rect[1] + (last_row as f32 + 0.5) * m.cell_h;
    let x0 = live_rect[0] + 0.5 * m.cell_w;
    let x1 = live_rect[0] + 12.5 * m.cell_w;
    rt.pointer_down(x0, y);
    rt.pointer_move(x1, y);
    rt.pointer_up(x1, y);
    rt.frame(1.0 / 60.0);
    let copied = rt
        .take_copy_request()
        .expect("copy_on_select must copy selected text on mouse release");
    assert_eq!(copied.content().text(), "select_me_now");

    // Verify mouse_scroll_lines = 6 scrolls twice as fast as default 3.
    let step = m.cell_h * 0.7;
    let mut ev = WheelEvent::default();
    ev.x = live_rect[0] + 20.0;
    ev.y = live_rect[1] + 20.0;
    ev.dy = step * 3.1;
    ev.phase = GesturePhase::Began;
    rt.wheel_event(ev);
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().engine.display_offset(), 6);
}

#[test]
fn config_layout_defaults_apply_unless_named_session_has_saved_layout() {
    let mut cfg = AppConfig::default();
    let w = parse_config_toml_into(
        r#"
[window]
width = 1320
height = 840

[sidebar]
width = 250

[scrollback]
split_percent = 30
"#,
        &mut cfg,
    );
    assert!(w.is_empty());

    let base = std::env::temp_dir().join(format!(
        "fooltty-config-layout-precedence-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);

    // Unnamed session and brand-new named session use config defaults.
    let (size, sb, split) =
        resolve_initial_window_layout_with_config(None, None, Some(&base), &cfg);
    assert_eq!(size, (1320.0, 840.0));
    assert_eq!(sb, 250.0);
    assert!((split - 0.70).abs() < 1e-4);

    let (size2, sb2, split2) =
        resolve_initial_window_layout_with_config(None, Some("brandnew"), Some(&base), &cfg);
    assert_eq!(size2, (1320.0, 840.0));
    assert_eq!(sb2, 250.0);
    assert!((split2 - 0.70).abs() < 1e-4);

    // Saved named-session window_layout overrides config defaults.
    let saved = term_core::scrollback_store::SessionWindowLayout::from_logical(
        1500.0, 920.0, 290.0, 0.60,
    )
    .unwrap();
    term_core::scrollback_store::save_session_window_layout_in(&base, "existing", saved).unwrap();
    let (size3, sb3, split3) =
        resolve_initial_window_layout_with_config(None, Some("existing"), Some(&base), &cfg);
    assert_eq!(size3, (1500.0, 920.0));
    assert_eq!(sb3, 290.0);
    assert!((split3 - 0.60).abs() < 1e-4);

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn fresh_start_and_live_reload_init_and_reload_config_without_overriding_dynamic_sizes() {
    use crate::config::{KeyAction, load_or_init_config_in};

    let base = std::env::temp_dir().join(format!(
        "fooltty-config-live-reload-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let cfg_dir = base.join("config");
    let state_home = base.join("state");

    // 1. Fresh start creates {config,colors,keys}.toml and applies config defaults when no dynamic state exists.
    let (cfg1, warn1) = load_or_init_config_in(&cfg_dir, false);
    assert!(warn1.is_empty(), "unexpected init warnings: {warn1:?}");
    assert!(cfg_dir.join("config.toml").is_file());
    assert!(cfg_dir.join("colors.toml").is_file());
    assert!(cfg_dir.join("keys.toml").is_file());

    let (init_size, init_sb, init_split) =
        resolve_initial_window_layout_with_config(None, None, Some(&state_home), &cfg1);
    assert_eq!(init_size, (cfg1.window.width, cfg1.window.height));
    assert_eq!(init_sb, cfg1.sidebar.width);
    assert!((init_split - cfg1.scrollback.default_split_ratio()).abs() < 1e-4);

    // 2. Named session cold start with saved window_layout keeps dynamic sizes even with custom config.toml defaults.
    let saved_layout = term_core::scrollback_store::SessionWindowLayout::from_logical(
        1440.0, 900.0, 280.0, 0.62,
    )
    .unwrap();
    term_core::scrollback_store::save_session_window_layout_in(&state_home, "work", saved_layout)
        .unwrap();

    std::fs::remove_file(cfg_dir.join("colors.toml")).unwrap();
    std::fs::write(
        cfg_dir.join("config.toml"),
        r#"
[font.terminal]
size = 20

[window]
width = 1111
height = 777
confirm_close = false

[sidebar]
width = 333
tab_height = 44

[scrollback]
split_percent = 50

[terminal]
cursor_shape = "beam"
"#,
    )
    .unwrap();
    std::fs::write(cfg_dir.join("keys.toml"), "new_tab = \"Ctrl+Alt+T\"\n").unwrap();

    // 3. Reload recreates deleted colors.toml and loads updated config.toml + keys.toml.
    let (cfg2, warn2) = load_or_init_config_in(&cfg_dir, false);
    assert!(warn2.is_empty(), "unexpected reload warnings: {warn2:?}");
    assert!(cfg_dir.join("colors.toml").is_file());
    assert_eq!(cfg2.font.terminal.size, 20.0);
    assert_eq!(cfg2.sidebar.tab_height, 44.0);
    assert!(!cfg2.window.confirm_close);
    assert_eq!(cfg2.terminal.cursor_shape, TermCursorShape::Beam);
    assert_eq!(
        cfg2.keys
            .get(KeyAction::NewTab)
            .first()
            .map(|b| (b.ctrl, b.alt, b.shift)),
        Some((true, true, false))
    );

    // Saved named-session dynamic sizes win over new config.toml defaults.
    let (cold_size, cold_sb, cold_split) =
        resolve_initial_window_layout_with_config(None, Some("work"), Some(&state_home), &cfg2);
    assert_eq!(cold_size, (1440.0, 900.0));
    assert_eq!(cold_sb, 280.0);
    assert!((cold_split - 0.62).abs() < 1e-4);

    // Customize colors.toml palette red for live-reload verification.
    std::fs::write(
        cfg_dir.join("colors.toml"),
        r##"
[normal]
red = "#11aa22"
"##,
    )
    .unwrap();
    let (cfg3, warn3) = load_or_init_config_in(&cfg_dir, false);
    assert!(warn3.is_empty(), "unexpected color reload warnings: {warn3:?}");
    assert_eq!(
        cfg3.colors.palette.ansi[1],
        term_core::terminal::RgbColor::new(0x11, 0xaa, 0x22)
    );

    #[cfg(target_os = "linux")]
    {
        use std::sync::Arc;
        use term_core::live_restart::{
            LIVE_RESTART_FORMAT_VERSION, LiveRestartState, SavedTabState,
        };
        use term_core::pty::{PtySession, PtySpawnConfig};
        use term_core::terminal::{RgbColor, TerminalEngine};

        let rt_dir = base.join("runtime");
        std::fs::create_dir_all(&rt_dir).unwrap();
        let pty = PtySession::spawn(&PtySpawnConfig {
            program: Some("/bin/sh".into()),
            args: vec!["-c".into(), "sleep 10".into()],
            login_shell: false,
            cols: 80,
            rows: 24,
            ..PtySpawnConfig::default()
        })
        .expect("spawn pty");
        let shell_pid = pty.child_pid();
        let pty_master_fd = pty.release_for_exec();

        let mut engine = TerminalEngine::new(80, 24);
        engine.feed(b"\x1b[31mRED\x1b[0m");
        let saved = LiveRestartState {
            version: LIVE_RESTART_FORMAT_VERSION,
            window_size: (1360.0, 860.0),
            sidebar_width: 264.0,
            split_ratio: 0.68,
            active_tab_id: 1,
            next_tab_id: 2,
            session_name: None,
            runtime_dir: rt_dir.clone(),
            backing_agent_socket: std::path::PathBuf::new(),
            managed_agent_pid: None,
            askpass_listener_fd: None,
            askpass_socket_path: rt_dir.join("a"),
            session_lock_fd: None,
            master_key: None,
            tabs: vec![SavedTabState {
                tab_id: 1,
                shell_pid,
                pty_master_fd,
                askpass_token: "tok".into(),
                ssh_proxy_listener_fd: None,
                ssh_proxy_socket_path: rt_dir.join("s1"),
                bell_unread: false,
                shell_history: None,
                scrollback_prefix: Vec::new(),
                pending_writes: Vec::new(),
                vt: engine.export_vt_snapshot(),
            }],
        };

        let (dyn_size, dyn_sb, dyn_split) =
            resolve_initial_window_layout_with_config(Some(&saved), None, Some(&state_home), &cfg3);
        assert_eq!(dyn_size, (1360.0, 860.0));
        assert_eq!(dyn_sb, 264.0);
        assert!((dyn_split - 0.68).abs() < 1e-4);

        let font = crate::fonts::TerminalFontSpec::from_config(
            &cfg3.font.terminal,
            TERMINAL_FONT_FAMILY,
            TERMINAL_FONT_FAMILY,
        );
        let mut state = AppState::new_live_with_config(rt_dir, cfg3, font);
        state.config.security.ssh_agent = false;
        // Simulate stale config-default window_size / observed_window before restore_from_live_restart.
        assert_eq!(state.window_size, (1111.0, 777.0));
        state.restore_from_live_restart(saved, Arc::new(|| {}));
        // poll_background must not overwrite restored dynamic window_size back to config defaults.
        let _ = state.poll_background(0.0);

        assert_eq!(state.window_size, (1360.0, 860.0));
        assert_eq!(state.sidebar_width, 264.0);
        assert!((state.split_ratio - 0.68).abs() < 1e-4);
        assert_eq!(state.config.sidebar.tab_height, 44.0);
        assert!(!state.config.window.confirm_close);
        assert_eq!(state.config.font.terminal.size, 20.0);
        assert_eq!(state.config.terminal.cursor_shape, TermCursorShape::Beam);
        assert_eq!(
            state
                .config
                .keys
                .get(KeyAction::NewTab)
                .first()
                .map(|b| (b.ctrl, b.alt, b.shift)),
            Some((true, true, false))
        );

        let tab = state.active_tab().expect("restored tab");
        let row0 = tab.engine.snapshot_rows(0, 1);
        assert_eq!(row0[0].cells[0].ch, 'R');
        assert_eq!(
            row0[0].cells[0].fg,
            RgbColor::new(0x11, 0xaa, 0x22),
            "reloaded colors.toml ANSI palette must apply to restored tab content"
        );
        let (_, _, shape, _) = tab.engine.cursor();
        assert_eq!(
            shape,
            TermCursorShape::Beam,
            "reloaded cursor_shape must apply to restored tab"
        );

        unsafe {
            libc::kill(shell_pid, libc::SIGKILL);
        }
        drop(state);
    }

    let _ = std::fs::remove_dir_all(&base);
}

