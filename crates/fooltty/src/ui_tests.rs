//! Headless UI, keyboard routing, modal focus, and CPU-rendered pixel snapshot tests.

use rune::{App, AppSpec, Env, Key, KeyEvent, KeyModifierState, Modifier, Mods, Runtime};
use term_core::process_info::CallerAttribution;
use term_core::ssh_agent::{PendingSignRequest, RememberDuration, SshKeyDetails};

use crate::fonts::{BUNDLED_FONTS, TERMINAL_FONT_FAMILY};
use crate::input::{on_ime, on_key_capture, on_modifier_key};
use crate::on_focus;
use crate::state::AppState;
use crate::view::root_view;

fn make_headless_app() -> Runtime<AppState> {
    let mut spec = AppSpec::new(
        "fooltty-test",
        (1000.0, 640.0),
        || {
            let mut state = AppState::new_headless(80, 24);
            state.window_size = (1000.0, 640.0);
            state.observed_window.set((1000.0, 640.0, 1.0));
            state
        },
        root_view,
    );
    spec.fonts = BUNDLED_FONTS;
    spec.families = (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY);
    spec.on_key = Some(on_modifier_key);
    let mut rt = App::new(spec)
        .modifier_keys()
        .on_key_capture(on_key_capture)
        .on_ime(on_ime)
        .on_focus(on_focus)
        .headless_runtime((1000.0, 640.0), Env::new(true, 1.0));
    rt.frame(0.0);
    rt
}

#[test]
fn tab_management_bell_icon_and_ctrl_tab_cycling() {
    let mut rt = make_headless_app();
    assert_eq!(rt.state.tabs.len(), 1);
    let tab1_id = rt.state.tabs[0].id;

    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 2);
    let tab2_id = rt.state.active_tab_id;
    assert_ne!(tab1_id, tab2_id);

    rt.update(|s, _| s.tabs[0].bell_unread = true);
    rt.frame(1.0 / 60.0);
    assert!(rt.find(&format!("tab-bell-{tab1_id}")).is_some());

    rt.key(KeyEvent { key: Key::Tab, mods: Mods::CTRL });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab_id, tab1_id);
    assert!(!rt.state.tabs[0].bell_unread);
    assert!(rt.find(&format!("tab-bell-{tab1_id}")).is_none());

    rt.update(|s, _| s.move_tab(tab1_id, 1));
    assert_eq!(rt.state.tabs[1].id, tab1_id);

    rt.key(KeyEvent { key: Key::Command('w'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 1);
    assert_eq!(rt.state.active_tab_id, tab2_id);
}

#[test]
fn split_scrollback_activates_on_pageup_collapses_on_shift_end_and_alt_screen() {
    let mut rt = make_headless_app();
    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        for i in 0..120 {
            tab.engine.feed(format!("history-line-{i:03}\r\n").as_bytes());
        }
    });
    let (orig_cols, orig_rows) = {
        let tab = rt.state.active_tab().unwrap();
        (tab.engine.cols(), tab.engine.rows())
    };
    rt.frame(1.0 / 60.0);
    assert!(rt.find("live-grid").is_some());
    assert!(rt.find("scrollback-pane").is_none());

    rt.key(KeyEvent { key: Key::PageUp, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.active_tab().unwrap().engine.display_offset() > 0);
    assert_eq!(rt.state.active_tab().unwrap().engine.cols(), orig_cols);
    assert_eq!(rt.state.active_tab().unwrap().engine.rows(), orig_rows);
    assert!(rt.find("scrollback-pane").is_some());
    assert!(rt.find("split-scrollback-divider").is_some());
    assert!(rt.find("live-tail-grid").is_some());
    assert!(rt.find("overlay-scrollbar-thumb").is_some());

    rt.key(KeyEvent { key: Key::End, mods: Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().engine.display_offset(), 0);
    assert!(rt.find("live-grid").is_some());
    assert!(rt.find("scrollback-pane").is_none());

    rt.key(KeyEvent { key: Key::PageUp, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.find("scrollback-pane").is_some());
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.feed(b"\x1b[?1049hALT SCREEN");
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.find("scrollback-pane").is_none());
    assert!(rt.find("overlay-scrollbar-thumb").is_none());
}

#[test]
fn search_bar_left_alt_toggles_ignore_altgr_and_invalid_regex_indicator() {
    let mut rt = make_headless_app();
    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        for i in 0..40 {
            tab.engine.feed(format!("Log {i}: Alpha alpha ALPHA\r\n").as_bytes());
        }
    });
    rt.frame(1.0 / 60.0);

    rt.key(KeyEvent { key: Key::Command('f'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.search.open);
    assert!(rt.find("search-bar").is_some());

    rt.update(|s, _| {
        s.search.edit = rune::TextEdit::new("Alpha");
        s.refresh_search(false);
    });
    assert_eq!(rt.state.search.matches.len(), 120);

    rt.key(KeyEvent {
        key: Key::Modifier { modifier: Modifier::AltLeft, pressed: true },
        mods: Mods::ALT,
    });
    rt.key(KeyEvent { key: Key::Text("c".into()), mods: Mods::ALT });
    rt.key(KeyEvent {
        key: Key::Modifier { modifier: Modifier::AltLeft, pressed: false },
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.search.match_case);
    assert_eq!(rt.state.search.matches.len(), 40);

    rt.key(KeyEvent {
        key: Key::Modifier { modifier: Modifier::AltRight, pressed: true },
        mods: Mods::ALT,
    });
    rt.key(KeyEvent { key: Key::Text("c".into()), mods: Mods::ALT });
    rt.key(KeyEvent {
        key: Key::Modifier { modifier: Modifier::AltRight, pressed: false },
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.search.match_case, "Right Alt must never toggle match case");

    rt.set_key_modifier_state(KeyModifierState::default().with_alt_graph(true));
    rt.key(KeyEvent { key: Key::Text("x".into()), mods: Mods::ALT });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.search.regex, "AltGr must never toggle regex");
    rt.set_key_modifier_state(KeyModifierState::default());

    rt.key(KeyEvent {
        key: Key::Modifier { modifier: Modifier::AltLeft, pressed: true },
        mods: Mods::ALT,
    });
    rt.key(KeyEvent { key: Key::Text("x".into()), mods: Mods::ALT });
    rt.key(KeyEvent {
        key: Key::Modifier { modifier: Modifier::AltLeft, pressed: false },
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.search.regex);

    rt.update(|s, _| {
        s.search.edit = rune::TextEdit::new("[unclosed");
        s.refresh_search(false);
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.search.error.is_some());
    assert!(rt.find("search-invalid-regex").is_some());

    rt.key(KeyEvent { key: Key::Escape, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.search.open);
    assert!(rt.find("search-bar").is_none());
}

#[test]
fn secure_input_overlay_shows_key_icon_masks_input_syncs_focus_and_dismisses_on_esc() {
    let mut rt = make_headless_app();
    let tab1_id = rt.state.tabs[0].id;
    // Open a second tab so we can verify tab-switch focus handoff too.
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);

    rt.update(|s, _| {
        s.tabs[0].termios_password_active = true;
        s.tabs[0].termios_caller = Some(CallerAttribution {
            pid: 4242,
            exe_path: "sudo".into(),
            cmdline: "sudo apt update".into(),
            is_setuid_fallback: true,
        });
        s.tabs[0].secure_edit = rune::TextEdit::new("hunter2");
    });
    // Cycle to tab 1 (which has the pending Secure Input overlay) -> overlay appears & gets focus
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::CTRL });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab_id, tab1_id);
    assert!(rt.find("secure-input-card").is_some());
    assert!(rt.find("secure-asterisk-preview").is_some());
    assert!(rt.find(&format!("tab-key-{tab1_id}")).is_some());

    // Esc dismisses termios overlay cleanly and wipes buffer
    rt.key(KeyEvent { key: Key::Escape, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.find("secure-input-card").is_none());
    assert!(rt.state.active_tab().unwrap().secure_edit.text.is_empty());
    assert!(rt.find(&format!("tab-key-{tab1_id}")).is_none());
}

#[test]
fn ssh_sign_modal_shows_key_details_arrow_steps_remember_and_resolves_accept_and_deny() {
    let mut rt = make_headless_app();
    let tab1_id = rt.state.tabs[0].id;

    let make_req = |id: u64, blob: &[u8]| {
        PendingSignRequest::new_for_test(
            id,
            tab1_id,
            CallerAttribution {
                pid: 8192,
                exe_path: "/usr/bin/ssh".into(),
                cmdline: "ssh -A deploy@prod-eu-1.internal".into(),
                is_setuid_fallback: false,
            },
            SshKeyDetails {
                key_blob: blob.to_vec(),
                key_type: "ssh-ed25519".into(),
                sha256_fingerprint: "SHA256:k8xQ2vJ0R1pLm9cN4bT6wY3zF5hD7sA2uE1qW0rV8iK".into(),
                comment: "zygfryd@workstation".into(),
            },
        )
    };

    let (req1, rx1) = make_req(1, b"ed25519-key-blob-1");
    let (req2, rx2) = make_req(2, b"ed25519-key-blob-2");

    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        tab.ssh_sign_queue.push(req1);
        tab.ssh_sign_queue.push(req2);
    });
    rt.frame(1.0 / 60.0);

    assert!(rt.find("ssh-sign-card").is_some());
    assert!(rt.find(&format!("tab-key-{tab1_id}")).is_some());
    for dur in RememberDuration::ALL {
        assert!(rt.find(&format!("ssh-rem-{}", dur.label())).is_some());
    }

    // Step RememberDuration via Right arrow twice: once -> 1m -> 1h
    rt.key(KeyEvent { key: Key::Right, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Right, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().ssh_remember, RememberDuration::OneHour);

    // Enter -> Accepts req1, resets ssh_remember to Once, advances FIFO queue to req2
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rx1.recv().unwrap());
    assert_eq!(rt.state.active_tab().unwrap().ssh_remember, RememberDuration::Once);
    assert_eq!(rt.state.active_tab().unwrap().ssh_sign_queue.len(), 1);
    assert!(rt.find("ssh-sign-card").is_some());

    // Escape -> Denies req2 and closes modal + removes key icon
    rt.key(KeyEvent { key: Key::Escape, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(!rx2.recv().unwrap());
    assert!(rt.find("ssh-sign-card").is_none());
    assert!(rt.find(&format!("tab-key-{tab1_id}")).is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn ctrl_shift_r_sets_pending_live_restart_for_poll_without_premature_exit() {
    let mut rt = make_headless_app();
    rt.key(KeyEvent { key: Key::Command('r'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.pending_live_restart);
    assert!(!rt.state.should_close_window);
}

fn write_bgra_as_png(path: &str, bgra: &[u8], width: u32, height: u32) {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }
    fn adler32(data: &[u8]) -> u32 {
        let mut a: u32 = 1;
        let mut b: u32 = 0;
        for &byte in data {
            a = (a + u32::from(byte)) % 65521;
            b = (b + a) % 65521;
        }
        (b << 16) | a
    }
    fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], payload: &[u8]) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        let c = crc32(&out[start..]);
        out.extend_from_slice(&c.to_be_bytes());
    }

    let row_bytes = (width as usize) * 4;
    let mut raw = Vec::with_capacity((row_bytes + 1) * height as usize);
    for y in 0..height as usize {
        raw.push(0);
        let row = &bgra[y * row_bytes..(y + 1) * row_bytes];
        for px in row.as_chunks::<4>().0 {
            raw.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
        }
    }

    let mut zlib = Vec::with_capacity(raw.len() + 64);
    zlib.extend_from_slice(&[0x78, 0x01]);
    let mut pos = 0;
    while pos < raw.len() {
        let chunk_len = (raw.len() - pos).min(65535);
        let is_final = u8::from(pos + chunk_len == raw.len());
        zlib.push(is_final);
        let len16 = chunk_len as u16;
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&(!len16).to_le_bytes());
        zlib.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 128);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &zlib);
    push_chunk(&mut png, b"IEND", &[]);
    std::fs::write(path, png).expect("write PNG snapshot");
}

#[test]
fn full_ui_cpu_render_snapshot_and_optional_png_dump() {
    use rune::render::cpu_boot::{CpuPainter, Scene, Target};

    let mut rt = make_headless_app();
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);

    rt.update(|s, _| {
        s.active_tab_id = s.tabs[0].id;
        s.tabs[0].engine.feed(b"\x1b]0;zsh \xe2\x80\x94 ~/projects/fooltty\x07");
        for i in 1..=70 {
            let line = if i % 7 == 0 {
                format!("\x1b[32m[ok]\x1b[0m build step {i:02}: \x1b[1;36mfooltty\x1b[0m compiled target cleanly\r\n")
            } else {
                format!("\x1b[90m{i:03}\x1b[0m  checking crate dependency graph for target #{i}\r\n")
            };
            s.tabs[0].engine.feed(line.as_bytes());
        }
        s.tabs[0].engine.feed(
            concat!(
                "\x1b[38;2;120;180;255m┌──────────────────────┬──────────────┐\x1b[0m\r\n",
                "\x1b[38;2;120;180;255m│\x1b[0m \x1b[1mComponent\x1b[0m            \x1b[38;2;120;180;255m│\x1b[0m \x1b[1mStatus\x1b[0m       \x1b[38;2;120;180;255m│\x1b[0m\r\n",
                "\x1b[38;2;120;180;255m├──────────────────────┼──────────────┤\x1b[0m\r\n",
                "\x1b[38;2;120;180;255m│\x1b[0m fooltty grid + PTY   \x1b[38;2;120;180;255m│\x1b[0m \x1b[32mPASS ████▓▒░\x1b[0m \x1b[38;2;120;180;255m│\x1b[0m\r\n",
                "\x1b[38;2;120;180;255m└──────────────────────┴──────────────┘\x1b[0m\r\n",
                "\x1b[48;2;36;94;170;38;2;255;255;255m fooltty \x1b[48;2;42;122;74;38;2;36;94;170m\u{E0B0}\x1b[38;2;255;255;255m main \x1b[0;38;2;42;122;74m\u{E0B0}\x1b[0m cargo test --workspace\r\n",
            )
            .as_bytes(),
        );

        s.tabs[1].engine.feed(
            b"\x1b]0;build-server-prod-eu-west-1 \xe2\x80\x94 tail -f /var/log/deploy.log\x07",
        );
        s.tabs[1].bell_unread = true;

        let t2_id = s.tabs[2].id;
        s.tabs[2].engine.feed(b"\x1b]0;ssh deploy@prod.internal\x07");
        let (req, _rx) = PendingSignRequest::new_for_test(
            99,
            t2_id,
            CallerAttribution {
                pid: 4040,
                exe_path: "/usr/bin/ssh".into(),
                cmdline: "ssh deploy@prod.internal".into(),
                is_setuid_fallback: false,
            },
            SshKeyDetails {
                key_blob: b"key-tab-2".to_vec(),
                key_type: "ssh-ed25519".into(),
                sha256_fingerprint: "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdef".into(),
                comment: "prod-deploy@fooltty".into(),
            },
        );
        s.tabs[2].ssh_sign_queue.push(req);

        s.tabs[3].engine.feed(b"\x1b]0;micro crates/fooltty/src/main.rs\x07");

        s.tabs[0].engine.scroll_delta(22);
        s.poke_scrollbar();
        s.search.open = true;
        s.search.edit = rune::TextEdit::new("fooltty");
        s.refresh_search(false);
    });
    for _ in 0..24 {
        rt.update(|s, _| s.poke_scrollbar());
        rt.frame(1.0 / 60.0);
    }

    let sb_pos = rt.find("overlay-scrollbar-thumb").expect("scrollbar thumb");
    assert!(sb_pos.0 > 980.0, "overlay scrollbar must sit on right edge, got x={}", sb_pos.0);
    let search_pos = rt.find("search-bar").expect("search bar");
    assert!(search_pos.0 > 700.0, "search bar must sit at top-right, got x={}", search_pos.0);

    let (px_w, px_h) = (1000u32, 640u32);
    let mut buf = vec![0u8; (px_w * px_h * 4) as usize];
    let scene = Scene::new(&rt.instances, &rt.text.atlas, &rt.images, (px_w, px_h), [0.0; 4]);
    CpuPainter::new(1).paint(&scene, &mut Target::new(&mut buf, px_w, px_h)).unwrap();

    let non_black_pixels = buf
        .as_chunks::<4>().0.iter()
        .filter(|px| px[0] > 10 || px[1] > 10 || px[2] > 10)
        .count();
    assert!(non_black_pixels > 10_000, "expected rich rendered UI content");

    if let Ok(path) = std::env::var("FOOLTTY_DUMP_PNG") {
        write_bgra_as_png(&path, &buf, px_w, px_h);
    }

    if let Ok(modal_path) = std::env::var("FOOLTTY_DUMP_MODAL_PNG") {
        rt.update(|s, _| {
            s.search.open = false;
            s.active_tab_id = s.tabs[2].id;
        });
        for _ in 0..24 {
            rt.frame(1.0 / 60.0);
        }
        buf.fill(0);
        let scene = Scene::new(&rt.instances, &rt.text.atlas, &rt.images, (px_w, px_h), [0.0; 4]);
        CpuPainter::new(1).paint(&scene, &mut Target::new(&mut buf, px_w, px_h)).unwrap();
        write_bgra_as_png(&modal_path, &buf, px_w, px_h);
    }
}
