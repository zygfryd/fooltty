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
            let mut state = AppState::new_headless_unlocked(80, 24);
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

fn wait_for_session_restore(state: &mut AppState) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        state.poll_background(0.0);
        if !state
            .startup_unlock
            .as_ref()
            .is_some_and(|u| u.restore_stage.is_some())
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for background session restore"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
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

    let (_, total_rows, m) = rt.state.compute_grid_dims();
    let (top_rows, bottom_rows) = rt.state.compute_split_rows(total_rows, m.cell_h);
    let expected_seam_y = top_rows as f32 * m.cell_h;
    let unsplit_sb = rt
        .elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some("overlay-scrollbar"))
        .expect("overlay-scrollbar when unsplit");
    assert!(
        (unsplit_sb.rect[3] - expected_seam_y).abs() < 0.01,
        "unsplit scrollbar must stay at split length {expected_seam_y}, got {}",
        unsplit_sb.rect[3]
    );

    rt.key(KeyEvent { key: Key::PageUp, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.active_tab().unwrap().engine.display_offset() > 0);
    assert_eq!(rt.state.active_tab().unwrap().engine.cols(), orig_cols);
    assert_eq!(rt.state.active_tab().unwrap().engine.rows(), orig_rows);
    assert!(rt.find("scrollback-pane").is_some());
    assert!(rt.find("split-scrollback-divider").is_some());
    assert!(rt.find("live-tail-grid").is_some());
    assert!(rt.find("overlay-scrollbar-thumb").is_some());

    // Bottom live-tail rows must stay at the exact same Y coordinates as when unsplit.
    assert_eq!(top_rows + bottom_rows, usize::from(total_rows));
    let elements = rt.elements();
    let split_sb = elements
        .iter()
        .find(|e| e.key.as_deref() == Some("overlay-scrollbar"))
        .expect("overlay-scrollbar when split");
    assert!(
        (split_sb.rect[3] - expected_seam_y).abs() < 0.01,
        "split scrollbar must match split length {expected_seam_y}, got {}",
        split_sb.rect[3]
    );
    let bot_el = elements
        .iter()
        .find(|e| e.key.as_deref() == Some("live-tail-grid"))
        .expect("live-tail-grid element");
    assert!(
        (bot_el.rect[1] - expected_seam_y).abs() < 0.01,
        "live-tail-grid shifted off unsplit grid: actual_y={} expected_y={expected_seam_y}",
        bot_el.rect[1]
    );
    let div_el = elements
        .iter()
        .find(|e| e.key.as_deref() == Some("split-scrollback-divider"))
        .expect("split-scrollback-divider element");
    let div_center_y = div_el.rect[1] + div_el.rect[3] * 0.5;
    assert!(
        (div_center_y - expected_seam_y).abs() < 0.01,
        "divider center {div_center_y} should sit on seam {expected_seam_y}"
    );

    // Pixel-level check: bottom pane rows with a full terminal screen at multiple scales.
    for scale in [1.0_f32, 1.25_f32, 1.5_f32, 1.75_f32, 2.0_f32] {
        use rune::render::cpu_boot::{CpuPainter, Scene, Target};
        let (ww, wh) = (1000.0_f32, 760.0_f32);
        let mut spec = AppSpec::new(
            "split-px",
            (ww, wh),
            || AppState::new_headless_unlocked(80, 24),
            root_view,
        );
        spec.fonts = BUNDLED_FONTS;
        spec.families = (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY);
        let mut r = App::new(spec)
            .on_key_capture(on_key_capture)
            .headless_runtime((ww, wh), Env::new(true, scale));
        r.update(|s, _| {
            s.window_size = (ww, wh);
            s.scale = scale;
            s.observed_window.set((ww, wh, scale));
            s.sync_pty_dimensions();
            let tab = s.active_tab_mut().unwrap();
            for i in 0..120 {
                tab.engine.feed(format!("line-{i:03} ABCDEFGHIJKLMNOPQRSTUVWXYZ\r\n").as_bytes());
            }
            tab.engine.feed(b"PROMPT> _");
        });
        r.frame(0.0);

        let px_w = (ww * scale).round() as u32;
        let px_h = (wh * scale).round() as u32;
        let render = |r: &Runtime<AppState>| {
            let mut buf = vec![0u8; (px_w * px_h * 4) as usize];
            let scene = Scene::new(&r.instances, &r.text.atlas, &r.images, (px_w, px_h), [0.0; 4]);
            CpuPainter::new(1).paint(&scene, &mut Target::new(&mut buf, px_w, px_h)).unwrap();
            buf
        };

        let before = render(&r);
        r.key(KeyEvent { key: Key::PageUp, mods: Mods::NONE });
        r.frame(1.0 / 60.0);
        let after = render(&r);

        for e in r.elements() {
            if matches!(
                e.key.as_deref(),
                Some(
                    "scrollback-pane"
                        | "scrollback-grid"
                        | "live-tail-grid"
                        | "split-scrollback-divider"
                )
            ) {
                assert!(
                    (e.opacity - 1.0).abs() < 1e-4,
                    "scale={scale} element {:?} should appear at full opacity immediately, got {}",
                    e.key,
                    e.opacity
                );
            }
        }

        let (_, total_rows, m) = r.state.compute_grid_dims();
        let (top_rows, _) = r.state.compute_split_rows(total_rows, m.cell_h);
        let seam_px = ((top_rows as f32 * m.cell_h) * scale).round() as u32;
        let start_x =
            ((r.state.sidebar_width + crate::state::SIDEBAR_DIVIDER_W) * scale).round() as u32 + 4;
        let mut diffs = 0usize;
        for y in (seam_px + 3)..px_h {
            for x in start_x..(px_w - 20) {
                let o = ((y * px_w + x) * 4) as usize;
                let d = before[o]
                    .abs_diff(after[o])
                    .max(before[o + 1].abs_diff(after[o + 1]))
                    .max(before[o + 2].abs_diff(after[o + 2]));
                if d > 2 {
                    diffs += 1;
                }
            }
        }
        assert_eq!(
            diffs, 0,
            "scale={scale} seam_px={seam_px} total_rows={total_rows} top_rows={top_rows} cell_h={}",
            m.cell_h
        );
    }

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

fn advance_past_modal_grace(rt: &mut Runtime<AppState>) {
    rt.update(|s, tx| {
        s.sync_modal_transition();
        s.clock_secs += crate::state::MODAL_GRACE_SECS + 0.05;
        crate::input::sync_focus_for_active_tab(s, tx);
    });
    rt.frame(1.0 / 60.0);
}

#[test]
fn secure_input_overlay_enforces_grace_period_supports_tab_navigation_and_os_editing() {
    use crate::state::SecureModalFocus;

    let mut rt = make_headless_app();
    let tab1_id = rt.state.tabs[0].id;
    // Open a second tab so we can verify tab-switch focus handoff & grace arming too.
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
    // Cycle to tab 1 -> overlay appears & arms 0.5s input grace period
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::CTRL });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab_id, tab1_id);
    assert!(rt.find("secure-input-card").is_some());
    assert!(
        rt.find("secure-asterisk-preview").is_none(),
        "redundant asterisk preview row must be removed in favor of native .secure() masking"
    );
    assert!(rt.find(&format!("tab-key-{tab1_id}")).is_some());
    assert!(rt.state.is_modal_in_grace());
    assert!(rt.find("modal-grace-badge").is_some());

    // During the 0.5s grace period, Enter, Esc, Tab, and typing are ALL disabled!
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Escape, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Text("x".into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.find("secure-input-card").is_some(), "grace must block accidental submit/dismiss");
    assert_eq!(rt.state.active_tab().unwrap().secure_edit.text, "hunter2");
    assert_eq!(rt.state.secure_modal_focus, SecureModalFocus::Input);

    // Once 0.5s elapses, grace clears and input/navigation work cleanly.
    advance_past_modal_grace(&mut rt);
    assert!(!rt.state.is_modal_in_grace());
    assert!(rt.find("modal-grace-badge").is_none());

    // Standard OS Ctrl+C inside text input must NOT cancel the modal!
    rt.key(KeyEvent { key: Key::Command('c'), mods: Mods::CTRL });
    rt.frame(1.0 / 60.0);
    assert!(rt.find("secure-input-card").is_some(), "Ctrl+C in text input must not cancel modal");

    // Standard OS selection (Ctrl+A + Backspace) works natively inside the text input!
    rt.key(KeyEvent { key: Key::Command('a'), mods: Mods::CTRL });
    rt.key(KeyEvent { key: Key::Backspace, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().secure_edit.text, "");
    let secure_text = |rt: &Runtime<AppState>| {
        rt.tree
            .nodes
            .iter()
            .find(|n| n.key.as_deref() == Some("secure-input"))
            .and_then(|n| n.text())
            .map(|t| t.content.to_string())
            .unwrap_or_default()
    };
    assert_eq!(secure_text(&rt), "");

    // Single keystroke must render a single bullet, NOT Rune's 12-dot multiline constant mask.
    rt.key(KeyEvent { key: Key::Text("a".into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().secure_edit.text, "a");
    assert_eq!(secure_text(&rt), "•");

    rt.key(KeyEvent { key: Key::Command('a'), mods: Mods::CTRL });
    rt.key(KeyEvent { key: Key::Backspace, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Text("secret".into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().secure_edit.text, "secret");
    assert_eq!(secure_text(&rt), "••••••");

    assert!(rt.find("secure-interrupt").is_some());

    // Tab cycles Input -> ToggleVisibility -> InterruptButton -> CancelButton -> SubmitButton -> Input
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.secure_modal_focus, SecureModalFocus::ToggleVisibility);
    // Enter on ToggleVisibility activates that focused button (toggles Show/Hide, does NOT submit!)
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.active_tab().unwrap().secure_show_plain);
    assert!(rt.find("secure-input-card").is_some());

    // Tab -> InterruptButton, then Right -> CancelButton, then Left -> InterruptButton; Enter interrupts!
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.secure_modal_focus, SecureModalFocus::InterruptButton);
    rt.key(KeyEvent { key: Key::Right, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.secure_modal_focus, SecureModalFocus::CancelButton);
    rt.key(KeyEvent { key: Key::Left, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.secure_modal_focus, SecureModalFocus::InterruptButton);
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.find("secure-input-card").is_none());
    assert!(rt.state.active_tab().unwrap().secure_edit.text.is_empty());
    assert!(rt.find(&format!("tab-key-{tab1_id}")).is_none());
}

#[test]
fn ssh_sign_modal_enforces_grace_period_tab_arrows_and_focused_button_enter() {
    use crate::state::SshModalFocus;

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
    let (req3, rx3) = make_req(3, b"ed25519-key-blob-3");

    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        tab.ssh_sign_queue.push(req1);
        tab.ssh_sign_queue.push(req2);
        tab.ssh_sign_queue.push(req3);
        s.sync_modal_transition();
    });
    rt.frame(1.0 / 60.0);

    assert!(rt.find("ssh-sign-card").is_some());
    assert!(rt.find(&format!("tab-key-{tab1_id}")).is_some());
    for dur in RememberDuration::ALL {
        assert!(rt.find(&format!("ssh-rem-{}", dur.label())).is_some());
    }

    // 0.5s grace blocks immediate accidental Enter on fresh SSH signature modal!
    assert!(rt.state.is_modal_in_grace());
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().ssh_sign_queue.len(), 3);

    advance_past_modal_grace(&mut rt);

    // Step RememberDuration via Right arrow twice: once -> 1m -> 1h
    assert_eq!(rt.state.ssh_modal_focus, SshModalFocus::RememberGroup);
    rt.key(KeyEvent { key: Key::Right, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Right, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().ssh_remember, RememberDuration::OneHour);

    // Enter while focused on RememberGroup triggers default submit (Accept) & advances to req2
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rx1.recv().unwrap());
    assert_eq!(rt.state.active_tab().unwrap().ssh_remember, RememberDuration::Once);
    assert_eq!(rt.state.active_tab().unwrap().ssh_sign_queue.len(), 2);

    // Advancing to req2 arms a FRESH 0.5s grace period so double-Enter never approves req2!
    assert!(rt.state.is_modal_in_grace());
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().ssh_sign_queue.len(), 2);

    advance_past_modal_grace(&mut rt);

    // Tab -> DenyButton; Right -> AcceptButton; Left -> DenyButton; Enter activates Deny!
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.ssh_modal_focus, SshModalFocus::DenyButton);
    rt.key(KeyEvent { key: Key::Right, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.ssh_modal_focus, SshModalFocus::AcceptButton);
    rt.key(KeyEvent { key: Key::Left, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.ssh_modal_focus, SshModalFocus::DenyButton);
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(!rx2.recv().unwrap());
    assert_eq!(rt.state.active_tab().unwrap().ssh_sign_queue.len(), 1);

    // Wait out grace on req3, then Esc denies cleanly and closes modal + removes key icon
    advance_past_modal_grace(&mut rt);
    rt.key(KeyEvent { key: Key::Escape, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(!rx3.recv().unwrap());
    assert!(rt.find("ssh-sign-card").is_none());
    assert!(rt.find(&format!("tab-key-{tab1_id}")).is_none());
}

#[test]
fn search_input_preserves_standard_os_selection_and_editing_shortcuts() {
    let mut rt = make_headless_app();
    rt.key(KeyEvent { key: Key::Command('f'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.search.open);

    rt.key(KeyEvent { key: Key::Text("hello world".into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.search.edit.text, "hello world");

    // Shift+Left selects "world" (5 chars) and Backspace deletes only the selection
    for _ in 0..5 {
        rt.key(KeyEvent { key: Key::Left, mods: Mods::SHIFT });
    }
    rt.key(KeyEvent { key: Key::Backspace, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.search.edit.text, "hello ");

    // Ctrl+A selects all, typing replaces cleanly
    rt.key(KeyEvent { key: Key::Command('a'), mods: Mods::CTRL });
    rt.key(KeyEvent { key: Key::Text("fooltty".into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.search.edit.text, "fooltty");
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

#[test]
fn poll_background_normalizes_out_of_range_window_once_without_looping() {
    let mut state = AppState::new_headless_unlocked(80, 24);
    state.window_size = (1000.0, 640.0);
    state.scale = 1.0;
    state.observed_window.set((0.0, 0.0, 0.0));

    assert!(state.poll_background(0.0));
    assert_eq!(state.window_size, (320.0, 200.0));
    assert_eq!(state.scale, 1.0);
    assert!(
        !state.poll_background(0.0),
        "normalized out-of-range observed window must not re-trigger sync every poll"
    );
}

#[test]
fn search_refresh_is_debounced_across_content_changes() {
    let mut state = AppState::new_headless_unlocked(80, 24);
    state.search.open = true;
    state.search.edit = rune::TextEdit::new("needle");
    state.clock_secs = 0.0;
    state.refresh_search(false);
    assert_eq!(state.search.matches.len(), 0);

    state.tabs[0].engine.feed(b"needle\r\n");
    state.poll_background(0.02);
    assert_eq!(state.search.matches.len(), 0, "search refresh should be coalesced");

    state.poll_background(0.12);
    assert_eq!(state.search.matches.len(), 1);
}

#[test]
fn tab_shortcuts_use_ctrl_shift_and_ignore_cmd_t_and_cmd_w() {
    let mut rt = make_headless_app();
    assert_eq!(rt.state.tabs.len(), 1);

    // Cmd+T must NOT create a new tab (even if Meta/Cmd is pressed)
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CMD });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 1, "Cmd+T must not open a tab");

    // Ctrl+Shift+T creates a new tab
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 2);

    // Cmd+W must NOT close the tab
    rt.key(KeyEvent { key: Key::Command('w'), mods: Mods::CMD });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 2, "Cmd+W must not close a tab");

    // Ctrl+Shift+W closes the active tab
    rt.key(KeyEvent { key: Key::Command('w'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 1);
}

#[test]
fn sidebar_tooltip_tracks_scroll_offset_and_drag_autoscrolls() {
    let mut rt = make_headless_app();
    // Spawn enough tabs to overflow a 640px tall window (~24 tabs * 36px > 604px viewport)
    for i in 1..25 {
        rt.update(|s, _| {
            let id = s.spawn_tab_below_active(None).unwrap();
            let tab = s.tabs.iter_mut().find(|t| t.id == id).unwrap();
            tab.engine.feed(format!("\x1b]0;long-tab-name-{i:02}\x07").as_bytes());
        });
    }
    rt.frame(1.0 / 60.0);
    assert!(rt.state.sidebar_scroll_max > 100.0, "expected overflowing sidebar");

    // Scroll sidebar down 200px, then hover tab index 12 via real pointer_move -> tooltip Y tracks scroll!
    let target_tab_id = rt.state.tabs[12].id;
    rt.update(|_s, tx| {
        tx.scroll_to_y("sidebar-scroll", 200.0);
    });
    rt.frame(1.0 / 60.0);
    rt.frame(1.0 / 60.0);
    assert!(rt.state.sidebar_scroll_y > 150.0);

    let row_pos = rt.find(&format!("tab-row-{target_tab_id}")).expect("hovered tab row");
    rt.pointer_move(row_pos.0, row_pos.1);
    rt.frame(1.0 / 60.0);
    let tip_pos = rt.find("tab-hover-tooltip").unwrap_or_else(|| {
        panic!(
            "hover tooltip missing: hovered={:?} scroll_y={} row_pos={:?} window={:?}",
            rt.state.hovered_tab_id, rt.state.sidebar_scroll_y, row_pos, rt.state.window_size
        )
    });
    assert!(
        (tip_pos.1 - row_pos.1).abs() < 24.0,
        "tooltip y={} should align with scrolled tab row y={} (scroll_y={})",
        tip_pos.1,
        row_pos.1,
        rt.state.sidebar_scroll_y
    );

    // Drag a visible tab toward the bottom edge of the overflowing sidebar -> auto-scrolls down!
    rt.update(|s, tx| {
        s.hovered_tab_id = None;
        tx.scroll_to_y("sidebar-scroll", 0.0);
    });
    rt.frame(1.0 / 60.0);
    rt.frame(1.0 / 60.0);
    let first_id = rt.state.tabs[0].id;
    let start_row = rt.find(&format!("tab-row-{first_id}")).expect("first tab row");
    let start_scroll = rt.state.sidebar_scroll_y;
    rt.pointer_down(start_row.0, start_row.1);
    rt.frame(1.0 / 60.0);
    // Drag down into the bottom auto-scroll edge zone (window height 640, edge 36 -> y = 625)
    rt.pointer_move(start_row.0, 625.0);
    rt.frame(1.0 / 60.0);
    rt.frame(1.0 / 60.0);
    assert!(
        rt.state.sidebar_scroll_y > start_scroll,
        "dragging near bottom edge must auto-scroll sidebar: before={start_scroll}, after={}",
        rt.state.sidebar_scroll_y
    );
    rt.pointer_up(start_row.0, 625.0);
    rt.frame(1.0 / 60.0);
}

#[test]
fn overlay_scrollbar_fades_out_smoothly_and_preserves_thumb_grab_offset() {
    use crate::state::{SCROLLBAR_FADE_SECS, SCROLLBAR_IDLE_SECS};

    let mut rt = make_headless_app();
    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        for i in 0..200 {
            tab.engine.feed(format!("scroll-line-{i:03}\r\n").as_bytes());
        }
    });
    rt.frame(1.0 / 60.0);

    // PageUp activates split scrollback and arms full-opacity overlay scrollbar
    rt.key(KeyEvent { key: Key::PageUp, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!((rt.state.scrollbar_opacity() - 1.0).abs() < 1e-4);
    assert!(rt.find("overlay-scrollbar-thumb").is_some());

    // Pressing inside the thumb (offset from thumb center) must NOT jump display_offset!
    let thumb_center = rt.find("overlay-scrollbar-thumb").expect("scrollbar thumb");
    let offset_before = rt.state.active_tab().unwrap().engine.display_offset();
    // Grab near the upper part of the thumb (8px above center)
    rt.pointer_down(thumb_center.0, thumb_center.1 - 8.0);
    rt.frame(1.0 / 60.0);
    let offset_on_down = rt.state.active_tab().unwrap().engine.display_offset();
    assert_eq!(
        offset_on_down, offset_before,
        "pressing inside scrollbar thumb must preserve grab offset without jumping"
    );
    // Dragging up by 30px moves further into scrollback history
    rt.pointer_move(thumb_center.0, thumb_center.1 - 38.0);
    rt.frame(1.0 / 60.0);
    let offset_after_drag = rt.state.active_tab().unwrap().engine.display_offset();
    assert!(
        offset_after_drag > offset_before,
        "dragging thumb up must increase scrollback offset: {offset_before} -> {offset_after_drag}"
    );
    rt.pointer_up(thumb_center.0, thumb_center.1 - 38.0);
    rt.pointer_leave();
    rt.frame(1.0 / 60.0);

    // Clicking on the track well above the thumb jumps directly to higher history
    rt.pointer_down(thumb_center.0, 20.0);
    rt.frame(1.0 / 60.0);
    let offset_after_track = rt.state.active_tab().unwrap().engine.display_offset();
    assert!(
        offset_after_track > offset_after_drag,
        "track click near top must jump near top of history"
    );
    rt.pointer_up(thumb_center.0, 20.0);
    rt.pointer_leave();
    rt.frame(1.0 / 60.0);

    // Smooth fade-out after SCROLLBAR_IDLE_SECS: midpoint has 0 < opacity < 1, end hides completely
    let mid_fade_t = rt.state.scrollbar_visible_until + SCROLLBAR_FADE_SECS * 0.5;
    rt.update(|s, _| {
        s.poll_background(mid_fade_t);
    });
    rt.frame(1.0 / 60.0);
    let mid_op = rt.state.scrollbar_opacity();
    assert!(
        mid_op > 0.05 && mid_op < 0.95,
        "expected intermediate fade opacity, got {mid_op}"
    );
    assert!(rt.find("overlay-scrollbar-thumb").is_some());

    let done_t = rt.state.scrollbar_visible_until + SCROLLBAR_FADE_SECS + 0.05;
    rt.update(|s, _| {
        assert!(s.poll_background(done_t));
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.scrollbar_opacity(), 0.0);
    assert!(rt.find("overlay-scrollbar-thumb").is_none());
    let _ = SCROLLBAR_IDLE_SECS;
}

#[test]
fn askpass_fifo_queue_displays_count_and_advances_with_fresh_grace_period() {
    use term_core::askpass::PendingAskpass;

    let mut rt = make_headless_app();
    let tab1_id = rt.state.tabs[0].id;
    let caller = CallerAttribution {
        pid: 9001,
        exe_path: "/usr/bin/ssh".into(),
        cmdline: "ssh git@example.com".into(),
        is_setuid_fallback: false,
    };
    let (r1, rx1, _d1) = PendingAskpass::new_for_test(
        10,
        tab1_id,
        "Enter passphrase for key '/home/u/.ssh/id_ed25519':".into(),
        caller.clone(),
    );
    let (r2, rx2, _d2) = PendingAskpass::new_for_test(
        11,
        tab1_id,
        "Are you sure you want to continue connecting (yes/no)?".into(),
        caller,
    );

    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        tab.askpass_queue.push(r1);
        tab.askpass_queue.push(r2);
        tab.reset_secure_input_for_current_prompt();
        s.sync_modal_transition();
    });
    rt.frame(1.0 / 60.0);

    // Wait out initial 0.5s grace -> queue badge "1 of 2 queued" appears, secret prompt is masked
    advance_past_modal_grace(&mut rt);
    assert!(rt.find("askpass-queue-badge").is_some());
    assert!(!rt.state.active_tab().unwrap().secure_show_plain);
    assert!(
        rt.find("secure-interrupt").is_some(),
        "Interrupt (^C) button must be available on askpass prompts"
    );

    // Type secret for request 1 and submit via Enter
    rt.key(KeyEvent { key: Key::Text("pass1".into()), mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rx1.recv().unwrap().as_deref(), Some("pass1"));
    assert_eq!(rt.state.active_tab().unwrap().askpass_queue.len(), 1);

    // Advancing to request 2 switches to non-secret plaintext mode AND arms a FRESH 0.5s grace period!
    assert!(rt.state.active_tab().unwrap().secure_show_plain);
    assert!(rt.state.is_modal_in_grace());
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.active_tab().unwrap().askpass_queue.len(),
        1,
        "fresh grace period must block accidental double-Enter on queued askpass"
    );

    advance_past_modal_grace(&mut rt);
    rt.key(KeyEvent { key: Key::Text("yes".into()), mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rx2.recv().unwrap().as_deref(), Some("yes"));
    assert!(rt.find("secure-input-card").is_none());

    // Interrupt (^C) on askpass cancels all queued prompts in one action.
    let c2 = CallerAttribution {
        pid: 9002,
        exe_path: "/usr/bin/ssh".into(),
        cmdline: "ssh user@host".into(),
        is_setuid_fallback: false,
    };
    let (r3, rx3, _d3) = PendingAskpass::new_for_test(12, tab1_id, "user@host's password:".into(), c2.clone());
    let (r4, rx4, _d4) = PendingAskpass::new_for_test(13, tab1_id, "user@host's password:".into(), c2);
    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        tab.askpass_queue.push(r3);
        tab.askpass_queue.push(r4);
        tab.reset_secure_input_for_current_prompt();
        s.sync_modal_transition();
    });
    rt.frame(1.0 / 60.0);
    advance_past_modal_grace(&mut rt);
    // Tab: Input -> ToggleVisibility -> InterruptButton
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rx3.recv().unwrap(), None);
    assert_eq!(rx4.recv().unwrap(), None);
    assert!(rt.state.active_tab().unwrap().askpass_queue.is_empty());
    assert!(rt.find("secure-input-card").is_none());
}

#[test]
fn pty_drain_pending_set_when_output_exceeds_frame_budget() {
    use crate::state::PtyMsg;
    use std::sync::mpsc;

    let mut state = AppState::new_headless_unlocked(80, 24);
    let (tx, rx) = mpsc::channel();
    state.tabs[0].pty_rx = Some(rx);
    // Exceed the 2 MiB per-frame byte budget with 3 MiB of queued PTY output.
    let pad = "x".repeat(64 * 1024);
    for i in 0..48 {
        tx.send(PtyMsg::Output(format!("chunk-{i:03} {pad}\r\n").into_bytes()))
            .unwrap();
    }

    assert!(state.poll_background(1.0));
    assert!(
        state.pty_drain_pending,
        "hitting 2 MiB / 8 ms per-frame budget must request follow-up wake"
    );

    let mut t = 1.001;
    let mut drained = false;
    for _ in 0..50 {
        let _ = state.poll_background(t);
        t += 0.001;
        if !state.pty_drain_pending {
            drained = true;
            break;
        }
    }
    assert!(
        drained,
        "once all queued chunks are drained, pty_drain_pending must clear"
    );
    let rows = state.tabs[0].engine.snapshot_rows(0, 24);
    let text: String = rows
        .iter()
        .map(|r| r.cells.iter().map(|c| c.ch).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        text.contains("chunk-047") || state.tabs[0].engine.history_size() > 0,
        "final output must reach terminal engine after follow-up drain"
    );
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

#[test]
fn block_cursor_is_empty_xor_border_preserving_underlying_character() {
    use rune::render::cpu_boot::{CpuPainter, Scene, Target};

    let (ww, wh) = (700.0_f32, 240.0_f32);
    let bg = [12_u8, 34, 56];
    let expected_border = [bg[0] ^ 255, bg[1] ^ 255, bg[2] ^ 255];

    for scale in [1.0_f32, 2.0_f32] {
        let mut spec = AppSpec::new(
            "cursor-px",
            (ww, wh),
            || AppState::new_headless_unlocked(80, 24),
            root_view,
        );
        spec.fonts = BUNDLED_FONTS;
        spec.families = (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY);
        let mut rt = App::new(spec)
            .on_key_capture(on_key_capture)
            .headless_runtime((ww, wh), Env::new(true, scale));
        rt.update(|s, _| {
            s.window_size = (ww, wh);
            s.scale = scale;
            s.sync_pty_dimensions();
            s.active_tab_mut().unwrap().engine.feed(
                b"\x1b[2J\x1b[H\x1b[48;2;12;34;56m\x1b[38;2;250;250;250mM\x1b[0m\x1b[1;1H",
            );
        });
        rt.frame(0.0);

        let px_w = (ww * scale).round() as u32;
        let px_h = (wh * scale).round() as u32;
        let render = |r: &Runtime<AppState>| {
            let mut buf = vec![0u8; (px_w * px_h * 4) as usize];
            let scene = Scene::new(&r.instances, &r.text.atlas, &r.images, (px_w, px_h), [0.0; 4]);
            CpuPainter::new(1).paint(&scene, &mut Target::new(&mut buf, px_w, px_h)).unwrap();
            buf
        };
        let pixel = |buf: &[u8], x: u32, y: u32| -> [u8; 3] {
            let o = ((y * px_w + x) * 4) as usize;
            [buf[o + 2], buf[o + 1], buf[o]]
        };

        // Capture the same frame with the cursor hidden to isolate cursor contributions.
        rt.update(|s, _| {
            s.active_tab_mut().unwrap().engine.feed(b"\x1b[?25l");
        });
        rt.frame(1.0 / 60.0);
        let base = render(&rt);

        rt.update(|s, _| {
            s.active_tab_mut().unwrap().engine.feed(b"\x1b[?25h\x1b[1;1H");
        });
        rt.frame(1.0 / 60.0);
        let with_cursor = render(&rt);

        let grid = rt
            .elements()
            .into_iter()
            .find(|e| e.key.as_deref() == Some("live-grid"))
            .expect("live-grid element");
        let ox = (grid.rect[0] * scale).round() as u32;
        let oy = (grid.rect[1] * scale).round() as u32;
        let m = crate::fonts::CellMetrics::measure(scale);
        let cw = (m.cell_w * scale).round() as u32;
        let ch = (m.cell_h * scale).round() as u32;

        // Border pixels are the bitwise NOT of the underlying background (XOR with white).
        // Verify all four sides are drawn and every border pixel over bare background XORs.
        let mut saw_top = false;
        let mut saw_bottom = false;
        for x in (ox + 1)..(ox + cw - 1) {
            for (y, seen) in [(oy, &mut saw_top), (oy + ch - 1, &mut saw_bottom)] {
                if pixel(&base, x, y) == bg {
                    assert_eq!(
                        pixel(&with_cursor, x, y),
                        expected_border,
                        "horizontal cursor border at ({x},{y}) scale={scale}"
                    );
                    *seen = true;
                }
            }
        }
        assert!(saw_top && saw_bottom, "horizontal cursor border missing at scale={scale}");

        let mut saw_left = false;
        let mut saw_right = false;
        for y in (oy + 1)..(oy + ch - 1) {
            for (x, seen) in [(ox, &mut saw_left), (ox + cw - 1, &mut saw_right)] {
                if pixel(&base, x, y) == bg {
                    assert_eq!(
                        pixel(&with_cursor, x, y),
                        expected_border,
                        "vertical cursor border at ({x},{y}) scale={scale}"
                    );
                    *seen = true;
                }
            }
        }
        assert!(saw_left && saw_right, "vertical cursor border missing at scale={scale}");

        // Interior stays empty: every non-border pixel, including the glyph, is untouched.
        let mut glyph_pixels = 0usize;
        for y in (oy + 2)..(oy + ch - 2) {
            for x in (ox + 2)..(ox + cw - 2) {
                let before = pixel(&base, x, y);
                let after = pixel(&with_cursor, x, y);
                assert_eq!(
                    before, after,
                    "cursor must not fill interior pixel ({x},{y}) at scale={scale}"
                );
                if before != bg {
                    glyph_pixels += 1;
                }
            }
        }
        assert!(
            glyph_pixels > 0,
            "expected visible glyph pixels inside cursor cell at scale={scale}"
        );
    }
}

#[test]
fn startup_password_prompt_blocks_input_and_derives_in_memory_key() {
    let (ww, wh) = (1000.0_f32, 640.0_f32);
    let mut spec = AppSpec::new(
        "fooltty-startup-test",
        (ww, wh),
        || {
            let mut state = AppState::new_headless_session(80, 24, "test-session");
            state.scrollback_state_home = Some(
                std::env::temp_dir()
                    .join(format!("fooltty-startup-test-home-{}", std::process::id())),
            );
            state.startup_unlock.as_mut().unwrap().requires_confirmation = true;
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
        .headless_runtime((ww, wh), Env::new(true, 1.0));
    rt.frame(0.0);

    assert!(rt.state.is_startup_locked());
    assert!(rt.state.master_key.is_none());
    assert!(rt.find("startup-password-card").is_some());

    // Global terminal/tab shortcuts must be blocked behind the startup prompt.
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 1, "startup prompt must block Ctrl+Shift+T");

    // Empty passwords are rejected without deriving a key.
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.is_startup_locked());
    assert!(rt.state.master_key.is_none());
    assert!(rt.find("startup-password-error").is_some());

    // Keyboard navigation cycles through modal controls; Toggle Visibility works.
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.startup_unlock.as_ref().unwrap().focus,
        crate::state::StartupModalFocus::ConfirmInput
    );
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.startup_unlock.as_ref().unwrap().focus,
        crate::state::StartupModalFocus::ToggleVisibility
    );
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.startup_unlock.as_ref().unwrap().show_plain);
    assert!(rt.find("startup-password-card").is_some());

    // Return focus to the password field and type the test-vector password.
    rt.key(KeyEvent { key: Key::Up, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    let password = "fooltty-master-key-test-vector";
    rt.key(KeyEvent { key: Key::Text(password.into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.startup_unlock.as_ref().unwrap().password.text,
        password
    );

    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.startup_unlock.as_ref().unwrap().focus,
        crate::state::StartupModalFocus::ConfirmInput
    );
    assert!(rt.find("startup-password-error").is_none());
    rt.key(KeyEvent { key: Key::Text(password.into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.startup_unlock.as_ref().unwrap().confirm_password.text,
        password
    );
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    // Unlock/restore runs off the UI thread, showing a throbber until the worker finishes.
    assert!(rt.state.is_startup_locked());
    assert!(rt.state.master_key.is_none());
    assert!(
        rt.state
            .startup_unlock
            .as_ref()
            .unwrap()
            .restore_stage
            .is_some()
    );
    assert!(rt.find("startup-restore-throbber").is_some());
    assert!(rt.find("startup-restore-status").is_some());
    assert!(rt.find("startup-password-input").is_none());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while rt
        .state
        .startup_unlock
        .as_ref()
        .is_some_and(|u| u.restore_stage.is_some())
    {
        rt.update(|s, _| {
            s.poll_background(0.0);
        });
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for background session restore"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.is_startup_locked());
    assert!(rt.state.startup_unlock.is_none());
    assert!(rt.find("startup-password-card").is_none());
    assert!(rt.find("startup-restore-throbber").is_none());
    let key = rt.state.master_key.as_ref().expect("derived in-memory master key");
    let mut hex = String::with_capacity(64);
    for b in key.as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    assert_eq!(
        hex, "df9c5c6d211203810eceb7bc3f0f22d3bf84a7364fb07879d06087ae385b0c58",
        "startup password must deterministically derive the v1 key"
    );
    let _ = std::fs::remove_dir_all(
        std::env::temp_dir().join(format!("fooltty-startup-test-home-{}", std::process::id())),
    );
}

#[test]
fn session_cli_arg_parses_space_and_equals_forms() {
    assert_eq!(
        crate::parse_session_arg(&["fooltty".into()]).unwrap(),
        None
    );
    assert_eq!(
        crate::parse_session_arg(&["fooltty".into(), "--session".into(), "work".into()]).unwrap(),
        Some("work".into())
    );
    assert_eq!(
        crate::parse_session_arg(&["fooltty".into(), "--session=dev".into()]).unwrap(),
        Some("dev".into())
    );
    assert!(crate::parse_session_arg(&["fooltty".into(), "--session".into()]).is_err());
    assert!(crate::parse_session_arg(&["fooltty".into(), "--session=".into()]).is_err());
}

#[test]
fn no_named_session_skips_password_prompt_and_shows_default_app_name() {
    let rt = make_headless_app();
    assert!(!rt.state.is_startup_locked());
    assert!(rt.state.startup_unlock.is_none());
    assert!(rt.state.master_key.is_none());
    assert!(rt.find("startup-password-card").is_none());
    assert_eq!(rt.state.window_app_name(), "fooltty");
    assert_eq!(rt.state.window_title("bash"), "bash — fooltty");

    let mut state = AppState::new_headless(80, 24);
    assert!(!state.is_startup_locked());
    assert!(state.master_key.is_none());
    state.set_session_name(Some("   ".into()));
    assert!(!state.is_startup_locked());
}

#[test]
fn named_session_shows_session_name_and_prompts_for_password() {
    let (ww, wh) = (1000.0_f32, 640.0_f32);
    let mut spec = AppSpec::new(
        "fooltty-session-test",
        (ww, wh),
        || {
            let mut state = AppState::new_headless_session(80, 24, "work");
            state.window_size = (1000.0, 640.0);
            state.observed_window.set((1000.0, 640.0, 1.0));
            state
        },
        root_view,
    );
    spec.fonts = BUNDLED_FONTS;
    spec.families = (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY);
    let mut rt = App::new(spec)
        .modifier_keys()
        .on_key_capture(on_key_capture)
        .headless_runtime((ww, wh), Env::new(true, 1.0));
    rt.frame(0.0);

    assert!(rt.state.is_startup_locked());
    assert!(rt.state.master_key.is_none());
    assert!(rt.find("startup-password-card").is_some());
    assert_eq!(rt.state.window_app_name(), "work");
    assert_eq!(rt.state.window_title("bash"), "bash — work");
    assert!(
        rt.tree
            .nodes
            .iter()
            .any(|n| n.text().is_some_and(|t| t.content == "work")),
        "sidebar header should display the session name"
    );
}

#[test]
fn window_app_id_combines_fooltty_and_optional_session() {
    assert_eq!(crate::app_id_for_session(None), "fooltty");
    assert_eq!(crate::app_id_for_session(Some("   ")), "fooltty");
    assert_eq!(crate::app_id_for_session(Some("work")), "fooltty.work");
}

#[test]
fn named_session_persists_encrypted_zstd_scrollback_per_tab_and_unnamed_does_not() {
    use term_core::scrollback_store::{derive_tab_key, load_chunk_plaintext};

    let base = std::env::temp_dir().join(format!(
        "fooltty-session-history-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);

    let mut state = AppState::new_headless_session(80, 24, "work-1");
    state.scrollback_state_home = Some(base.clone());
    state.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("hunter2");
    state.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("hunter2");
    state.submit_startup_password();
    wait_for_session_restore(&mut state);
    assert!(!state.is_startup_locked());

    let tab1 = state.tabs[0].id;
    let path1 = state.tab_history_path(tab1).expect("named session tab path");
    assert_eq!(
        path1,
        base.join("fooltty")
            .join("sessions")
            .join("work-1")
            .join(tab1.to_string())
            .join("1.fthy")
    );
    assert!(!path1.exists(), "no empty chunk is created before new scrollback arrives");

    let make_history = |marker: &str| {
        let mut input = String::new();
        for i in 0..80 {
            if i == 10 {
                input.push_str(marker);
            } else {
                input.push_str(&format!("padding line {i}"));
            }
            input.push_str("\r\n");
        }
        input
    };
    let history1 = make_history("persisted line one");
    state.feed_tab_output(tab1, history1.as_bytes());
    state.persist_scrollback_now();

    let tab2 = state.spawn_tab_below_active(None).expect("spawn second tab");
    assert_ne!(tab2, tab1);
    assert!(tab2 > tab1);
    let history2 = make_history("second tab history");
    state.feed_tab_output(tab2, history2.as_bytes());
    state.persist_scrollback_now();
    let path2 = state.tab_history_path(tab2).expect("second tab path");
    assert!(path2.exists());
    assert_ne!(path1, path2);

    let master = state.master_key.as_ref().expect("master key");
    let key1 = derive_tab_key(master, "work-1", tab1);
    let key2 = derive_tab_key(master, "work-1", tab2);
    assert_ne!(*key1, *key2);

    let raw1 = std::fs::read(&path1).unwrap();
    assert_eq!(raw1[0], term_core::scrollback_store::SCROLLBACK_FILE_VERSION);
    assert!(!raw1.windows(10).any(|w| w == b"persisted "));
    let plaintext1 = load_chunk_plaintext(&path1, master, "work-1", tab1, 1)
        .expect("decrypt tab 1 history");
    assert!(String::from_utf8_lossy(&plaintext1).contains("persisted line one"));
    let wrong_master = term_core::master_key::MasterKey::from_bytes([0x55; 32]);
    assert!(
        load_chunk_plaintext(&path1, &wrong_master, "work-1", tab1, 1).is_err(),
        "a different password/key must not decrypt this tab's history"
    );

    let plaintext2 = load_chunk_plaintext(&path2, master, "work-1", tab2, 1)
        .expect("decrypt tab 2 history");
    assert!(
        String::from_utf8_lossy(&plaintext2).contains("second tab history"),
        "plaintext2={:?}",
        String::from_utf8_lossy(&plaintext2)
    );

    // Unnamed sessions must not touch disk at all.
    let unnamed_base = base.join("unnamed");
    let mut unnamed = AppState::new_headless(80, 24);
    unnamed.scrollback_state_home = Some(unnamed_base.clone());
    unnamed.feed_tab_output(unnamed.tabs[0].id, history1.as_bytes());
    unnamed.persist_scrollback_now();
    assert!(!unnamed_base.exists());
    assert!(
        unnamed.scrollback_writer.is_none(),
        "unnamed sessions must not start the persistence writer"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn named_session_restore_loads_history_and_logs_only_new_rows_to_new_chunk() {
    use term_core::scrollback_store::{
        derive_tab_key, load_chunk_plaintext, max_chunk_id_in, tab_history_chunk_path_in,
    };

    let base = std::env::temp_dir().join(format!(
        "fooltty-session-restore-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let session = "restore-work";

    let mut state = AppState::new_headless_named_empty(80, 24, session);
    state.scrollback_state_home = Some(base.clone());
    state.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("restore-pw");
    state.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("restore-pw");
    state.submit_startup_password();
    wait_for_session_restore(&mut state);
    assert_eq!(state.tabs.len(), 1);
    let tab_id = state.tabs[0].id;

    let mut old_input = String::new();
    for i in 0..60 {
        if i == 10 {
            old_input.push_str("OLD SCROLLBACK MARKER");
        } else {
            old_input.push_str(&format!("old padding {i}"));
        }
        old_input.push_str("\r\n");
    }
    state.feed_tab_output(tab_id, old_input.as_bytes());
    state.persist_scrollback_now();

    let old_max = max_chunk_id_in(&base, session, tab_id);
    assert!(old_max >= 1);
    let old_key = *derive_tab_key(state.master_key.as_ref().unwrap(), session, tab_id);
    let old_master = state.master_key.as_ref().unwrap().clone();
    let old_chunk_path = tab_history_chunk_path_in(&base, session, tab_id, old_max);
    assert!(old_chunk_path.exists());
    drop(state);
    let old_chunk_path = term_core::scrollback_store::list_chunks_in(&base, session, tab_id)
        .into_iter()
        .find(|(id, _)| *id == old_max)
        .map(|(_, path)| path)
        .expect("finalized old chunk exists after writer shutdown");
    assert_ne!(old_chunk_path, tab_history_chunk_path_in(&base, session, tab_id, old_max));

    // Wrong password must fail to unlock rather than silently restoring an empty tab.
    let mut wrong = AppState::new_headless_named_empty(80, 24, session);
    wrong.scrollback_state_home = Some(base.clone());
    wrong.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("wrong-pw");
    wrong.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("wrong-pw");
    wrong.submit_startup_password();
    wait_for_session_restore(&mut wrong);
    assert!(wrong.is_startup_locked());
    assert!(wrong.master_key.is_none());
    assert!(wrong.startup_unlock.as_ref().unwrap().error.is_some());

    // New process/startup in the same named session restores history after unlocking.
    let mut restored = AppState::new_headless_named_empty(80, 24, session);
    restored.scrollback_state_home = Some(base.clone());
    restored.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("restore-pw");
    restored.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("restore-pw");
    restored.submit_startup_password();
    wait_for_session_restore(&mut restored);
    assert_eq!(restored.tabs.len(), 1);
    assert_eq!(restored.tabs[0].id, tab_id);

    let hist = restored.tabs[0].engine.history_size();
    let restored_rows = restored.tabs[0]
        .engine
        .snapshot_rows(-(hist as i32), hist);
    let restored_text: String = restored_rows
        .iter()
        .map(|r| {
            r.cells
                .iter()
                .map(|c| c.ch)
                .collect::<String>()
                .trim_end()
                .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        restored_text.contains("OLD SCROLLBACK MARKER"),
        "existing history should be restored: {restored_text:?} old_plain={:?} chunks={:?}",
        String::from_utf8_lossy(
            &load_chunk_plaintext(&old_chunk_path, &old_master, session, tab_id, old_max).unwrap()
        ),
        term_core::scrollback_store::list_chunks_in(&base, session, tab_id)
    );
    let visible_rows = restored.tabs[0]
        .engine
        .snapshot_rows(0, usize::from(restored.tabs[0].engine.rows()));
    let visible_text: String = visible_rows
        .iter()
        .map(|r| {
            r.cells
                .iter()
                .map(|c| c.ch)
                .collect::<String>()
                .trim_end()
                .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        visible_text.contains("old padding 59"),
        "restored content must remain visible on the first page: {visible_text:?}"
    );
    assert_eq!(restored.tabs[0].engine.display_offset(), 0);
    let (cx, cy, _, _) = restored.tabs[0].engine.cursor();
    assert_eq!(cx, 0);
    assert_eq!(cy, restored.tabs[0].engine.rows() - 1);

    let new_key = *derive_tab_key(restored.master_key.as_ref().unwrap(), session, tab_id);
    assert_eq!(&new_key, &old_key);
    assert_eq!(
        max_chunk_id_in(&base, session, tab_id),
        old_max,
        "no empty chunk should be created until new scrollback arrives"
    );

    // Feed new output; only new bytes should go to a fresh chunk file.
    let mut new_input = String::new();
    for i in 0..80 {
        if i == 10 {
            new_input.push_str("NEW SCROLLBACK MARKER");
        } else {
            new_input.push_str(&format!("new padding {i}"));
        }
        new_input.push_str("\r\n");
    }
    restored.feed_tab_output(tab_id, new_input.as_bytes());
    restored.persist_scrollback_now();
    let new_max = max_chunk_id_in(&base, session, tab_id);
    assert_eq!(new_max, old_max + 1, "new scrollback opens a fresh chunk file");
    let new_chunk_path = tab_history_chunk_path_in(&base, session, tab_id, new_max);
    let new_plain = load_chunk_plaintext(&new_chunk_path, restored.master_key.as_ref().unwrap(), session, tab_id, new_max).unwrap();
    let new_text = String::from_utf8_lossy(&new_plain);
    assert!(new_text.contains("NEW SCROLLBACK MARKER"));
    assert!(
        !new_text.contains("OLD SCROLLBACK MARKER"),
        "old restored scrollback must not be re-logged into the new chunk"
    );
    let old_plain = load_chunk_plaintext(&old_chunk_path, &old_master, session, tab_id, old_max).unwrap();
    let old_text = String::from_utf8_lossy(&old_plain);
    assert!(old_text.contains("OLD SCROLLBACK MARKER"));
    assert!(!old_text.contains("NEW SCROLLBACK MARKER"));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn closing_named_session_tab_removes_its_history_and_does_not_resurrect_it() {
    use term_core::scrollback_store::{
        list_session_tab_ids_in, tab_history_dir_in,
    };

    let base = std::env::temp_dir().join(format!(
        "fooltty-session-close-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let session = "close-work";

    let mut state = AppState::new_headless_named_empty(80, 24, session);
    state.scrollback_state_home = Some(base.clone());
    state.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("pw");
    state.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("pw");
    state.submit_startup_password();
    wait_for_session_restore(&mut state);
    assert_eq!(state.tabs.len(), 1);
    let tab_id = state.tabs[0].id;
    state.feed_tab_output(tab_id, b"closed tab history\r\n");
    state.persist_scrollback_now();
    let dir = tab_history_dir_in(&base, session, tab_id);
    assert!(dir.exists());

    state.close_tab(tab_id);
    state.persist_scrollback_now();
    assert!(!dir.exists(), "closing a tab removes its history directory");
    assert!(list_session_tab_ids_in(&base, session).is_empty());
    drop(state);

    let mut restored = AppState::new_headless_named_empty(80, 24, session);
    restored.scrollback_state_home = Some(base.clone());
    restored.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("pw");
    restored.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("pw");
    restored.submit_startup_password();
    wait_for_session_restore(&mut restored);
    assert_eq!(restored.tabs.len(), 1);
    assert!(
        restored.tabs[0].engine.history_size() == 0,
        "closed tab history must not be restored"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn restore_keeps_short_and_alt_screen_content_visible() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-session-restore-edge-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let session = "restore-edge";

    let mut state = AppState::new_headless_named_empty(80, 24, session);
    state.scrollback_state_home = Some(base.clone());
    state.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("edge-pw");
    state.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("edge-pw");
    state.submit_startup_password();
    wait_for_session_restore(&mut state);
    let tab1 = state.tabs[0].id;
    state.feed_tab_output(tab1, b"ONLY VISIBLE LINE\r\n");
    let tab2 = state.spawn_tab_below_active(None).expect("second tab");
    state.feed_tab_output(tab2, b"\x1b[?1049hALT FRAME MARKER");
    state.persist_scrollback_now();
    drop(state);

    let mut restored = AppState::new_headless_named_empty(80, 24, session);
    restored.scrollback_state_home = Some(base.clone());
    restored.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("edge-pw");
    restored.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("edge-pw");
    restored.submit_startup_password();
    wait_for_session_restore(&mut restored);
    assert_eq!(restored.tabs.len(), 2);

    let visible_text = |engine: &term_core::terminal::TerminalEngine| -> String {
        engine
            .snapshot_rows(0, usize::from(engine.rows()))
            .iter()
            .map(|r| {
                r.cells
                    .iter()
                    .map(|c| c.ch)
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let rtab1 = restored.tabs.iter().find(|t| t.id == tab1).expect("tab1 restored");
    let rtab2 = restored.tabs.iter().find(|t| t.id == tab2).expect("tab2 restored");
    assert!(
        visible_text(&rtab1.engine).contains("ONLY VISIBLE LINE"),
        "single-line restored content must stay visible: {:?}",
        visible_text(&rtab1.engine)
    );
    assert!(
        visible_text(&rtab2.engine).contains("ALT FRAME MARKER"),
        "alternate-screen restored content must stay visible: {:?}",
        visible_text(&rtab2.engine)
    );
    for tab in [rtab1, rtab2] {
        assert_eq!(tab.engine.display_offset(), 0);
        let (cx, cy, _, _) = tab.engine.cursor();
        assert_eq!(cx, 0);
        assert_eq!(cy, tab.engine.rows() - 1);
        let last = tab
            .engine
            .snapshot_rows(i32::from(tab.engine.rows() - 1), 1);
        assert!(
            last[0].cells.iter().all(|c| c.ch == ' '),
            "bottom prompt line should be blank"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn repeated_save_restore_does_not_expose_zsh_partial_line_marker() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-session-repeat-restore-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let session = "repeat-restore";

    let mut initial = AppState::new_headless_named_empty(80, 24, session);
    initial.scrollback_state_home = Some(base.clone());
    initial.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("pw");
    initial.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("pw");
    initial.submit_startup_password();
    wait_for_session_restore(&mut initial);
    let tab_id = initial.tabs[0].id;
    initial.feed_tab_output(tab_id, b"OLD PROMPT> ");
    initial.persist_scrollback_now();
    drop(initial);

    let mut previous_visible = String::new();
    for cycle in 0..3 {
        let mut restored = AppState::new_headless_named_empty(80, 24, session);
        restored.scrollback_state_home = Some(base.clone());
        restored.startup_unlock.as_mut().unwrap().password = rune::TextEdit::new("pw");
        restored.startup_unlock.as_mut().unwrap().confirm_password = rune::TextEdit::new("pw");
        restored.submit_startup_password();
        wait_for_session_restore(&mut restored);
        let tab = restored.tabs.iter().find(|t| t.id == tab_id).expect("tab restored");
        let hist = tab.engine.history_size();
        let all_rows = tab.engine.snapshot_rows(-(hist as i32), hist + usize::from(tab.engine.rows()));
        let all_text: String = all_rows
            .iter()
            .map(|r| {
                r.cells
                    .iter()
                    .map(|c| c.ch)
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !all_text.contains('%'),
            "cycle {cycle}: zsh PROMPT_SP marker leaked into restored terminal: {all_text:?}"
        );
        assert!(all_text.contains("PROMPT>"), "cycle {cycle}: prompt missing: {all_text:?}");
        // Simulate zsh's reverse-video partial-line marker before the next prompt.
        let prompt = format!("\x1b[7m%\x1b[0m\rCYCLE{cycle}> ");
        restored.feed_tab_output(tab_id, prompt.as_bytes());
        restored.persist_scrollback_now();
        let tab = restored.tabs.iter().find(|t| t.id == tab_id).unwrap();
        let rows = tab.engine.snapshot_rows(0, usize::from(tab.engine.rows()));
        let visible: String = rows
            .iter()
            .map(|r| {
                r.cells
                    .iter()
                    .map(|c| c.ch)
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!visible.contains('%'), "cycle {cycle}: marker visible after prompt overwrite: {visible:?}");
        assert!(visible.contains(&format!("CYCLE{cycle}>")));
        previous_visible = visible;
    }
    assert!(previous_visible.contains("CYCLE2>"));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn session_lock_blocks_second_instance_and_password_confirmation_mismatch_rejects() {
    let base = std::env::temp_dir().join(format!(
        "fooltty-session-lock-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let session = "locked-session";

    let mut first = AppState::new_headless_named_empty(80, 24, session);
    first.scrollback_state_home = Some(base.clone());
    {
        let u = first.startup_unlock.as_mut().unwrap();
        u.password = rune::TextEdit::new("one");
        u.confirm_password = rune::TextEdit::new("different");
    }
    first.submit_startup_password();
    wait_for_session_restore(&mut first);
    assert!(first.is_startup_locked());
    assert_eq!(
        first.startup_unlock.as_ref().unwrap().error,
        Some("Passwords do not match")
    );
    {
        let u = first.startup_unlock.as_mut().unwrap();
        u.password = rune::TextEdit::new("one");
        u.confirm_password = rune::TextEdit::new("one");
    }
    first.submit_startup_password();
    first.set_session_name(Some(session.to_string()));
    wait_for_session_restore(&mut first);
    assert!(!first.is_startup_locked());

    let mut second = AppState::new_headless_named_empty(80, 24, session);
    second.scrollback_state_home = Some(base.clone());
    {
        let u = second.startup_unlock.as_mut().unwrap();
        u.password = rune::TextEdit::new("one");
        u.confirm_password = rune::TextEdit::new("one");
    }
    second.submit_startup_password();
    wait_for_session_restore(&mut second);
    assert!(second.is_startup_locked());
    assert_eq!(
        second.startup_unlock.as_ref().unwrap().error,
        Some("Session is already open in another window")
    );

    drop(first);
    {
        let u = second.startup_unlock.as_mut().unwrap();
        u.password = rune::TextEdit::new("one");
        u.confirm_password = rune::TextEdit::new("one");
    }
    second.submit_startup_password();
    wait_for_session_restore(&mut second);
    assert!(!second.is_startup_locked());

    drop(second);
    let _ = std::fs::remove_dir_all(&base);
}
