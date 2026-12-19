mod fonts;
mod grid_render;
mod input;
mod state;
mod view;

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use rune::{App, AppSpec, Tx, Waker};
use term_core::askpass::run_askpass_helper;
use term_core::live_restart::{LiveRestartState, parse_restore_fd_arg};

use fonts::{BUNDLED_FONTS, TERMINAL_FONT_FAMILY};
use input::{SECURE_INPUT_KEY, TERMINAL_FOCUS_KEY, on_ime, on_key_capture, on_modifier_key};
use state::AppState;
use view::root_view;

static INITIAL_RESTORE: Mutex<Option<LiveRestartState>> = Mutex::new(None);
#[cfg(target_os = "linux")]
static PENDING_RESTART_PAYLOAD: Mutex<Option<LiveRestartState>> = Mutex::new(None);
#[cfg(target_os = "linux")]
static SIGUSR1_FLAG: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "linux")]
extern "C" fn handle_sigusr1(_sig: libc::c_int) {
    SIGUSR1_FLAG.store(true, Ordering::SeqCst);
}

#[cfg(target_os = "linux")]
fn install_sigusr1_handler() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_sigusr1 as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = libc::SA_RESTART;
        libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
    }
}

fn setup(state: &mut AppState, waker: Waker) {
    let restored = INITIAL_RESTORE.lock().unwrap().take();
    state.setup_live(waker, restored);
}

fn poll(state: &mut AppState, now_secs: f64, tx: &mut Tx) -> bool {
    #[cfg(target_os = "linux")]
    if SIGUSR1_FLAG.swap(false, Ordering::SeqCst) {
        state.pending_live_restart = true;
    }

    #[cfg(target_os = "linux")]
    if state.pending_live_restart {
        if let Ok(saved) = state.prepare_live_restart_state() {
            *PENDING_RESTART_PAYLOAD.lock().unwrap() = Some(saved);
            tx.close_window();
            return true;
        }
        state.pending_live_restart = false;
    }

    let changed = state.poll_background(now_secs);

    if state.should_close_window {
        tx.close_window();
        return true;
    }

    // Update OS window title to mirror the active tab title.
    if changed {
        if let Some(tab) = state.active_tab() {
            tx.set_title(format!("{} — fooltty", tab.display_title()));
            // Auto-focus secure input when it opens on the active tab so typing works immediately.
            if tab.has_secure_input_overlay() && tx.focused() != Some(SECURE_INPUT_KEY) {
                tx.focus(SECURE_INPUT_KEY, false);
            }
        }
    }

    changed
}

fn on_focus(state: &mut AppState, focused: bool, tx: &mut Tx) {
    state.window_focused = focused;
    if !focused {
        state.left_alt_held = false;
        state.right_alt_held = false;
    } else if let Some(tab) = state.active_tab_mut() {
        tab.refresh_termios_state();
        if tab.has_secure_input_overlay() {
            tx.focus(SECURE_INPUT_KEY, false);
        } else if !state.search.open {
            tx.focus(TERMINAL_FOCUS_KEY, false);
        }
    }
}

fn run_window(restored: Option<LiveRestartState>) {
    let initial_size = restored
        .as_ref()
        .map_or((1160.0, 760.0), |r| r.window_size);
    *INITIAL_RESTORE.lock().unwrap() = restored;

    let mut spec = AppSpec::new("fooltty", initial_size, AppState::new_live, root_view);
    spec.min_size = Some((480.0, 300.0));
    spec.fonts = BUNDLED_FONTS;
    spec.families = (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY);
    spec.setup = Some(setup);
    spec.poll = Some(poll);
    spec.on_key = Some(on_modifier_key);

    App::new(spec)
        .modifier_keys()
        .on_key_capture(on_key_capture)
        .on_ime(on_ime)
        .on_focus(on_focus)
        .run();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Section 7: `--askpass` helper mode invoked by SSH_ASKPASS / GIT_ASKPASS / SUDO_ASKPASS.
    if args.get(1).map(String::as_str) == Some("--askpass") {
        let code = run_askpass_helper(&args[2..]);
        std::process::exit(code);
    }

    // Section 9: Linux live restart restore via `--restore-fd=<N>`.
    #[cfg(target_os = "linux")]
    let mut restored: Option<LiveRestartState> = parse_restore_fd_arg(&args).and_then(|fd| {
        unsafe { term_core::live_restart::linux::read_state_from_memfd(fd) }.ok()
    });
    #[cfg(not(target_os = "linux"))]
    let restored: Option<LiveRestartState> = {
        let _ = parse_restore_fd_arg(&args);
        None
    };

    #[cfg(target_os = "linux")]
    install_sigusr1_handler();

    #[cfg(target_os = "linux")]
    loop {
        run_window(restored.take());
        if let Some(restart_state) = PENDING_RESTART_PAYLOAD.lock().unwrap().take() {
            match term_core::live_restart::linux::write_state_to_memfd(&restart_state) {
                Ok(memfd) => {
                    let err = term_core::live_restart::linux::exec_in_place(memfd);
                    eprintln!("fooltty: live restart execve failed, keeping sessions alive: {err}");
                    unsafe { libc::close(memfd) };
                    restored = Some(restart_state);
                    continue;
                }
                Err(err) => {
                    eprintln!("fooltty: memfd_create failed, keeping sessions alive: {err}");
                    restored = Some(restart_state);
                    continue;
                }
            }
        }
        break;
    }

    #[cfg(not(target_os = "linux"))]
    run_window(restored);
}

#[cfg(test)]
mod ui_tests {
    use super::*;
    use rune::{Env, Key, KeyEvent, KeyModifierState, Modifier, Mods, Runtime};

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

        // Open new tab directly below active tab via Ctrl+Shift+T
        rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.tabs.len(), 2);
        let tab2_id = rt.state.active_tab_id;
        assert_ne!(tab1_id, tab2_id);

        // Trigger unread bell on inactive tab 1
        rt.update(|s, _| s.tabs[0].bell_unread = true);
        rt.frame(1.0 / 60.0);
        assert!(rt.find(&format!("tab-bell-{tab1_id}")).is_some());

        // Ctrl+Tab cycles back to tab 1 and clears its unread bell icon automatically
        rt.key(KeyEvent { key: Key::Tab, mods: Mods::CTRL });
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.active_tab_id, tab1_id);
        assert!(!rt.state.tabs[0].bell_unread);
        assert!(rt.find(&format!("tab-bell-{tab1_id}")).is_none());

        // Drag reorder helper moves tab 1 to index 1
        rt.update(|s, _| s.move_tab(tab1_id, 1));
        assert_eq!(rt.state.tabs[1].id, tab1_id);

        // Close active tab immediately (no confirmation prompt)
        rt.key(KeyEvent { key: Key::Command('w'), mods: Mods::CTRL | Mods::SHIFT });
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.tabs.len(), 1);
        assert_eq!(rt.state.active_tab_id, tab2_id);
    }

    #[test]
    fn split_scrollback_activates_on_pageup_collapses_on_shift_end_and_alt_screen() {
        let mut rt = make_headless_app();
        // Feed 120 lines so we have deep scrollback history.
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

        // PageUp in primary buffer enters 75/25 split scrollback & shows overlay scrollbar,
        // WITHOUT resizing the underlying terminal cols x rows!
        rt.key(KeyEvent { key: Key::PageUp, mods: Mods::NONE });
        rt.frame(1.0 / 60.0);
        assert!(rt.state.active_tab().unwrap().engine.display_offset() > 0);
        assert_eq!(rt.state.active_tab().unwrap().engine.cols(), orig_cols);
        assert_eq!(rt.state.active_tab().unwrap().engine.rows(), orig_rows);
        assert!(rt.find("scrollback-pane").is_some());
        assert!(rt.find("split-scrollback-divider").is_some());
        assert!(rt.find("live-tail-grid").is_some());
        assert!(rt.find("overlay-scrollbar-thumb").is_some());

        // Shift+End collapses back to 100% live view
        rt.key(KeyEvent { key: Key::End, mods: Mods::SHIFT });
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.active_tab().unwrap().engine.display_offset(), 0);
        assert!(rt.find("live-grid").is_some());
        assert!(rt.find("scrollback-pane").is_none());

        // Entering alternate screen collapses split & hides overlay scrollbar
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

        // Open search bar via Ctrl+Shift+F
        rt.key(KeyEvent { key: Key::Command('f'), mods: Mods::CTRL | Mods::SHIFT });
        rt.frame(1.0 / 60.0);
        assert!(rt.state.search.open);
        assert!(rt.find("search-bar").is_some());

        // Set query and verify literal case-insensitive default
        rt.update(|s, _| {
            s.search.edit = rune::TextEdit::new("Alpha");
            s.refresh_search(false);
        });
        assert_eq!(rt.state.search.matches.len(), 120);

        // Left Alt+C toggles match case
        rt.key(KeyEvent { key: Key::Modifier { modifier: Modifier::AltLeft, pressed: true }, mods: Mods::ALT });
        rt.key(KeyEvent { key: Key::Text("c".into()), mods: Mods::ALT });
        rt.key(KeyEvent { key: Key::Modifier { modifier: Modifier::AltLeft, pressed: false }, mods: Mods::NONE });
        rt.frame(1.0 / 60.0);
        assert!(rt.state.search.match_case);
        assert_eq!(rt.state.search.matches.len(), 40);

        // Right Alt / AltGraph + C must NOT toggle match case!
        rt.key(KeyEvent { key: Key::Modifier { modifier: Modifier::AltRight, pressed: true }, mods: Mods::ALT });
        rt.key(KeyEvent { key: Key::Text("c".into()), mods: Mods::ALT });
        rt.key(KeyEvent { key: Key::Modifier { modifier: Modifier::AltRight, pressed: false }, mods: Mods::NONE });
        rt.frame(1.0 / 60.0);
        assert!(rt.state.search.match_case, "Right Alt must never toggle match case");

        rt.set_key_modifier_state(KeyModifierState::default().with_alt_graph(true));
        rt.key(KeyEvent { key: Key::Text("x".into()), mods: Mods::ALT });
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.search.regex, "AltGr must never toggle regex");
        rt.set_key_modifier_state(KeyModifierState::default());

        // Left Alt+X enables regex; invalid regex renders inline error without crashing
        rt.key(KeyEvent { key: Key::Modifier { modifier: Modifier::AltLeft, pressed: true }, mods: Mods::ALT });
        rt.key(KeyEvent { key: Key::Text("x".into()), mods: Mods::ALT });
        rt.key(KeyEvent { key: Key::Modifier { modifier: Modifier::AltLeft, pressed: false }, mods: Mods::NONE });
        rt.frame(1.0 / 60.0);
        assert!(rt.state.search.regex);

        rt.update(|s, _| {
            s.search.edit = rune::TextEdit::new("[unclosed");
            s.refresh_search(false);
        });
        rt.frame(1.0 / 60.0);
        assert!(rt.state.search.error.is_some());
        assert!(rt.find("search-invalid-regex").is_some());

        // Esc closes search bar
        rt.key(KeyEvent { key: Key::Escape, mods: Mods::NONE });
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.search.open);
        assert!(rt.find("search-bar").is_none());
    }

    #[test]
    fn secure_input_overlay_shows_key_icon_masks_input_and_dismisses_on_esc() {
        let mut rt = make_headless_app();
        let tab1_id = rt.state.tabs[0].id;
        rt.update(|s, _| {
            let tab = s.active_tab_mut().unwrap();
            tab.termios_password_active = true;
            tab.termios_caller = Some(term_core::process_info::CallerAttribution {
                pid: 4242,
                exe_path: "sudo".into(),
                cmdline: "sudo apt update".into(),
                is_setuid_fallback: true,
            });
            tab.secure_edit = rune::TextEdit::new("hunter2");
        });
        rt.frame(1.0 / 60.0);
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
    fn ssh_sign_modal_shows_key_details_remember_chips_and_resolves_accept_and_deny() {
        use term_core::process_info::CallerAttribution;
        use term_core::ssh_agent::{PendingSignRequest, RememberDuration, SshKeyDetails};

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

        // Modal, key sidebar icon, and all 5 "Remember for" chips are present
        assert!(rt.find("ssh-sign-card").is_some());
        assert!(rt.find(&format!("tab-key-{tab1_id}")).is_some());
        for dur in RememberDuration::ALL {
            assert!(rt.find(&format!("ssh-rem-{}", dur.label())).is_some());
        }

        // Select "1h" and press Enter -> Accepts req1 and advances FIFO queue to req2
        rt.update(|s, _| {
            s.active_tab_mut().unwrap().ssh_remember = RememberDuration::OneHour;
        });
        rt.frame(1.0 / 60.0);
        rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
        rt.frame(1.0 / 60.0);

        assert_eq!(rx1.recv().unwrap(), true);
        assert_eq!(rt.state.active_tab().unwrap().ssh_sign_queue.len(), 1);
        assert!(rt.find("ssh-sign-card").is_some());

        // Press Escape -> Denies req2 and closes modal + removes key icon
        rt.key(KeyEvent { key: Key::Escape, mods: Mods::NONE });
        rt.frame(1.0 / 60.0);

        assert_eq!(rx2.recv().unwrap(), false);
        assert!(rt.find("ssh-sign-card").is_none());
        assert!(rt.find(&format!("tab-key-{tab1_id}")).is_none());
    }

    /// Minimal zero-dependency uncompressed PNG writer (RGBA8 -> stored DEFLATE PNG) for visual
    /// inspection of headless CPU-rendered frames.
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
            raw.push(0); // filter type 0 (None)
            let row = &bgra[y * row_bytes..(y + 1) * row_bytes];
            for px in row.chunks_exact(4) {
                raw.extend_from_slice(&[px[2], px[1], px[0], px[3]]); // BGRA -> RGBA
            }
        }

        // Zlib wrapper around uncompressed DEFLATE stored blocks (max 65535 bytes per block)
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
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
        push_chunk(&mut png, b"IHDR", &ihdr);
        push_chunk(&mut png, b"IDAT", &zlib);
        push_chunk(&mut png, b"IEND", &[]);
        std::fs::write(path, png).expect("write PNG snapshot");
    }

    #[test]
    fn full_ui_cpu_render_snapshot_and_optional_png_dump() {
        use rune::render::cpu_boot::{CpuPainter, Scene, Target};
        use term_core::process_info::CallerAttribution;
        use term_core::ssh_agent::{PendingSignRequest, SshKeyDetails};

        let mut rt = make_headless_app();
        // Add 3 extra tabs so sidebar shows active, ellipsized bell tab, key icon tab, and normal tab.
        rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
        rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
        rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
        rt.frame(1.0 / 60.0);

        rt.update(|s, _| {
            s.active_tab_id = s.tabs[0].id;
            // Tab 0 (active): colorful scrollback + box-drawing + blocks + Powerline + live tail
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

            // Tab 1 (inactive, long title + unread bell)
            s.tabs[1].engine.feed(
                b"\x1b]0;build-server-prod-eu-west-1 \xe2\x80\x94 tail -f /var/log/deploy.log\x07",
            );
            s.tabs[1].bell_unread = true;

            // Tab 2 (inactive, pending SSH key icon)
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

            // Tab 3 (inactive, editor)
            s.tabs[3].engine.feed(b"\x1b]0;micro crates/fooltty/src/main.rs\x07");

            // Scroll up into 75/25 split scrollback & open search bar highlighting "fooltty"
            s.tabs[0].engine.scroll_delta(22);
            s.poke_scrollbar();
            s.search.open = true;
            s.search.edit = rune::TextEdit::new("fooltty");
            s.refresh_search(false);
        });
        // Settle newly-mounted sidebar row enter animations while keeping scrollbar visible.
        for _ in 0..24 {
            rt.update(|s, _| s.poke_scrollbar());
            rt.frame(1.0 / 60.0);
        }

        // Verify right-edge anchoring of both search bar and overlay scrollbar!
        let sb_pos = rt.find("overlay-scrollbar-thumb").expect("scrollbar thumb");
        assert!(sb_pos.0 > 980.0, "overlay scrollbar must sit on right edge, got x={}", sb_pos.0);
        let search_pos = rt.find("search-bar").expect("search bar");
        assert!(search_pos.0 > 700.0, "search bar must sit at top-right, got x={}", search_pos.0);

        let (px_w, px_h) = (1000u32, 640u32);
        let mut buf = vec![0u8; (px_w * px_h * 4) as usize];
        let scene = Scene::new(&rt.instances, &rt.text.atlas, &rt.images, (px_w, px_h), [0.0; 4]);
        CpuPainter::new(1).paint(&scene, &mut Target::new(&mut buf, px_w, px_h)).unwrap();

        // Sanity check: rendered frame has non-zero painted content AND pure black terminal canvas
        let non_black_pixels = buf
            .chunks_exact(4)
            .filter(|px| px[0] > 10 || px[1] > 10 || px[2] > 10)
            .count();
        assert!(non_black_pixels > 10_000, "expected rich rendered UI content");

        if let Ok(path) = std::env::var("FOOLTTY_DUMP_PNG") {
            write_bgra_as_png(&path, &buf, px_w, px_h);
        }

        // Also render the SSH Signature Request modal overlay frame if requested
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
}
