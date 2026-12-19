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
}
