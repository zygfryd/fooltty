//! `fooltty` binary entrypoint: CLI dispatch (`--askpass`, Linux `--restore-fd=<N>`),
//! Rune window lifecycle, and Linux in-place `execve` live-restart loop.

mod fonts;
mod grid_render;
mod input;
mod signals;
mod state;
mod view;

#[cfg(test)]
mod ui_tests;

use std::sync::Mutex;

use rune::{App, AppSpec, Tx, Waker};
use term_core::askpass::run_askpass_helper;
use term_core::live_restart::{LiveRestartState, parse_restore_fd_arg};

use fonts::{BUNDLED_FONTS, TERMINAL_FONT_FAMILY};
use input::{on_ime, on_key_capture, on_modifier_key, sync_focus_for_active_tab};
use state::AppState;
use view::root_view;

static INITIAL_RESTORE: Mutex<Option<LiveRestartState>> = Mutex::new(None);
#[cfg(target_os = "linux")]
static PENDING_RESTART_PAYLOAD: Mutex<Option<LiveRestartState>> = Mutex::new(None);

fn setup(state: &mut AppState, waker: Waker) {
    signals::set_waker(waker.clone());
    let restored = INITIAL_RESTORE.lock().unwrap().take();
    state.setup_live(waker, restored);
}

fn poll(state: &mut AppState, now_secs: f64, tx: &mut Tx) -> bool {
    #[cfg(target_os = "linux")]
    if signals::take_sigusr1() {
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

    if changed {
        if let Some(tab) = state.active_tab() {
            tx.set_title(format!("{} — fooltty", tab.display_title()));
        }
        sync_focus_for_active_tab(state, tx);
    }

    changed
}

pub(crate) fn on_focus(state: &mut AppState, focused: bool, tx: &mut Tx) {
    state.window_focused = focused;
    if !focused {
        state.left_alt_held = false;
        state.right_alt_held = false;
    } else {
        if let Some(tab) = state.active_tab_mut() {
            tab.refresh_termios_state();
        }
        sync_focus_for_active_tab(state, tx);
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

    signals::install();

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
