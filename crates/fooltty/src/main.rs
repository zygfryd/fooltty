//! `fooltty` binary entrypoint: CLI dispatch (`--askpass`, `--session <name>`,
//! Linux `--restore-fd=<N>`), Linux `SIGUSR1` live-restart self-pipe, Rune window lifecycle,
//! and in-place `execve` loop.

mod fonts;
mod grid_render;
mod input;
mod state;
mod view;

#[cfg(test)]
mod ui_tests;

use std::sync::Mutex;

use rune::{AppSpec, Tx, Waker};
use term_core::askpass::run_askpass_helper;
use term_core::live_restart::{LiveRestartState, parse_restore_fd_arg};
#[cfg(target_os = "linux")]
use term_core::live_restart::parse_restore_lock_fd_arg;

use fonts::{BUNDLED_FONTS, TERMINAL_FONT_FAMILY};
use input::{on_ime, on_key_capture, on_modifier_key, sync_focus_for_active_tab};
use state::AppState;
use view::root_view;

static INITIAL_RESTORE: Mutex<Option<LiveRestartState>> = Mutex::new(None);
static INITIAL_SESSION: Mutex<Option<String>> = Mutex::new(None);
#[cfg(target_os = "linux")]
static PENDING_RESTART_PAYLOAD: Mutex<Option<LiveRestartState>> = Mutex::new(None);

#[cfg(target_os = "linux")]
mod sigusr1 {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::thread;

    use rune::Waker;

    static FLAG: AtomicBool = AtomicBool::new(false);
    static PIPE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);
    static WATCHER_STARTED: AtomicBool = AtomicBool::new(false);
    static CURRENT_WAKER: Mutex<Option<Waker>> = Mutex::new(None);

    extern "C" fn handler(_sig: libc::c_int) {
        FLAG.store(true, Ordering::SeqCst);
        let fd = PIPE_WRITE_FD.load(Ordering::Relaxed);
        if fd >= 0 {
            let b: u8 = 1;
            // SAFETY: `write(2)` on a non-blocking pipe FD is async-signal-safe (POSIX).
            unsafe {
                let _ = libc::write(fd, (&b as *const u8).cast(), 1);
            }
        }
    }

    pub fn install() {
        let mut fds = [-1i32; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } == 0 {
            let read_fd = fds[0];
            PIPE_WRITE_FD.store(fds[1], Ordering::SeqCst);
            if !WATCHER_STARTED.swap(true, Ordering::SeqCst) {
                let _ = thread::Builder::new()
                    .name("fooltty-sigusr1".into())
                    .spawn(move || {
                        let mut buf = [0u8; 32];
                        loop {
                            let mut pfd = libc::pollfd {
                                fd: read_fd,
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            if unsafe { libc::poll(&mut pfd, 1, -1) } <= 0 {
                                continue;
                            }
                            while unsafe { libc::read(read_fd, buf.as_mut_ptr().cast(), buf.len()) }
                                > 0
                            {}
                            if let Some(w) = CURRENT_WAKER.lock().unwrap().as_ref() {
                                w();
                            }
                        }
                    });
            }
        }

        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handler as *const () as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = libc::SA_RESTART;
            libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
        }
    }

    pub fn set_waker(waker: Waker) {
        *CURRENT_WAKER.lock().unwrap() = Some(waker);
    }

    pub fn take() -> bool {
        FLAG.swap(false, Ordering::SeqCst)
    }
}

fn setup(state: &mut AppState, waker: Waker) {
    #[cfg(target_os = "linux")]
    sigusr1::set_waker(waker.clone());
    let session = INITIAL_SESSION.lock().unwrap().take();
    state.set_session_name(session);
    let restored = INITIAL_RESTORE.lock().unwrap().take();
    state.setup_live(waker, restored);
}

fn poll(state: &mut AppState, now_secs: f64, tx: &mut Tx) -> bool {
    if state.is_startup_locked() {
        sync_focus_for_active_tab(state, tx);
    }

    #[cfg(target_os = "linux")]
    if sigusr1::take() {
        state.pending_live_restart = true;
    }

    #[cfg(target_os = "linux")]
    if state.pending_live_restart {
        *PENDING_RESTART_PAYLOAD.lock().unwrap() = Some(state.prepare_live_restart_state());
        tx.close_window();
        return true;
    }

    let changed = state.poll_background(now_secs);
    state.schedule_scrollbar_wake(tx);
    state.schedule_search_wake(tx);
    state.schedule_pty_write_stall_wake(tx);
    if state.pty_drain_pending {
        tx.wake_after_key(
            crate::state::PTY_DRAIN_WAKE_KEY,
            std::time::Duration::from_millis(1),
        );
    } else {
        tx.cancel_wake(crate::state::PTY_DRAIN_WAKE_KEY);
    }

    if state.should_close_window {
        tx.close_window();
        return true;
    }

    if changed {
        if let Some(tab) = state.active_tab() {
            let title = state.window_title(&tab.display_title());
            tx.set_title(title);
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

fn app_id_for_session(session: Option<&str>) -> String {
    match session.map(str::trim).filter(|s| !s.is_empty()) {
        Some(session) => format!("fooltty.{session}"),
        None => "fooltty".to_string(),
    }
}

fn run_window(restored: Option<LiveRestartState>, session: Option<String>) {
    let initial_size = restored
        .as_ref()
        .map_or((1160.0, 760.0), |r| r.window_size);
    let effective_session = session
        .clone()
        .or_else(|| restored.as_ref().and_then(|r| r.session_name.clone()));
    let app_id = app_id_for_session(effective_session.as_deref());
    let runtime_dir = match restored.as_ref() {
        Some(restored) => restored.runtime_dir.clone(),
        None => match term_core::askpass::window_runtime_dir() {
            Ok(dir) => dir,
            Err(err) => {
                eprintln!("fooltty: failed to create runtime directory: {err}");
                std::process::exit(1);
            }
        },
    };
    rune::set_app_id("fooltty");
    *INITIAL_RESTORE.lock().unwrap() = restored;
    *INITIAL_SESSION.lock().unwrap() = session;

    let mut spec = AppSpec::without_init("fooltty", initial_size, root_view);
    spec.min_size = Some((480.0, 300.0));
    spec.fonts = BUNDLED_FONTS;
    spec.families = (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY);
    spec.setup = Some(setup);
    spec.poll = Some(poll);
    spec.on_key = Some(on_modifier_key);

    spec.with_init(move || AppState::new_live(runtime_dir))
        .app_id(app_id)
        .modifier_keys()
        .on_key_capture(on_key_capture)
        .on_ime(on_ime)
        .on_focus(on_focus)
        .run();
}

fn parse_session_arg(args: &[String]) -> Result<Option<String>, String> {
    let mut session = None;
    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        let value = if arg == "--session" {
            let value = args
                .get(i + 1)
                .ok_or_else(|| "--session requires a session name".to_string())?;
            i += 2;
            value
        } else if let Some(value) = arg.strip_prefix("--session=") {
            i += 1;
            value
        } else {
            i += 1;
            continue;
        };
        let value = value.trim();
        if value.is_empty() || value.starts_with("--") {
            return Err("--session requires a non-empty session name".into());
        }
        session = Some(value.to_string());
    }
    Ok(session)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Section 7: `--askpass` helper mode invoked by SSH_ASKPASS / GIT_ASKPASS / SUDO_ASKPASS.
    if args.get(1).map(String::as_str) == Some("--askpass") {
        let code = run_askpass_helper(&args[2..]);
        std::process::exit(code);
    }

    let session_name = match parse_session_arg(&args) {
        Ok(session) => session,
        Err(err) => {
            eprintln!("fooltty: {err}");
            std::process::exit(2);
        }
    };

    // Section 9: Linux live restart restore via `--restore-fd=<N>`.
    #[cfg(target_os = "linux")]
    let mut restored: Option<LiveRestartState> = {
        let mut inherited_lock_fd = parse_restore_lock_fd_arg(&args);
        let mut restored = parse_restore_fd_arg(&args).and_then(|fd| {
            unsafe { term_core::live_restart::linux::read_state_from_memfd(fd) }.ok()
        });
        if let Some(state) = restored.as_mut() {
            state.session_lock_fd = inherited_lock_fd.take();
        } else if let Some(fd) = inherited_lock_fd {
            // Restore-state parsing failed; do not leave the inherited lock FD open/inheritable.
            unsafe { libc::close(fd) };
        }
        restored
    };
    #[cfg(not(target_os = "linux"))]
    let restored: Option<LiveRestartState> = {
        let _ = parse_restore_fd_arg(&args);
        None
    };

    // Rune defaults to fast exit (`_exit(0)`), which skips everything after `App::run()` and
    // skips destructors. Opt into orderly exit so Linux live restart can run `execve` after
    // `tx.close_window()` and normal window closes run `AppState::drop` cleanup.
    rune::orderly_exit();

    #[cfg(target_os = "linux")]
    sigusr1::install();

    #[cfg(target_os = "linux")]
    loop {
        run_window(restored.take(), session_name.clone());
        if let Some(restart_state) = PENDING_RESTART_PAYLOAD.lock().unwrap().take() {
            match term_core::live_restart::linux::write_state_to_memfd(&restart_state) {
                Ok(memfd) => {
                    let err = term_core::live_restart::linux::exec_in_place(
                        memfd,
                        restart_state.session_lock_fd,
                    );
                    eprintln!("fooltty: live restart execve failed, keeping sessions alive: {err}");
                    unsafe { libc::close(memfd) };
                    restored = Some(restart_state);
                    continue;
                }
                Err(err) => {
                    eprintln!(
                        "fooltty: failed to prepare live restart state, keeping sessions alive: {err}"
                    );
                    restored = Some(restart_state);
                    continue;
                }
            }
        }
        break;
    }

    #[cfg(not(target_os = "linux"))]
    run_window(restored, session_name);
}
