//! `fooltty` binary entrypoint: CLI dispatch (`--askpass`, `--session <name>`,
//! Linux `--restore-fd=<N>`), Linux `SIGUSR1` live-restart self-pipe, Rune window lifecycle,
//! and in-place `execve` loop.

mod config;
mod dump;
mod fonts;
mod grid_render;
mod input;
mod state;
mod view;

#[cfg(test)]
mod ui_tests;

use std::sync::Mutex;

use rune::{AppSpec, QuitReason, QuitResponse, Tx, Waker};
use term_core::askpass::run_askpass_helper;
use term_core::live_restart::LiveRestartState;

use fonts::{BUNDLED_FONTS, TERMINAL_FONT_FAMILY};
use input::{
    on_ime, on_key_capture, on_key_up_capture, on_modifier_key, sync_focus_for_active_tab,
};
use state::AppState;
use view::root_view;

static INITIAL_RESTORE: Mutex<Option<LiveRestartState>> = Mutex::new(None);
static INITIAL_SESSION: Mutex<Option<String>> = Mutex::new(None);
#[cfg(target_os = "linux")]
static PENDING_RESTART_PAYLOAD: Mutex<Option<LiveRestartState>> = Mutex::new(None);

#[cfg(target_os = "linux")]
mod sigusr1;

fn setup(state: &mut AppState, waker: Waker) {
    #[cfg(target_os = "linux")]
    sigusr1::set_waker(waker.clone());
    let session = INITIAL_SESSION.lock().unwrap().take();
    state.set_session_name(session);
    let restored = INITIAL_RESTORE.lock().unwrap().take();
    state.setup_live(waker, restored);
}

pub(crate) fn poll(state: &mut AppState, now_secs: f64, tx: &mut Tx) -> bool {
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

    let mut changed = state.poll_background(now_secs);
    if let Some(tab_id) = state.take_pending_scroll_active_tab() {
        tx.scroll_into_view_in("sidebar-scroll", format!("tab-row-{tab_id}"));
        changed = true;
    }
    state.schedule_scrollbar_wake(tx);
    state.schedule_search_wake(tx);
    state.schedule_pty_write_stall_wake(tx);
    state.schedule_modal_grace_wake(tx);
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

    if let Some(title) = state.take_changed_window_title() {
        tx.set_title(title);
    }

    if changed {
        sync_focus_for_active_tab(state, tx);
    }

    changed
}

pub(crate) fn on_focus(state: &mut AppState, focused: bool, tx: &mut Tx) {
    state.notify_window_focus(focused);
    if focused {
        sync_focus_for_active_tab(state, tx);
    }
}

pub(crate) fn on_quit_request(
    state: &mut AppState,
    reason: QuitReason,
    tx: &mut Tx,
) -> QuitResponse {
    if reason == QuitReason::SessionEnd
        || !state.config.window.confirm_close
        || state.is_startup_locked()
        || state.tabs.is_empty()
        || state.should_close_window
        || state.pending_live_restart
    {
        return QuitResponse::Quit;
    }
    state.open_close_confirm();
    sync_focus_for_active_tab(state, tx);
    QuitResponse::Defer
}

fn app_id_for_session(session: Option<&str>) -> String {
    match session.map(str::trim).filter(|s| !s.is_empty()) {
        Some(session) => format!("fooltty.{session}"),
        None => "fooltty".to_string(),
    }
}

#[cfg(test)]
pub(crate) fn resolve_initial_window_layout(
    restored: Option<&LiveRestartState>,
    session: Option<&str>,
    state_home: Option<&std::path::Path>,
) -> ((f32, f32), f32, f32) {
    resolve_initial_window_layout_with_config(
        restored,
        session,
        state_home,
        &config::AppConfig::default(),
    )
}

pub(crate) fn resolve_initial_window_layout_with_config(
    restored: Option<&LiveRestartState>,
    session: Option<&str>,
    state_home: Option<&std::path::Path>,
    cfg: &config::AppConfig,
) -> ((f32, f32), f32, f32) {
    let default_size = (cfg.window.width, cfg.window.height);
    let default_sidebar = cfg.sidebar.width;
    let default_split = cfg.scrollback.default_split_ratio();

    if let Some(r) = restored {
        let sidebar_width = r
            .sidebar_width
            .clamp(crate::state::MIN_SIDEBAR_WIDTH, crate::state::MAX_SIDEBAR_WIDTH);
        let split_ratio = crate::state::clamp_split_ratio(r.split_ratio);
        return (r.window_size, sidebar_width, split_ratio);
    }
    if let Some(name) = session.map(str::trim).filter(|s| !s.is_empty()) {
        let saved = match state_home {
            Some(home) => term_core::scrollback_store::load_session_window_layout_in(home, name),
            None => term_core::scrollback_store::load_session_window_layout(name),
        };
        if let Some(layout) = saved {
            let sidebar_width = layout.to_logical_sidebar_width().map_or(default_sidebar, |w| {
                w.clamp(crate::state::MIN_SIDEBAR_WIDTH, crate::state::MAX_SIDEBAR_WIDTH)
            });
            let split_ratio = layout
                .to_logical_split_ratio()
                .map_or(default_split, crate::state::clamp_split_ratio);
            return (layout.to_logical_window_size(), sidebar_width, split_ratio);
        }
    }
    (default_size, default_sidebar, default_split)
}

fn leak_font_family(name: &str, is_builtin: bool) -> &'static str {
    if is_builtin {
        TERMINAL_FONT_FAMILY
    } else {
        Box::leak(name.to_string().into_boxed_str())
    }
}

fn run_window(restored: Option<LiveRestartState>, session: Option<String>) {
    let (cfg, config_warnings) = config::load_or_init_config();
    for warn in config_warnings {
        term_core::log::log_warn(warn);
    }

    let ui_family = leak_font_family(&cfg.font.tab_bar.family, cfg.font.tab_bar.is_builtin());
    let mono_family = leak_font_family(&cfg.font.terminal.family, cfg.font.terminal.is_builtin());
    let terminal_font = fonts::TerminalFontSpec::from_config(&cfg.font.terminal, ui_family, mono_family);

    let effective_session = session
        .clone()
        .or_else(|| restored.as_ref().and_then(|r| r.session_name.clone()));
    let (initial_size, initial_sidebar_width, initial_split_ratio) =
        resolve_initial_window_layout_with_config(
            restored.as_ref(),
            effective_session.as_deref(),
            None,
            &cfg,
        );
    let app_id = app_id_for_session(effective_session.as_deref());
    let runtime_dir = match restored.as_ref() {
        Some(restored) => restored.runtime_dir.clone(),
        None => match term_core::runtime::window_runtime_dir() {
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
    spec.families = (ui_family, mono_family);
    spec.setup = Some(setup);
    spec.poll = Some(poll);
    spec.on_key = Some(on_modifier_key);

    spec.with_init(move || {
        let mut state = AppState::new_live_with_config(runtime_dir, cfg, terminal_font);
        state.window_size = initial_size;
        state.sidebar_width = initial_sidebar_width;
        state.split_ratio = initial_split_ratio;
        state.observed_window.set((initial_size.0, initial_size.1, 1.0));
        state
    })
        .app_id(app_id)
        .modifier_keys()
        .on_key_capture(on_key_capture)
        .on_key_up_capture(on_key_up_capture)
        .on_ime(on_ime)
        .on_focus(on_focus)
        .on_quit_request_with_reason(on_quit_request)
        .run();
}

use std::os::fd::RawFd;
use std::path::PathBuf;

pub(crate) use dump::DumpKind;

const CLI_USAGE: &str = "\
Usage: fooltty [OPTIONS]

Options:
  --session <name>           Enable encrypted scrollback and per-tab shell history for a named session
  --dump-scrollback [path]   Decrypt scrollback chunk(s) (.fthy, tab dir, or --session/--tab) to stdout
  --dump-history [path]      Decrypt command history (<tab_id>/history or --session/--tab) to stdout
  --tab <id>                 Tab ID for --dump-scrollback / --dump-history (inferred from path if omitted)
  -h, --help                 Show this help message and exit
  -V, --version              Show version information and exit";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CliAction {
    Askpass(Vec<String>),
    Help,
    Version,
    Dump {
        kind: DumpKind,
        path: Option<PathBuf>,
        session: Option<String>,
        tab_id: Option<u64>,
    },
    Run {
        session: Option<String>,
        restore_fd: Option<RawFd>,
        restore_lock_fd: Option<RawFd>,
    },
}

#[cfg(target_os = "linux")]
fn parse_non_negative_fd(flag: &str, raw: &str) -> Result<RawFd, String> {
    let fd: RawFd = raw
        .parse()
        .map_err(|_| format!("{flag} requires a non-negative file descriptor integer"))?;
    if fd < 0 {
        return Err(format!("{flag} requires a non-negative file descriptor integer"));
    }
    Ok(fd)
}

fn parse_positive_tab_id(raw: &str) -> Result<u64, String> {
    let id: u64 = raw
        .parse()
        .map_err(|_| "--tab requires a positive integer tab id".to_string())?;
    if id == 0 {
        return Err("--tab requires a positive integer tab id".into());
    }
    Ok(id)
}

pub(crate) fn parse_cli_args(args: &[String]) -> Result<CliAction, String> {
    // Section 7: `--askpass` helper mode invoked by SSH_ASKPASS / GIT_ASKPASS / SUDO_ASKPASS.
    // All trailing arguments are prompt text and must be forwarded verbatim.
    if args.get(1).map(String::as_str) == Some("--askpass") {
        return Ok(CliAction::Askpass(args[2..].to_vec()));
    }

    let mut session: Option<String> = None;
    let mut tab_id: Option<u64> = None;
    let mut dump_mode: Option<(DumpKind, Option<PathBuf>)> = None;
    #[cfg(target_os = "linux")]
    let (mut restore_fd, mut restore_lock_fd): (Option<RawFd>, Option<RawFd>) = (None, None);
    #[cfg(not(target_os = "linux"))]
    let (restore_fd, restore_lock_fd): (Option<RawFd>, Option<RawFd>) = (None, None);
    let mut show_help = false;
    let mut show_version = false;

    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-h" | "--help" => {
                show_help = true;
                i += 1;
            }
            "-V" | "--version" => {
                show_version = true;
                i += 1;
            }
            "--session" => {
                if session.is_some() {
                    return Err("--session may only be specified once".into());
                }
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "--session requires a session name".to_string())?;
                let trimmed = value.trim();
                if trimmed.is_empty() || trimmed.starts_with('-') {
                    return Err("--session requires a non-empty session name".into());
                }
                session = Some(trimmed.to_string());
                i += 2;
            }
            "--tab" => {
                if tab_id.is_some() {
                    return Err("--tab may only be specified once".into());
                }
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| "--tab requires a positive integer tab id".to_string())?;
                tab_id = Some(parse_positive_tab_id(value)?);
                i += 2;
            }
            "--dump-scrollback" | "--dump-history" => {
                if dump_mode.is_some() {
                    return Err(
                        "--dump-scrollback and --dump-history may only be specified once".into(),
                    );
                }
                let kind = if arg == "--dump-scrollback" {
                    DumpKind::Scrollback
                } else {
                    DumpKind::History
                };
                if let Some(next) = args.get(i + 1)
                    && !next.is_empty()
                    && !next.starts_with('-')
                {
                    dump_mode = Some((kind, Some(PathBuf::from(next))));
                    i += 2;
                } else {
                    dump_mode = Some((kind, None));
                    i += 1;
                }
            }
            "--askpass" => {
                return Err("--askpass must be the first argument".into());
            }
            _ if arg.starts_with("--session=") => {
                if session.is_some() {
                    return Err("--session may only be specified once".into());
                }
                let value = &arg["--session=".len()..];
                let trimmed = value.trim();
                if trimmed.is_empty() || trimmed.starts_with('-') {
                    return Err("--session requires a non-empty session name".into());
                }
                session = Some(trimmed.to_string());
                i += 1;
            }
            _ if arg.starts_with("--tab=") => {
                if tab_id.is_some() {
                    return Err("--tab may only be specified once".into());
                }
                let value = &arg["--tab=".len()..];
                tab_id = Some(parse_positive_tab_id(value)?);
                i += 1;
            }
            _ if arg.starts_with("--dump-scrollback=") => {
                if dump_mode.is_some() {
                    return Err(
                        "--dump-scrollback and --dump-history may only be specified once".into(),
                    );
                }
                let value = &arg["--dump-scrollback=".len()..];
                if value.is_empty() {
                    return Err("--dump-scrollback requires a non-empty path".into());
                }
                dump_mode = Some((DumpKind::Scrollback, Some(PathBuf::from(value))));
                i += 1;
            }
            _ if arg.starts_with("--dump-history=") => {
                if dump_mode.is_some() {
                    return Err(
                        "--dump-scrollback and --dump-history may only be specified once".into(),
                    );
                }
                let value = &arg["--dump-history=".len()..];
                if value.is_empty() {
                    return Err("--dump-history requires a non-empty path".into());
                }
                dump_mode = Some((DumpKind::History, Some(PathBuf::from(value))));
                i += 1;
            }
            #[cfg(target_os = "linux")]
            _ if arg.starts_with("--restore-fd=") => {
                if restore_fd.is_some() {
                    return Err("--restore-fd may only be specified once".into());
                }
                let raw = &arg["--restore-fd=".len()..];
                restore_fd = Some(parse_non_negative_fd("--restore-fd", raw)?);
                i += 1;
            }
            #[cfg(target_os = "linux")]
            _ if arg.starts_with("--restore-lock-fd=") => {
                if restore_lock_fd.is_some() {
                    return Err("--restore-lock-fd may only be specified once".into());
                }
                let raw = &arg["--restore-lock-fd=".len()..];
                restore_lock_fd = Some(parse_non_negative_fd("--restore-lock-fd", raw)?);
                i += 1;
            }
            _ if arg.starts_with('-') => {
                return Err(format!("unknown option: {arg}"));
            }
            _ => {
                return Err(format!("unexpected argument: {arg}"));
            }
        }
    }

    if show_help {
        return Ok(CliAction::Help);
    }
    if show_version {
        return Ok(CliAction::Version);
    }
    if restore_lock_fd.is_some() && restore_fd.is_none() {
        return Err("--restore-lock-fd requires --restore-fd".into());
    }
    if let Some((kind, path)) = dump_mode {
        if restore_fd.is_some() || restore_lock_fd.is_some() {
            return Err("dump options cannot be combined with --restore-fd".into());
        }
        if path.is_none() && (session.is_none() || tab_id.is_none()) {
            let flag = match kind {
                DumpKind::Scrollback => "--dump-scrollback",
                DumpKind::History => "--dump-history",
            };
            return Err(format!("{flag} without a path requires both --session and --tab"));
        }
        return Ok(CliAction::Dump { kind, path, session, tab_id });
    }
    if tab_id.is_some() {
        return Err("--tab can only be used with --dump-scrollback or --dump-history".into());
    }
    if restore_fd.is_some() && session.is_some() {
        return Err("--restore-fd cannot be combined with --session".into());
    }

    Ok(CliAction::Run { session, restore_fd, restore_lock_fd })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    let (session_name, restore_fd, restore_lock_fd) = match parse_cli_args(&args) {
        Ok(CliAction::Askpass(prompt_args)) => {
            let code = run_askpass_helper(&prompt_args);
            std::process::exit(code);
        }
        Ok(CliAction::Help) => {
            println!("{CLI_USAGE}");
            std::process::exit(0);
        }
        Ok(CliAction::Version) => {
            println!("fooltty {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        Ok(CliAction::Dump { kind, path, session, tab_id }) => {
            let code = dump::run_dump_cli(kind, path.as_deref(), session.as_deref(), tab_id);
            std::process::exit(code);
        }
        Ok(CliAction::Run { session, restore_fd, restore_lock_fd }) => {
            (session, restore_fd, restore_lock_fd)
        }
        Err(err) => {
            eprintln!("fooltty: {err}\n\n{CLI_USAGE}");
            std::process::exit(2);
        }
    };

    // Section 9: Linux live restart restore via `--restore-fd=<N>`.
    #[cfg(target_os = "linux")]
    let mut restored: Option<LiveRestartState> = {
        let mut inherited_lock_fd = restore_lock_fd;
        let mut restored = restore_fd.and_then(|fd| {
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
        let _ = (restore_fd, restore_lock_fd);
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
                    term_core::log::log_warn(format!(
                        "live restart execve failed, keeping sessions alive: {err}"
                    ));
                    unsafe { libc::close(memfd) };
                    restored = Some(restart_state);
                    continue;
                }
                Err(err) => {
                    term_core::log::log_warn(format!(
                        "failed to prepare live restart state, keeping sessions alive: {err}"
                    ));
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
