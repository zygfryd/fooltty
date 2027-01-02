//! Headless UI, keyboard routing, modal focus, and CPU-rendered pixel snapshot tests.

use rune::{App, AppSpec, Env, Key, KeyEvent, KeyModifierState, Modifier, Mods, Runtime};
use term_core::process_info::CallerAttribution;
use ssh_agent::{PendingSignRequest, RememberDuration, SshKeyDetails};

use crate::fonts::{BUNDLED_FONTS, TERMINAL_FONT_FAMILY};
use crate::input::{on_ime, on_key_capture, on_key_up_capture, on_modifier_key};
use crate::on_focus;
use crate::state::AppState;
use crate::view::root_view;

mod config;
mod keyboard;
mod modals;
mod mouse;
mod pty;
mod render;
mod search;
mod sessions;
mod startup;
mod tabs;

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
        .on_key_up_capture(on_key_up_capture)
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

fn advance_past_modal_grace(rt: &mut Runtime<AppState>) {
    rt.update(|s, tx| {
        s.sync_modal_transition();
        s.clock_secs += crate::state::MODAL_GRACE_SECS + 0.05;
        crate::input::sync_focus_for_active_tab(s, tx);
    });
    rt.frame(1.0 / 60.0);
}
