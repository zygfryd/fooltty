//! Centered tab-scoped overlays:
//! - Secure Input overlay (Section 7): shared by local PTY `termios` prompts & askpass socket
//! - SSH Signature Request confirmation modal (Section 8): verified caller, key details,
//!   "Remember for" policy selector (`once`, `1m`, `1h`, `1d`, `1w`), Accept & Deny.
//!
//! Both overlays enforce a 0.5-second input grace period upon opening/focus-stealing and
//! render clear keyboard focus rings for `Tab`/`Shift+Tab`/arrow navigation.

use rune::{Color, Cursor, El, LoopSpec, Shape, Tx, col, el, row, text, text_input};
use term_core::ssh_agent::RememberDuration;

use crate::input::{
    SECURE_INPUT_KEY, STARTUP_CONFIRM_PASSWORD_KEY, STARTUP_PASSWORD_KEY,
    sync_focus_for_active_tab,
};
use crate::state::{AppState, SecureModalFocus, SshModalFocus, StartupModalFocus};
use crate::view::{chrome, ui_font, ui_font_bold};

/// Centered Secure Input overlay drawn over the active tab's viewport (never stealing focus
/// from another tab; never spawning an external focus-stealing OS window).
pub fn secure_input_overlay(state: &AppState) -> Option<El> {
    let tab = state.active_tab()?;
    if !tab.has_secure_input_overlay() {
        return None;
    }
    let c = chrome();
    let in_grace = state.is_modal_in_grace();
    let focus = state.secure_modal_focus;
    let controls_opacity = if in_grace { 0.45 } else { 1.0 };

    let askpass_queue_len = tab.askpass_queue.len();
    let (title, caller_hdr, cmdline, prompt_text, is_askpass, is_non_secret) =
        if let Some(req) = tab.askpass_queue.front() {
            (
                if req.non_secret { "Confirm / Input" } else { "Secure Input (Askpass)" },
                req.caller.display_header(),
                req.caller.cmdline.clone(),
                req.prompt.clone(),
                true,
                req.non_secret,
            )
        } else {
            let (hdr, cmd) = match &tab.termios_caller {
                Some(caller) => (caller.display_header(), caller.cmdline.clone()),
                None => ("local password prompt".to_string(), String::new()),
            };
            (
                "Secure Input",
                hdr,
                cmd,
                "Terminal echo disabled — enter password:".to_string(),
                false,
                false,
            )
        };

    let tab_id = tab.id;
    let input_focused = !in_grace && focus == SecureModalFocus::Input;
    let mut input_el = text_input(&tab.secure_edit, ui_font(13.5))
        .key(SECURE_INPUT_KEY)
        .label("Secure input")
        .single_line()
        .grow(1.0)
        .min_w(0.0)
        .h(32.0)
        .px(10.0)
        .radius(5.0)
        .fill(c.input_bg)
        .border(
            if input_focused { 2.0 } else { 1.0 },
            if input_focused { c.key_cyan } else { c.panel_border },
        )
        .color(c.text_primary)
        .opacity(controls_opacity)
        .placeholder(
            if tab.secure_show_plain { "Type response…" } else { "Enter secret…" },
            c.text_muted,
        )
        .on_edit(move |s: &mut AppState| {
            let idx = s.tabs.iter().position(|t| t.id == tab_id).unwrap_or(0);
            &mut s.tabs[idx].secure_edit
        })
        .on_submit(|s: &mut AppState, tx: &mut Tx| {
            if s.is_modal_in_grace() {
                return;
            }
            s.submit_secure_input();
            sync_focus_for_active_tab(s, tx);
        });

    if in_grace {
        input_el = input_el.focusable(false);
    }

    // For secret prompts, keep `.secure()` active (single native masked indicator, zero layout/raster
    // caching of plaintext, and macOS `EnableSecureEventInput` while focused) and control visibility
    // via `.revealed(tab.secure_show_plain)` instead of rendering a redundant second mask row.
    if !is_non_secret {
        input_el = input_el.secure().revealed(tab.secure_show_plain);
    } else if !tab.secure_show_plain {
        input_el = input_el.secure();
    }

    let toggle_focused = !in_grace && focus == SecureModalFocus::ToggleVisibility;
    let toggle_vis_btn = el()
        .key("secure-toggle-vis")
        .h(32.0)
        .px(8.0)
        .radius(5.0)
        .center()
        .cursor(if in_grace { Cursor::Default } else { Cursor::Pointer })
        .fill(c.input_bg)
        .border(
            if toggle_focused { 2.0 } else { 1.0 },
            if toggle_focused { c.accent } else { c.panel_border },
        )
        .opacity(controls_opacity)
        .on_press(|s: &mut AppState, _tx: &mut Tx| {
            if s.is_modal_in_grace() {
                return;
            }
            s.secure_modal_focus = SecureModalFocus::ToggleVisibility;
            if let Some(t) = s.active_tab_mut() {
                t.secure_show_plain = !t.secure_show_plain;
            }
        })
        .child(
            text(if tab.secure_show_plain { "Hide" } else { "Show" })
                .font(ui_font(11.5))
                .color(if toggle_focused { c.text_primary } else { c.text_secondary }),
        );

    let cancel_focused = !in_grace && focus == SecureModalFocus::CancelButton;
    let cancel_label = if is_askpass { "Cancel (Esc)" } else { "Dismiss (Esc)" };
    let cancel_btn = el()
        .key("secure-cancel")
        .h(30.0)
        .px(12.0)
        .radius(5.0)
        .center()
        .cursor(if in_grace { Cursor::Default } else { Cursor::Pointer })
        .fill(c.danger_bg)
        .border(
            if cancel_focused { 2.0 } else { 1.0 },
            if cancel_focused { c.text_primary } else { c.danger },
        )
        .opacity(controls_opacity)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            if s.is_modal_in_grace() {
                return;
            }
            s.cancel_secure_input();
            sync_focus_for_active_tab(s, tx);
        })
        .child(text(cancel_label).font(ui_font_bold(12.0)).color(c.danger));

    let submit_focused = !in_grace && focus == SecureModalFocus::SubmitButton;
    let submit_btn = el()
        .key("secure-submit")
        .h(30.0)
        .px(14.0)
        .radius(5.0)
        .center()
        .cursor(if in_grace { Cursor::Default } else { Cursor::Pointer })
        .fill(c.accent_bg)
        .border(
            if submit_focused { 2.0 } else { 1.0 },
            if submit_focused { c.text_primary } else { c.accent },
        )
        .opacity(controls_opacity)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            if s.is_modal_in_grace() {
                return;
            }
            s.submit_secure_input();
            sync_focus_for_active_tab(s, tx);
        })
        .child(text("Submit (Enter)").font(ui_font_bold(12.0)).color(c.text_primary));

    let header_status = if in_grace {
        text("Input guard…")
            .key("modal-grace-badge")
            .font(ui_font(11.0))
            .color(c.text_muted)
    } else if askpass_queue_len > 1 {
        text(format!("1 of {askpass_queue_len} queued"))
            .key("askpass-queue-badge")
            .font(ui_font(11.5))
            .color(c.bell_amber)
    } else {
        text("").font(ui_font(11.0)).color(c.text_muted)
    };

    let mut card = col()
        .key("secure-input-card")
        .w(460.0)
        .padding(16.0)
        .gap(10.0)
        .radius(10.0)
        .fill(c.panel_bg)
        .border(1.0, c.key_cyan)
        .child(
            row()
                .w_full()
                .justify_between()
                .items_center()
                .child(text(title).font(ui_font_bold(14.0)).color(c.key_cyan))
                .child(header_status),
        )
        .child(
            col()
                .gap(2.0)
                .px(8.0)
                .py(6.0)
                .radius(5.0)
                .fill(c.input_bg)
                .child(text(caller_hdr).font(ui_font_bold(12.0)).color(c.text_primary))
                .child(text(cmdline).font(ui_font(11.5)).color(c.text_secondary).wrap()),
        )
        .child(text(prompt_text).font(ui_font(12.5)).color(c.text_primary).wrap())
        .child(row().w_full().gap(6.0).items_center().child(input_el).child(toggle_vis_btn));

    let interrupt_focused = !in_grace && focus == SecureModalFocus::InterruptButton;
    let interrupt_btn = el()
        .key("secure-interrupt")
        .h(30.0)
        .px(12.0)
        .radius(5.0)
        .center()
        .cursor(if in_grace { Cursor::Default } else { Cursor::Pointer })
        .fill(c.input_bg)
        .border(
            if interrupt_focused { 2.0 } else { 1.0 },
            if interrupt_focused { c.text_primary } else { c.danger },
        )
        .opacity(controls_opacity)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            if s.is_modal_in_grace() {
                return;
            }
            s.interrupt_secure_input();
            sync_focus_for_active_tab(s, tx);
        })
        .child(text("Interrupt (^C)").font(ui_font_bold(12.0)).color(c.danger));

    let action_row = row()
        .w_full()
        .justify_between()
        .items_center()
        .child(interrupt_btn)
        .child(row().gap(8.0).child(cancel_btn).child(submit_btn));

    card = card.child(action_row);

    Some(
        el().key("secure-input-backdrop")
            .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
            .center()
            .fill(Color::srgba_u8(0, 0, 0, 155))
            .child(card),
    )
}

/// Centered SSH Signature Request confirmation modal drawn over the requesting tab (Section 8).
pub fn ssh_sign_modal_overlay(state: &AppState) -> Option<El> {
    let tab = state.active_tab()?;
    let req = tab.ssh_sign_queue.front()?;
    let c = chrome();
    let in_grace = state.is_modal_in_grace();
    let focus = state.ssh_modal_focus;
    let controls_opacity = if in_grace { 0.45 } else { 1.0 };

    let queue_len = tab.ssh_sign_queue.len();
    let selected_dur = tab.ssh_remember;

    let status_el = if in_grace {
        text("Input guard…")
            .key("modal-grace-badge")
            .font(ui_font(11.0))
            .color(c.text_muted)
    } else if queue_len > 1 {
        text(format!("1 of {queue_len} queued"))
            .font(ui_font(11.5))
            .color(c.bell_amber)
    } else {
        text("").font(ui_font(11.5)).color(c.text_muted)
    };

    let title_row = row()
        .w_full()
        .justify_between()
        .items_center()
        .child(text("SSH Signature Request").font(ui_font_bold(14.5)).color(c.key_cyan))
        .child(status_el);

    let caller_box = col()
        .w_full()
        .gap(3.0)
        .px(10.0)
        .py(8.0)
        .radius(6.0)
        .fill(c.input_bg)
        .child(text("REQUESTING PROCESS").font(ui_font_bold(10.5)).color(c.text_muted))
        .child(
            text(req.caller.display_header())
                .font(ui_font_bold(12.5))
                .color(c.text_primary),
        )
        .child(
            text(req.caller.cmdline.clone())
                .font(ui_font(11.5))
                .color(c.text_secondary)
                .wrap(),
        );

    let key_box = col()
        .w_full()
        .gap(3.0)
        .px(10.0)
        .py(8.0)
        .radius(6.0)
        .fill(c.input_bg)
        .child(text("REQUESTED KEY").font(ui_font_bold(10.5)).color(c.text_muted))
        .child(
            text(format!("Type: {}", req.key.key_type))
                .font(ui_font_bold(12.5))
                .color(c.text_primary),
        )
        .child(
            text(req.key.sha256_fingerprint.clone())
                .font(ui_font(11.5))
                .color(c.accent)
                .wrap(),
        )
        .child(
            text(if req.key.comment.is_empty() {
                "Comment: (none)".to_string()
            } else {
                format!("Comment: {}", req.key.comment)
            })
            .font(ui_font(12.0))
            .color(c.text_secondary)
            .wrap(),
        );

    // "Remember for" segmented selector: once (default), 1m, 1h, 1d, 1w
    let rem_group_focused = !in_grace && focus == SshModalFocus::RememberGroup;
    let mut remember_row = row()
        .w_full()
        .items_center()
        .gap(6.0)
        .px(6.0)
        .py(4.0)
        .radius(6.0)
        .border(
            if rem_group_focused { 1.0 } else { 0.0 },
            if rem_group_focused { c.panel_border } else { Color { r: 0.0, g: 0.0, b: 0.0, a: 0.0 } },
        )
        .opacity(controls_opacity)
        .child(
            text("Remember for:")
                .font(ui_font(12.0))
                .color(c.text_secondary),
        );
    for dur in RememberDuration::ALL {
        let active = selected_dur == dur;
        let chip_border = if active && rem_group_focused {
            c.text_primary
        } else if active {
            c.accent
        } else {
            c.panel_border
        };
        remember_row = remember_row.child(
            el().key(format!("ssh-rem-{}", dur.label()))
                .h(26.0)
                .px(9.0)
                .radius(5.0)
                .center()
                .cursor(if in_grace { Cursor::Default } else { Cursor::Pointer })
                .fill(if active { c.accent_bg } else { c.input_bg })
                .border(if active && rem_group_focused { 2.0 } else { 1.0 }, chip_border)
                .on_press(move |s: &mut AppState, _tx: &mut Tx| {
                    if s.is_modal_in_grace() {
                        return;
                    }
                    s.ssh_modal_focus = SshModalFocus::RememberGroup;
                    if let Some(t) = s.active_tab_mut() {
                        t.ssh_remember = dur;
                    }
                })
                .child(
                    text(dur.label())
                        .font(ui_font_bold(11.5))
                        .color(if active { c.accent } else { c.text_secondary }),
                ),
        );
    }

    let deny_focused = !in_grace && focus == SshModalFocus::DenyButton;
    let deny_btn = el()
        .key("ssh-sign-deny")
        .h(32.0)
        .px(16.0)
        .radius(6.0)
        .center()
        .cursor(if in_grace { Cursor::Default } else { Cursor::Pointer })
        .fill(c.danger_bg)
        .border(
            if deny_focused { 2.0 } else { 1.0 },
            if deny_focused { c.text_primary } else { c.danger },
        )
        .opacity(controls_opacity)
        .on_press(move |s: &mut AppState, tx: &mut Tx| {
            if s.is_modal_in_grace() {
                return;
            }
            s.resolve_ssh_sign_request(false, selected_dur);
            sync_focus_for_active_tab(s, tx);
        })
        .child(text("Deny (Esc)").font(ui_font_bold(12.5)).color(c.danger));

    let accept_focused = !in_grace && focus == SshModalFocus::AcceptButton;
    let accept_btn = el()
        .key("ssh-sign-accept")
        .h(32.0)
        .px(16.0)
        .radius(6.0)
        .center()
        .cursor(if in_grace { Cursor::Default } else { Cursor::Pointer })
        .fill(c.success_bg)
        .border(
            if accept_focused { 2.0 } else { 1.0 },
            if accept_focused { c.text_primary } else { c.success },
        )
        .opacity(controls_opacity)
        .on_press(move |s: &mut AppState, tx: &mut Tx| {
            if s.is_modal_in_grace() {
                return;
            }
            s.resolve_ssh_sign_request(true, selected_dur);
            sync_focus_for_active_tab(s, tx);
        })
        .child(text("Accept (Enter)").font(ui_font_bold(12.5)).color(c.success));

    let card = col()
        .key("ssh-sign-card")
        .w(500.0)
        .padding(18.0)
        .gap(12.0)
        .radius(10.0)
        .fill(c.panel_bg)
        .border(1.0, c.key_cyan)
        .child(title_row)
        .child(caller_box)
        .child(key_box)
        .child(remember_row)
        .child(
            row()
                .w_full()
                .justify_end()
                .gap(10.0)
                .child(deny_btn)
                .child(accept_btn),
        );

    Some(
        el().key("ssh-sign-backdrop")
            .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
            .center()
            .fill(Color::srgba_u8(0, 0, 0, 165))
            .child(card),
    )
}

/// Startup password prompt shown on launch until the in-memory master key has been derived.
pub fn startup_password_overlay(state: &AppState) -> Option<El> {
    let unlock = state.startup_unlock.as_ref()?;
    let c = chrome();
    if let Some(stage) = unlock.restore_stage {
        let throbber = restore_throbber_el(c.key_cyan);
        let card = col()
            .key("startup-restore-card")
            .w(480.0)
            .padding(22.0)
            .gap(14.0)
            .radius(10.0)
            .fill(c.panel_bg)
            .border(1.0, c.key_cyan)
            .child(
                text("Master Password")
                    .font(ui_font_bold(14.5))
                    .color(c.key_cyan),
            )
            .child(
                row()
                    .w_full()
                    .gap(12.0)
                    .items_center()
                    .justify_center()
                    .child(throbber)
                    .child(
                        text(stage.label())
                            .key("startup-restore-status")
                            .font(ui_font(13.0))
                            .color(c.text_primary),
                    ),
            )
            .child(
                text("Press Esc to quit while this finishes.")
                    .font(ui_font(11.5))
                    .color(c.text_muted),
            );
        return Some(
            el().key("startup-password-backdrop")
                .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
                .center()
                .fill(Color::srgba_u8(0, 0, 0, 220))
                .on_press(|_: &mut AppState, _: &mut Tx| {})
                .child(card),
        );
    }
    let focus = unlock.focus;
    let input_focused = focus == StartupModalFocus::Input;

    let input_el = text_input(&unlock.password, ui_font(13.5))
        .key(STARTUP_PASSWORD_KEY)
        .label("Master password")
        .single_line()
        .grow(1.0)
        .min_w(0.0)
        .h(32.0)
        .px(10.0)
        .radius(5.0)
        .fill(c.input_bg)
        .border(
            if input_focused { 2.0 } else { 1.0 },
            if input_focused { c.key_cyan } else { c.panel_border },
        )
        .color(c.text_primary)
        .placeholder(
            if unlock.show_plain { "Type password…" } else { "Enter password…" },
            c.text_muted,
        )
        .on_focus_change(|s: &mut AppState, focused, _tx: &mut Tx| {
            if focused && let Some(unlock) = s.startup_unlock.as_mut() {
                unlock.focus = StartupModalFocus::Input;
            }
        })
        .on_edit(|s: &mut AppState| {
            &mut s
                .startup_unlock
                .as_mut()
                .expect("startup password modal present")
                .password
        })
        .on_submit(|s: &mut AppState, tx: &mut Tx| {
            s.submit_startup_password_from_input();
            sync_focus_for_active_tab(s, tx);
        })
        .secure()
        .revealed(unlock.show_plain);

    let confirm_el = unlock.requires_confirmation.then(|| {
        let confirm_focused = focus == StartupModalFocus::ConfirmInput;
        text_input(&unlock.confirm_password, ui_font(13.5))
            .key(STARTUP_CONFIRM_PASSWORD_KEY)
            .label("Confirm master password")
            .single_line()
            .w_full()
            .h(32.0)
            .px(10.0)
            .radius(5.0)
            .fill(c.input_bg)
            .border(
                if confirm_focused { 2.0 } else { 1.0 },
                if confirm_focused { c.key_cyan } else { c.panel_border },
            )
            .color(c.text_primary)
            .placeholder("Confirm password…", c.text_muted)
            .on_focus_change(|s: &mut AppState, focused, _tx: &mut Tx| {
                if focused && let Some(unlock) = s.startup_unlock.as_mut() {
                    unlock.focus = StartupModalFocus::ConfirmInput;
                }
            })
            .on_edit(|s: &mut AppState| {
                &mut s
                    .startup_unlock
                    .as_mut()
                    .expect("startup password modal present")
                    .confirm_password
            })
            .on_submit(|s: &mut AppState, tx: &mut Tx| {
                s.submit_startup_password();
                sync_focus_for_active_tab(s, tx);
            })
            .secure()
            .revealed(unlock.show_plain)
    });

    let toggle_focused = focus == StartupModalFocus::ToggleVisibility;
    let toggle_btn = el()
        .key("startup-toggle-vis")
        .h(32.0)
        .px(8.0)
        .radius(5.0)
        .center()
        .cursor(Cursor::Pointer)
        .fill(c.input_bg)
        .border(
            if toggle_focused { 2.0 } else { 1.0 },
            if toggle_focused { c.accent } else { c.panel_border },
        )
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            if let Some(unlock) = s.startup_unlock.as_mut() {
                unlock.focus = StartupModalFocus::ToggleVisibility;
            }
            s.toggle_startup_password_visibility();
            sync_focus_for_active_tab(s, tx);
        })
        .child(
            text(if unlock.show_plain { "Hide" } else { "Show" })
                .font(ui_font(11.5))
                .color(if toggle_focused { c.text_primary } else { c.text_secondary }),
        );

    let quit_focused = focus == StartupModalFocus::QuitButton;
    let quit_btn = el()
        .key("startup-quit")
        .h(30.0)
        .px(12.0)
        .radius(5.0)
        .center()
        .cursor(Cursor::Pointer)
        .fill(c.danger_bg)
        .border(
            if quit_focused { 2.0 } else { 1.0 },
            if quit_focused { c.text_primary } else { c.danger },
        )
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            s.quit_from_startup_prompt();
            tx.close_window();
        })
        .child(text("Quit (Esc)").font(ui_font_bold(12.0)).color(c.danger));

    let unlock_focused = focus == StartupModalFocus::UnlockButton;
    let unlock_btn = el()
        .key("startup-unlock")
        .h(30.0)
        .px(14.0)
        .radius(5.0)
        .center()
        .cursor(Cursor::Pointer)
        .fill(c.accent_bg)
        .border(
            if unlock_focused { 2.0 } else { 1.0 },
            if unlock_focused { c.text_primary } else { c.accent },
        )
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            if let Some(unlock) = s.startup_unlock.as_mut() {
                unlock.focus = StartupModalFocus::UnlockButton;
            }
            s.submit_startup_password();
            sync_focus_for_active_tab(s, tx);
        })
        .child(text("Unlock (Enter)").font(ui_font_bold(12.0)).color(c.text_primary));

    let mut card = col()
        .key("startup-password-card")
        .w(480.0)
        .padding(18.0)
        .gap(12.0)
        .radius(10.0)
        .fill(c.panel_bg)
        .border(1.0, c.key_cyan)
        .child(
            text("Master Password")
                .font(ui_font_bold(14.5))
                .color(c.key_cyan),
        )
        .child(
            text(
                "Enter a password to derive the in-memory encryption key. \
                 The key is never written to disk.",
            )
            .font(ui_font(12.5))
            .color(c.text_secondary)
            .wrap(),
        )
        .child(row().w_full().gap(6.0).items_center().child(input_el).child(toggle_btn));

    if let Some(confirm) = confirm_el {
        card = card.child(confirm);
    }

    if let Some(err) = unlock.error {
        card = card.child(
            text(err)
                .key("startup-password-error")
                .font(ui_font(11.5))
                .color(c.danger),
        );
    }

    card = card.child(
        row()
            .w_full()
            .justify_between()
            .items_center()
            .child(quit_btn)
            .child(unlock_btn),
    );

    Some(
        el().key("startup-password-backdrop")
            .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
            .center()
            .fill(Color::srgba_u8(0, 0, 0, 220))
            .on_press(|_: &mut AppState, _: &mut Tx| {})
            .child(card),
    )
}

/// Animated ring spinner shown while the background unlock/session-restore job runs.
fn restore_throbber_el(color: Color) -> El {
    let center = 9.0_f32;
    let radius = 7.0_f32;
    let start = -std::f32::consts::FRAC_PI_2;
    let sweep = std::f32::consts::PI * 1.5;
    let points: Vec<[f32; 2]> = (0..=28)
        .map(|i| {
            let t = i as f32 / 28.0;
            let angle = start + sweep * t;
            [
                center + radius * angle.cos(),
                center + radius * angle.sin(),
            ]
        })
        .collect();
    let shape = Shape::new().stroke(points, 2.2, color);
    el().key("startup-restore-throbber")
        .size(18.0, 18.0)
        .shape(shape)
        .looping(LoopSpec::rotation(0.9).essential(true))
}
