//! Centered tab-scoped overlays:
//! - Secure Input overlay (Section 7): shared by local PTY `termios` prompts & askpass socket
//! - SSH Signature Request confirmation modal (Section 8): verified caller, key details,
//!   "Remember for" policy selector (`once`, `1m`, `1h`, `1d`, `1w`), Accept & Deny.

use rune::{Color, Cursor, El, Tx, col, el, row, text, text_input};
use term_core::ssh_agent::RememberDuration;

use crate::input::{SECURE_INPUT_KEY, TERMINAL_FOCUS_KEY};
use crate::state::AppState;
use crate::view::{chrome, ui_font, ui_font_bold};

/// Centered Secure Input overlay drawn over the active tab's viewport (never stealing focus
/// from another tab; never spawning an external focus-stealing OS window).
pub fn secure_input_overlay(state: &AppState) -> Option<El> {
    let tab = state.active_tab()?;
    if !tab.has_secure_input_overlay() {
        return None;
    }
    let c = chrome();

    let (title, caller_hdr, cmdline, prompt_text, is_askpass) = if let Some(req) = &tab.pending_askpass {
        (
            if req.non_secret { "Confirm / Input" } else { "Secure Input (Askpass)" },
            req.caller.display_header(),
            req.caller.cmdline.clone(),
            req.prompt.clone(),
            true,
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
        )
    };

    let tab_id = tab.id;
    let mut input_el = text_input(&tab.secure_edit, ui_font(13.5))
        .key(SECURE_INPUT_KEY)
        .label("Secure input")
        .grow(1.0)
        .min_w(0.0)
        .h(32.0)
        .px(10.0)
        .radius(5.0)
        .fill(c.input_bg)
        .border(1.0, c.key_cyan)
        .color(c.text_primary)
        .placeholder(
            if tab.secure_show_plain { "Type response…" } else { "Enter secret…" },
            c.text_muted,
        )
        .on_edit(move |s: &mut AppState| {
            // Focus only edits active tab's secure field.
            let idx = s.tabs.iter().position(|t| t.id == tab_id).unwrap_or(0);
            &mut s.tabs[idx].secure_edit
        })
        .on_submit(|s: &mut AppState, tx: &mut Tx| {
            s.submit_secure_input();
            tx.focus(TERMINAL_FOCUS_KEY, false);
        });

    // When masked, `.secure()` activates Rune's secure field masking AND macOS
    // `EnableSecureEventInput` ONLY while this field is focused, releasing on dismiss/blur!
    if !tab.secure_show_plain {
        input_el = input_el.secure();
    }

    let toggle_vis_btn = el()
        .key("secure-toggle-vis")
        .h(32.0)
        .px(8.0)
        .radius(5.0)
        .center()
        .cursor(Cursor::Pointer)
        .fill(c.input_bg)
        .border(1.0, c.panel_border)
        .on_press(|s: &mut AppState, _tx: &mut Tx| {
            if let Some(t) = s.active_tab_mut() {
                t.secure_show_plain = !t.secure_show_plain;
            }
        })
        .child(
            text(if tab.secure_show_plain { "Hide" } else { "Show" })
                .font(ui_font(11.5))
                .color(c.text_secondary),
        );

    let cancel_label = if is_askpass { "Cancel (Esc)" } else { "Dismiss (Esc)" };
    let cancel_btn = el()
        .key("secure-cancel")
        .h(30.0)
        .px(12.0)
        .radius(5.0)
        .center()
        .cursor(Cursor::Pointer)
        .fill(c.danger_bg)
        .border(1.0, c.danger)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            s.cancel_secure_input();
            tx.focus(TERMINAL_FOCUS_KEY, false);
        })
        .child(text(cancel_label).font(ui_font_bold(12.0)).color(c.danger));

    let submit_btn = el()
        .key("secure-submit")
        .h(30.0)
        .px(14.0)
        .radius(5.0)
        .center()
        .cursor(Cursor::Pointer)
        .fill(c.accent_bg)
        .border(1.0, c.accent)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            s.submit_secure_input();
            tx.focus(TERMINAL_FOCUS_KEY, false);
        })
        .child(text("Submit (Enter)").font(ui_font_bold(12.0)).color(c.text_primary));

    // Asterisk indicator showing exact masked character count without ever echoing plaintext
    let char_count = tab.secure_edit.text.chars().count();
    let mask_preview = if !tab.secure_show_plain && char_count > 0 {
        "*".repeat(char_count.min(40))
    } else {
        String::new()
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
                .justify_between()
                .items_center()
                .child(text(title).font(ui_font_bold(14.0)).color(c.key_cyan)),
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

    if !mask_preview.is_empty() {
        card = card.child(
            text(mask_preview)
                .key("secure-asterisk-preview")
                .font(ui_font(12.0))
                .color(c.text_muted),
        );
    }

    card = card.child(
        row()
            .w_full()
            .justify_end()
            .gap(8.0)
            .child(cancel_btn)
            .child(submit_btn),
    );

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

    let queue_len = tab.ssh_sign_queue.len();
    let selected_dur = tab.ssh_remember;

    let title_row = row()
        .w_full()
        .justify_between()
        .items_center()
        .child(text("SSH Signature Request").font(ui_font_bold(14.5)).color(c.key_cyan))
        .child(if queue_len > 1 {
            text(format!("1 of {queue_len} queued"))
                .font(ui_font(11.5))
                .color(c.bell_amber)
        } else {
            text("").font(ui_font(11.5)).color(c.text_muted)
        });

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
    let mut remember_row = row().w_full().items_center().gap(6.0).child(
        text("Remember for:")
            .font(ui_font(12.0))
            .color(c.text_secondary),
    );
    for dur in RememberDuration::ALL {
        let active = selected_dur == dur;
        remember_row = remember_row.child(
            el().key(format!("ssh-rem-{}", dur.label()))
                .h(26.0)
                .px(9.0)
                .radius(5.0)
                .center()
                .cursor(Cursor::Pointer)
                .fill(if active { c.accent_bg } else { c.input_bg })
                .border(1.0, if active { c.accent } else { c.panel_border })
                .on_press(move |s: &mut AppState, _tx: &mut Tx| {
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

    let deny_btn = el()
        .key("ssh-sign-deny")
        .h(32.0)
        .px(16.0)
        .radius(6.0)
        .center()
        .cursor(Cursor::Pointer)
        .fill(c.danger_bg)
        .border(1.0, c.danger)
        .on_press(move |s: &mut AppState, tx: &mut Tx| {
            s.resolve_ssh_sign_request(false, selected_dur);
            tx.focus(TERMINAL_FOCUS_KEY, false);
        })
        .child(text("Deny (Esc)").font(ui_font_bold(12.5)).color(c.danger));

    let accept_btn = el()
        .key("ssh-sign-accept")
        .h(32.0)
        .px(16.0)
        .radius(6.0)
        .center()
        .cursor(Cursor::Pointer)
        .fill(c.success_bg)
        .border(1.0, c.success)
        .on_press(move |s: &mut AppState, tx: &mut Tx| {
            s.resolve_ssh_sign_request(true, selected_dur);
            tx.focus(TERMINAL_FOCUS_KEY, false);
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
