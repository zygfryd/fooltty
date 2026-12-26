//! Internal status log view displaying timestamped runtime info, warnings, and errors.

use rune::{Color, Cursor, El, Family, ScrollSpec, TextStyle, Tx, col, el, row, text};
use term_core::log::{LogEntry, LogLevel};

use crate::input::sync_focus_for_active_tab;
use crate::state::AppState;
use crate::view::{ChromeColors, chrome, ui_font, ui_font_bold};
use crate::grid_render::BG_BLACK;

const STATUS_HEADER_H: f32 = 36.0;

const fn mono_font(size: f32) -> TextStyle {
    TextStyle::new(size, 400.0)
        .lh(size * 1.4)
        .family(Family::Mono)
}

const fn mono_font_bold(size: f32) -> TextStyle {
    TextStyle::new(size, 600.0)
        .lh(size * 1.4)
        .family(Family::Mono)
}

/// Render the internal status tab view in place of the terminal viewport.
pub fn status_view(state: &AppState) -> El {
    let c = chrome();
    let count = state.status_entries.len();
    let count_label = if count == 1 {
        "1 message".to_string()
    } else {
        format!("{count} messages")
    };
    let subtitle = match state.session_name.as_deref() {
        Some(session) => format!("{count_label} · session {session}"),
        None => count_label,
    };

    let actions = row()
        .gap(6.0)
        .items_center()
        .shrink()
        .child(header_action_btn("status-copy-btn", "Copy", &c, |s, tx| {
            let text = s.format_status_log_text();
            if !text.is_empty() {
                tx.copy(text);
            }
        }))
        .child(header_action_btn("status-clear-btn", "Clear", &c, |s, _| {
            s.clear_status_log();
        }))
        .child(
            el().key("status-close-btn")
                .size(24.0, 24.0)
                .radius(4.0)
                .center()
                .cursor(Cursor::Pointer)
                .fill(c.tab_hover_bg)
                .border(1.0, c.sidebar_border)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    s.close_status_tab();
                    sync_focus_for_active_tab(s, tx);
                })
                .child(text("×").font(ui_font_bold(14.0)).color(c.text_secondary)),
        );

    let header = row()
        .key("status-tab-header")
        .w_full()
        .h(STATUS_HEADER_H)
        .px(12.0)
        .items_center()
        .justify_between()
        .shrink()
        .fill(c.sidebar_bg)
        .border_sides([0.0, 0.0, 1.0, 0.0], c.sidebar_border)
        .child(
            row()
                .gap(10.0)
                .items_center()
                .min_w(0.0)
                .child(text("Status").font(ui_font_bold(13.0)).color(c.text_primary))
                .child(
                    text(subtitle)
                        .font(ui_font(11.5))
                        .color(c.text_muted)
                        .truncate(),
                ),
        )
        .child(actions);

    let mut list = col()
        .key("status-log-scroll")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .px(14.0)
        .py(10.0)
        .gap(4.0);

    if state.status_entries.is_empty() {
        list = list.child(
            text("No internal messages yet.")
                .key("status-empty-label")
                .font(mono_font(12.5))
                .color(c.text_muted),
        );
    } else {
        for entry in &state.status_entries {
            list = list.child(log_entry_row(entry, &c));
        }
    }

    col()
        .key("status-tab-view")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .fill(BG_BLACK)
        .clip_rounded(0.0)
        .child(header)
        .child(list)
}

fn header_action_btn(
    key: &'static str,
    label: &'static str,
    c: &ChromeColors,
    on_press: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    el().key(key)
        .h(24.0)
        .px(8.0)
        .radius(4.0)
        .center()
        .cursor(Cursor::Pointer)
        .fill(c.tab_hover_bg)
        .border(1.0, c.sidebar_border)
        .on_press(on_press)
        .child(text(label).font(ui_font(11.5)).color(c.text_primary))
}

fn level_color(level: LogLevel, c: &ChromeColors) -> Color {
    match level {
        LogLevel::Info => c.accent,
        LogLevel::Warn => c.bell_amber,
        LogLevel::Error => c.danger,
    }
}

fn log_entry_row(entry: &LogEntry, c: &ChromeColors) -> El {
    row()
        .key(format!("status-entry-{}", entry.seq))
        .w_full()
        .gap(10.0)
        .child(
            text(entry.timestamp.as_str())
                .font(mono_font(12.5))
                .color(c.text_muted)
                .shrink(),
        )
        .child(
            text(entry.level.label())
                .font(mono_font_bold(12.5))
                .color(level_color(entry.level, c))
                .shrink(),
        )
        .child(
            text(entry.message.as_str())
                .font(mono_font(12.5))
                .color(c.text_primary)
                .grow(1.0)
                .min_w(0.0),
        )
}
