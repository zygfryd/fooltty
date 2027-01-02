//! Compact floating scrollback search bar (Section 4):
//! - Searches full scrollback history
//! - Highlights all matches with distinct active match color
//! - Clickable `Aa` (Left Alt+C) match-case and `.*` (Left Alt+X) regex toggles
//! - Inline invalid-regex indicator (never crashes)

use rune::{Align, Cursor, El, Tx, el, row, text, text_input};

use crate::input::{SEARCH_INPUT_KEY, TERMINAL_FOCUS_KEY};
use crate::state::AppState;
use crate::view::{ChromeColors, ui_font, ui_font_bold};

pub fn search_bar_overlay(state: &AppState) -> El {
    let c = state.chrome();

    let field = text_input(&state.search.edit, ui_font(12.5))
        .key(SEARCH_INPUT_KEY)
        .label("Search scrollback")
        .single_line()
        .w(210.0)
        .h(26.0)
        .px(7.0)
        .align_y(Align::Center)
        .radius(4.0)
        .fill(c.input_bg)
        .border(
            1.0,
            if state.search.error.is_some() { c.danger } else { c.panel_border },
        )
        .color(c.text_primary)
        .placeholder("Search scrollback…", c.text_muted)
        .on_edit(|s: &mut AppState| &mut s.search.edit)
        .on_input_change(|s: &mut AppState, tx: &mut Tx| {
            // Full scrollback search can be expensive; defer it to the debounced poll loop.
            s.request_search_refresh(true);
            s.schedule_search_wake(tx);
            s.schedule_scrollbar_wake(tx);
        });

    let status_el = if state.search.error.is_some() {
        text("Invalid regex")
            .key("search-invalid-regex")
            .font(ui_font_bold(11.5))
            .color(c.danger)
    } else if state.search.edit.text.is_empty() {
        text("")
            .key("search-count")
            .font(ui_font(11.5))
            .color(c.text_muted)
    } else if state.search.matches.is_empty() {
        text("0/0")
            .key("search-count")
            .font(ui_font(11.5))
            .color(c.text_muted)
    } else {
        let cur = state.search.active_match.map_or(0, |i| i + 1);
        let total = state.search.matches.len();
        text(format!("{cur}/{total}"))
            .key("search-count")
            .font(ui_font(11.5))
            .color(c.text_secondary)
    };

    // Match Case toggle (Left Alt+C)
    let case_btn = toggle_chip(
        &c,
        "search-toggle-case",
        "Aa",
        state.search.match_case,
        |s: &mut AppState, tx: &mut Tx| {
            s.search.match_case = !s.search.match_case;
            s.refresh_search(true);
            s.schedule_scrollbar_wake(tx);
        },
    );

    // Regex toggle (Left Alt+X)
    let regex_btn = toggle_chip(
        &c,
        "search-toggle-regex",
        ".*",
        state.search.regex,
        |s: &mut AppState, tx: &mut Tx| {
            s.search.regex = !s.search.regex;
            s.refresh_search(true);
            s.schedule_scrollbar_wake(tx);
        },
    );

    let prev_btn = nav_btn(&c, "search-prev", "↑", |s: &mut AppState, tx: &mut Tx| {
        s.refresh_and_jump_search(false);
        s.schedule_scrollbar_wake(tx);
    });
    let next_btn = nav_btn(&c, "search-next", "↓", |s: &mut AppState, tx: &mut Tx| {
        s.refresh_and_jump_search(true);
        s.schedule_scrollbar_wake(tx);
    });
    let close_btn = nav_btn(&c, "search-close", "×", |s: &mut AppState, tx: &mut Tx| {
        s.close_search();
        tx.focus(TERMINAL_FOCUS_KEY, false);
    });

    row()
        .key("search-bar")
        .pin(None, Some(10.0), Some(18.0), None)
        .px(8.0)
        .py(6.0)
        .gap(6.0)
        .radius(7.0)
        .items_center()
        .fill(c.panel_bg)
        .border(1.0, c.panel_border)
        .child(field)
        .child(status_el)
        .child(case_btn)
        .child(regex_btn)
        .child(prev_btn)
        .child(next_btn)
        .child(close_btn)
}

fn toggle_chip(
    c: &ChromeColors,
    key: &'static str,
    label: &'static str,
    active: bool,
    on_press: fn(&mut AppState, &mut Tx),
) -> El {
    el().key(key)
        .h(24.0)
        .px(6.0)
        .radius(4.0)
        .center()
        .cursor(Cursor::Pointer)
        .fill(if active { c.accent_bg } else { c.input_bg })
        .border(1.0, if active { c.accent } else { c.panel_border })
        .on_press(on_press)
        .child(
            text(label)
                .font(ui_font_bold(11.5))
                .color(if active { c.accent } else { c.text_secondary }),
        )
}

fn nav_btn(
    c: &ChromeColors,
    key: &'static str,
    label: &'static str,
    on_press: fn(&mut AppState, &mut Tx),
) -> El {
    el().key(key)
        .size(24.0, 24.0)
        .radius(4.0)
        .center()
        .cursor(Cursor::Pointer)
        .fill(c.input_bg)
        .border(1.0, c.panel_border)
        .on_press(on_press)
        .child(text(label).font(ui_font(12.5)).color(c.text_primary))
}
