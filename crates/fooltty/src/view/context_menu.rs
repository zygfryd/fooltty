//! Dark in-window context menu fallback (used on Linux/headless where native popup menus
//! are unavailable; macOS uses `Tx::popup_menu` directly).

use rune::{Color, Cursor, El, Tx, col, el, text};

use crate::state::AppState;
use crate::view::{chrome, ui_font};

pub fn context_menu_overlay(state: &AppState) -> Option<El> {
    let menu = state.context_menu.as_ref()?;
    let c = chrome();

    let mut items = col()
        .key("context-menu")
        .w(156.0)
        .py(4.0)
        .px(4.0)
        .gap(2.0)
        .radius(7.0)
        .fill(c.panel_bg)
        .border(1.0, c.panel_border);

    if let Some(sel) = menu.selected_text.clone() {
        items = items.child(
            el().key("ctx-copy")
                .w_full()
                .h(28.0)
                .px(10.0)
                .radius(4.0)
                .items_center()
                .cursor(Cursor::Pointer)
                .fill(c.tab_hover_bg)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    tx.copy(sel.clone());
                    s.context_menu = None;
                })
                .child(text("Copy").font(ui_font(12.5)).color(c.text_primary)),
        );
    }

    if let Some(url) = menu.link_url.clone() {
        items = items.child(
            el().key("ctx-copy-link")
                .w_full()
                .h(28.0)
                .px(10.0)
                .radius(4.0)
                .items_center()
                .cursor(Cursor::Pointer)
                .fill(c.tab_hover_bg)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    tx.copy(url.clone());
                    s.context_menu = None;
                })
                .child(text("Copy Link").font(ui_font(12.5)).color(c.text_primary)),
        );
    }

    let x = menu.x.clamp(4.0, (state.window_size.0 - 164.0).max(4.0));
    let y = menu.y.clamp(4.0, (state.window_size.1 - 80.0).max(4.0));

    Some(
        el().key("context-menu-backdrop")
            .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
            .fill(Color { r: 0.0, g: 0.0, b: 0.0, a: 0.0 })
            .on_press(|s: &mut AppState, _tx: &mut Tx| {
                s.context_menu = None;
            })
            .child(items.absolute(x, y)),
    )
}
