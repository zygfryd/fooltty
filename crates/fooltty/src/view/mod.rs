//! Dark UI chrome palette, root view composition, and Linux in-window context menu fallback.

pub mod modals;
pub mod search;
pub mod sidebar;
pub mod status;
pub mod viewport;
pub mod widgets;

use std::hash::{Hash, Hasher};

use rune::{Color, Cursor, Cx, El, TextStyle, Tx, col, el, row, text};

use crate::state::AppState;

/// Dark UI chrome palette complementing the terminal canvas.
#[derive(Clone, Copy, Debug)]
pub struct ChromeColors {
    pub sidebar_bg: Color,
    pub sidebar_border: Color,
    pub tab_active_bg: Color,
    pub tab_hover_bg: Color,
    pub text_primary: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub panel_bg: Color,
    pub panel_border: Color,
    pub input_bg: Color,
    pub accent: Color,
    pub accent_bg: Color,
    pub bell_amber: Color,
    pub key_cyan: Color,
    pub danger: Color,
    pub danger_bg: Color,
    pub success: Color,
    pub success_bg: Color,
    pub divider: Color,
    pub scrollbar_thumb: Color,
    pub scrollbar_track: Color,
}

impl ChromeColors {
    pub fn cache_hash(&self) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        for c in [
            self.sidebar_bg,
            self.sidebar_border,
            self.tab_active_bg,
            self.tab_hover_bg,
            self.text_primary,
            self.text_secondary,
            self.text_muted,
            self.panel_bg,
            self.panel_border,
            self.input_bg,
            self.accent,
            self.accent_bg,
            self.bell_amber,
            self.key_cyan,
            self.danger,
            self.danger_bg,
            self.success,
            self.success_bg,
            self.divider,
            self.scrollbar_thumb,
            self.scrollbar_track,
        ] {
            c.r.to_bits().hash(&mut h);
            c.g.to_bits().hash(&mut h);
            c.b.to_bits().hash(&mut h);
            c.a.to_bits().hash(&mut h);
        }
        h.finish()
    }
}

impl Default for ChromeColors {
    fn default() -> Self {
        chrome()
    }
}

pub fn chrome() -> ChromeColors {
    ChromeColors {
        sidebar_bg: Color::srgb_u8(12, 13, 16),
        sidebar_border: Color::srgb_u8(34, 37, 44),
        tab_active_bg: Color::srgb_u8(30, 34, 43),
        tab_hover_bg: Color::srgb_u8(21, 24, 30),
        text_primary: Color::srgb_u8(232, 235, 240),
        text_secondary: Color::srgb_u8(168, 174, 186),
        text_muted: Color::srgb_u8(116, 122, 136),
        panel_bg: Color::srgb_u8(18, 20, 25),
        panel_border: Color::srgb_u8(52, 56, 68),
        input_bg: Color::srgb_u8(8, 9, 12),
        accent: Color::srgb_u8(102, 168, 255),
        accent_bg: Color::srgb_u8(28, 52, 92),
        bell_amber: Color::srgb_u8(245, 184, 65),
        key_cyan: Color::srgb_u8(78, 214, 224),
        danger: Color::srgb_u8(245, 108, 108),
        danger_bg: Color::srgb_u8(78, 24, 28),
        success: Color::srgb_u8(98, 218, 138),
        success_bg: Color::srgb_u8(24, 66, 38),
        divider: Color::srgb_u8(46, 50, 62),
        scrollbar_thumb: Color::srgba_u8(180, 190, 210, 135),
        scrollbar_track: Color::srgba_u8(255, 255, 255, 18),
    }
}

pub const fn ui_font(size: f32) -> TextStyle {
    TextStyle::new(size, 400.0).lh(size * 1.35)
}

pub const fn ui_font_bold(size: f32) -> TextStyle {
    TextStyle::new(size, 600.0).lh(size * 1.35)
}

/// Top-level Rune view function for `fooltty`.
pub fn root_view(state: &AppState, cx: &mut Cx<AppState>) -> El {
    let anim_speed = state.config.window.animation_speed;
    if anim_speed <= 0.0 {
        cx.reduced_motion(true);
        cx.time_scale(8.0);
    } else {
        cx.time_scale(anim_speed.clamp(0.1, 8.0));
    }
    let (ww, wh) = cx.window_size();
    state.observed_window.set((ww, wh, cx.env().scale));

    let main_pane = if state.status_open {
        status::status_view(state)
    } else {
        viewport::viewport_container(state, cx)
    };

    let mut root = row()
        .key("root")
        .w_full()
        .h_full()
        .fill(state.terminal_bg())
        .child(sidebar::sidebar_view(state))
        .child(sidebar::sidebar_resize_divider(state))
        .child(main_pane);

    if let Some(tooltip) = sidebar::tab_hover_tooltip(state) {
        root = root.child(tooltip);
    }
    if let Some(menu) = context_menu_overlay(state) {
        root = root.child(menu);
    }
    if let Some(startup) = modals::startup_password_overlay(state) {
        root = root.child(startup);
    }
    if let Some(close_confirm) = modals::close_confirm_overlay(state) {
        root = root.child(close_confirm);
    }
    root
}

/// Dark in-window context menu fallback (used on Linux/headless where native popup menus
/// are unavailable; macOS uses `Tx::popup_menu` directly).
fn context_menu_overlay(state: &AppState) -> Option<El> {
    let menu = state.context_menu.as_ref()?;
    let c = state.chrome();

    let mut items = col()
        .key("context-menu")
        .w(156.0)
        .py(4.0)
        .px(4.0)
        .gap(2.0)
        .radius(7.0)
        .fill(c.panel_bg)
        .border(1.0, c.panel_border);

    let mut item_count = 0usize;
    if let Some(item) = context_menu_item("ctx-copy", "Copy", menu.selected_text.clone(), &c) {
        items = items.child(item);
        item_count += 1;
    }
    if let Some(item) =
        context_menu_item("ctx-copy-link", "Copy Link", menu.link_url.clone(), &c)
    {
        items = items.child(item);
        item_count += 1;
    }
    if let Some(item) = context_menu_item(
        "ctx-copy-command",
        "Copy Command",
        menu.command_text.clone(),
        &c,
    ) {
        items = items.child(item);
        item_count += 1;
    }
    if let Some(item) = context_menu_item(
        "ctx-copy-output",
        "Copy Output",
        menu.output_text.clone(),
        &c,
    ) {
        items = items.child(item);
        item_count += 1;
    }

    let menu_h = 10.0 + (item_count as f32) * 30.0;
    let x = menu.x.clamp(4.0, (state.window_size.0 - 164.0).max(4.0));
    let y = menu.y.clamp(4.0, (state.window_size.1 - menu_h - 4.0).max(4.0));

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

fn context_menu_item(
    key: &'static str,
    label: &'static str,
    value: Option<String>,
    c: &ChromeColors,
) -> Option<El> {
    let value = value?;
    Some(
        el().key(key)
            .w_full()
            .h(28.0)
            .px(10.0)
            .radius(4.0)
            .items_center()
            .cursor(Cursor::Pointer)
            .fill(c.tab_hover_bg)
            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                tx.copy(value.clone());
                s.context_menu = None;
            })
            .child(text(label).font(ui_font(12.5)).color(c.text_primary)),
    )
}
