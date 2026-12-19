//! Dark UI chrome palette and root view composition for `fooltty`.

pub mod context_menu;
pub mod modals;
pub mod search;
pub mod sidebar;
pub mod viewport;

use rune::{Color, Cx, El, TextStyle, row};

use crate::grid_render::BG_BLACK;
use crate::state::AppState;

/// Dark UI chrome palette complementing the pure `#000000` terminal canvas.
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
    let (ww, wh) = cx.window_size();
    state.observed_window.set((ww, wh, cx.env().scale));

    let mut root = row()
        .key("root")
        .w_full()
        .h_full()
        .fill(BG_BLACK)
        .child(sidebar::sidebar_view(state))
        .child(sidebar::sidebar_resize_divider(state))
        .child(viewport::viewport_container(state, cx));

    if let Some(tooltip) = sidebar::tab_hover_tooltip(state) {
        root = root.child(tooltip);
    }
    if let Some(menu) = context_menu::context_menu_overlay(state) {
        root = root.child(menu);
    }
    root
}
