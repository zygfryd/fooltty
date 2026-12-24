//! Shared UI chrome widgets used across modal overlays and sidebar indicators.

use rune::{Color, Cursor, El, LoopSpec, Shape, Tx, el, text};

use crate::state::AppState;
use crate::view::{ChromeColors, chrome, ui_font, ui_font_bold};

/// Animated-ish rotating ring spinner around an arc of `size` logical points.
pub fn spinner_el(
    key: impl rune::IntoMemoKey,
    size: f32,
    stroke: f32,
    color: Color,
) -> El {
    let center = size * 0.5;
    let radius = (center - stroke * 0.85).max(1.0);
    let segments = ((size * 1.55).round() as usize).max(16);
    let start = -std::f32::consts::FRAC_PI_2;
    let sweep = std::f32::consts::PI * 1.5;
    let points: Vec<[f32; 2]> = (0..=segments)
        .map(|i| {
            let t = i as f32 / segments as f32;
            let angle = start + sweep * t;
            [center + radius * angle.cos(), center + radius * angle.sin()]
        })
        .collect();
    let shape = Shape::new().stroke(points, stroke, color);
    el().key(key)
        .size(size, size)
        .shape(shape)
        .looping(LoopSpec::rotation(0.9).essential(true))
}

/// Visual style for modal action buttons.
#[derive(Clone, Copy)]
pub enum ModalButtonKind {
    Primary,
    Success,
    Danger,
    DangerOutline,
}

/// Standard modal action button with focus ring and input-grace guard.
pub fn modal_button(
    key: &'static str,
    label: &'static str,
    kind: ModalButtonKind,
    focused: bool,
    in_grace: bool,
    on_press: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    let c = chrome();
    let (fill, border_default, border_focus, text_color) = match kind {
        ModalButtonKind::Primary => (c.accent_bg, c.accent, c.text_primary, c.text_primary),
        ModalButtonKind::Success => (c.success_bg, c.success, c.text_primary, c.success),
        ModalButtonKind::Danger => (c.danger_bg, c.danger, c.text_primary, c.danger),
        ModalButtonKind::DangerOutline => (c.input_bg, c.danger, c.text_primary, c.danger),
    };

    modal_surface(key, fill, border_default, border_focus, focused, in_grace)
        .on_press(move |s: &mut AppState, tx: &mut Tx| {
            if s.is_modal_in_grace() {
                return;
            }
            on_press(s, tx);
        })
        .child(text(label).font(ui_font_bold(12.0)).color(text_color))
}

/// Show/Hide toggle button used by the password prompts.
pub fn modal_toggle_button(
    key: &'static str,
    shown: bool,
    focused: bool,
    in_grace: bool,
    on_press: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    let c = chrome();
    modal_surface(
        key,
        c.input_bg,
        c.panel_border,
        c.accent,
        focused,
        in_grace,
    )
    .h(32.0)
    .px(8.0)
    .on_press(move |s: &mut AppState, tx: &mut Tx| {
        if s.is_modal_in_grace() {
            return;
        }
        on_press(s, tx);
    })
    .child(
        text(if shown { "Hide" } else { "Show" })
            .font(ui_font(11.5))
            .color(if focused { c.text_primary } else { c.text_secondary }),
    )
}

fn modal_surface(
    key: &'static str,
    fill: Color,
    border_default: Color,
    border_focus: Color,
    focused: bool,
    in_grace: bool,
) -> El {
    el().key(key)
        .h(30.0)
        .px(12.0)
        .radius(5.0)
        .center()
        .cursor(if in_grace { Cursor::Default } else { Cursor::Pointer })
        .fill(fill)
        .border(
            if focused { 2.0 } else { 1.0 },
            if focused { border_focus } else { border_default },
        )
        .opacity(if in_grace { 0.45 } else { 1.0 })
}

/// Modal backdrop that centers the card and swallows clicks outside it.
pub fn modal_backdrop(key: &'static str, alpha: u8, card: El) -> El {
    el().key(key)
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .center()
        .fill(Color::srgba_u8(0, 0, 0, alpha))
        .on_press(|_: &mut AppState, _: &mut Tx| {})
        .child(card)
}

/// Header status badge showing the input-grace state or queued prompt count.
pub fn modal_status_badge(
    c: &ChromeColors,
    in_grace: bool,
    queue_len: usize,
    queue_key: Option<&'static str>,
) -> El {
    if in_grace {
        text("Input guard…")
            .key("modal-grace-badge")
            .font(ui_font(11.0))
            .color(c.text_muted)
    } else if queue_len > 1 {
        let badge = text(format!("1 of {queue_len} queued"))
            .font(ui_font(11.5))
            .color(c.bell_amber);
        if let Some(key) = queue_key {
            badge.key(key)
        } else {
            badge
        }
    } else {
        text("").font(ui_font(11.0)).color(c.text_muted)
    }
}
