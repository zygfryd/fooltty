//! Vertical tab sidebar (Section 2):
//! - Left-docked vertical list (tabs-only, no split panes)
//! - Ellipsized single-line tab titles (OSC 0/2 fallback to process name)
//! - Hover tooltip displaying full untruncated tab name
//! - Separate bell and key status icons
//! - Vertical drag-and-drop tab reordering with clear drop-position line
//! - Overflow vertical scrolling
//! - Mouse-resizable sidebar divider updating terminal PTY dimensions

use std::time::Duration;

use rune::{
    Cursor, Cycle, Drag, El, LoopSpec, Phase, ScrollPos, ScrollSpec, Shape, Tx, col, el, memo,
    row, text,
};

use crate::input::TERMINAL_FOCUS_KEY;
use crate::state::{
    AppState, MAX_SIDEBAR_WIDTH, MIN_SIDEBAR_WIDTH, SIDEBAR_DIVIDER_W, TabState,
};
use crate::view::widgets::spinner_el;
use crate::view::{ChromeColors, ui_font, ui_font_bold};

const TAB_ROW_GAP: f32 = 2.0;
const TAB_LIST_PAD_Y: f32 = 4.0;
const SIDEBAR_HEADER_H: f32 = 36.0;
const DRAG_AUTOSCROLL_EDGE: f32 = 36.0;

#[inline]
fn sidebar_header_h(tab_font_size: f32) -> f32 {
    SIDEBAR_HEADER_H.max((tab_font_size * 1.5 + 8.0).round())
}

/// One flash cycle every 1/3 second: three flashes per second while a security request is active.
const SECURITY_FLASH_PERIOD: f32 = 1.0 / 3.0;
const SECURITY_FLASH_STOPS: &[(f32, f32)] = &[
    (0.0, 1.0),
    (0.35, 1.0),
    (0.50, 0.25),
    (0.85, 0.25),
    (1.0, 1.0),
];

fn security_attention_flash() -> LoopSpec {
    LoopSpec::cycle(Cycle {
        period: SECURITY_FLASH_PERIOD,
        phase: 0.0,
        stops: SECURITY_FLASH_STOPS,
        still: 1.0,
        fps: Cycle::DISPLAY_RATE,
    })
    .essential(true)
}

pub fn sidebar_view(state: &AppState) -> El {
    let c = state.chrome();
    let tab_font_size = state.config.font.tab_bar.size;

    let mut header = row()
        .key("sidebar-header")
        .w_full()
        .h(sidebar_header_h(tab_font_size))
        .px(10.0)
        .items_center()
        .border_sides([0.0, 0.0, 1.0, 0.0], c.sidebar_border);

    #[cfg(not(target_os = "macos"))]
    {
        header = header
            .justify_between()
            .child(
                text(state.window_app_name())
                    .font(ui_font_bold(tab_font_size))
                    .color(c.text_secondary),
            );
    }
    #[cfg(target_os = "macos")]
    {
        let _ = tab_font_size;
        header = header.justify_end();
    }

    let (status_fill, status_border, status_icon_color) = if state.status_open {
        (c.accent_bg, c.accent, c.text_primary)
    } else {
        match state.status_unread_level {
            Some(term_core::log::LogLevel::Error) => (c.danger_bg, c.danger, c.danger),
            Some(term_core::log::LogLevel::Warn) => (c.tab_hover_bg, c.bell_amber, c.bell_amber),
            _ => (c.tab_hover_bg, c.sidebar_border, c.text_secondary),
        }
    };

    let status_btn = el()
        .key("status-tab-btn")
        .size(22.0, 22.0)
        .radius(4.0)
        .center()
        .cursor(Cursor::Pointer)
        .fill(status_fill)
        .border(1.0, status_border)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            s.toggle_status_tab();
            crate::input::sync_focus_for_active_tab(s, tx);
        })
        .child(status_icon_el(status_icon_color));

    let new_tab_btn = el()
        .key("new-tab-btn")
        .size(22.0, 22.0)
        .radius(4.0)
        .center()
        .cursor(Cursor::Pointer)
        .fill(c.tab_hover_bg)
        .border(1.0, c.sidebar_border)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            if let Ok(new_id) = s.spawn_tab_below_active(None) {
                tx.scroll_into_view_in("sidebar-scroll", format!("tab-row-{new_id}"));
                tx.focus(TERMINAL_FOCUS_KEY, false);
            }
        })
        .child(text("+").font(ui_font_bold(14.0)).color(c.text_primary));

    let header = header.child(
        row()
            .key("sidebar-header-actions")
            .gap(4.0)
            .items_center()
            .shrink()
            .child(status_btn)
            .child(new_tab_btn),
    );

    let mut list = col()
        .key("sidebar-scroll")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .on_scroll_offset_state(|s: &mut AppState, pos: ScrollPos, tx: &mut Tx| {
            s.sidebar_scroll_y = pos.offset[1];
            s.sidebar_scroll_max = pos.max[1];
            s.sidebar_viewport_h = pos.viewport[1];
            if s.hovered_tab_id.is_none() && s.dragging_tab_id.is_none() {
                tx.live_only();
            }
        })
        .py(TAB_LIST_PAD_Y)
        .px(4.0)
        .gap(TAB_ROW_GAP);

    let tab_count = state.tabs.len();
    for (idx, tab) in state.tabs.iter().enumerate() {
        let show_drop_before = state.dragging_tab_id.is_some()
            && state.drag_target_index == Some(idx);
        if show_drop_before {
            list = list.child(drop_indicator(format!("drop-ind-{idx}"), &c));
        }
        list = list.child(tab_row_view(state, tab, idx, tab_count, c));
    }
    if state.dragging_tab_id.is_some() && state.drag_target_index == Some(tab_count) {
        list = list.child(drop_indicator("drop-ind-end".into(), &c));
    }

    col()
        .key("sidebar")
        .w(state.sidebar_width)
        .h_full()
        .shrink()
        .fill(c.sidebar_bg)
        .border_sides([0.0, 1.0, 0.0, 0.0], c.sidebar_border)
        .child(header)
        .child(list)
}

fn status_icon_el(color: rune::Color) -> El {
    let shape = Shape::new()
        .rect([1.5, 2.3, 9.0, 1.4], color)
        .rect([1.5, 5.3, 6.5, 1.4], color)
        .rect([1.5, 8.3, 8.0, 1.4], color);
    el().key("status-tab-icon").size(12.0, 12.0).shape(shape)
}

fn drop_indicator(key: String, c: &ChromeColors) -> El {
    el().key(key).w_full().h(2.0).radius(1.0).fill(c.accent)
}

fn tab_row_view(
    state: &AppState,
    tab: &TabState,
    idx: usize,
    tab_count: usize,
    c: ChromeColors,
) -> El {
    let tab_id = tab.id;
    let is_active = !state.status_open && state.active_tab_id == tab_id;
    let is_hovered = state.hovered_tab_id == Some(tab_id);
    let is_dragging = state.dragging_tab_id == Some(tab_id);
    let title_str = tab.display_title();
    let stalled = tab.pty_write_stall_active;
    let bell_unread = tab.bell_unread;
    let has_key = tab.has_key_icon();
    let tab_height = state.config.sidebar.tab_height;
    let tab_font_size = state.config.font.tab_bar.size;

    memo(
        format!("tab-row-{tab_id}"),
        (
            idx,
            tab_count,
            is_active,
            is_hovered,
            is_dragging,
            title_str,
            stalled,
            bell_unread,
            has_key,
            tab_height.to_bits(),
            tab_font_size.to_bits(),
            c.cache_hash(),
        ),
        || {
            build_tab_row_view(
                tab_id,
                idx,
                tab_count,
                is_active,
                is_hovered,
                is_dragging,
                title_str,
                stalled,
                bell_unread,
                has_key,
                tab_height,
                tab_font_size,
                c,
            )
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn build_tab_row_view(
    tab_id: u64,
    idx: usize,
    tab_count: usize,
    is_active: bool,
    is_hovered: bool,
    is_dragging: bool,
    title_str: &str,
    stalled: bool,
    bell_unread: bool,
    has_key: bool,
    tab_height: f32,
    tab_font_size: f32,
    c: ChromeColors,
) -> El {
    let bg = if is_active {
        c.tab_active_bg
    } else if is_hovered {
        c.tab_hover_bg
    } else {
        rune::Color { r: 0.0, g: 0.0, b: 0.0, a: 0.0 }
    };

    let title_el = text(title_str)
        .key(format!("tab-title-{tab_id}"))
        .font(if is_active {
            ui_font_bold(tab_font_size)
        } else {
            ui_font(tab_font_size)
        })
        .color(if is_active { c.text_primary } else { c.text_secondary })
        .truncate()
        .grow(1.0)
        .min_w(0.0);

    let mut icons = row().items_center().gap(4.0).shrink();

    if stalled {
        icons = icons.child(spinner_el(
            format!("tab-write-throbber-{tab_id}"),
            14.0,
            1.8,
            c.accent,
        ));
    }

    // Bell status icon (displayed separately alongside key icon on inactive tabs with unread BEL)
    if bell_unread {
        icons = icons.child(bell_icon_el(tab_id, c.bell_amber));
    }

    // Key status icon (displayed separately whenever password/askpass or SSH sign modal is pending)
    if has_key {
        icons = icons.child(key_icon_el(tab_id, c.key_cyan));
    }

    // Immediate close button (no confirmation prompt)
    let close_btn = el()
        .key(format!("tab-close-{tab_id}"))
        .size(18.0, 18.0)
        .radius(3.0)
        .center()
        .shrink()
        .cursor(Cursor::Pointer)
        .on_press(move |s: &mut AppState, tx: &mut Tx| {
            s.close_tab(tab_id);
            if s.should_close_window {
                tx.close_window();
            }
        })
        .child(
            text("×")
                .font(ui_font(13.0))
                .color(if is_hovered || is_active { c.text_secondary } else { c.text_muted }),
        );

    let mut row_el = row()
        .w_full()
        .h(tab_height)
        .px(8.0)
        .gap(6.0)
        .radius(5.0)
        .items_center()
        .cursor(Cursor::Pointer)
        .fill(bg)
        .opacity(if is_dragging { 0.55 } else { 1.0 })
        .on_hover_change(move |s: &mut AppState, hovering, _tx| {
            if hovering {
                s.hovered_tab_id = Some(tab_id);
            } else if s.hovered_tab_id == Some(tab_id) {
                s.hovered_tab_id = None;
            }
        })
        .on_drag(move |s: &mut AppState, drag: &mut Drag, tx: &mut Tx| {
            let tab_h = s.config.sidebar.tab_height;
            let row_stride = tab_h + TAB_ROW_GAP;
            match drag.phase {
                Phase::Down => {
                    s.focus_tab(tab_id);
                    crate::input::sync_focus_for_active_tab(s, tx);
                }
                Phase::Move => {
                    if drag.dy.abs() > 4.0 || s.dragging_tab_id == Some(tab_id) {
                        s.dragging_tab_id = Some(tab_id);

                        let wy = drag.window_point()[1];
                        let header_h = sidebar_header_h(s.config.font.tab_bar.size);
                        let list_top = header_h;
                        let list_h = if s.sidebar_viewport_h > 0.0 {
                            s.sidebar_viewport_h
                        } else {
                            (s.window_size.1 - header_h).max(tab_h)
                        };
                        let list_bottom = list_top + list_h;

                        // Smoothly auto-scroll overflowing tab list when dragging near top/bottom edge.
                        if s.sidebar_scroll_max > 0.0 {
                            if wy < list_top + DRAG_AUTOSCROLL_EDGE && s.sidebar_scroll_y > 0.0 {
                                let frac = ((list_top + DRAG_AUTOSCROLL_EDGE - wy)
                                    / DRAG_AUTOSCROLL_EDGE)
                                    .clamp(0.15, 2.0);
                                let next_y = (s.sidebar_scroll_y - 8.0 * frac).max(0.0);
                                s.sidebar_scroll_y = next_y;
                                tx.scroll_to_y("sidebar-scroll", next_y);
                                tx.drag_repeat_after(Duration::from_millis(16));
                            } else if wy > list_bottom - DRAG_AUTOSCROLL_EDGE
                                && s.sidebar_scroll_y < s.sidebar_scroll_max
                            {
                                let frac = ((wy - (list_bottom - DRAG_AUTOSCROLL_EDGE))
                                    / DRAG_AUTOSCROLL_EDGE)
                                    .clamp(0.15, 2.0);
                                let next_y =
                                    (s.sidebar_scroll_y + 8.0 * frac).min(s.sidebar_scroll_max);
                                s.sidebar_scroll_y = next_y;
                                tx.scroll_to_y("sidebar-scroll", next_y);
                                tx.drag_repeat_after(Duration::from_millis(16));
                            }
                        }

                        // Map pointer window Y + current sidebar scroll offset to drop slot index.
                        let content_y = wy - list_top - TAB_LIST_PAD_Y + s.sidebar_scroll_y;
                        let slot = (content_y / row_stride).round() as isize;
                        let target = slot.clamp(0, tab_count as isize) as usize;
                        s.drag_target_index = Some(target);
                    }
                }
                Phase::Up => {
                    if s.dragging_tab_id == Some(tab_id) {
                        if !drag.cancelled()
                            && let Some(target) = s.drag_target_index.take()
                        {
                            let dest = if target > idx {
                                target.saturating_sub(1)
                            } else {
                                target
                            };
                            s.move_tab(tab_id, dest);
                        } else {
                            s.drag_target_index = None;
                        }
                        s.dragging_tab_id = None;
                    }
                }
            }
        })
        .child(title_el)
        .child(icons)
        .child(close_btn);

    if has_key {
        row_el = row_el.looping(security_attention_flash());
    }
    if is_active {
        row_el = row_el.border_sides([0.0, 0.0, 0.0, 2.0], c.accent);
    }
    row_el
}

/// Crisp vector bell notification icon for inactive tabs receiving BEL (0x07).
fn bell_icon_el(tab_id: u64, color: rune::Color) -> El {
    let shape = Shape::new()
        .fill(
            vec![
                [7.0, 2.0],
                [10.0, 3.0],
                [11.5, 6.0],
                [12.0, 10.0],
                [13.0, 11.2],
                [1.0, 11.2],
                [2.0, 10.0],
                [2.5, 6.0],
                [4.0, 3.0],
            ],
            color,
        )
        .rect([5.5, 11.8, 3.0, 1.8], color);
    el().key(format!("tab-bell-{tab_id}"))
        .size(14.0, 14.0)
        .shape(shape)
}

/// Crisp vector key status icon for pending password/askpass or SSH signature request.
fn key_icon_el(tab_id: u64, color: rune::Color) -> El {
    let shape = Shape::new()
        // Key ring head
        .stroke(
            vec![
                [4.5, 4.0],
                [6.5, 4.0],
                [7.5, 5.5],
                [7.5, 8.5],
                [6.5, 10.0],
                [4.5, 10.0],
                [3.0, 8.5],
                [3.0, 5.5],
                [4.5, 4.0],
            ],
            1.6,
            color,
        )
        // Shaft & teeth
        .rect([7.5, 6.3, 5.5, 1.5], color)
        .rect([10.5, 7.8, 1.3, 2.2], color)
        .rect([12.0, 7.8, 1.3, 1.7], color);
    el().key(format!("tab-key-{tab_id}"))
        .size(14.0, 14.0)
        .shape(shape)
}

/// Draggable vertical divider between sidebar and terminal viewport (Section 2).
pub fn sidebar_resize_divider(state: &AppState) -> El {
    let c = state.chrome();
    let initial_w = state.sidebar_width;
    el().key("sidebar-divider")
        .w(SIDEBAR_DIVIDER_W)
        .h_full()
        .shrink()
        .cursor(Cursor::ResizeColumn)
        .fill(c.sidebar_bg)
        .on_drag(move |s: &mut AppState, drag: &mut Drag, _tx: &mut Tx| {
            match drag.phase {
                Phase::Down => {
                    drag.data = s.sidebar_width;
                }
                Phase::Move | Phase::Up => {
                    let base = if drag.data > 0.0 { drag.data } else { initial_w };
                    let next_w = (base + drag.dx).clamp(MIN_SIDEBAR_WIDTH, MAX_SIDEBAR_WIDTH);
                    if (next_w - s.sidebar_width).abs() > 0.5 {
                        s.sidebar_width = next_w;
                        s.sync_pty_dimensions();
                        s.persist_window_layout_if_changed();
                    }
                }
            }
        })
}

/// Floating hover tooltip showing the full, untruncated tab name aligned with scroll offset (Section 2).
pub fn tab_hover_tooltip(state: &AppState) -> Option<El> {
    if state.dragging_tab_id.is_some() {
        return None;
    }
    let tab_id = state.hovered_tab_id?;
    let idx = state.tabs.iter().position(|t| t.id == tab_id)?;
    let full_title = state.tabs[idx].display_title();
    let c = state.chrome();
    let tab_h = state.config.sidebar.tab_height;
    let header_h = sidebar_header_h(state.config.font.tab_bar.size);

    let row_top = header_h
        + TAB_LIST_PAD_Y
        + (idx as f32) * (tab_h + TAB_ROW_GAP)
        - state.sidebar_scroll_y;
    if row_top + tab_h < header_h || row_top > state.window_size.1 {
        return None;
    }

    let x = state.sidebar_width + SIDEBAR_DIVIDER_W + 6.0;
    let y = (row_top + 2.0).clamp(
        header_h,
        (state.window_size.1 - 36.0).max(header_h),
    );

    Some(
        el().key("tab-hover-tooltip")
            .absolute(x, y)
            .px(10.0)
            .py(5.0)
            .radius(5.0)
            .fill(c.panel_bg)
            .border(1.0, c.panel_border)
            .child(text(full_title).font(ui_font(12.0)).color(c.text_primary)),
    )
}
