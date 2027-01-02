//! Terminal viewport (Sections 3, 5, 6, 11):
//! - Pure `#000000` background
//! - Single 100% live viewport when `display_offset == 0` or in alt screen
//! - Automatic ~75% top scrollback / ~25% bottom live-tail split when scrolled into history
//!   (with mouse-draggable horizontal divider & double-click collapse, ZERO `SIGWINCH`)
//! - Translucent overlay scrollbar on the right edge (attached to top 75% pane when split;
//!   hidden in alt screen; hover/scroll/keyboard visibility + thumb drag & track click)

use rune::{
    Cursor, Cx, Drag, El, ImePurpose, OptionAsAlt, Phase, PointerButton, PointerEvent, Transition,
    Tx, WheelEvent, col, el, grid,
};
use term_core::terminal::TermCursorShape;

use crate::fonts::CellMetrics;
use crate::grid_render::{GridOverlay, GridPaneSlot};
use crate::input::{
    TERMINAL_FOCUS_KEY, on_terminal_drag, on_terminal_middle_press, on_terminal_pointer_move,
    on_terminal_secondary_press, on_terminal_wheel,
};
use crate::state::{AppState, SPLIT_DIVIDER_H, TabState};
use crate::view::{modals, search};

const SCROLLBAR_W: f32 = 10.0;
const SCROLLBAR_HIT_W: f32 = 18.0;

pub fn viewport_container(state: &AppState, cx: &mut Cx<AppState>) -> El {
    let scale = cx.env().scale;
    let (_, total_rows, metrics) = state.compute_grid_dims();
    let (_, vh) = state.viewport_rect_size();
    let grid_colors = state.grid_colors();
    let base_style = state.terminal_text_style();

    let mut container = col()
        .key(TERMINAL_FOCUS_KEY)
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .fill(state.terminal_bg())
        .focusable(true)
        .clip_rounded(0.0);

    if let Some(tab) = state.active_tab() {
        let is_alt = tab.engine.is_alt_screen();
        let display_offset = tab.engine.display_offset();
        let split_active = !is_alt && display_offset > 0;
        let mouse_reporting = tab.engine.is_mouse_reporting();

        let search_matches = if state.search.open {
            state.search.matches.as_slice()
        } else {
            &[]
        };
        let active_match = if state.search.open {
            state.search.active_match
        } else {
            None
        };
        let selection = tab.engine.selection();
        let (cur_col, cur_row, cur_shape, cur_vis) = tab.engine.cursor();

        let (top_rows, bottom_rows) = state.compute_split_rows(total_rows, metrics.cell_h);
        let top_h = if bottom_rows == 0 {
            vh
        } else {
            (top_rows as f32) * metrics.cell_h
        };

        if !split_active {
            // Single 100% live viewport
            let overlay = GridOverlay {
                selection,
                search_matches,
                active_match,
                cursor: Some((cur_row as i32, cur_col, cur_shape, cur_vis)),
                focused: state.window_focused,
                colors: grid_colors,
                base_style,
            };
            let caret = (cur_vis && cur_shape == TermCursorShape::Block && state.window_focused)
                .then_some((cur_col, cur_row));
            let pane_rows = usize::from(total_rows);
            let g = attach_pane_interactions(
                pane_grid(
                    "live-grid",
                    tab,
                    0,
                    pane_rows,
                    metrics,
                    scale,
                    &overlay,
                    GridPaneSlot::Live,
                    false,
                    caret,
                ),
                0,
                pane_rows,
                true,
                mouse_reporting,
            );
            container = container.child(g);
        } else if bottom_rows == 0 {
            // Full-screen scrollback (`scrollback.split_percent = 0`): no bottom live pane or divider.
            let top_start = -(display_offset as i32);
            let top_overlay = GridOverlay {
                selection,
                search_matches,
                active_match,
                cursor: None,
                focused: false,
                colors: grid_colors,
                base_style,
            };
            let top_grid = attach_pane_interactions(
                pane_grid(
                    "scrollback-grid",
                    tab,
                    top_start,
                    top_rows,
                    metrics,
                    scale,
                    &top_overlay,
                    GridPaneSlot::Scrollback,
                    false,
                    None,
                ),
                top_start,
                top_rows,
                false,
                false,
            );
            container = container.child(top_grid);
        } else {
            // MUD-client style split scrollback (top scrollback / bottom live tail)
            let top_start = -(display_offset as i32);
            let bottom_start = tab.engine.live_tail_start_line(bottom_rows);

            // Top anchored scrollback pane
            let top_overlay = GridOverlay {
                selection,
                search_matches,
                active_match,
                cursor: None,
                focused: false,
                colors: grid_colors,
                base_style,
            };
            let top_grid = attach_pane_interactions(
                pane_grid(
                    "scrollback-grid",
                    tab,
                    top_start,
                    top_rows,
                    metrics,
                    scale,
                    &top_overlay,
                    GridPaneSlot::Scrollback,
                    true,
                    None,
                ),
                top_start,
                top_rows,
                false,
                false,
            );

            let top_pane = col()
                .key("scrollback-pane")
                .w_full()
                .h(top_h)
                .shrink()
                .clip_rounded(0.0)
                .transition(Transition::none())
                .child(top_grid);

            // Overlay draggable horizontal divider centered on the seam so the bottom live-tail
            // rows stay at the exact same pixel Y coordinates as when unsplit.
            let divider = split_horizontal_divider(state, vh, top_h);

            // Bottom live tail pane (keeps latest output & cursor/prompt visible; zero SIGWINCH)
            let cur_in_bottom = (cur_row as i32) >= bottom_start
                && (cur_row as i32) < bottom_start + (bottom_rows as i32);
            let bot_overlay = GridOverlay {
                selection,
                search_matches,
                active_match,
                cursor: cur_in_bottom.then_some((cur_row as i32, cur_col, cur_shape, cur_vis)),
                focused: state.window_focused,
                colors: grid_colors,
                base_style,
            };
            let caret = (cur_in_bottom
                && cur_vis
                && cur_shape == TermCursorShape::Block
                && state.window_focused)
                .then(|| ((cur_row as i32) - bottom_start) as u16)
                .map(|rel_row| (cur_col, rel_row));
            let bot_grid = attach_pane_interactions(
                pane_grid(
                    "live-tail-grid",
                    tab,
                    bottom_start,
                    bottom_rows,
                    metrics,
                    scale,
                    &bot_overlay,
                    GridPaneSlot::Live,
                    false,
                    caret,
                ),
                bottom_start,
                bottom_rows,
                true,
                mouse_reporting,
            );

            container = container
                .child(top_pane)
                .child(bot_grid)
                .child(divider);
        }

        // Always keep the overlay scrollbar at split length (`top_h`) directly on `container`
        // so it never snaps or drops an active drag when entering/exiting split scrollback.
        // Omit the hit zone entirely when there is no history so right-edge terminal cells stay selectable.
        if !is_alt && (tab.engine.history_size() > 0 || state.scrollbar_dragging) {
            container = container.child(overlay_scrollbar(state, top_h));
        }
    }

    // Floating compact scrollback search bar (Section 4)
    if state.search.open {
        container = container.child(search::search_bar_overlay(state));
    }

    // Centered tab-scoped Secure Input overlay (Section 7)
    if let Some(secure_modal) = modals::secure_input_overlay(state) {
        container = container.child(secure_modal);
    }

    // Centered tab-scoped SSH Signature Request modal (Section 8)
    if let Some(ssh_modal) = modals::ssh_sign_modal_overlay(state) {
        container = container.child(ssh_modal);
    }

    container
}


#[allow(clippy::too_many_arguments)]
fn pane_grid(
    key: &'static str,
    tab: &TabState,
    start_line: i32,
    row_count: usize,
    metrics: CellMetrics,
    scale: f32,
    overlay: &GridOverlay<'_>,
    pane_slot: GridPaneSlot,
    full_height: bool,
    caret: Option<(u16, u16)>,
) -> El {
    let cols = tab.engine.cols().max(2);
    let rows = tab.grid_cache.borrow_mut().build_rows(
        &tab.engine,
        start_line,
        row_count,
        metrics,
        scale,
        overlay,
        pane_slot,
    );
    let mut g = grid(cols, metrics.cell_w, metrics.cell_h, rows)
        .key(key)
        .w_full()
        .transition(Transition::none());
    if full_height {
        g = g.h_full();
    } else {
        g = g.grow(1.0)
            .ime_cursor()
            .ime_option_as_alt_mode(OptionAsAlt::Left)
            .ime_purpose(ImePurpose::Terminal);
    }
    if let Some((col, row)) = caret {
        // Keep the grid caret for IME/accessibility, but draw no opaque block over text.
        g = g.grid_caret(col, row);
    }
    g
}

fn attach_pane_interactions(
    el: El,
    start_grid_line: i32,
    pane_rows: usize,
    is_live_pane: bool,
    mouse_reporting: bool,
) -> El {
    let cursor = if is_live_pane && mouse_reporting {
        Cursor::Default
    } else {
        Cursor::Text
    };
    let mut el = el
        .cursor(cursor)
        .on_drag(move |s: &mut AppState, drag: &mut Drag, tx: &mut Tx| {
            on_terminal_drag(s, drag, tx, start_grid_line, pane_rows, is_live_pane);
        })
        .on_wheel(move |s: &mut AppState, ev: WheelEvent, tx: &mut Tx| {
            let handled = on_terminal_wheel(s, ev, tx, start_grid_line, pane_rows, is_live_pane);
            s.schedule_scrollbar_wake(tx);
            handled
        })
        .on_secondary_press_local(move |s: &mut AppState, ev: PointerEvent, tx: &mut Tx| {
            on_terminal_secondary_press(s, ev, tx, start_grid_line, pane_rows, is_live_pane);
        });

    if is_live_pane {
        el = el
            .pointer_buttons([
                PointerButton::Middle,
                PointerButton::Secondary,
                PointerButton::Back,
                PointerButton::Forward,
            ])
            .on_pointer_move_local(move |s: &mut AppState, ev: PointerEvent, tx: &mut Tx| {
                on_terminal_pointer_move(s, ev, tx, start_grid_line, pane_rows);
            })
            .on_hover_change(|s: &mut AppState, hovering, tx: &mut Tx| {
                if !hovering
                    && let Some(tab) = s.active_tab_mut()
                {
                    tab.last_mouse_cell = None;
                }
                tx.live_only();
            });
    } else {
        el = el.on_middle_press(|s: &mut AppState, tx: &mut Tx| {
            on_terminal_middle_press(s, tx);
        });
    }
    el
}

fn split_horizontal_divider(state: &AppState, viewport_h: f32, top_h: f32) -> El {
    let c = state.chrome();
    let start_ratio = state.split_ratio;
    let vh = viewport_h.max(100.0);

    el().key("split-scrollback-divider")
        .pin(Some(0.0), Some(top_h - SPLIT_DIVIDER_H * 0.5), Some(0.0), None)
        .h(SPLIT_DIVIDER_H)
        .center()
        .cursor(Cursor::ResizeRow)
        .transition(Transition::none())
        .on_double_press(|s: &mut AppState, _tx: &mut Tx| {
            // Section 3: double-clicking horizontal divider collapses split back to 100% live view.
            if let Some(tab) = s.active_tab_mut() {
                tab.engine.scroll_to_bottom();
            }
        })
        .on_drag(move |s: &mut AppState, drag: &mut Drag, _tx: &mut Tx| {
            match drag.phase {
                Phase::Down => {
                    drag.data = s.split_ratio;
                }
                Phase::Move | Phase::Up => {
                    let base = if drag.data > 0.0 { drag.data } else { start_ratio };
                    let next = (base + drag.dy / vh)
                        .clamp(crate::state::MIN_SPLIT_RATIO, crate::state::MAX_SPLIT_RATIO);
                    s.split_ratio = next;
                    s.persist_window_layout_if_changed();
                }
            }
        })
        .child(el().w_full().h(1.0).fill(c.divider))
}

/// Translucent overlay scrollbar rendered on the right edge of the terminal viewport
/// (or top 75% scrollback pane when split is active). Zero columns stolen when hidden.
fn overlay_scrollbar(state: &AppState, track_h: f32) -> El {
    let c = state.chrome();
    let opacity = state.scrollbar_opacity();
    let (history, offset, screen_rows) = state.active_tab().map_or((0, 0, 24), |t| {
        (
            t.engine.history_size(),
            t.engine.display_offset(),
            usize::from(t.engine.rows()),
        )
    });

    let total_lines = history + screen_rows;
    let track_inner = (track_h - 8.0).max(24.0);
    let thumb_h = if total_lines > 0 {
        ((screen_rows as f32 / total_lines as f32) * track_inner).clamp(24.0, track_inner)
    } else {
        track_inner
    };
    let travel = (track_inner - thumb_h).max(1.0);
    // offset == history => top (y = 0); offset == 0 => bottom (y = travel)
    let frac_from_top = if history > 0 {
        1.0 - (offset as f32 / history as f32).clamp(0.0, 1.0)
    } else {
        1.0
    };
    let thumb_y = 4.0 + frac_from_top * travel;

    let mut hit_zone = el()
        .key("overlay-scrollbar")
        .pin(None, Some(0.0), Some(0.0), None)
        .size(SCROLLBAR_HIT_W, track_h)
        .cursor(Cursor::Pointer)
        .transition(Transition::none())
        .on_hover_change(|s: &mut AppState, hovering, tx: &mut Tx| {
            s.scrollbar_hovered = hovering;
            s.poke_scrollbar();
            s.schedule_scrollbar_wake(tx);
        })
        .on_drag(move |s: &mut AppState, drag: &mut Drag, tx: &mut Tx| {
            match drag.phase {
                Phase::Down => {
                    s.scrollbar_dragging = true;
                    s.poke_scrollbar();
                    if drag.y >= thumb_y && drag.y <= thumb_y + thumb_h {
                        // Pressing inside the thumb preserves the exact grab offset without jumping.
                        drag.data = drag.y - thumb_y;
                    } else {
                        // Clicking the track jumps the thumb center directly to the pointer.
                        drag.data = thumb_h * 0.5;
                        jump_scrollbar_to_y(s, drag.y, drag.data, track_inner, thumb_h);
                    }
                    s.schedule_scrollbar_wake(tx);
                }
                Phase::Move => {
                    s.poke_scrollbar();
                    jump_scrollbar_to_y(s, drag.y, drag.data, track_inner, thumb_h);
                }
                Phase::Up => {
                    s.scrollbar_dragging = false;
                    s.poke_scrollbar();
                    s.schedule_scrollbar_wake(tx);
                }
            }
        });

    if opacity > 0.0 && history > 0 {
        let track = el()
            .key("overlay-scrollbar-track")
            .pin(None, Some(2.0), Some(3.0), Some(2.0))
            .w(SCROLLBAR_W)
            .radius(SCROLLBAR_W * 0.5)
            .fill(c.scrollbar_track)
            .opacity(opacity);

        let thumb = el()
            .key("overlay-scrollbar-thumb")
            .pin(None, Some(thumb_y), Some(4.0), None)
            .size(SCROLLBAR_W - 2.0, thumb_h)
            .radius((SCROLLBAR_W - 2.0) * 0.5)
            .fill(c.scrollbar_thumb)
            .opacity(opacity);

        hit_zone = hit_zone.child(track).child(thumb);
    }

    hit_zone
}

fn jump_scrollbar_to_y(
    state: &mut AppState,
    local_y: f32,
    grab_offset: f32,
    track_inner: f32,
    thumb_h: f32,
) {
    let travel = (track_inner - thumb_h).max(1.0);
    let clamped = (local_y - 4.0 - grab_offset).clamp(0.0, travel);
    let frac_from_top = clamped / travel;
    if let Some(tab) = state.active_tab_mut() {
        let history = tab.engine.history_size();
        let target_offset = ((1.0 - frac_from_top) * history as f32).round() as usize;
        tab.engine.scroll_to_offset(target_offset);
    }
}
