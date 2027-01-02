use rune::{Cursor, GesturePhase, PhysicalInput, PointerButton, WheelEvent};

use super::*;

fn cell_center(rt: &Runtime<AppState>, col: usize, row: usize) -> (f32, f32) {
    let (_, _, m) = rt.state.compute_grid_dims();
    let grid = rt
        .elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some("live-grid"))
        .expect("live-grid element must be present");
    (
        grid.rect[0] + (col as f32 + 0.5) * m.cell_w,
        grid.rect[1] + (row as f32 + 0.5) * m.cell_h,
    )
}

fn take_writes(rt: &Runtime<AppState>) -> Vec<Vec<u8>> {
    rt.state.active_tab().unwrap().take_test_pty_writes()
}

#[test]
fn mouse_reporting_forwards_all_buttons_encodings_and_updates_cursor() {
    let mut rt = make_headless_app();
    let (x, y) = cell_center(&rt, 3, 2);

    // Normal mode: I-beam text cursor
    rt.pointer_move(x, y);
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.cursor(), Cursor::Text);

    // Enable SGR click reporting (1000 + 1006): default arrow cursor
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.feed(b"\x1b[?1000h\x1b[?1006h");
    });
    rt.frame(1.0 / 60.0);
    rt.pointer_move(x, y);
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.cursor(), Cursor::Default);
    assert!(take_writes(&rt).is_empty(), "mode 1000 must not emit bare hover motion");

    // Left click at (col=3, row=2) -> 1-based (4, 3)
    rt.pointer_down(x, y);
    rt.frame(1.0 / 60.0);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);
    assert_eq!(
        take_writes(&rt),
        vec![b"\x1b[<0;4;3M".to_vec(), b"\x1b[<0;4;3m".to_vec()]
    );

    // Middle click -> button 1
    rt.button_down(x, y, PointerButton::Middle);
    rt.frame(1.0 / 60.0);
    rt.button_up(x, y, PointerButton::Middle);
    rt.frame(1.0 / 60.0);
    assert_eq!(
        take_writes(&rt),
        vec![b"\x1b[<1;4;3M".to_vec(), b"\x1b[<1;4;3m".to_vec()]
    );

    // Right click -> button 2, and context menu must NOT open
    rt.secondary_down(x, y);
    rt.frame(1.0 / 60.0);
    rt.secondary_up(x, y);
    rt.frame(1.0 / 60.0);
    assert_eq!(
        take_writes(&rt),
        vec![b"\x1b[<2;4;3M".to_vec(), b"\x1b[<2;4;3m".to_vec()]
    );
    assert!(rt.state.context_menu.is_none());

    // Back (128) & Forward (129) extra buttons
    rt.button_down(x, y, PointerButton::Back);
    rt.frame(1.0 / 60.0);
    rt.button_up(x, y, PointerButton::Back);
    rt.frame(1.0 / 60.0);
    assert_eq!(
        take_writes(&rt),
        vec![b"\x1b[<128;4;3M".to_vec(), b"\x1b[<128;4;3m".to_vec()]
    );

    rt.button_down(x, y, PointerButton::Forward);
    rt.frame(1.0 / 60.0);
    rt.button_up(x, y, PointerButton::Forward);
    rt.frame(1.0 / 60.0);
    assert_eq!(
        take_writes(&rt),
        vec![b"\x1b[<129;4;3M".to_vec(), b"\x1b[<129;4;3m".to_vec()]
    );

    // Switch to Legacy X10/Normal encoding (?1006l)
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.feed(b"\x1b[?1006l");
    });
    rt.frame(1.0 / 60.0);
    rt.pointer_down(x, y);
    rt.frame(1.0 / 60.0);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);
    assert_eq!(
        take_writes(&rt),
        vec![
            vec![0x1b, b'[', b'M', 32, 32 + 4, 32 + 3],
            vec![0x1b, b'[', b'M', 32 + 3, 32 + 4, 32 + 3],
        ]
    );
}

#[test]
fn mouse_drag_motion_deduplicates_cells_and_pairs_release_on_cancel() {
    let mut rt = make_headless_app();
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.feed(b"\x1b[?1002h\x1b[?1006h");
    });
    rt.frame(1.0 / 60.0);

    let (_, _, m) = rt.state.compute_grid_dims();
    let (x0, y0) = cell_center(&rt, 2, 3);
    let (x1, y1) = cell_center(&rt, 3, 3);

    rt.pointer_down(x0, y0);
    rt.frame(1.0 / 60.0);
    assert_eq!(take_writes(&rt), vec![b"\x1b[<0;3;4M".to_vec()]);

    // Sub-cell jitter within cell (2, 3) must NOT emit duplicate motion reports
    rt.pointer_move(x0 + m.cell_w * 0.1, y0);
    rt.frame(1.0 / 60.0);
    rt.pointer_move(x0 + m.cell_w * 0.2, y0);
    rt.frame(1.0 / 60.0);
    assert!(take_writes(&rt).is_empty());

    // Moving into cell (3, 3) emits one drag motion report (0 | 32 = 32)
    rt.pointer_move(x1, y1);
    rt.frame(1.0 / 60.0);
    assert_eq!(take_writes(&rt), vec![b"\x1b[<32;4;4M".to_vec()]);

    // Even if mouse reporting turns off mid-drag and pointer cancels, paired Release is delivered
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.feed(b"\x1b[?1002l");
    });
    rt.cancel_pointer();
    rt.frame(1.0 / 60.0);
    assert_eq!(take_writes(&rt), vec![b"\x1b[<0;4;4m".to_vec()]);
}

#[test]
fn mouse_any_event_hover_motion_deduplicates_resets_on_leave_and_respects_shift() {
    let mut rt = make_headless_app();
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.feed(b"\x1b[?1003h\x1b[?1006h");
    });
    rt.frame(1.0 / 60.0);

    let (_, _, m) = rt.state.compute_grid_dims();
    let (x4, y2) = cell_center(&rt, 4, 2);
    let (x5, _) = cell_center(&rt, 5, 2);
    let (x6, _) = cell_center(&rt, 6, 2);

    rt.pointer_move(x4, y2);
    rt.frame(1.0 / 60.0);
    assert_eq!(take_writes(&rt), vec![b"\x1b[<35;5;3M".to_vec()]);

    // Same cell -> deduplicated
    rt.pointer_move(x4 + m.cell_w * 0.15, y2);
    rt.frame(1.0 / 60.0);
    assert!(take_writes(&rt).is_empty());

    // Adjacent cell -> emitted
    rt.pointer_move(x5, y2);
    rt.frame(1.0 / 60.0);
    assert_eq!(take_writes(&rt), vec![b"\x1b[<35;6;3M".to_vec()]);

    // Leave viewport -> resets last_mouse_cell so re-entering (5, 2) emits again
    rt.pointer_leave();
    rt.frame(1.0 / 60.0);
    rt.pointer_move(x5, y2);
    rt.frame(1.0 / 60.0);
    assert_eq!(take_writes(&rt), vec![b"\x1b[<35;6;3M".to_vec()]);

    // Holding Shift suppresses DECSET 1003 hover reporting
    rt.physical_input(PhysicalInput::Modifiers(Mods::SHIFT));
    rt.frame(1.0 / 60.0);
    rt.pointer_move(x6, y2);
    rt.frame(1.0 / 60.0);
    assert!(take_writes(&rt).is_empty());
}

#[test]
fn mouse_shift_override_allows_local_selection_and_right_click_link_menu() {
    let mut rt = make_headless_app();
    rt.update(|s, _| {
        s.active_tab_mut()
            .unwrap()
            .engine
            .feed(b"visit https://example.com/demo ok\r\n\x1b[?1000h\x1b[?1006h");
    });
    rt.frame(1.0 / 60.0);

    // URL starts at col 6 ("https://example.com/demo") on row 0
    let (url_x, url_y) = cell_center(&rt, 12, 0);
    let (sel_start_x, sel_y) = cell_center(&rt, 0, 0);
    let (sel_end_x, _) = cell_center(&rt, 4, 0);

    // Without Shift: right-click goes to TUI, no context menu
    rt.secondary_down(url_x, url_y);
    rt.frame(1.0 / 60.0);
    rt.secondary_up(url_x, url_y);
    rt.frame(1.0 / 60.0);
    assert_eq!(
        take_writes(&rt),
        vec![b"\x1b[<2;13;1M".to_vec(), b"\x1b[<2;13;1m".to_vec()]
    );
    assert!(rt.state.context_menu.is_none());

    // With Shift held: left-drag selects "visit" locally with zero PTY writes
    rt.physical_input(PhysicalInput::Modifiers(Mods::SHIFT));
    rt.frame(1.0 / 60.0);
    rt.pointer_down(sel_start_x, sel_y);
    rt.frame(1.0 / 60.0);
    rt.pointer_move(sel_end_x, sel_y);
    rt.frame(1.0 / 60.0);
    rt.pointer_up(sel_end_x, sel_y);
    rt.frame(1.0 / 60.0);
    assert!(take_writes(&rt).is_empty());
    assert_eq!(
        rt.state.active_tab().unwrap().engine.selected_text().as_deref(),
        Some("visit")
    );

    // Shift + right-click over URL opens local context menu with exact link & selection
    rt.secondary_down(url_x, url_y);
    rt.frame(1.0 / 60.0);
    rt.secondary_up(url_x, url_y);
    rt.frame(1.0 / 60.0);
    assert!(take_writes(&rt).is_empty());
    let menu = rt
        .state
        .context_menu
        .as_ref()
        .expect("Shift+right-click must open context menu on Linux");
    assert_eq!(menu.selected_text.as_deref(), Some("visit"));
    assert_eq!(menu.link_url.as_deref(), Some("https://example.com/demo"));
}

fn wheel_ev(x: f32, y: f32, dx: f32, dy: f32, mods: Mods) -> WheelEvent {
    let mut ev = WheelEvent::default();
    ev.x = x;
    ev.y = y;
    ev.dx = dx;
    ev.dy = dy;
    ev.mods = mods;
    ev.phase = GesturePhase::Began;
    ev
}

#[test]
fn mouse_wheel_supports_vertical_horizontal_alt_scroll_1007_and_shift_override() {
    let mut rt = make_headless_app();
    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        for i in 0..80 {
            tab.engine.feed(format!("line-{i:02}\r\n").as_bytes());
        }
        tab.engine.feed(b"\x1b[?1000h\x1b[?1006h");
    });
    rt.frame(1.0 / 60.0);

    let (_, _, m) = rt.state.compute_grid_dims();
    let step = m.cell_h * 0.7;
    let (x, y) = cell_center(&rt, 5, 4);

    // Mouse-reporting wheel: 2 steps up + 1 step right -> batched in one PTY write
    rt.wheel_event(wheel_ev(x, y, -(step * 1.1), step * 2.1, Mods::NONE));
    rt.frame(1.0 / 60.0);
    assert_eq!(
        take_writes(&rt),
        vec![b"\x1b[<64;6;5M\x1b[<64;6;5M\x1b[<67;6;5M".to_vec()]
    );
    assert_eq!(rt.state.active_tab().unwrap().engine.display_offset(), 0);

    // Shift + wheel overrides mouse reporting and scrolls local scrollback
    rt.wheel_event(wheel_ev(x, y, 0.0, step * 3.1, Mods::SHIFT));
    rt.frame(1.0 / 60.0);
    assert!(take_writes(&rt).is_empty());
    assert_eq!(rt.state.active_tab().unwrap().engine.display_offset(), 3);

    // Enter alt-screen without mouse reporting: DECSET 1007 enabled by default -> Up/Down arrows
    rt.update(|s, _| {
        s.active_tab_mut()
            .unwrap()
            .engine
            .feed(b"\x1b[?1000l\x1b[?1049h\x1b[?1h");
    });
    rt.frame(1.0 / 60.0);
    rt.wheel_event(wheel_ev(x, y, 0.0, -(step * 2.1), Mods::NONE));
    rt.frame(1.0 / 60.0);
    assert_eq!(take_writes(&rt), vec![b"\x1bOB\x1bOB".to_vec()]);

    // Disable DECSET 1007 -> wheel in alt-screen sends nothing
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.feed(b"\x1b[?1007l");
    });
    rt.frame(1.0 / 60.0);
    rt.wheel_event(wheel_ev(x, y, 0.0, step * 2.1, Mods::NONE));
    rt.frame(1.0 / 60.0);
    assert!(take_writes(&rt).is_empty());
}

#[test]
fn osc133_right_click_context_menu_offers_and_copies_command_and_output() {
    let mut rt = make_headless_app();
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.feed(
            b"\x1b]133;A\x07$ \x1b]133;B\x07echo hello\r\n\x1b]133;C\x07hello\r\nworld\r\n\x1b]133;D;0\x07",
        );
    });
    rt.frame(1.0 / 60.0);

    // Right-click on the command's output row (row 1) -> context menu exposes Copy Command & Copy Output.
    let (x, y) = cell_center(&rt, 2, 1);
    rt.secondary_down(x, y);
    rt.frame(1.0 / 60.0);
    rt.secondary_up(x, y);
    rt.frame(1.0 / 60.0);

    let menu = rt
        .state
        .context_menu
        .as_ref()
        .expect("right-click on OSC 133 block must open context menu");
    assert_eq!(menu.command_text.as_deref(), Some("echo hello"));
    assert_eq!(menu.output_text.as_deref(), Some("hello\nworld"));

    // Click "Copy Output" item -> copies exact output and dismisses menu.
    let (bx, by) = rt
        .find("ctx-copy-output")
        .expect("ctx-copy-output menu item must be rendered");
    rt.pointer_down(bx, by);
    rt.frame(1.0 / 60.0);
    rt.pointer_up(bx, by);
    rt.frame(1.0 / 60.0);
    assert!(rt.state.context_menu.is_none());
    let copied_out = rt
        .take_copy_request()
        .expect("clicking Copy Output must copy command output");
    assert_eq!(copied_out.content().text(), "hello\nworld");

    // Re-open menu and click "Copy Command".
    rt.secondary_down(x, y);
    rt.frame(1.0 / 60.0);
    rt.secondary_up(x, y);
    rt.frame(1.0 / 60.0);
    let (cx, cy) = rt
        .find("ctx-copy-command")
        .expect("ctx-copy-command menu item must be rendered");
    rt.pointer_down(cx, cy);
    rt.frame(1.0 / 60.0);
    rt.pointer_up(cx, cy);
    rt.frame(1.0 / 60.0);
    let copied_cmd = rt
        .take_copy_request()
        .expect("clicking Copy Command must copy command text");
    assert_eq!(copied_cmd.content().text(), "echo hello");

    // Right-click on a blank row below the finished block -> no context menu.
    let (empty_x, empty_y) = cell_center(&rt, 2, 10);
    rt.secondary_down(empty_x, empty_y);
    rt.frame(1.0 / 60.0);
    rt.secondary_up(empty_x, empty_y);
    rt.frame(1.0 / 60.0);
    assert!(rt.state.context_menu.is_none());
}

