use super::*;
use crate::fonts::{BUNDLED_FONTS, TERMINAL_FONT_FAMILY};
use rune::render::cpu_boot::{CpuPainter, Scene, Target};
use rune::text::TextSystem;
use rune::{Cx, El, Env, Runtime, col, grid};
use term_core::terminal::{GridPos, TerminalEngine};

struct RenderTestState {
    engine: TerminalEngine,
}

fn test_view(s: &RenderTestState, cx: &mut Cx<RenderTestState>) -> El {
    let scale = cx.env().scale;
    let m = CellMetrics::measure(scale);
    let snap = s.engine.snapshot_rows(0, usize::from(s.engine.rows()));
    let rows = build_grid_rows(&snap, m, scale, &GridOverlay::default());
    col().w_full().h_full().fill(BG_BLACK).child(
        grid(s.engine.cols(), m.cell_w, m.cell_h, rows).key("grid"),
    )
}

#[test]
fn matches_for_line_indexes_multiline_and_single_line_matches() {
    let m = |sl, sc, el, ec| SearchMatch {
        start: GridPos::new(sl, sc),
        end: GridPos::new(el, ec),
    };
    let matches = vec![
        m(-2, 1, -1, 3),
        m(0, 0, 0, 4),
        m(2, 1, 4, 2),
        m(5, 0, 5, 0),
    ];
    assert!(matches_for_line(&matches, -3).is_empty());
    assert_eq!(matches_for_line(&matches, -2), &matches[0..1]);
    assert_eq!(matches_for_line(&matches, -1), &matches[0..1]);
    assert_eq!(matches_for_line(&matches, 0), &matches[1..2]);
    assert_eq!(matches_for_line(&matches, 2), &matches[2..3]);
    assert_eq!(matches_for_line(&matches, 3), &matches[2..3]);
    assert_eq!(matches_for_line(&matches, 4), &matches[2..3]);
    assert_eq!(matches_for_line(&matches, 5), &matches[3..4]);
    assert!(matches_for_line(&matches, 6).is_empty());
}

#[test]
fn seamless_solid_backgrounds_blocks_box_drawing_shades_and_powerline_across_scales() {
    for scale in [1.0_f32, 1.25_f32, 1.5_f32, 1.75_f32, 2.0_f32] {
        let mut engine = TerminalEngine::new(16, 6);
        engine.feed(
            concat!(
                "\x1b[48;2;220;40;40m        \x1b[0m\r\n",
                "\x1b[48;2;220;40;40m        \x1b[0m\r\n",
                "\x1b[38;2;40;220;80m████▀▄▌▐\x1b[0m\r\n",
                "\x1b[38;2;200;200;255m┌─┬─┐\x1b[0m\r\n",
                "\x1b[38;2;200;200;255m├─┼─┤\x1b[0m\r\n",
                "\x1b[38;2;255;200;40m░▒▓\u{E0B0}\x1b[0m",
            )
            .as_bytes(),
        );

        let ts = TextSystem::new(BUNDLED_FONTS, (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY));
        let m = CellMetrics::measure(scale);
        let w_pt = 16.0 * m.cell_w;
        let h_pt = 6.0 * m.cell_h;
        let px_w = (w_pt * scale).round() as u32;
        let px_h = (h_pt * scale).round() as u32;
        let col_x = |c: u32| ((c as f32 * m.cell_w) * scale).round() as u32;
        let row_y = |r: u32| ((r as f32 * m.cell_h) * scale).round() as u32;

        let mut rt = Runtime::with_text(
            RenderTestState { engine },
            test_view,
            (w_pt, h_pt),
            Env::new(true, scale),
            ts,
        );
        rt.frame(0.0);

        let mut buf = vec![0u8; (px_w * px_h * 4) as usize];
        let scene =
            Scene::new(&rt.instances, &rt.text.atlas, &rt.images, (px_w, px_h), [0.0; 4]);
        CpuPainter::new(1).paint(&scene, &mut Target::new(&mut buf, px_w, px_h)).unwrap();

        let rgba = |x: u32, y: u32| {
            let o = ((y * px_w + x) * 4) as usize;
            [buf[o + 2], buf[o + 1], buf[o], buf[o + 3]]
        };

        for y in 0..row_y(2) {
            for x in 0..col_x(8) {
                let p = rgba(x, y);
                assert!(
                    p[0] > 200 && p[1] < 60 && p[2] < 60,
                    "hairline seam in solid background at scale={scale} ({x},{y}): {p:?}"
                );
            }
        }

        for y in row_y(2)..row_y(3) {
            for x in 0..col_x(4) {
                let p = rgba(x, y);
                assert!(
                    p[1] > 200 && p[0] < 60,
                    "hairline seam in full blocks at scale={scale} ({x},{y}): {p:?}"
                );
            }
        }

        let row3_mid_y = (row_y(3) + row_y(4)) / 2;
        let mut h_lit_across_boundary = false;
        for dy in 0..=2 {
            let y = row3_mid_y.saturating_sub(1) + dy;
            if rgba(col_x(1), y)[2] > 180 && rgba(col_x(1) - 1, y)[2] > 180 {
                h_lit_across_boundary = true;
            }
        }
        assert!(
            h_lit_across_boundary,
            "box-drawing horizontal junction gap between col 0 and col 1 at scale={scale}"
        );

        let col0_mid_x = col_x(1) / 2;
        let mut v_lit_across_boundary = false;
        for dx in 0..=2 {
            let x = col0_mid_x.saturating_sub(1) + dx;
            if rgba(x, row_y(4) - 1)[2] > 180 && rgba(x, row_y(4))[2] > 180 {
                v_lit_across_boundary = true;
            }
        }
        assert!(
            v_lit_across_boundary,
            "box-drawing vertical junction gap between row 3 and row 4 at scale={scale}"
        );

        let row5_mid_y = (row_y(5) + row_y(6)) / 2;
        let s0 = rgba(col_x(1) / 2, row5_mid_y)[0];
        let s1 = rgba((col_x(1) + col_x(2)) / 2, row5_mid_y)[0];
        let s2 = rgba((col_x(2) + col_x(3)) / 2, row5_mid_y)[0];
        assert!(
            s0 > 20 && s0 < s1 && s1 < s2,
            "shades must increase smoothly at scale={scale}: {s0} < {s1} < {s2}"
        );

        let pl_left = rgba(col_x(3) + 1, row5_mid_y);
        let pl_tr = rgba(col_x(4) - 1, row_y(5) + 1);
        assert!(pl_left[0] > 180, "Powerline arrow body not lit at scale={scale}: {pl_left:?}");
        assert!(
            pl_tr[0] < 30,
            "Powerline arrow corner should be background at scale={scale}: {pl_tr:?}"
        );
    }
}

#[test]
fn long_line_text_cursor_and_powerline_stay_aligned_across_scales() {
    for scale in [1.0_f32, 1.25_f32, 1.5_f32, 1.7_f32, 1.75_f32, 2.0_f32] {
        let ts = TextSystem::new(BUNDLED_FONTS, (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY));
        let m = CellMetrics::measure(scale);
        let mut engine = TerminalEngine::new(120, 3);
        let line = format!("\x1b[1m{}\x1b[0m{}\x1b[3m{}\x1b[0mM\u{E0B0}", "M".repeat(40), " ".repeat(14), "M".repeat(40));
        engine.feed(line.as_bytes());
        let mut rt = Runtime::with_text(
            RenderTestState { engine },
            |s: &RenderTestState, cx: &mut Cx<RenderTestState>| {
                let scale = cx.env().scale;
                let m = CellMetrics::measure(scale);
                let snap = s.engine.snapshot_rows(0, usize::from(s.engine.rows()));
                let overlay = GridOverlay {
                    cursor: Some((0, 96, TermCursorShape::Beam, true)),
                    focused: true,
                    ..GridOverlay::default()
                };
                let rows = build_grid_rows(&snap, m, scale, &overlay);
                col().w_full().h_full().fill(BG_BLACK).child(
                    grid(s.engine.cols(), m.cell_w, m.cell_h, rows)
                        .key("grid")
                        .grid_caret(96, 0)
                        .grid_caret_color(cursor_color()),
                )
            },
            (120.0 * m.cell_w, 3.0 * m.cell_h),
            Env::new(true, scale),
            ts,
        );
        rt.frame(0.0);

        let measured_adv =
            rune::text::measure(&"M".repeat(100), &[], terminal_text_style(), None).0 / 100.0;
        assert!(
            (m.cell_w - measured_adv).abs() < 0.005,
            "cell_w={} drifted from measured font advance {} at scale={scale}",
            m.cell_w,
            measured_adv
        );

        let glyphs: Vec<_> = rt.instances.iter().filter(|i| i.params[1] == 2.0).collect();
        let first_x = glyphs[0].rect[0];
        let col94_x = glyphs.last().unwrap().rect[0] - first_x;
        let expected_col94 = 94.0 * m.cell_w * scale;
        assert!(
            (col94_x - expected_col94).abs() < 1.5,
            "col 94 glyph drifted at scale={scale}: actual={col94_x:.2}px expected={expected_col94:.2}px"
        );

        // Solid block caret at col 96 sits right at snapped col 96 * cell_w * scale.
        let caret = rt
            .instances
            .iter()
            .find(|i| i.params[1] == 0.0 && i.rect[2] > 4.0 && i.rect[2] < 30.0 && i.rect[0] > 500.0)
            .expect("block caret instance at col 96");
        let expected_caret_x = (96.0 * m.cell_w * scale).round();
        assert!(
            (caret.rect[0] - expected_caret_x).abs() <= 1.0,
            "caret x drifted at scale={scale}: actual={:.2} expected={expected_caret_x:.2}",
            caret.rect[0]
        );
    }
}

#[test]
fn build_grid_rows_from_engine_matches_snapshot_and_coalesces_spans() {
    let mut engine = TerminalEngine::new(24, 2);
    engine.feed(b"\x1b[1;31mhello\x1b[0m \x1b[32mworld\x1b[0m");
    let m = CellMetrics::measure(1.0);
    let overlay = GridOverlay::default();
    let snap = engine.snapshot_rows(0, 2);
    let from_snap = build_grid_rows(&snap, m, 1.0, &overlay);
    let from_engine = build_grid_rows_from_engine(&engine, 0, 2, m, 1.0, &overlay);
    assert_eq!(from_snap.len(), from_engine.len());
    assert_eq!(from_snap[0].text(), from_engine[0].text());
    // "hello" (bold+red) and "world" (green) should coalesce into 2 spans total.
    assert_eq!(from_engine[0].spans().len(), 2);
    assert_eq!(from_snap[0].spans().len(), 2);
    assert_eq!(from_engine[0].spans()[0].start, 0);
    assert_eq!(from_engine[0].spans()[0].end, 5);
    assert_eq!(from_engine[0].spans()[1].start, 6);
    assert_eq!(from_engine[0].spans()[1].end, 11);
}

#[test]
fn grid_row_cache_reuses_rc_across_idle_typing_scrolling_and_overlays() {
    let mut engine = TerminalEngine::new(40, 6);
    for i in 0..12 {
        engine.feed(format!("line-{i:02}: hello world\r\n").as_bytes());
    }
    engine.feed(b"prompt> ");
    let m = CellMetrics::measure(1.0);
    let mut cache = GridRowCache::new();
    let overlay = GridOverlay {
        cursor: Some((5, 8, TermCursorShape::Block, true)),
        focused: true,
        ..GridOverlay::default()
    };

    // 1. Identical frame reuses every Rc<GridRow> pointer (line fast path).
    let f1 = cache.build_rows(&engine, 0, 6, m, 1.0, &overlay, GridPaneSlot::Live);
    let f2 = cache.build_rows(&engine, 0, 6, m, 1.0, &overlay, GridPaneSlot::Live);
    for (a, b) in f1.iter().zip(f2.iter()) {
        assert!(Rc::ptr_eq(a, b), "unchanged frame must reuse exact Rc<GridRow>");
    }

    // 2. Typing on the prompt row only rebuilds that row; all earlier rows keep the same Rc.
    engine.feed(b"ls");
    let overlay2 = GridOverlay {
        cursor: Some((5, 10, TermCursorShape::Block, true)),
        focused: true,
        ..GridOverlay::default()
    };
    let f3 = cache.build_rows(&engine, 0, 6, m, 1.0, &overlay2, GridPaneSlot::Live);
    for r in 0..5 {
        assert!(Rc::ptr_eq(&f1[r], &f3[r]), "unmodified row {r} must keep Rc<GridRow>");
    }
    assert!(!Rc::ptr_eq(&f1[5], &f3[5]), "edited prompt row must rebuild");

    // 3. Scrolling up by 1 line shifts rows down by 1 slot and reuses Rc<GridRow> pointers!
    let top_before = cache.build_rows(&engine, -4, 4, m, 1.0, &GridOverlay::default(), GridPaneSlot::Scrollback);
    let top_scrolled = cache.build_rows(&engine, -5, 4, m, 1.0, &GridOverlay::default(), GridPaneSlot::Scrollback);
    for i in 0..3 {
        assert!(
            Rc::ptr_eq(&top_before[i], &top_scrolled[i + 1]),
            "scroll-shifted row {i} must reuse exact Rc<GridRow> for Rune DrawnRow translation"
        );
    }

    // 4. Adding a search match only invalidates the matched line and matches uncached output.
    let matches = vec![SearchMatch {
        start: GridPos::new(1, 0),
        end: GridPos::new(1, 4),
    }];
    let search_overlay = GridOverlay {
        search_matches: &matches,
        active_match: Some(0),
        cursor: Some((5, 10, TermCursorShape::Block, true)),
        focused: true,
        ..GridOverlay::default()
    };
    let f4 = cache.build_rows(&engine, 0, 6, m, 1.0, &search_overlay, GridPaneSlot::Live);
    let uncached = build_grid_rows_from_engine(&engine, 0, 6, m, 1.0, &search_overlay);
    assert!(!Rc::ptr_eq(&f3[1], &f4[1]), "matched row must invalidate");
    assert!(Rc::ptr_eq(&f3[0], &f4[0]), "unmatched row 0 must keep Rc<GridRow>");
    assert!(Rc::ptr_eq(&f3[2], &f4[2]), "unmatched row 2 must keep Rc<GridRow>");
    assert_eq!(f4[1].text(), uncached[1].text());
    assert_eq!(f4[1].fills.len(), uncached[1].fills.len());
}

