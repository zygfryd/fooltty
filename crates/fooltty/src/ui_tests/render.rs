use super::*;

fn write_bgra_as_png(path: &str, bgra: &[u8], width: u32, height: u32) {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }
    fn adler32(data: &[u8]) -> u32 {
        let mut a: u32 = 1;
        let mut b: u32 = 0;
        for &byte in data {
            a = (a + u32::from(byte)) % 65521;
            b = (b + a) % 65521;
        }
        (b << 16) | a
    }
    fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], payload: &[u8]) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        let c = crc32(&out[start..]);
        out.extend_from_slice(&c.to_be_bytes());
    }

    let row_bytes = (width as usize) * 4;
    let mut raw = Vec::with_capacity((row_bytes + 1) * height as usize);
    for y in 0..height as usize {
        raw.push(0);
        let row = &bgra[y * row_bytes..(y + 1) * row_bytes];
        for px in row.as_chunks::<4>().0 {
            raw.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
        }
    }

    let mut zlib = Vec::with_capacity(raw.len() + 64);
    zlib.extend_from_slice(&[0x78, 0x01]);
    let mut pos = 0;
    while pos < raw.len() {
        let chunk_len = (raw.len() - pos).min(65535);
        let is_final = u8::from(pos + chunk_len == raw.len());
        zlib.push(is_final);
        let len16 = chunk_len as u16;
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&(!len16).to_le_bytes());
        zlib.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 128);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &zlib);
    push_chunk(&mut png, b"IEND", &[]);
    std::fs::write(path, png).expect("write PNG snapshot");
}

#[test]
fn full_ui_cpu_render_snapshot_and_optional_png_dump() {
    use rune::render::cpu_boot::{CpuPainter, Scene, Target};

    let mut rt = make_headless_app();
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);

    rt.update(|s, _| {
        s.active_tab_id = s.tabs[0].id;
        s.tabs[0].engine.feed(b"\x1b]0;zsh \xe2\x80\x94 ~/projects/fooltty\x07");
        for i in 1..=70 {
            let line = if i % 7 == 0 {
                format!("\x1b[32m[ok]\x1b[0m build step {i:02}: \x1b[1;36mfooltty\x1b[0m compiled target cleanly\r\n")
            } else {
                format!("\x1b[90m{i:03}\x1b[0m  checking crate dependency graph for target #{i}\r\n")
            };
            s.tabs[0].engine.feed(line.as_bytes());
        }
        s.tabs[0].engine.feed(
            concat!(
                "\x1b[38;2;120;180;255m┌──────────────────────┬──────────────┐\x1b[0m\r\n",
                "\x1b[38;2;120;180;255m│\x1b[0m \x1b[1mComponent\x1b[0m            \x1b[38;2;120;180;255m│\x1b[0m \x1b[1mStatus\x1b[0m       \x1b[38;2;120;180;255m│\x1b[0m\r\n",
                "\x1b[38;2;120;180;255m├──────────────────────┼──────────────┤\x1b[0m\r\n",
                "\x1b[38;2;120;180;255m│\x1b[0m fooltty grid + PTY   \x1b[38;2;120;180;255m│\x1b[0m \x1b[32mPASS ████▓▒░\x1b[0m \x1b[38;2;120;180;255m│\x1b[0m\r\n",
                "\x1b[38;2;120;180;255m└──────────────────────┴──────────────┘\x1b[0m\r\n",
                "\x1b[48;2;36;94;170;38;2;255;255;255m fooltty \x1b[48;2;42;122;74;38;2;36;94;170m\u{E0B0}\x1b[38;2;255;255;255m main \x1b[0;38;2;42;122;74m\u{E0B0}\x1b[0m cargo test --workspace\r\n",
            )
            .as_bytes(),
        );

        s.tabs[1].engine.feed(
            b"\x1b]0;build-server-prod-eu-west-1 \xe2\x80\x94 tail -f /var/log/deploy.log\x07",
        );
        s.tabs[1].bell_unread = true;

        let t2_id = s.tabs[2].id;
        s.tabs[2].engine.feed(b"\x1b]0;ssh deploy@prod.internal\x07");
        let (req, _rx) = PendingSignRequest::new_for_test(
            99,
            t2_id,
            CallerAttribution {
                pid: 4040,
                exe_path: "/usr/bin/ssh".into(),
                cmdline: "ssh deploy@prod.internal".into(),
                is_setuid_fallback: false,
            },
            SshKeyDetails {
                key_blob: b"key-tab-2".to_vec(),
                key_type: "ssh-ed25519".into(),
                sha256_fingerprint: "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdef".into(),
                comment: "prod-deploy@fooltty".into(),
            },
        );
        s.tabs[2].ssh_sign_queue.push(req);

        s.tabs[3].engine.feed(b"\x1b]0;micro crates/fooltty/src/main.rs\x07");

        s.tabs[0].engine.scroll_delta(22);
        s.poke_scrollbar();
        s.search.open = true;
        s.search.edit = rune::TextEdit::new("fooltty");
        s.refresh_search(false);
    });
    for _ in 0..24 {
        rt.update(|s, _| s.poke_scrollbar());
        rt.frame(1.0 / 60.0);
    }

    let sb_pos = rt.find("overlay-scrollbar-thumb").expect("scrollbar thumb");
    assert!(sb_pos.0 > 980.0, "overlay scrollbar must sit on right edge, got x={}", sb_pos.0);
    let search_pos = rt.find("search-bar").expect("search bar");
    assert!(search_pos.0 > 700.0, "search bar must sit at top-right, got x={}", search_pos.0);

    let (px_w, px_h) = (1000u32, 640u32);
    let mut buf = vec![0u8; (px_w * px_h * 4) as usize];
    let scene = Scene::new(&rt.instances, &rt.text.atlas, &rt.images, (px_w, px_h), [0.0; 4]);
    CpuPainter::new(1).paint(&scene, &mut Target::new(&mut buf, px_w, px_h)).unwrap();

    let non_black_pixels = buf
        .as_chunks::<4>().0.iter()
        .filter(|px| px[0] > 10 || px[1] > 10 || px[2] > 10)
        .count();
    assert!(non_black_pixels > 10_000, "expected rich rendered UI content");

    if let Ok(path) = std::env::var("FOOLTTY_DUMP_PNG") {
        write_bgra_as_png(&path, &buf, px_w, px_h);
    }

    if let Ok(modal_path) = std::env::var("FOOLTTY_DUMP_MODAL_PNG") {
        rt.update(|s, _| {
            s.search.open = false;
            s.active_tab_id = s.tabs[2].id;
        });
        for _ in 0..24 {
            rt.frame(1.0 / 60.0);
        }
        buf.fill(0);
        let scene = Scene::new(&rt.instances, &rt.text.atlas, &rt.images, (px_w, px_h), [0.0; 4]);
        CpuPainter::new(1).paint(&scene, &mut Target::new(&mut buf, px_w, px_h)).unwrap();
        write_bgra_as_png(&modal_path, &buf, px_w, px_h);
    }
}

#[test]
fn block_cursor_is_empty_xor_border_preserving_underlying_character() {
    use rune::render::cpu_boot::{CpuPainter, Scene, Target};

    let (ww, wh) = (700.0_f32, 240.0_f32);
    let bg = [12_u8, 34, 56];
    let expected_border = [bg[0] ^ 255, bg[1] ^ 255, bg[2] ^ 255];

    for scale in [1.0_f32, 2.0_f32] {
        let mut spec = AppSpec::new(
            "cursor-px",
            (ww, wh),
            || AppState::new_headless_unlocked(80, 24),
            root_view,
        );
        spec.fonts = BUNDLED_FONTS;
        spec.families = (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY);
        let mut rt = App::new(spec)
            .on_key_capture(on_key_capture)
            .headless_runtime((ww, wh), Env::new(true, scale));
        rt.update(|s, _| {
            s.window_size = (ww, wh);
            s.scale = scale;
            s.sync_pty_dimensions();
            s.active_tab_mut().unwrap().engine.feed(
                b"\x1b[2J\x1b[H\x1b[48;2;12;34;56m\x1b[38;2;250;250;250mM\x1b[0m\x1b[1;1H",
            );
        });
        rt.frame(0.0);

        let px_w = (ww * scale).round() as u32;
        let px_h = (wh * scale).round() as u32;
        let render = |r: &Runtime<AppState>| {
            let mut buf = vec![0u8; (px_w * px_h * 4) as usize];
            let scene = Scene::new(&r.instances, &r.text.atlas, &r.images, (px_w, px_h), [0.0; 4]);
            CpuPainter::new(1).paint(&scene, &mut Target::new(&mut buf, px_w, px_h)).unwrap();
            buf
        };
        let pixel = |buf: &[u8], x: u32, y: u32| -> [u8; 3] {
            let o = ((y * px_w + x) * 4) as usize;
            [buf[o + 2], buf[o + 1], buf[o]]
        };

        // Capture the same frame with the cursor hidden to isolate cursor contributions.
        rt.update(|s, _| {
            s.active_tab_mut().unwrap().engine.feed(b"\x1b[?25l");
        });
        rt.frame(1.0 / 60.0);
        let base = render(&rt);

        rt.update(|s, _| {
            s.active_tab_mut().unwrap().engine.feed(b"\x1b[?25h\x1b[1;1H");
        });
        rt.frame(1.0 / 60.0);
        let with_cursor = render(&rt);

        let grid = rt
            .elements()
            .into_iter()
            .find(|e| e.key.as_deref() == Some("live-grid"))
            .expect("live-grid element");
        let ox = (grid.rect[0] * scale).round() as u32;
        let oy = (grid.rect[1] * scale).round() as u32;
        let m = crate::fonts::CellMetrics::measure(scale);
        let cw = (m.cell_w * scale).round() as u32;
        let ch = (m.cell_h * scale).round() as u32;

        // Border pixels are the bitwise NOT of the underlying background (XOR with white).
        // Verify all four sides are drawn and every border pixel over bare background XORs.
        let mut saw_top = false;
        let mut saw_bottom = false;
        for x in (ox + 1)..(ox + cw - 1) {
            for (y, seen) in [(oy, &mut saw_top), (oy + ch - 1, &mut saw_bottom)] {
                if pixel(&base, x, y) == bg {
                    assert_eq!(
                        pixel(&with_cursor, x, y),
                        expected_border,
                        "horizontal cursor border at ({x},{y}) scale={scale}"
                    );
                    *seen = true;
                }
            }
        }
        assert!(saw_top && saw_bottom, "horizontal cursor border missing at scale={scale}");

        let mut saw_left = false;
        let mut saw_right = false;
        for y in (oy + 1)..(oy + ch - 1) {
            for (x, seen) in [(ox, &mut saw_left), (ox + cw - 1, &mut saw_right)] {
                if pixel(&base, x, y) == bg {
                    assert_eq!(
                        pixel(&with_cursor, x, y),
                        expected_border,
                        "vertical cursor border at ({x},{y}) scale={scale}"
                    );
                    *seen = true;
                }
            }
        }
        assert!(saw_left && saw_right, "vertical cursor border missing at scale={scale}");

        // Interior stays empty: every non-border pixel, including the glyph, is untouched.
        let mut glyph_pixels = 0usize;
        for y in (oy + 2)..(oy + ch - 2) {
            for x in (ox + 2)..(ox + cw - 2) {
                let before = pixel(&base, x, y);
                let after = pixel(&with_cursor, x, y);
                assert_eq!(
                    before, after,
                    "cursor must not fill interior pixel ({x},{y}) at scale={scale}"
                );
                if before != bg {
                    glyph_pixels += 1;
                }
            }
        }
        assert!(
            glyph_pixels > 0,
            "expected visible glyph pixels inside cursor cell at scale={scale}"
        );
    }
}

#[test]
fn cached_grid_rows_achieve_zero_reshapes_on_idle_and_scroll_frames() {
    let mut rt = make_headless_app();
    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        for i in 0..80 {
            tab.engine.feed(
                format!("\x1b[32m[{i:03}]\x1b[0m build output line with \x1b[1mbold\x1b[0m text\r\n")
                    .as_bytes(),
            );
        }
        tab.engine.feed(b"user@host $ ");
    });
    // Initial frame shapes the visible rows.
    rt.frame(1.0 / 60.0);

    // Idle frame (e.g. scrollbar fade / hover repaint): zero reshapes!
    rt.invalidate();
    rt.frame(2.0 / 60.0);
    assert_eq!(
        rt.stats.shaped, 0,
        "idle repaint with cached GridRows must reshape 0 layouts"
    );

    // Typing one character on the prompt line reshapes at most the edited row (not all 30+ rows).
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.feed(b"a");
    });
    rt.frame(3.0 / 60.0);
    assert!(
        rt.stats.shaped <= 2,
        "typing 1 char should only reshape the prompt row, got {}",
        rt.stats.shaped
    );
}

#[test]
fn split_scrollback_and_memoized_sidebar_minimize_reshapes() {
    let mut rt = make_headless_app();
    rt.update(|s, _| {
        for i in 0..14 {
            let id = s.spawn_tab_below_active(None).unwrap();
            let tab = s.tabs.iter_mut().find(|t| t.id == id).unwrap();
            tab.engine
                .feed(format!("\x1b]0;worker-{i:02} — build\x07").as_bytes());
        }
        s.active_tab_id = s.tabs[0].id;
        let tab = s.active_tab_mut().unwrap();
        for i in 0..100 {
            tab.engine
                .feed(format!("history line {i:03} with steady content\r\n").as_bytes());
        }
        tab.engine.feed(b"prompt $ ");
    });
    // Warm up the initial full-screen frame with 15 sidebar tabs.
    rt.frame(1.0 / 60.0);

    // Typing into the active tab must not reshape the 15 memoized sidebar rows or untouched grid rows.
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.feed(b"x");
    });
    rt.frame(2.0 / 60.0);
    assert!(
        rt.stats.shaped <= 2,
        "memoized sidebar + GridRowCache should reshape <= 2 layouts on 1-char edit, got {}",
        rt.stats.shaped
    );

    // Enter split scrollback mode, then revisit a scrolled offset: cached rows must reshape 0 times.
    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.scroll_delta(20);
    });
    rt.frame(3.0 / 60.0);

    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.scroll_delta(5);
    });
    rt.frame(4.0 / 60.0);

    rt.update(|s, _| {
        s.active_tab_mut().unwrap().engine.scroll_delta(-5);
    });
    rt.frame(5.0 / 60.0);
    assert_eq!(
        rt.stats.shaped, 0,
        "revisiting cached split-scrollback rows must reshape 0 layouts"
    );
}


