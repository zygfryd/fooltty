mod fonts;
mod grid_render;

use std::rc::Rc;

use rune::{
    App, AppSpec, Color, Cx, El, GridRow, ImePurpose, Key, KeyEvent, Modifier, OptionAsAlt, Shape,
    Tx, col, grid,
};

use fonts::{BUNDLED_FONTS, CellMetrics, TERMINAL_FONT_FAMILY, terminal_text_style};

#[derive(Default)]
struct SpikeState {
    left_alt_held: bool,
    right_alt_held: bool,
    events: Vec<String>,
}

fn on_key(state: &mut SpikeState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    match &ev.key {
        Key::Modifier { modifier, pressed } => {
            match modifier {
                Modifier::AltLeft => state.left_alt_held = *pressed,
                Modifier::AltRight | Modifier::AltGraph => state.right_alt_held = *pressed,
                _ => {}
            }
            return false;
        }
        Key::Function(3) => {
            state.events.push(if ev.mods.shift { "Shift+F3" } else { "F3" }.into());
            return true;
        }
        Key::End if ev.mods.shift => {
            state.events.push("Shift+End".into());
            return true;
        }
        Key::Home => {
            state.events.push("Home".into());
            return true;
        }
        Key::End => {
            state.events.push("End".into());
            return true;
        }
        Key::Tab if ev.mods.ctrl => {
            state.events.push(if ev.mods.shift { "Ctrl+Shift+Tab" } else { "Ctrl+Tab" }.into());
            return true;
        }
        Key::Text(t) => {
            let is_alt_gr = tx.key_modifier_state().alt_graph() || state.right_alt_held;
            if ev.mods.alt && !is_alt_gr {
                let ch = tx.key_base().or_else(|| t.chars().next()).map(|c| c.to_ascii_lowercase());
                if let Some(c @ ('x' | 'c')) = ch {
                    state.events.push(format!("LeftAlt+{c}"));
                    return true;
                }
            }
            state.events.push(format!("Text:{t}"));
            return true;
        }
        _ => false,
    }
}

fn view(_: &SpikeState, cx: &mut Cx<SpikeState>) -> El {
    let m = CellMetrics::measure(cx.env().scale);
    let style = terminal_text_style();
    let row0 = Rc::new(
        GridRow::new("fooltty   ", vec![], style)
            .color(Color::WHITE)
            .fill(0, 10, Color::BLACK)
            .byte_order(true),
    );
    let shape = Shape::new().rect([0.0, 0.0, m.cell_w, m.cell_h], Color::WHITE);
    let row1 = Rc::new(
        GridRow::new("          ", vec![], style)
            .color(Color::WHITE)
            .shape(shape)
            .byte_order(true),
    );
    let term = grid(10, m.cell_w, m.cell_h, vec![row0, row1])
        .key("terminal-grid")
        .focusable(true)
        .ime_cursor()
        .ime_option_as_alt_mode(OptionAsAlt::Left)
        .ime_purpose(ImePurpose::Terminal);
    col().w_full().h_full().fill(Color::BLACK).child(term)
}

fn main() {
    let mut spec = AppSpec::new("fooltty", (1100.0, 720.0), SpikeState::default, view);
    spec.fonts = BUNDLED_FONTS;
    spec.families = (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY);
    spec.on_key = Some(on_key);
    App::new(spec).modifier_keys().run();
}

#[cfg(test)]
mod spike_tests {
    use super::*;
    use rune::text::TextSystem;
    use rune::{Env, KeyModifierState, Mods, Runtime};

    fn make_runtime(scale: f32) -> Runtime<SpikeState> {
        let ts = TextSystem::new(BUNDLED_FONTS, (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY));
        let mut rt = Runtime::with_text(SpikeState::default(), view, (400.0, 200.0), Env::new(true, scale), ts);
        rt.set_modifier_keys(true);
        rt.on_key = Some(on_key);
        rt.frame(0.0);
        rt
    }

    #[test]
    fn bundled_fantasque_nerd_font_loads_and_measures_monospace() {
        let rt = make_runtime(1.0);
        assert_eq!(rt.font_families(), (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY));
        let style = terminal_text_style();
        let (w_i, _) = rune::text::measure("iiiiiiiiii", &[], style, None);
        let (w_m, _) = rune::text::measure("MMMMMMMMMM", &[], style, None);
        assert!(w_m > 40.0, "expected non-trivial monospace advance, got {w_m}");
        assert!((w_i - w_m).abs() < 0.5, "font must be strictly monospace: i={w_i}, M={w_m}");
    }

    #[test]
    fn left_alt_vs_right_alt_altgr_and_special_keys() {
        let mut rt = make_runtime(1.0);
        // Left Alt + X triggers shortcut
        rt.key(KeyEvent { key: Key::Modifier { modifier: Modifier::AltLeft, pressed: true }, mods: Mods::ALT });
        rt.key(KeyEvent { key: Key::Text("x".into()), mods: Mods::ALT });
        rt.key(KeyEvent { key: Key::Modifier { modifier: Modifier::AltLeft, pressed: false }, mods: Mods::NONE });

        // Right Alt / AltGraph + X must NOT trigger shortcut (passes through as typed text)
        rt.key(KeyEvent { key: Key::Modifier { modifier: Modifier::AltRight, pressed: true }, mods: Mods::ALT });
        rt.key(KeyEvent { key: Key::Text("ź".into()), mods: Mods::ALT });
        rt.key(KeyEvent { key: Key::Modifier { modifier: Modifier::AltRight, pressed: false }, mods: Mods::NONE });
        rt.frame(1.0 / 60.0);

        // KeyModifierState::alt_graph must also never trigger shortcut
        rt.set_key_modifier_state(KeyModifierState::default().with_alt_graph(true));
        rt.key(KeyEvent { key: Key::Text("ć".into()), mods: Mods::ALT });
        rt.frame(1.0 / 60.0);
        rt.set_key_modifier_state(KeyModifierState::default());

        // Special terminal & tab keys
        rt.key(KeyEvent { key: Key::Function(3), mods: Mods::NONE });
        rt.key(KeyEvent { key: Key::Function(3), mods: Mods::SHIFT });
        rt.key(KeyEvent { key: Key::End, mods: Mods::SHIFT });
        rt.key(KeyEvent { key: Key::Home, mods: Mods::NONE });
        rt.key(KeyEvent { key: Key::End, mods: Mods::NONE });
        rt.key(KeyEvent { key: Key::Tab, mods: Mods::CTRL });
        rt.key(KeyEvent { key: Key::Tab, mods: Mods::CTRL | Mods::SHIFT });
        rt.frame(1.0 / 60.0);

        assert_eq!(
            rt.state.events,
            vec![
                "LeftAlt+x",
                "Text:ź",
                "Text:ć",
                "F3",
                "Shift+F3",
                "Shift+End",
                "Home",
                "End",
                "Ctrl+Tab",
                "Ctrl+Shift+Tab",
            ]
        );
    }

    #[test]
    fn seamless_grid_cell_alignment_across_scales() {
        for scale in [1.0_f32, 1.5_f32, 2.0_f32] {
            let m = CellMetrics::measure(scale);
            let px_w = m.cell_w * scale;
            let px_h = m.cell_h * scale;
            assert!((px_w - px_w.round()).abs() < 1e-4, "cell_w not integer px at {scale}x: {px_w}");
            assert!((px_h - px_h.round()).abs() < 1e-4, "cell_h not integer px at {scale}x: {px_h}");
            let mut rt = make_runtime(scale);
            rt.frame(1.0 / 60.0);
            assert!(rt.presented("terminal-grid").is_some());
        }
    }
}
