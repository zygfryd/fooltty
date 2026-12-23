use super::*;

#[test]
fn default_palette_matches_konsole_scheme() {
    let p = ColorPalette::default();
    assert_eq!(p.fg, RgbColor::new(0xff, 0xff, 0xff));
    assert_eq!(p.dim_fg, RgbColor::new(0xff, 0xff, 0xff));
    assert_eq!(p.bg, RgbColor::BLACK);
    assert_eq!(p.cursor, RgbColor::new(0xff, 0xff, 0xff));

    assert_eq!(p.ansi[0], RgbColor::new(0x00, 0x00, 0x00));
    assert_eq!(p.ansi[1], RgbColor::new(0xb2, 0x18, 0x18));
    assert_eq!(p.ansi[2], RgbColor::new(0x18, 0xb2, 0x18));
    assert_eq!(p.ansi[3], RgbColor::new(0xb2, 0x68, 0x18));
    assert_eq!(p.ansi[4], RgbColor::new(0x3a, 0x3d, 0xff));
    assert_eq!(p.ansi[5], RgbColor::new(0xb2, 0x18, 0xb2));
    assert_eq!(p.ansi[6], RgbColor::new(0x18, 0xb2, 0xb2));
    assert_eq!(p.ansi[7], RgbColor::new(0xb2, 0xb2, 0xb2));

    assert_eq!(p.ansi[8], RgbColor::new(0x68, 0x68, 0x68));
    assert_eq!(p.ansi[9], RgbColor::new(0xff, 0x54, 0x54));
    assert_eq!(p.ansi[10], RgbColor::new(0x54, 0xff, 0x54));
    assert_eq!(p.ansi[11], RgbColor::new(0xff, 0xff, 0x54));
    assert_eq!(p.ansi[12], RgbColor::new(0x6c, 0x76, 0xff));
    assert_eq!(p.ansi[13], RgbColor::new(0xff, 0x54, 0xff));
    assert_eq!(p.ansi[14], RgbColor::new(0x54, 0xff, 0xff));
    assert_eq!(p.ansi[15], RgbColor::new(0xff, 0xff, 0xff));

    assert_eq!(p.dim_ansi[0], RgbColor::new(0x18, 0x18, 0x18));
    assert_eq!(p.dim_ansi[1], RgbColor::new(0x65, 0x00, 0x00));
    assert_eq!(p.dim_ansi[2], RgbColor::new(0x00, 0x65, 0x00));
    assert_eq!(p.dim_ansi[3], RgbColor::new(0x65, 0x4a, 0x00));
    assert_eq!(p.dim_ansi[4], RgbColor::new(0x00, 0x00, 0x65));
    assert_eq!(p.dim_ansi[5], RgbColor::new(0x5f, 0x05, 0x5f));
    assert_eq!(p.dim_ansi[6], RgbColor::new(0x18, 0xb2, 0xb2));
    assert_eq!(p.dim_ansi[7], RgbColor::new(0x65, 0x65, 0x65));
}

#[test]
fn resolve_uses_explicit_dim_without_double_dimming() {
    let p = ColorPalette::default();

    // Explicit faint colors for ANSI 0..7 and foreground/bright foreground.
    assert_eq!(p.resolve(AnsiColor::Named(NamedColor::Red), true, false, true), p.dim_ansi[1]);
    assert_eq!(p.resolve(AnsiColor::Indexed(4), true, false, true), p.dim_ansi[4]);
    assert_eq!(p.resolve(AnsiColor::Named(NamedColor::Black), true, false, true), p.dim_ansi[0]);
    assert_eq!(p.resolve(AnsiColor::Named(NamedColor::Cyan), true, false, true), p.dim_ansi[6]);
    assert_eq!(p.resolve(AnsiColor::Named(NamedColor::Foreground), true, false, true), p.dim_fg);
    assert_eq!(
        p.resolve(AnsiColor::Named(NamedColor::BrightForeground), true, false, true),
        p.dim_fg
    );

    // Background is never dimmed or brightened.
    assert_eq!(p.resolve(AnsiColor::Named(NamedColor::Red), false, false, true), p.ansi[1]);
    assert_eq!(p.resolve(AnsiColor::Named(NamedColor::Red), false, true, false), p.ansi[1]);

    // Named Dim* colors must not be dimmed a second time even if Flags::DIM is set.
    assert_eq!(p.resolve(AnsiColor::Named(NamedColor::DimRed), true, false, false), p.dim_ansi[1]);
    assert_eq!(p.resolve(AnsiColor::Named(NamedColor::DimRed), true, false, true), p.dim_ansi[1]);
    assert_eq!(
        p.resolve(AnsiColor::Named(NamedColor::DimForeground), true, false, true),
        p.dim_fg
    );

    // Truecolor / extended indexed colors still fall back to dim_rgb().
    let spec = Rgb { r: 150, g: 90, b: 30 };
    assert_eq!(
        p.resolve(AnsiColor::Spec(spec), true, false, true),
        RgbColor::new(100, 60, 20)
    );
}

#[test]
fn bold_promotes_ansi_to_bright_without_bold_weight() {
    let p = ColorPalette::default();
    let make_cell = |fg: AnsiColor, flags: Flags| Cell { c: 'x', fg, flags, ..Cell::default() };

    // Normal ANSI 0..7 + BOLD -> bright 8..15, bold weight disabled.
    let green_bold = cell_to_render(&make_cell(AnsiColor::Named(NamedColor::Green), Flags::BOLD), &p);
    assert_eq!(green_bold.fg, p.ansi[10]);
    assert!(!green_bold.bold);

    let idx_blue_bold = cell_to_render(&make_cell(AnsiColor::Indexed(4), Flags::BOLD), &p);
    assert_eq!(idx_blue_bold.fg, p.ansi[12]);
    assert!(!idx_blue_bold.bold);

    // Already-bright ANSI 8..15 + BOLD -> stays bright, bold weight disabled.
    let bright_cyan_bold =
        cell_to_render(&make_cell(AnsiColor::Named(NamedColor::BrightCyan), Flags::BOLD), &p);
    assert_eq!(bright_cyan_bold.fg, p.ansi[14]);
    assert!(!bright_cyan_bold.bold);

    let idx_bright_red_bold = cell_to_render(&make_cell(AnsiColor::Indexed(9), Flags::BOLD), &p);
    assert_eq!(idx_bright_red_bold.fg, p.ansi[9]);
    assert!(!idx_bright_red_bold.bold);

    // BOLD + DIM keeps dim color (not promoted to bright) and preserves bold flag.
    let red_bold_dim =
        cell_to_render(&make_cell(AnsiColor::Named(NamedColor::Red), Flags::BOLD | Flags::DIM), &p);
    assert_eq!(red_bold_dim.fg, p.dim_ansi[1]);
    assert!(red_bold_dim.bold);

    // Non-ANSI foreground (default Foreground, truecolor, 256-color) keeps bold weight.
    let fg_bold = cell_to_render(&make_cell(AnsiColor::Named(NamedColor::Foreground), Flags::BOLD), &p);
    assert_eq!(fg_bold.fg, p.fg);
    assert!(fg_bold.bold);

    let spec = Rgb { r: 200, g: 120, b: 40 };
    let spec_bold = cell_to_render(&make_cell(AnsiColor::Spec(spec), Flags::BOLD), &p);
    assert_eq!(spec_bold.fg, RgbColor::new(200, 120, 40));
    assert!(spec_bold.bold);

    let idx200_bold = cell_to_render(&make_cell(AnsiColor::Indexed(200), Flags::BOLD), &p);
    assert!(idx200_bold.bold);
}
