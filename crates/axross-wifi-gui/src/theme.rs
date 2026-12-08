//! The Hallmark "Console" look of the axross Rust apps (the shared
//! design/SPEC.md: graphite dark, the default, and paper light; tokens in
//! OKLCH there, sRGB here). Amber means *you*: your networks, your actions,
//! the primary control, the selection. Cool blue means *the instrument*:
//! what the hardware and the kernel report. No shadows, no gradients.
//!
//! Fonts: egui's bundled ones (as the other axross apps): proportional for what a
//! person reads, monospace for what the radio reports.

use egui::{
    Color32, CornerRadius, FontFamily, FontId, Margin, Shadow, Stroke, Style, TextStyle, Vec2,
    Visuals,
};

/// The colour tokens of one mode.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Palette {
    pub paper: Color32,
    pub paper2: Color32,
    pub paper3: Color32,
    pub ink: Color32,
    pub ink2: Color32,
    pub muted: Color32,
    pub rule: Color32,
    pub rule2: Color32,
    pub accent: Color32,
    pub accent_ink: Color32,
    pub accent_soft: Color32,
    pub cool: Color32,
    pub cool_soft: Color32,
    pub ok: Color32,
    pub ok_soft: Color32,
    pub bad: Color32,
    pub bad_soft: Color32,
}

const fn hex(v: u32) -> Color32 {
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

/// Graphite (dark, the default).
pub const DARK: Palette = Palette {
    paper: hex(0x0d1013),
    paper2: hex(0x15191c),
    paper3: hex(0x06080b),
    ink: hex(0xeceff2),
    ink2: hex(0xc3c8cc),
    muted: hex(0x9da2a8),
    rule: hex(0x2d3135),
    rule2: hex(0x484e54),
    accent: hex(0xf7b83d),
    accent_ink: hex(0x1c0e00),
    accent_soft: hex(0x38280a),
    cool: hex(0x6ebcfc),
    cool_soft: hex(0x142e43),
    ok: hex(0x61cb7c),
    ok_soft: hex(0x162519),
    bad: hex(0xf66d67),
    bad_soft: hex(0x2f1a18),
};

/// Paper (light).
pub const LIGHT: Palette = Palette {
    paper: hex(0xf7f5f1),
    paper2: hex(0xfdfcf9),
    paper3: hex(0xece9e4),
    ink: hex(0x17130f),
    ink2: hex(0x37322e),
    muted: hex(0x5a544f),
    rule: hex(0xd8d3cf),
    rule2: hex(0xb0a9a5),
    accent: hex(0xa15c00),
    accent_ink: hex(0xfcfaf6),
    accent_soft: hex(0xf6e2c0),
    cool: hex(0x0465af),
    cool_soft: hex(0xd8ebfb),
    ok: hex(0x137738),
    ok_soft: hex(0xdef1e1),
    bad: hex(0xb63132),
    bad_soft: hex(0xffe4e1),
};

pub const RADIUS_PANEL: u8 = 10;
pub const RADIUS_CONTROL: u8 = 6;
pub const RADIUS_CHIP: u8 = 4;
pub const CONTROL_H: f32 = 36.0;

/// The palette of the style in use.
pub fn of(ui: &egui::Ui) -> &'static Palette {
    if ui.visuals().dark_mode {
        &DARK
    } else {
        &LIGHT
    }
}

pub fn of_ctx(ctx: &egui::Context) -> &'static Palette {
    if ctx.global_style().visuals.dark_mode {
        &DARK
    } else {
        &LIGHT
    }
}

pub fn section() -> TextStyle {
    TextStyle::Name("section".into())
}

pub fn mono() -> FontId {
    FontId::new(13.0, FontFamily::Monospace)
}

fn widget(bg: Color32, stroke: Stroke, fg: Color32, v: &mut egui::style::WidgetVisuals) {
    v.bg_fill = bg;
    v.weak_bg_fill = bg;
    v.bg_stroke = stroke;
    v.fg_stroke = Stroke::new(1.0, fg);
    v.corner_radius = CornerRadius::same(RADIUS_CONTROL);
    v.expansion = 0.0;
}

pub fn visuals(p: &Palette, dark: bool) -> Visuals {
    let mut v = if dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };
    v.override_text_color = None;
    v.panel_fill = p.paper;
    v.window_fill = p.paper2;
    v.faint_bg_color = p.paper2;
    v.extreme_bg_color = p.paper3;
    v.text_edit_bg_color = Some(p.paper3);
    v.code_bg_color = p.paper3;
    v.window_stroke = Stroke::new(1.0, p.rule);
    v.window_corner_radius = CornerRadius::same(RADIUS_PANEL);
    v.menu_corner_radius = CornerRadius::same(RADIUS_CONTROL);
    v.window_shadow = Shadow::NONE;
    v.popup_shadow = Shadow::NONE;
    v.hyperlink_color = p.ink;
    v.warn_fg_color = p.accent;
    v.error_fg_color = p.bad;
    v.selection.bg_fill = p.accent_soft;
    v.selection.stroke = Stroke::new(1.0, p.accent);
    v.text_cursor.stroke = Stroke::new(2.0, p.accent);
    v.striped = false;
    widget(
        p.paper2,
        Stroke::new(1.0, p.rule),
        p.ink,
        &mut v.widgets.noninteractive,
    );
    widget(
        p.paper2,
        Stroke::new(1.0, p.rule2),
        p.ink,
        &mut v.widgets.inactive,
    );
    widget(
        p.paper,
        Stroke::new(1.0, p.rule2),
        p.ink,
        &mut v.widgets.hovered,
    );
    // keyboard focus draws with the "active" visuals: a 2 px amber ring
    widget(
        p.paper3,
        Stroke::new(2.0, p.accent),
        p.ink,
        &mut v.widgets.active,
    );
    widget(
        p.paper3,
        Stroke::new(1.0, p.rule2),
        p.ink,
        &mut v.widgets.open,
    );
    v
}

pub fn style(dark: bool) -> Style {
    let p = if dark { &DARK } else { &LIGHT };
    let mut s = Style {
        visuals: visuals(p, dark),
        ..Style::default()
    };
    use FontFamily::{Monospace, Proportional};
    s.text_styles = [
        (TextStyle::Small, FontId::new(12.0, Proportional)),
        (TextStyle::Body, FontId::new(14.0, Proportional)),
        (TextStyle::Button, FontId::new(14.0, Proportional)),
        (TextStyle::Monospace, FontId::new(13.0, Monospace)),
        (TextStyle::Heading, FontId::new(19.2, Proportional)),
        (section(), FontId::new(16.0, Proportional)),
    ]
    .into();
    s.spacing.item_spacing = Vec2::new(8.0, 8.0);
    s.spacing.button_padding = Vec2::new(14.0, 6.0);
    s.spacing.interact_size.y = CONTROL_H;
    s.spacing.window_margin = Margin::symmetric(24, 16);
    s.spacing.menu_margin = Margin::same(8);
    s.spacing.indent = 16.0;
    s.animation_time = 0.18;
    s
}

pub fn apply(ctx: &egui::Context, dark: bool) {
    ctx.set_style_of(egui::Theme::Dark, style(true));
    ctx.set_style_of(egui::Theme::Light, style(false));
    ctx.set_theme(if dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    });
}

/// A small label chip.
pub fn chip(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) -> egui::Response {
    egui::Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(RADIUS_CHIP))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(fg).small())
        })
        .response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lum(c: Color32) -> f64 {
        let f = |v: u8| {
            let s = v as f64 / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * f(c.r()) + 0.7152 * f(c.g()) + 0.0722 * f(c.b())
    }

    fn contrast(a: Color32, b: Color32) -> f64 {
        let (x, y) = (lum(a), lum(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    #[test]
    fn text_contrast_meets_wcag_aa() {
        for p in [&DARK, &LIGHT] {
            for bg in [p.paper, p.paper2] {
                assert!(contrast(p.ink, bg) >= 4.5);
                assert!(contrast(p.muted, bg) >= 4.5);
                assert!(contrast(p.cool, bg) >= 4.5);
                assert!(contrast(p.bad, bg) >= 4.5);
            }
            assert!(contrast(p.accent_ink, p.accent) >= 4.5);
            assert!(contrast(p.ink2, p.accent_soft) >= 4.5);
            assert!(contrast(p.ink2, p.cool_soft) >= 4.5);
        }
    }
}
