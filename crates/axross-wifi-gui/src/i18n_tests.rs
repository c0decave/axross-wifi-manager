//! The four languages in the window: every character has a glyph in the bundled fonts, no text of the window is
//! written in the code, the window fits at its default size in every language, the language switches live.

use std::path::Path;

use axross_wifi_core::i18n::testing::{missing_glyphs, parse_allow};
use axross_wifi_core::i18n::{self, Lang};
use axross_wifi_core::text::CATALOGS;

use crate::testlang::in_lang;

fn pairs() -> Vec<(Lang, &'static str)> {
    CATALOGS.to_vec()
}

/// The window's own fonts (egui's bundled ones, no system fonts: a gap would be hidden on the machine that has
/// them) draw every character of every catalog.
#[test]
fn the_bundled_fonts_have_every_glyph_of_the_catalogs() {
    let ctx = egui::Context::default();
    ctx.set_fonts(egui::FontDefinitions::default());
    let mut out = ctx.run_ui(Default::default(), |_| {});
    out.textures_delta.clear();
    let has = |c: char| ctx.fonts_mut(|f| f.has_glyph(&egui::FontId::proportional(14.0), c));
    let missing = missing_glyphs(&pairs(), &has);
    assert!(missing.is_empty(), "no glyph for: {missing:?}");
    // the monospace family shows findings, interface names and the ruleset: names and numbers, and the
    // lines of the log (the helper's own English)
    let mono = |c: char| ctx.fonts_mut(|f| f.has_glyph(&egui::FontId::monospace(14.0), c));
    for c in "axw0a0 phy1 2412 MHz -> ≤ ×·…".chars() {
        assert!(mono(c), "monospace: {c:?}");
    }
}

// ----------------------------------------------------------------------------------------------- the scan

/// The start of a call of the translation macro (written in two pieces: the catalog scan reads this file too).
const CALL: &str = concat!("t", "!(");

/// Calls that put a text on the screen: a string literal as one of their arguments is a text of the window
/// that no catalog translates.
const UI_CALLS: &[&str] = &[
    ".label(",
    ".button(",
    ".small_button(",
    "Button::new(",
    ".on_hover_text(",
    ".on_disabled_hover_text(",
    ".hint_text(",
    ".checkbox(",
    "Window::new(",
    "RichText::new(",
    ".selectable_label(",
    ".selectable_value(",
    ".colored_label(",
    ".heading(",
    "selected_text(",
    "Label::new(",
    "chip(",
    "kv(",
    "support_chip(",
    "ComboBox::from_label(",
    "eprintln!(",
    "println!(",
];

/// Literals that are not words of a language: names, formats, ids.
const NOT_TEXT: &[&str] = &[
    "axross-wifi-manager",
    "–",
    "—",
    "auto",
    "none",
    "{}\\n",
    // names of standards and options, the same in every language
    "Mesh",
    "IBSS",
    "WPA2",
    "WPA3-SAE",
    "OWE",
    "PMF",
    "WEP",
    "DFS",
];

/// The files of the window (not the tests, not the log texts).
const SCANNED: &[&str] = &["app.rs", "canvas.rs", "caps_view.rs", "detach.rs", "main.rs", "theme.rs", "worker.rs"];

/// The string literals among the arguments of one call (the text after its opening bracket).
fn literal_args(after_open: &str) -> Vec<String> {
    let b = after_open.as_bytes();
    let (mut depth, mut i, mut start) = (1usize, 0usize, 0usize);
    let mut args = vec![];
    while i < b.len() {
        match b[i] {
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    args.push(after_open[start..i].trim().to_string());
                    break;
                }
            }
            b',' if depth == 1 => {
                args.push(after_open[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    args.into_iter()
        .filter(|a| a.len() >= 2 && a.starts_with('"') && a.ends_with('"') && !a[1..a.len() - 1].contains('"'))
        .map(|a| a[1..a.len() - 1].to_string())
        .collect()
}

/// A literal that reads as words: two letters in a row (not counting the program's name and the
/// `{...}` of a format).
fn has_words(lit: &str) -> bool {
    let mut plain = lit.replace("axross-wifi-manager", "");
    while let (Some(a), Some(b)) = (plain.find('{'), plain.find('}')) {
        if b < a {
            break;
        }
        plain.replace_range(a..=b, "");
    }
    let mut prev = false;
    for c in plain.chars() {
        let l = c.is_alphabetic();
        if l && prev {
            return true;
        }
        prev = l;
    }
    false
}

/// The code of a source file before its test module (a `#[cfg(test)]` at the start of a line).
fn production_code(src: &str) -> &str {
    match src.find("\n#[cfg(test)]") {
        Some(i) => &src[..i],
        None => src,
    }
}

fn hard_coded(src: &str) -> Vec<String> {
    let code = production_code(src);
    let mut found = vec![];
    for call in UI_CALLS {
        let mut from = 0;
        while let Some(i) = code[from..].find(call) {
            let at = from + i + call.len();
            from = at;
            let line_start = code[..at].rfind('\n').map_or(0, |n| n + 1);
            if code[line_start..at].trim_start().starts_with("//") {
                continue;
            }
            // (the bracket of the call: `format!(` and `println!(` take their format literal first)
            for lit in literal_args(&code[at..]) {
                if has_words(&lit) && !NOT_TEXT.contains(&lit.as_str()) {
                    found.push(format!("{call}\"{lit}\""));
                }
            }
        }
    }
    found
}

#[test]
fn no_text_of_the_window_is_written_in_the_code() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut all = vec![];
    for f in SCANNED {
        let src = std::fs::read_to_string(dir.join(f)).unwrap();
        for h in hard_coded(&src) {
            all.push(format!("{f}: {h}"));
        }
    }
    assert!(all.is_empty(), "texts of the window that no catalog has (use t!): {all:#?}");
}

#[test]
fn the_scan_finds_a_literal_and_leaves_keys_alone() {
    assert_eq!(hard_coded(r#"fn f(ui: &mut Ui) { ui.label("Hello there"); }"#), vec![r#".label("Hello there""#]);
    assert_eq!(
        hard_coded(r#"fn f(ui: &mut Ui) { ui.checkbox(&mut x, "Show it"); ui.button(a_call("x")); }"#),
        vec![r#".checkbox("Show it""#]
    );
    let keys = format!(r#"fn f(ui: &mut Ui) {{ ui.label({CALL}"a.b")); ui.label(""); ui.label("x"); }}"#);
    assert!(hard_coded(&keys).is_empty());
    assert!(hard_coded("fn f() {}\n#[cfg(test)]\nmod t { fn g(ui: &mut Ui) { ui.label(\"in a test\"); } }").is_empty());
}

// ----------------------------------------------------------------------------------------------- the layout

/// The default size of the window (main.rs).
const WINDOW: egui::Vec2 = egui::vec2(1280.0, 820.0);

/// A window in demo mode with its radios read, a network selected, at the default size; `frame` runs one frame.
struct Rig {
    ctx: egui::Context,
    app: crate::app::App,
    dir: std::path::PathBuf,
}

impl Rig {
    fn new(name: &str) -> Rig {
        let ctx = egui::Context::default();
        let dir = std::env::temp_dir().join(format!("axw-i18n-{}-{name}", std::process::id()));
        let w =
            crate::worker::start(ctx.clone(), crate::worker::Source::Demo, axross_wifi_client::store::Store::at(&dir));
        let mut app = crate::app::App::new(&ctx, w, true);
        app.load_demo();
        let mut rig = Rig { ctx, app, dir };
        for _ in 0..100 {
            rig.frame();
            if rig.app.has_caps() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        rig
    }

    fn frame(&mut self) -> egui::Rect {
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, WINDOW);
        let input = egui::RawInput { screen_rect: Some(screen), ..Default::default() };
        let mut used = egui::Rect::NOTHING;
        let ctx = self.ctx.clone();
        ctx.run_ui(input, |ui| self.app.draw(ui)).drop_without_applying_deltas();
        used = used.union(self.ctx.globally_used_rect());
        used
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Every tab, a network selected, a pending change and its dialog, an error finding: nothing reaches past the
/// right edge of the window, in any language.
#[test]
fn the_window_fits_at_its_default_size_in_every_language() {
    let mut bad = vec![];
    for lang in Lang::ALL {
        let _lang = in_lang(lang);
        let mut rig = Rig::new(lang.code());
        rig.app.select_network("guest");
        for tab in [
            crate::app::Tab::Canvas,
            crate::app::Tab::Networks,
            crate::app::Tab::Firewall,
            crate::app::Tab::Radios,
            crate::app::Tab::Log,
        ] {
            rig.app.tab = tab;
            // the dialog of a pending change on the first pass, an error on the second
            for pass in 0..2 {
                if pass == 0 {
                    rig.app.show_pending_change_for_test();
                } else {
                    rig.app.break_profile_for_test();
                }
                let mut used = egui::Rect::NOTHING;
                for _ in 0..3 {
                    used = used.union(rig.frame());
                }
                if used.right() > WINDOW.x + 0.5 {
                    bad.push(format!("{}, tab {tab:?}, pass {pass}: reaches x = {:.0}", lang.code(), used.right()));
                }
            }
        }
    }
    assert!(bad.is_empty(), "drawn beyond the window: {bad:#?}");
}

#[test]
fn the_language_switches_live_and_back() {
    let _lang = in_lang(Lang::De);
    assert_eq!(crate::t_probe("gui.tab.networks"), "Netzwerke");
    i18n::set_lang(Lang::Pl);
    assert_eq!(crate::t_probe("gui.tab.networks"), "Sieci");
    crate::apply_language("es");
    assert_eq!(crate::t_probe("gui.tab.networks"), "Redes");
    crate::apply_language("en");
    assert_eq!(crate::t_probe("gui.tab.networks"), "Networks");
}

/// A new language in the window changes the plan's findings too (they are made again), and what a program reads
/// stays English.
#[test]
fn findings_follow_the_language() {
    let _lang = in_lang(Lang::En);
    let mut rig = Rig::new("findings");
    rig.app.break_profile_for_test();
    let en = rig.app.first_error_for_test().expect("an error");
    assert!(en.contains("no zone"), "{en}");
    crate::apply_language("de");
    rig.app.refresh_for_test();
    let de = rig.app.first_error_for_test().expect("an error");
    assert!(de.contains("keine Zone"), "{de}");
    let _ = parse_allow("");
}

/// A language chosen in the window does not go over the one of this run's `--lang` (it is saved for
/// the next start).
#[test]
fn the_window_choice_leaves_the_command_line_language() {
    let _lang = in_lang(Lang::En);
    i18n::start(axross_wifi_core::text::CATALOGS, Some(Lang::De), Some("pl"));
    crate::apply_language("es");
    let chosen = crate::t_probe("gui.tab.networks");
    // (forgotten again before anything can fail: other tests choose languages too)
    i18n::start(axross_wifi_core::text::CATALOGS, None, None);
    assert_eq!(chosen, "Netzwerke");
}
