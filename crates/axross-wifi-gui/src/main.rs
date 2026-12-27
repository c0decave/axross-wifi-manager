//! axross-wifi-manager, the GUI (docs/DESIGN.md § 6): build the setup on a
//! canvas, edit networks and the firewall, see the radios and the helper's
//! log. Runs as the user; changes go through the privileged helper.
//!
//! ```text
//! axross-wifi-manager                 the radios of this machine
//! axross-wifi-manager --demo          three simulated radios and an example profile
//! axross-wifi-manager --replay FILE   radios from a recording (axross-wifi caps --record)
//! axross-wifi-manager --foreground    stay in the terminal (src/detach.rs)
//! ```
#![deny(unsafe_code)]

mod app;
mod canvas;
mod caps_view;
#[cfg(test)]
mod shot;
mod theme;
mod worker;

/// From a terminal, the window goes to the background (`--foreground`
/// keeps it there). Its unsafe: setsid and the ready pipe, reviewed there.
#[allow(unsafe_code)]
mod detach;

use axross_wifi_client::store::Store;
use axross_wifi_core::i18n;
use axross_wifi_core::{t, text};
use eframe::egui;

/// No core dumps of the window: passphrases typed into it pass through its
/// memory (`PR_SET_DUMPABLE` 0).
#[allow(unsafe_code)]
fn no_core_dumps() {
    // SAFETY: prctl(2) with an integer option and value; no memory involved.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

/// A language chosen in the window (`auto`: the system's, else German) takes effect at once: every
/// text is looked up per frame.
pub(crate) fn apply_language(setting: &str) {
    let over = (setting != "auto").then_some(setting);
    let (lang, _) = i18n::detect(over);
    i18n::set_lang(lang);
}

/// The `--help` text, in the language in use.
fn help() -> String {
    format!(
        "axross-wifi-manager [--demo | --replay FILE] [--lang de|en|pl|es] [--foreground]\n\n{}\n{:21}{}\n{:21}{}",
        t!("gui.cli.help.detach"),
        "-F, --foreground",
        t!("gui.cli.help.foreground"),
        "--lang de|en|pl|es",
        t!("gui.cli.help.lang"),
    )
}

#[cfg(test)]
mod i18n_tests;
#[cfg(test)]
mod testlang;

/// A text by key, for the tests of the switch.
#[cfg(test)]
fn t_probe(key: &str) -> String {
    axross_wifi_core::i18n::tr(key, &[])
}

fn main() -> eframe::Result<()> {
    no_core_dumps();
    // (first, while this is the only thread: the mark of a detached start
    // out of the environment)
    let marker = detach::take_marker();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // the language: `--lang`, else the one chosen in the window, else AXROSS_LANG, the system's
    // (the detached child gets `--lang` again with the other arguments and decides the same)
    let saved = Store::user().ok().and_then(|s| s.language());
    if let Err(msg) = text::start(&mut args, saved.as_deref()) {
        eprintln!("axross-wifi-manager: {msg}");
        std::process::exit(2);
    }
    let mut source = worker::Source::Kernel;
    let mut demo = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--demo" => {
                demo = true;
                source = worker::Source::Demo;
            }
            "--foreground" | "-F" => {}
            "--replay" => {
                i += 1;
                let Some(path) = args.get(i) else {
                    eprintln!("axross-wifi-manager: {}", t!("gui.cli.replay_needs_file"));
                    std::process::exit(2);
                };
                match std::fs::read_to_string(path) {
                    Ok(t) => source = worker::Source::Replay(t),
                    Err(e) => {
                        eprintln!("axross-wifi-manager: {path}: {e}");
                        std::process::exit(2);
                    }
                }
            }
            "--version" => {
                println!("axross-wifi-manager {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                println!("{}", help());
                return Ok(());
            }
            o => {
                eprintln!("axross-wifi-manager: {}", t!("gui.cli.unknown_option", option = o));
                std::process::exit(2);
            }
        }
        i += 1;
    }
    // from a terminal: to the background (the arguments checked above, so
    // a wrong one is said here)
    if detach::decide(&args, &detach::facts(&marker)) {
        let passed: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        match detach::spawn(&passed) {
            detach::Start::Exit(code) => std::process::exit(code),
            detach::Start::Run => {}
        }
    }
    #[cfg(debug_assertions)]
    fake_window(&marker);
    // (the demo touches no files and asks no keyring)
    let store = match if demo { Ok(Store::at(&std::env::temp_dir().join("axross-wifi-demo"))) } else { Store::user() } {
        Ok(s) => s,
        Err(e) => {
            eprintln!("axross-wifi-manager: {e}");
            std::process::exit(1);
        }
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("axross-wifi-manager")
            .with_app_id("axross-wifi-manager")
            .with_inner_size([1280.0, 820.0]),
        ..Default::default()
    };
    eframe::run_native(
        "axross-wifi-manager",
        options,
        Box::new(move |cc| {
            let w = worker::start(cc.egui_ctx.clone(), source, store);
            let mut a = app::App::new(&cc.egui_ctx, w, demo);
            a.set_language_setting(saved.clone());
            if demo {
                a.load_demo();
            }
            // (the window is up: a parent waiting in the terminal may go)
            detach::signal_ready(&marker);
            Ok(Box::new(a))
        }),
    )
}

/// The tests' stand-in for the window (tests/detach.rs; debug builds only):
/// `AXROSS_WIFI_FAKE_WINDOW=N` says it is up, writes its pid to
/// `AXROSS_WIFI_FAKE_PIDFILE` and ends after N seconds - no display needed.
#[cfg(debug_assertions)]
fn fake_window(marker: &detach::Marker) {
    let Some(secs) = std::env::var("AXROSS_WIFI_FAKE_WINDOW").ok().and_then(|v| v.parse::<u64>().ok()) else {
        return;
    };
    if let Some(path) = std::env::var_os("AXROSS_WIFI_FAKE_PIDFILE") {
        let _ = std::fs::write(path, std::process::id().to_string());
    }
    detach::signal_ready(marker);
    std::thread::sleep(std::time::Duration::from_secs(secs));
    std::process::exit(0);
}
