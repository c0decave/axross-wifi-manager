//! axross-wifi-manager, the GUI (docs/DESIGN.md § 6): build the setup on a
//! canvas, edit networks and the firewall, see the radios and the helper's
//! log. Runs as the user; changes go through the privileged helper.
//!
//! ```text
//! axross-wifi-manager                 the radios of this machine
//! axross-wifi-manager --demo          three simulated radios and an example profile
//! axross-wifi-manager --replay FILE   radios from a recording (axross-wifi caps --record)
//! ```
#![forbid(unsafe_code)]

mod app;
mod canvas;
mod caps_view;
#[cfg(test)]
mod shot;
mod theme;
mod worker;

use axross_wifi_client::store::Store;
use eframe::egui;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut source = worker::Source::Kernel;
    let mut demo = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--demo" => {
                demo = true;
                source = worker::Source::Demo;
            }
            "--replay" => {
                i += 1;
                let Some(path) = args.get(i) else {
                    eprintln!("axross-wifi-manager: --replay FILE");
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
                println!("axross-wifi-manager [--demo | --replay FILE]");
                return Ok(());
            }
            o => {
                eprintln!("axross-wifi-manager: unknown option {o}");
                std::process::exit(2);
            }
        }
        i += 1;
    }
    let store = match Store::user() {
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
            if demo {
                a.load_demo();
            }
            Ok(Box::new(a))
        }),
    )
}
