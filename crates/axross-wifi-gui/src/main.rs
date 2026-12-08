//! axross-wifi-manager, the GUI: radios as cards (phase 1); the canvas, the
//! networks and the firewall follow (docs/DESIGN.md § 6).
#![forbid(unsafe_code)]

mod caps_view;
mod theme;

use std::sync::mpsc::{Receiver, channel};

use axross_wifi_client::{CapsSource, read_caps};
use axross_wifi_core::caps::SystemCaps;
use eframe::egui;

enum Load {
    Loading(Receiver<Result<SystemCaps, String>>),
    Ready(SystemCaps),
    Failed(String),
}

struct App {
    load: Load,
    dark: bool,
}

/// Read the capabilities on a thread of its own: the window never waits on
/// the kernel (the socket's own time budget ends a stuck read).
fn start_load(ctx: &egui::Context) -> Load {
    let (tx, rx) = channel();
    let ctx = ctx.clone();
    let spawned = std::thread::Builder::new()
        .name("caps".into())
        .spawn(move || {
            let r = read_caps(&CapsSource::Kernel, false)
                .map(|(c, _)| c)
                .map_err(|e| e.to_string());
            let _ = tx.send(r);
            ctx.request_repaint();
        });
    match spawned {
        Ok(_) => Load::Loading(rx),
        Err(e) => Load::Failed(format!("could not start the reader: {e}")),
    }
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> App {
        let dark = true;
        theme::apply(&cc.egui_ctx, dark);
        App {
            load: start_load(&cc.egui_ctx),
            dark,
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if let Load::Loading(rx) = &self.load
            && let Ok(r) = rx.try_recv()
        {
            self.load = match r {
                Ok(c) => Load::Ready(c),
                Err(e) => Load::Failed(e),
            };
        }
        let ctx = ui.ctx().clone();
        let p = theme::of_ctx(&ctx);
        egui::Panel::top("top").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("axross-wifi-manager")
                        .strong()
                        .color(p.ink),
                );
                ui.label(egui::RichText::new("Radios").color(p.muted));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let busy = matches!(self.load, Load::Loading(_));
                    if ui
                        .add_enabled(!busy, egui::Button::new("Refresh"))
                        .clicked()
                    {
                        self.load = start_load(&ctx);
                    }
                    let mode = if self.dark { "Paper" } else { "Graphite" };
                    if ui.button(mode).clicked() {
                        self.dark = !self.dark;
                        theme::apply(&ctx, self.dark);
                    }
                });
            });
        });
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| match &self.load {
                    Load::Loading(_) => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label("Reading the radios …");
                        });
                    }
                    Load::Failed(e) => {
                        ui.label(
                            egui::RichText::new("Could not read the radios")
                                .color(p.bad)
                                .strong(),
                        );
                        ui.label(egui::RichText::new(e.as_str()).font(theme::mono()));
                    }
                    Load::Ready(c) => caps_view::show(ui, c),
                });
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("axross-wifi-manager")
            .with_app_id("axross-wifi-manager")
            .with_inner_size([960.0, 720.0]),
        ..Default::default()
    };
    eframe::run_native(
        "axross-wifi-manager",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}
