//! The radios as cards: what each USB stick or PCIe card is and what it can
//! do (the same facts as `axross-wifi caps`).

use axross_wifi_core::caps::{Assessment, Phy, Support, SystemCaps};
use egui::{CornerRadius, Margin, RichText, Stroke};

use crate::theme::{self, Palette};

fn support_chip(ui: &mut egui::Ui, p: &Palette, label: &str, s: &Support) {
    let (fg, bg) = match s {
        Support::Yes => (p.ok, p.ok_soft),
        Support::Likely(_) => (p.accent, p.accent_soft),
        Support::No(_) => (p.muted, p.paper3),
    };
    let r = theme::chip(ui, &format!("{label}: {}", s.word()), fg, bg);
    match s {
        Support::Yes => {}
        Support::No(why) | Support::Likely(why) => {
            r.on_hover_text(why.as_str());
        }
    }
}

fn kv(ui: &mut egui::Ui, p: &Palette, k: &str, v: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(k).color(p.muted));
        ui.label(RichText::new(v).font(theme::mono()).color(p.cool));
    });
}

/// One card per radio.
pub fn show(ui: &mut egui::Ui, caps: &SystemCaps) {
    let p = theme::of(ui);
    if let Some(r) = &caps.regulatory {
        kv(
            ui,
            p,
            "Regulatory domain",
            &format!("{} ({})", r.alpha2, r.dfs_region.label()),
        );
    }
    if caps.phys.is_empty() {
        ui.add_space(24.0);
        ui.label(RichText::new("No Wi-Fi radios found.").text_style(theme::section()));
        ui.label(
            RichText::new(
                "Plug in a USB stick or check that its driver is loaded (`lsmod`, `dmesg`).",
            )
            .color(p.muted),
        );
    }
    for phy in &caps.phys {
        card(ui, p, phy);
    }
    for n in &caps.notes {
        ui.label(RichText::new(format!("Note: {n}")).color(p.muted).small());
    }
}

fn card(ui: &mut egui::Ui, p: &Palette, phy: &Phy) {
    let a: Assessment = phy.assess();
    egui::Frame::new()
        .fill(p.paper2)
        .stroke(Stroke::new(1.0, p.rule))
        .corner_radius(CornerRadius::same(theme::RADIUS_PANEL))
        .inner_margin(Margin::same(16))
        .outer_margin(Margin::symmetric(0, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(&phy.name)
                        .text_style(theme::section())
                        .strong()
                        .color(p.ink),
                );
                let d = &phy.device;
                let mut facts = Vec::new();
                if let Some(drv) = &d.driver {
                    facts.push(drv.clone());
                }
                if let Some(bus) = &d.bus {
                    match (&d.vendor_id, &d.product_id) {
                        (Some(v), Some(pid)) => facts.push(format!("{bus} {v}:{pid}")),
                        _ => facts.push(bus.clone()),
                    }
                }
                if let Some(prod) = d.product.as_ref().or(d.manufacturer.as_ref()) {
                    facts.push(prod.clone());
                }
                ui.label(
                    RichText::new(facts.join(" · "))
                        .font(theme::mono())
                        .color(p.cool),
                );
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                support_chip(ui, p, &format!("AP ×{}", a.max_ap), &a.ap);
                support_chip(ui, p, &format!("Station ×{}", a.max_station), &a.station);
                support_chip(ui, p, "AP + Station", &a.ap_and_station);
                support_chip(ui, p, "Mesh", &a.mesh);
                support_chip(ui, p, "IBSS", &a.ibss);
                support_chip(ui, p, "Monitor", &a.monitor);
            });
            ui.horizontal_wrapped(|ui| {
                support_chip(ui, p, "WPA2", &a.wpa2_psk);
                support_chip(ui, p, "WPA3-SAE", &a.wpa3_sae);
                support_chip(ui, p, "OWE", &a.owe);
                support_chip(ui, p, "PMF", &a.pmf);
                support_chip(ui, p, "Enterprise", &a.enterprise);
                support_chip(ui, p, "WEP", &a.wep);
                support_chip(ui, p, "DFS", &a.dfs);
            });
            ui.add_space(4.0);
            for b in &phy.bands {
                let enabled = b.channels.iter().filter(|c| !c.disabled).count();
                let ap = b.channels.iter().filter(|c| c.can_initiate()).count();
                let radar = b.channels.iter().filter(|c| c.radar && !c.disabled).count();
                kv(
                    ui,
                    p,
                    &b.band.label(),
                    &format!(
                        "{enabled} channels, {ap} for AP, {radar} DFS · {}",
                        b.standards().join(", ")
                    ),
                );
            }
            if phy.combinations.is_empty() {
                kv(
                    ui,
                    p,
                    "Combinations",
                    "none advertised: one interface at a time",
                );
            }
            for (i, c) in phy.combinations.iter().enumerate() {
                let limits: Vec<String> = c
                    .limits
                    .iter()
                    .map(|l| {
                        let t: Vec<String> = l.types.iter().map(|t| t.label()).collect();
                        format!("{{{}}} ≤ {}", t.join(", "), l.max)
                    })
                    .collect();
                kv(
                    ui,
                    p,
                    &format!("Combination {}", i + 1),
                    &format!(
                        "{}; total ≤ {}; channels ≤ {}",
                        limits.join(", "),
                        c.max_interfaces,
                        c.num_channels
                    ),
                );
            }
            let ciphers: Vec<String> = phy.ciphers.iter().map(|c| c.name()).collect();
            kv(ui, p, "Ciphers", &ciphers.join(", "));
            if !phy.interfaces.is_empty() {
                let ifs: Vec<String> = phy
                    .interfaces
                    .iter()
                    .map(|i| format!("{} ({})", i.name, i.iftype.label()))
                    .collect();
                kv(ui, p, "Interfaces", &ifs.join(", "));
            }
        });
}
