//! The human-readable capability report (`axross-wifi caps`).

use std::fmt::Write;

use crate::caps::{Assessment, Phy, RegDomain, Support, SystemCaps};

fn support_line(out: &mut String, label: &str, s: &Support) {
    match s {
        Support::Yes => {
            let _ = writeln!(out, "    {label:<26} yes");
        }
        Support::No(why) => {
            let _ = writeln!(out, "    {label:<26} no - {why}");
        }
        Support::Likely(why) => {
            let _ = writeln!(out, "    {label:<26} likely - {why}");
        }
    }
}

fn reg_line(r: &RegDomain) -> String {
    format!(
        "{} (DFS region {}), {} rules",
        r.alpha2,
        r.dfs_region.label(),
        r.rules.len()
    )
}

/// The whole report; `verbose` adds every channel and every rule.
pub fn render(caps: &SystemCaps, verbose: bool) -> String {
    let mut out = String::new();
    if let Some(r) = &caps.regulatory {
        let _ = writeln!(out, "Regulatory domain: {}", reg_line(r));
        if verbose {
            for rule in &r.rules {
                let _ = writeln!(
                    out,
                    "  {:.3}-{:.3} GHz, {} MHz, {} dBm{}",
                    rule.start_khz as f64 / 1e6,
                    rule.end_khz as f64 / 1e6,
                    rule.max_bw_khz / 1000,
                    rule.max_eirp_mbm / 100,
                    if rule.flags.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", rule.flags.join(", "))
                    }
                );
            }
        }
    }
    if caps.phys.is_empty() {
        let _ = writeln!(out, "No Wi-Fi radios found.");
    }
    for p in &caps.phys {
        out.push('\n');
        render_phy(&mut out, p, verbose);
    }
    for n in &caps.notes {
        let _ = writeln!(out, "note: {n}");
    }
    out
}

fn render_phy(out: &mut String, p: &Phy, verbose: bool) {
    let d = &p.device;
    let mut title = format!("{} (wiphy {})", p.name, p.index);
    if let Some(drv) = &d.driver {
        let _ = write!(title, ", driver {drv}");
    }
    if let Some(bus) = &d.bus {
        let _ = write!(title, ", {bus}");
        if let (Some(v), Some(pid)) = (&d.vendor_id, &d.product_id) {
            let _ = write!(title, " {v}:{pid}");
        }
    }
    let _ = writeln!(out, "{title}");
    if let Some(prod) = d.product.as_ref().or(d.manufacturer.as_ref()) {
        let _ = writeln!(out, "  device: {prod}");
    }
    if let Some(mac) = &p.mac {
        let _ = writeln!(out, "  address: {mac}");
    }
    let types: Vec<String> = p.supported_iftypes.iter().map(|t| t.label()).collect();
    let _ = writeln!(out, "  interface types: {}", types.join(", "));
    if !p.software_iftypes.is_empty() {
        let sw: Vec<String> = p.software_iftypes.iter().map(|t| t.label()).collect();
        let _ = writeln!(out, "  software types (no slot needed): {}", sw.join(", "));
    }
    if p.combinations.is_empty() {
        let _ = writeln!(
            out,
            "  combinations: none advertised (one interface at a time)"
        );
    }
    for (i, c) in p.combinations.iter().enumerate() {
        let limits: Vec<String> = c
            .limits
            .iter()
            .map(|l| {
                let t: Vec<String> = l.types.iter().map(|t| t.label()).collect();
                format!("#{{ {} }} <= {}", t.join(", "), l.max)
            })
            .collect();
        let _ = writeln!(
            out,
            "  combination {}: {}, total <= {}, #channels <= {}{}{}",
            i + 1,
            limits.join(", "),
            c.max_interfaces,
            c.num_channels,
            if c.sta_ap_bi_match {
                ", STA/AP beacon intervals must match"
            } else {
                ""
            },
            if c.radar_detect_widths.is_empty() {
                String::new()
            } else {
                let w: Vec<String> = c.radar_detect_widths.iter().map(|w| w.label()).collect();
                format!(", radar detect widths: {}", w.join(", "))
            }
        );
        if let Some(g) = c.beacon_int_min_gcd {
            let _ = writeln!(out, "    beacon interval GCD >= {g} TU");
        }
    }
    for b in &p.bands {
        let usable = b.channels.iter().filter(|c| !c.disabled).count();
        let initiate = b.channels.iter().filter(|c| c.can_initiate()).count();
        let radar = b.channels.iter().filter(|c| c.radar && !c.disabled).count();
        let _ = writeln!(
            out,
            "  band {}: {} channels ({} enabled, {} for AP/mesh/IBSS, {} DFS); {}",
            b.band.label(),
            b.channels.len(),
            usable,
            initiate,
            radar,
            b.standards().join(", ")
        );
        if let Some(ht) = &b.ht {
            let _ = writeln!(
                out,
                "    HT: {}{}{}{}, {} rx streams",
                if ht.ht40 { "HT40" } else { "HT20" },
                if ht.sgi20 { ", SGI-20" } else { "" },
                if ht.sgi40 { ", SGI-40" } else { "" },
                if ht.ldpc { ", LDPC" } else { "" },
                ht.rx_streams
            );
        }
        if let Some(v) = &b.vht {
            let _ = writeln!(
                out,
                "    VHT: 80 MHz{}{}{}, {} rx streams",
                if v.w160 { ", 160 MHz" } else { "" },
                if v.w80p80 { ", 80+80 MHz" } else { "" },
                if v.sgi80 { ", SGI-80" } else { "" },
                v.rx_streams
            );
        }
        for d in &b.iftype_data {
            if d.he() || d.eht() {
                let t: Vec<String> = d.iftypes.iter().map(|t| t.label()).collect();
                let _ = writeln!(
                    out,
                    "    {} for {}{}{}",
                    if d.eht() { "HE + EHT" } else { "HE" },
                    t.join(", "),
                    if d.he_widths().is_empty() {
                        String::new()
                    } else {
                        format!(": {}", d.he_widths().join(", "))
                    },
                    if d.eht_320() { ", 320 MHz" } else { "" }
                );
            }
        }
        if verbose {
            for c in &b.channels {
                let mut flags = Vec::new();
                if c.disabled {
                    flags.push("disabled".to_string());
                }
                if c.no_ir {
                    flags.push("no-IR".to_string());
                }
                if c.radar {
                    flags.push("radar".to_string());
                }
                if c.indoor_only {
                    flags.push("indoor".to_string());
                }
                let power = c
                    .max_tx_power_mbm
                    .map(|p| format!(" {:.1} dBm", p as f64 / 100.0))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "      {} MHz [{}]{power}{}",
                    c.freq_mhz,
                    c.number
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "?".into()),
                    if flags.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", flags.join(", "))
                    }
                );
            }
        }
    }
    let ciphers: Vec<String> = p.ciphers.iter().map(|c| c.name()).collect();
    let _ = writeln!(out, "  ciphers: {}", ciphers.join(", "));
    if let Some(m) = &p.mbssid {
        let _ = writeln!(
            out,
            "  multiple BSSID: up to {} interfaces",
            m.max_interfaces
                .map(|v| v.to_string())
                .unwrap_or_else(|| "?".into())
        );
    }
    if let Some(n) = p.max_scan_ssids {
        let _ = writeln!(out, "  max SSIDs per scan: {n}");
    }
    if let Some(n) = p.max_ap_assoc_sta {
        let _ = writeln!(out, "  max stations per AP: {n}");
    }
    if p.self_managed_reg {
        let _ = writeln!(
            out,
            "  regulatory: self-managed{}",
            p.regulatory
                .as_ref()
                .map(|r| format!(", {}", reg_line(r)))
                .unwrap_or_default()
        );
    }
    let a: Assessment = p.assess();
    let _ = writeln!(out, "  what it can do:");
    support_line(out, &format!("access point (max {})", a.max_ap), &a.ap);
    support_line(out, &format!("station (max {})", a.max_station), &a.station);
    support_line(out, "AP + station at once", &a.ap_and_station);
    support_line(out, "mesh (802.11s)", &a.mesh);
    support_line(out, "ad-hoc (IBSS)", &a.ibss);
    support_line(out, "monitor (scan only)", &a.monitor);
    support_line(out, "WPA2-Personal", &a.wpa2_psk);
    support_line(out, "WPA3-Personal (SAE)", &a.wpa3_sae);
    support_line(out, "OWE", &a.owe);
    support_line(out, "PMF (802.11w)", &a.pmf);
    support_line(out, "WPA2/3-Enterprise", &a.enterprise);
    support_line(out, "WEP (legacy)", &a.wep);
    support_line(out, "DFS channels", &a.dfs);
    if !p.interfaces.is_empty() {
        let _ = writeln!(out, "  interfaces:");
        for i in &p.interfaces {
            let mut s = format!(
                "    {} ({}, ifindex {})",
                i.name,
                i.iftype.label(),
                i.ifindex
            );
            if let Some(f) = i.freq_mhz {
                let _ = write!(s, ", {f} MHz");
            }
            if let Some(ssid) = &i.ssid {
                let _ = write!(s, ", SSID {ssid:?}");
            }
            let _ = writeln!(out, "{s}");
        }
    }
    if verbose {
        if !p.features.flags.is_empty() {
            let _ = writeln!(out, "  feature flags: {}", p.features.flags.join(", "));
        }
        if !p.features.ext.is_empty() {
            let _ = writeln!(out, "  extended features: {}", p.features.ext.join(", "));
        }
        if !p.commands.is_empty() {
            let _ = writeln!(out, "  commands: {}", p.commands.join(", "));
        }
    }
}
