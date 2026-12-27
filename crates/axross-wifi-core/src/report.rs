//! The human-readable capability report (`axross-wifi caps`).

use std::fmt::Write;

use crate::caps::{Assessment, Phy, RegDomain, Support, SystemCaps};
use crate::text::{arg, num, tr};

fn support_line(out: &mut String, label: &str, s: &Support) {
    match s {
        Support::Yes => {
            let _ = writeln!(out, "    {label:<26} {}", tr("support.yes", &[]).text);
        }
        Support::No(why) => {
            let _ = writeln!(out, "    {label:<26} {}", tr("report.support.no", &[("why", arg(why))]).text);
        }
        Support::Likely(why) => {
            let _ = writeln!(out, "    {label:<26} {}", tr("report.support.likely", &[("why", arg(why))]).text);
        }
    }
}

fn reg_line(r: &RegDomain) -> String {
    tr(
        "report.reg_line",
        &[("alpha2", arg(&r.alpha2)), ("region", arg(r.dfs_region.label())), ("count", num(r.rules.len()))],
    )
    .text
}

/// The whole report; `verbose` adds every channel and every rule.
pub fn render(caps: &SystemCaps, verbose: bool) -> String {
    let mut out = String::new();
    if let Some(r) = &caps.regulatory {
        let _ = writeln!(out, "{}", tr("report.regulatory", &[("line", arg(reg_line(r)))]).text);
        if verbose {
            for rule in &r.rules {
                let _ = writeln!(
                    out,
                    "  {:.3}-{:.3} GHz, {} MHz, {} dBm{}",
                    rule.start_khz as f64 / 1e6,
                    rule.end_khz as f64 / 1e6,
                    rule.max_bw_khz / 1000,
                    rule.max_eirp_mbm / 100,
                    if rule.flags.is_empty() { String::new() } else { format!(" [{}]", rule.flags.join(", ")) }
                );
            }
        }
    }
    if caps.phys.is_empty() {
        let _ = writeln!(out, "{}", tr("report.no_radios", &[]).text);
    }
    for p in &caps.phys {
        out.push('\n');
        render_phy(&mut out, p, verbose);
    }
    for n in &caps.notes {
        let _ = writeln!(out, "{}", tr("report.note", &[("note", arg(n))]).text);
    }
    out
}

fn render_phy(out: &mut String, p: &Phy, verbose: bool) {
    let d = &p.device;
    let mut title = tr("report.phy_title", &[("name", arg(&p.name)), ("index", arg(p.index))]).text;
    if let Some(drv) = &d.driver {
        let _ = write!(title, "{}", tr("report.phy_driver", &[("driver", arg(drv))]).text);
    }
    if let Some(bus) = &d.bus {
        let _ = write!(title, ", {bus}");
        if let (Some(v), Some(pid)) = (&d.vendor_id, &d.product_id) {
            let _ = write!(title, " {v}:{pid}");
        }
    }
    let _ = writeln!(out, "{title}");
    if let Some(prod) = d.product.as_ref().or(d.manufacturer.as_ref()) {
        let _ = writeln!(out, "  {}", tr("report.device", &[("device", arg(prod))]).text);
    }
    if let Some(mac) = &p.mac {
        let _ = writeln!(out, "  {}", tr("report.address", &[("mac", arg(mac))]).text);
    }
    let types: Vec<String> = p.supported_iftypes.iter().map(|t| t.label()).collect();
    let _ = writeln!(out, "  {}", tr("report.iftypes", &[("types", arg(types.join(", ")))]).text);
    if !p.software_iftypes.is_empty() {
        let sw: Vec<String> = p.software_iftypes.iter().map(|t| t.label()).collect();
        let _ = writeln!(out, "  {}", tr("report.software_types", &[("types", arg(sw.join(", ")))]).text);
    }
    if p.combinations.is_empty() {
        let _ = writeln!(out, "  {}", tr("report.combos_none", &[]).text);
    }
    for r in &p.radios {
        let ranges: Vec<String> =
            r.freq_ranges_khz.iter().map(|(a, b)| format!("{}-{} MHz", a / 1000, b / 1000)).collect();
        let _ = writeln!(
            out,
            "  {}",
            tr(
                "report.radio",
                &[("index", arg(r.index)), ("ranges", arg(ranges.join(", "))), ("count", num(r.combinations.len()))]
            )
            .text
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
            "  {}",
            tr(
                "report.combination",
                &[
                    ("index", arg(i + 1)),
                    ("limits", arg(limits.join(", "))),
                    ("total", arg(c.max_interfaces)),
                    ("channels", arg(c.num_channels)),
                    (
                        "beacons",
                        arg(if c.sta_ap_bi_match { tr("report.combination.beacons", &[]).text } else { String::new() })
                    ),
                    (
                        "radar",
                        arg(if c.radar_detect_widths.is_empty() {
                            String::new()
                        } else {
                            let w: Vec<String> = c.radar_detect_widths.iter().map(|w| w.label()).collect();
                            tr("report.combination.radar", &[("widths", arg(w.join(", ")))]).text
                        })
                    ),
                ]
            )
            .text
        );
        if let Some(g) = c.beacon_int_min_gcd {
            let _ = writeln!(out, "    {}", tr("report.beacon_gcd", &[("gcd", arg(g))]).text);
        }
    }
    for b in &p.bands {
        let usable = b.channels.iter().filter(|c| !c.disabled).count();
        let initiate = b.channels.iter().filter(|c| c.can_initiate()).count();
        let radar = b.channels.iter().filter(|c| c.radar && !c.disabled).count();
        let _ = writeln!(
            out,
            "  {}",
            tr(
                "report.band",
                &[
                    ("band", arg(b.band.label())),
                    ("total", arg(b.channels.len())),
                    ("enabled", arg(usable)),
                    ("initiate", arg(initiate)),
                    ("dfs", arg(radar)),
                    ("standards", arg(b.standards().join(", "))),
                ]
            )
            .text
        );
        if let Some(ht) = &b.ht {
            let _ = writeln!(
                out,
                "    {}",
                tr(
                    "report.ht",
                    &[
                        (
                            "flags",
                            arg(format!(
                                "{}{}{}{}",
                                if ht.ht40 { "HT40" } else { "HT20" },
                                if ht.sgi20 { ", SGI-20" } else { "" },
                                if ht.sgi40 { ", SGI-40" } else { "" },
                                if ht.ldpc { ", LDPC" } else { "" }
                            ))
                        ),
                        ("streams", arg(ht.rx_streams)),
                    ]
                )
                .text
            );
        }
        if let Some(v) = &b.vht {
            let _ = writeln!(
                out,
                "    {}",
                tr(
                    "report.vht",
                    &[
                        (
                            "flags",
                            arg(format!(
                                "80 MHz{}{}{}",
                                if v.w160 { ", 160 MHz" } else { "" },
                                if v.w80p80 { ", 80+80 MHz" } else { "" },
                                if v.sgi80 { ", SGI-80" } else { "" }
                            ))
                        ),
                        ("streams", arg(v.rx_streams)),
                    ]
                )
                .text
            );
        }
        for d in &b.iftype_data {
            if d.he() || d.eht() {
                let t: Vec<String> = d.iftypes.iter().map(|t| t.label()).collect();
                let _ = writeln!(
                    out,
                    "    {}",
                    tr(
                        "report.he",
                        &[
                            ("standard", arg(if d.eht() { "HE + EHT" } else { "HE" })),
                            ("types", arg(t.join(", "))),
                            (
                                "widths",
                                arg(format!(
                                    "{}{}",
                                    if d.he_widths().is_empty() {
                                        String::new()
                                    } else {
                                        format!(": {}", d.he_widths().join(", "))
                                    },
                                    if d.eht_320() { ", 320 MHz" } else { "" }
                                ))
                            ),
                        ]
                    )
                    .text
                );
            }
        }
        if verbose {
            for c in &b.channels {
                let mut flags = Vec::new();
                if c.disabled {
                    flags.push(tr("report.flag.disabled", &[]).text);
                }
                if c.no_ir {
                    flags.push("no-IR".to_string());
                }
                if c.radar {
                    flags.push("radar".to_string());
                }
                if c.indoor_only {
                    flags.push(tr("report.flag.indoor", &[]).text);
                }
                let power = c.max_tx_power_mbm.map(|p| format!(" {:.1} dBm", p as f64 / 100.0)).unwrap_or_default();
                let _ = writeln!(
                    out,
                    "      {} MHz [{}]{power}{}",
                    c.freq_mhz,
                    c.number.map(|n| n.to_string()).unwrap_or_else(|| "?".into()),
                    if flags.is_empty() { String::new() } else { format!(" ({})", flags.join(", ")) }
                );
            }
        }
    }
    let ciphers: Vec<String> = p.ciphers.iter().map(|c| c.name()).collect();
    let _ = writeln!(out, "  {}", tr("report.ciphers", &[("ciphers", arg(ciphers.join(", ")))]).text);
    if let Some(m) = &p.mbssid {
        let _ = writeln!(
            out,
            "  {}",
            tr("report.mbssid", &[("max", arg(m.max_interfaces.map(|v| v.to_string()).unwrap_or_else(|| "?".into())))])
                .text
        );
    }
    if let Some(n) = p.max_scan_ssids {
        let _ = writeln!(out, "  {}", tr("report.max_scan_ssids", &[("n", arg(n))]).text);
    }
    if let Some(n) = p.max_ap_assoc_sta {
        let _ = writeln!(out, "  {}", tr("report.max_stations", &[("n", arg(n))]).text);
    }
    if p.self_managed_reg {
        let _ = writeln!(
            out,
            "  {}",
            tr(
                "report.self_managed",
                &[("line", arg(p.regulatory.as_ref().map(|r| format!(", {}", reg_line(r))).unwrap_or_default()))]
            )
            .text
        );
    }
    let a: Assessment = p.assess();
    let _ = writeln!(out, "  {}", tr("report.can_do", &[]).text);
    support_line(out, &tr("report.can.ap", &[("max", arg(a.max_ap))]).text, &a.ap);
    support_line(out, &tr("report.can.station", &[("max", arg(a.max_station))]).text, &a.station);
    support_line(out, &tr("report.can.ap_sta", &[]).text, &a.ap_and_station);
    support_line(out, &tr("report.can.mesh", &[]).text, &a.mesh);
    support_line(out, &tr("report.can.ibss", &[]).text, &a.ibss);
    support_line(out, &tr("report.can.monitor", &[]).text, &a.monitor);
    support_line(out, "WPA2-Personal", &a.wpa2_psk);
    support_line(out, "WPA3-Personal (SAE)", &a.wpa3_sae);
    support_line(out, "OWE", &a.owe);
    support_line(out, "PMF (802.11w)", &a.pmf);
    support_line(out, &tr("report.can.enterprise", &[]).text, &a.enterprise);
    support_line(out, &tr("report.can.wep", &[]).text, &a.wep);
    support_line(out, &tr("report.can.dfs", &[]).text, &a.dfs);
    if !p.interfaces.is_empty() {
        let _ = writeln!(out, "  {}", tr("report.interfaces", &[]).text);
        for i in &p.interfaces {
            let mut s = format!(
                "    {}",
                tr(
                    "report.interface",
                    &[("name", arg(&i.name)), ("type", arg(i.iftype.label())), ("ifindex", arg(i.ifindex))]
                )
                .text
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
            let _ =
                writeln!(out, "  {}", tr("report.feature_flags", &[("list", arg(p.features.flags.join(", ")))]).text);
        }
        if !p.features.ext.is_empty() {
            let _ = writeln!(out, "  {}", tr("report.ext_features", &[("list", arg(p.features.ext.join(", ")))]).text);
        }
        if !p.commands.is_empty() {
            let _ = writeln!(out, "  {}", tr("report.commands", &[("list", arg(p.commands.join(", ")))]).text);
        }
    }
}
